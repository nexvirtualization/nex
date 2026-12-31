// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
)

type bondStorageConsumerKey struct{}
type bondStorageConsumerToken struct {
	dir    string
	active bool
}

// BondStorageGuardState reports the durable fence and management stage without
// inferring that a staged or applied network change has finished.
func BondStorageGuardState(dir string) (operationID, stage string, hasScope bool, err error) {
	managementMu.Lock()
	defer managementMu.Unlock()
	rec, err := loadManagementRecord(filepath.Clean(dir))
	if err != nil || rec == nil || rec.StorageGuard == "" {
		return "", "", false, err
	}
	if rec.OperationID != rec.StorageGuard {
		return "", "", false, errors.New("storage guard does not match the management transaction")
	}
	return rec.StorageGuard, rec.Stage, rec.StorageScope != nil, nil
}

var bondStorageConsumers = struct {
	sync.Mutex
	counts     map[string]int
	recovering map[string]bool
	changed    chan struct{}
}{counts: make(map[string]int), recovering: make(map[string]bool), changed: make(chan struct{})}

// WithBondStorageConsumer pins admission through a native storage operation. Nested
// callers reuse the same active token so a pending guard cannot deadlock them.
func WithBondStorageConsumer(ctx context.Context, dir string) (context.Context, func(), error) {
	dir = filepath.Clean(dir)
	bondStorageConsumers.Lock()
	if token, ok := ctx.Value(bondStorageConsumerKey{}).(*bondStorageConsumerToken); ok && token.active && token.dir == dir {
		bondStorageConsumers.Unlock()
		return ctx, func() {}, nil
	}
	managementMu.Lock()
	rec, err := loadManagementRecord(dir)
	managementMu.Unlock()
	if err != nil || rec != nil && rec.StorageGuard != "" {
		bondStorageConsumers.Unlock()
		return ctx, nil, errors.New("storage is fenced for a host network change")
	}
	token := &bondStorageConsumerToken{dir: dir, active: true}
	bondStorageConsumers.counts[dir]++
	bondStorageConsumers.Unlock()
	var once sync.Once
	release := func() {
		once.Do(func() {
			bondStorageConsumers.Lock()
			token.active = false
			bondStorageConsumers.counts[dir]--
			close(bondStorageConsumers.changed)
			bondStorageConsumers.changed = make(chan struct{})
			bondStorageConsumers.Unlock()
		})
	}
	return context.WithValue(ctx, bondStorageConsumerKey{}, token), release, nil
}

// BeginBondStorageGuard durably fences new consumers before waiting for existing
// admitted calls. Cancellation leaves the fence in place for recovery.
func BeginBondStorageGuard(ctx context.Context, dir, operationID string) error {
	return beginBondStorageGuard(ctx, dir, operationID, true)
}

// beginBondStorageGuard drains consumers under the guard; arm=false requires the
// fence to already be held by operationID instead of creating it.
func beginBondStorageGuard(ctx context.Context, dir, operationID string, arm bool) error {
	dir = filepath.Clean(dir)
	if operationID == "" {
		return errors.New("storage guard needs an operation ID")
	}
	bondStorageConsumers.Lock()
	managementMu.Lock()
	rec, err := loadManagementRecord(dir)
	if err == nil && (rec == nil || rec.OperationID != operationID || rec.StorageGuard != "" && rec.StorageGuard != operationID) {
		err = errors.New("storage guard needs the matching management transaction")
	}
	if err == nil && rec.StorageGuard == "" && !arm {
		err = errors.New("storage guard is not held by this operation")
	}
	if err == nil && rec.StorageGuard == "" {
		rec.StorageGuard = operationID
		err = saveManagementRecord(dir, rec)
	}
	managementMu.Unlock()
	if err != nil {
		bondStorageConsumers.Unlock()
		return err
	}
	for bondStorageConsumers.counts[dir] != 0 || bondStorageConsumers.recovering[dir] {
		changed := bondStorageConsumers.changed
		bondStorageConsumers.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		}
		bondStorageConsumers.Lock()
	}
	managementMu.Lock()
	rec, err = loadManagementRecord(dir)
	if err == nil && (rec == nil || rec.StorageGuard != operationID || rec.OperationID != operationID) {
		err = errors.New("storage guard changed while draining consumers")
	}
	managementMu.Unlock()
	bondStorageConsumers.Unlock()
	return err
}

// recoverBondStorageGuard runs rejoin and verification under the matching fence.
// The caller must prove every selected storage path and lockspace before returning nil.
func recoverBondStorageGuard(ctx context.Context, dir, operationID string, rejoin func(context.Context) error) error {
	dir = filepath.Clean(dir)
	if operationID == "" || rejoin == nil {
		return errors.New("storage recovery needs an operation and verification")
	}
	bondStorageConsumers.Lock()
	managementMu.Lock()
	rec, err := loadManagementRecord(dir)
	if err == nil && (rec == nil || rec.OperationID != operationID || rec.StorageGuard != operationID) {
		err = errors.New("storage guard does not match this operation")
	}
	managementMu.Unlock()
	if err == nil && (bondStorageConsumers.counts[dir] != 0 || bondStorageConsumers.recovering[dir]) {
		err = errors.New("storage consumers or recovery are still active")
	}
	if err != nil {
		bondStorageConsumers.Unlock()
		return err
	}
	token := &bondStorageConsumerToken{dir: dir, active: true}
	bondStorageConsumers.counts[dir]++
	bondStorageConsumers.recovering[dir] = true
	bondStorageConsumers.Unlock()
	err = rejoin(context.WithValue(ctx, bondStorageConsumerKey{}, token))
	if err == nil {
		err = ctx.Err()
	}
	bondStorageConsumers.Lock()
	if err == nil {
		managementMu.Lock()
		rec, err = loadManagementRecord(dir)
		if err == nil && (rec == nil || rec.OperationID != operationID || rec.StorageGuard != operationID) {
			err = errors.New("storage guard changed during recovery")
		}
		if err == nil {
			rec.StorageGuard, rec.StorageScope = "", nil
			err = saveManagementRecord(dir, rec)
		}
		managementMu.Unlock()
	}
	token.active = false
	bondStorageConsumers.counts[dir]--
	delete(bondStorageConsumers.recovering, dir)
	close(bondStorageConsumers.changed)
	bondStorageConsumers.changed = make(chan struct{})
	bondStorageConsumers.Unlock()
	return err
}

// CancelUnpreparedBondStorageGuard clears a fence only before a scope was saved,
// when no storage release or native network effect has been admitted.
func CancelUnpreparedBondStorageGuard(ctx context.Context, dir, operationID string) error {
	return recoverBondStorageGuard(ctx, filepath.Clean(dir), operationID, func(context.Context) error {
		managementMu.Lock()
		defer managementMu.Unlock()
		rec, err := loadManagementRecord(filepath.Clean(dir))
		if err != nil || rec == nil || rec.OperationID != operationID || rec.StorageScope != nil {
			return errors.New("storage preparation has a saved scope")
		}
		return nil
	})
}
