// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"os"
	"sync"
)

// /run survives an agent restart and is cleared by a host reboot. The application's
// desired placement and the local bind records remain available after boot.
var appsHostPowerHold = "/run/nex/apps-host-power"
var appsHostPowerMu sync.Mutex
var appsHostPowerPreparing bool // protected by appsHostPowerMu

func checkAppsHostPowerHold() error {
	appsHostPowerMu.Lock()
	defer appsHostPowerMu.Unlock()
	return checkAppsHostPowerHoldLocked()
}

func checkAppsHostPowerHoldLocked() error {
	if appsHostPowerPreparing {
		return errors.New("applications are stopping for host power")
	}
	_, err := os.Stat(appsHostPowerHold)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return errors.New("applications are stopping for host power")
}

// StopAppsForHostPower stops Docker and its activation socket. The caller persists the
// hold only after recording dispatch, and releases it if dispatch definitely fails.
func StopAppsForHostPower(ctx context.Context) (persist func() error, release func(), err error) {
	if !appsHostMu.TryLock() {
		return nil, nil, ErrAppVolumeBusy
	}
	defer appsHostMu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	appsHostPowerMu.Lock()
	if err := checkAppsHostPowerHoldLocked(); err != nil {
		appsHostPowerMu.Unlock()
		return nil, nil, err
	}
	busy := false
	appVolumeWriting.Range(func(any, any) bool { busy = true; return false })
	if busy {
		appsHostPowerMu.Unlock()
		return nil, nil, ErrAppVolumeBusy
	}
	appsHostPowerPreparing = true
	appsHostPowerMu.Unlock()
	// systemd finishes a stop job its client abandons, so wait for it: the hold must not be
	// released while Docker is still stopping.
	if err := systemctl(context.WithoutCancel(ctx), "stop", "docker.socket", "docker.service"); err != nil {
		appsHostPowerMu.Lock()
		appsHostPowerPreparing = false
		appsHostPowerMu.Unlock()
		return nil, nil, err
	}
	persist = func() error {
		appsHostPowerMu.Lock()
		defer appsHostPowerMu.Unlock()
		if err := atomicWrite(appsHostPowerHold, nil); err != nil {
			return err
		}
		appsHostPowerPreparing = false
		return nil
	}
	release = func() {
		appsHostPowerMu.Lock()
		defer appsHostPowerMu.Unlock()
		appsHostPowerPreparing = false
		_ = os.Remove(appsHostPowerHold)
	}
	return persist, release, nil
}
