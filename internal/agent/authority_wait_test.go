// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"sync/atomic"
	"testing"
)

// armAuthorityLockHook signals each arrival immediately before a test-synchronized mutex acquire.
func armAuthorityLockHook(t *testing.T, hook *atomic.Pointer[func()]) <-chan struct{} {
	t.Helper()
	entered := make(chan struct{}, 1)
	signal := func() {
		select {
		case entered <- struct{}{}:
		default:
		}
	}
	hook.Store(&signal)
	t.Cleanup(func() { hook.Store(nil) })
	return entered
}

func waitForAuthorityLockHook(t *testing.T, ctx context.Context, entered <-chan struct{}, label string) {
	t.Helper()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatalf("did not reach %s: %v", label, ctx.Err())
	}
}
