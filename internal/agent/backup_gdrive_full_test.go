// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"
)

const day = 24 * time.Hour

func TestDriveTakesAMonthlyFull(t *testing.T) {
	t.Run("Drive", func(t *testing.T) {
		s := seedBackupMaster(t)
		r := newDriveTestRepository(t, s, "")
		c := newChainVM(t, s, r.backend)
		interval := driveFullInterval(c.vm.ID)
		full := c.backup(t, 0, "")
		r.fake.advance(interval - day)
		c.write(t, "write -P 7 5M 64k")
		young := c.backup(t, 1, full.RecoveryPointID)
		if young.FullReason != "" {
			t.Fatalf("%+v", young)
		}
		r.fake.advance(day)
		c.write(t, "write -P 8 6M 64k")
		if run := c.backup(t, 0, ""); run.FullReason != "Monthly full backup." || run.Error != "" {
			t.Fatalf("%+v", run)
		}
	})
	t.Run("NFS", func(t *testing.T) {
		fake := newFakeDrive(t) // only for its clock
		s := seedBackupMaster(t)
		_, backend := testNFSCBTBackend(t, s)
		c := newChainVM(t, s, backend)
		full := c.backup(t, 0, "")
		fake.advance(90 * day)
		c.write(t, "write -P 7 5M 64k")
		c.backup(t, 1, full.RecoveryPointID)
	})
	t.Run("spread", func(t *testing.T) {
		on := map[time.Duration]int{}
		for i := range 100 {
			interval := driveFullInterval(fmt.Sprintf("11111111-1111-4111-8111-%012d", i))
			if interval < 21*day || interval > 30*day || interval%day != 0 {
				t.Fatalf("interval %s", interval)
			}
			on[interval]++
		}
		for interval, vms := range on {
			if vms > 25 {
				t.Fatalf("%d of 100 VMs send a full after %s", vms, interval)
			}
		}
		if len(on) != 10 {
			t.Fatalf("the fulls fall on %d days", len(on))
		}
	})
}

func TestDriveFailedMonthlyFullKeepsBackingUp(t *testing.T) {
	for name, fail := range map[string]func(t *testing.T, r *driveTestRepository, c *chainVM) (undo func()){
		"at the upload": func(_ *testing.T, r *driveTestRepository, _ *chainVM) func() {
			r.fake.inject(&fakeDriveFault{on: "start", status: http.StatusForbidden, body: fakeDriveFull})
			return func() { r.fake.inject() }
		},
		"at the capture": func(t *testing.T, _ *driveTestRepository, c *chainVM) func() {
			// The disk becomes unreadable once the parent was chosen, which needs no disk.
			raw, err := os.ReadFile(c.disk)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(c.disk, []byte("not an image"), 0600); err != nil {
				t.Fatal(err)
			}
			return func() {
				if err := os.WriteFile(c.disk, raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := seedBackupMaster(t)
			r := newDriveTestRepository(t, s, "")
			c := newChainVM(t, s, r.backend)
			full := c.backup(t, 0, "")
			r.fake.advance(31 * day)
			undo := fail(t, r, c)
			_, run, result := c.attempt(t)
			undo()
			if result.Status != "failed" || run.Status != "failed" || run.FullReason != backupFullMonthly {
				t.Fatalf("%+v, run %+v", result, run)
			}
			c.write(t, "write -P 7 5M 64k")
			next := c.backup(t, 1, full.RecoveryPointID)
			if next.FullReason != "" {
				t.Fatalf("%+v", next)
			}
			c.write(t, "write -P 8 6M 64k")
			if again := c.backup(t, 0, ""); again.FullReason != backupFullMonthly {
				t.Fatalf("%+v", again)
			}
		})
	}
}
