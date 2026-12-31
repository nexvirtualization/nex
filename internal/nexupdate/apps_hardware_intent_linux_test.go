// SPDX-License-Identifier: AGPL-3.0-only
package nexupdate

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestApplicationHardwareIntentLeavesUnchangedAncestorsUnopened(t *testing.T) {
	for _, existing := range []bool{false, true} {
		t.Run(map[bool]string{false: "new managed directory", true: "existing managed directory"}[existing], func(t *testing.T) {
			r := hardwareCompatRig(t)
			dir := filepath.Join(r.root, "var/lib/nex/agent/journal")
			parent := filepath.Dir(dir)
			if existing {
				parent = dir
			}
			if err := os.MkdirAll(parent, 0700); err != nil {
				t.Fatal(err)
			}
			fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(fd)
			if _, err := unix.InotifyAddWatch(fd, r.root, unix.IN_OPEN); err != nil {
				t.Fatal(err)
			}
			parentWatch, err := unix.InotifyAddWatch(fd, parent, unix.IN_OPEN)
			if err != nil {
				t.Fatal(err)
			}
			if err := r.eng.persistStateIntent("journal/apps-hardware.compat"); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 4096)
			n, err := unix.Read(fd, buf)
			if err != nil && !errors.Is(err, unix.EAGAIN) {
				t.Fatal(err)
			}
			parentOpened := false
			for offset := 0; offset < n; {
				watch := int(binary.NativeEndian.Uint32(buf[offset:]))
				mask := binary.NativeEndian.Uint32(buf[offset+4:])
				length := binary.NativeEndian.Uint32(buf[offset+12:])
				if length == 0 && mask&unix.IN_OPEN != 0 && watch == parentWatch {
					parentOpened = true
				} else if length == 0 && mask&unix.IN_OPEN != 0 {
					t.Fatal("opened unchanged root ancestor; erofs rejects directory fsync")
				}
				offset += unix.SizeofInotifyEvent + int(length)
			}
			if !parentOpened {
				t.Fatal("did not open the existing parent for directory sync")
			}
			if floor := RequiredStateFormat(r.root); floor != BackupRewriteStateFormat {
				t.Fatalf("intent floor = %d", floor)
			}
		})
	}
}
