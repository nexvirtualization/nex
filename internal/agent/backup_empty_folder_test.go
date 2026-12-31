// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"path"
	"testing"
)

// Deleting the last backup or finishing that delete in a sweep must remove
// the workload folder only if nothing else remains in it.
func TestLastBackupTakesItsFolder(t *testing.T) {
	for kind, open := range backendCases {
		t.Run(kind, func(t *testing.T) {
			c := open(t)
			remove := func(id string) {
				t.Helper()
				if err := c.backend.Delete(t.Context(), testBackupPointPath("cluster-1", id)); err != nil {
					t.Fatal(err)
				}
			}
			publishBackendPoint(t, c, "cluster-1", "point-a")
			publishBackendPoint(t, c, "cluster-1", "point-b")
			remove("point-a")
			if !c.has(t, testBackupPointPath("cluster-1", "point-b")) {
				t.Fatal("deleting one backup removed another")
			}
			remove("point-b")
			if c.has(t, testBackupFolder) || kind != "s3" && !c.has(t, path.Dir(testBackupFolder)) {
				t.Fatal("want only the workload's own folder removed")
			}

			publishBackendPoint(t, c, "cluster-1", "point-c")
			c.put(t, testBackupFolder+"/notes.txt", []byte("mine"))
			remove("point-c")
			if !c.has(t, testBackupFolder+"/notes.txt") {
				t.Fatal("a file Nex did not write was removed")
			}
			c.remove(t, testBackupFolder+"/notes.txt")

			publishBackendPoint(t, c, "cluster-1", "point-d")
			c.crashMidDelete(t, testBackupPointPath("cluster-1", "point-d"))
			if err := c.backend.Sweep(t.Context(), testBackupFolder); err != nil {
				t.Fatal(err)
			}
			if c.has(t, testBackupFolder) {
				t.Fatal("the sweep left the empty folder")
			}
		})
	}
}
