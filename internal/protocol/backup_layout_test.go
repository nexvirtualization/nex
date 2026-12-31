// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"strings"
	"testing"
)

func TestBackupStoragePath(t *testing.T) {
	const point = "site/cluster/vms/guest/point-1"
	digest := strings.Repeat("af", 32)
	nested := point + "/" + digest + "/point-1"
	for _, p := range []string{point, nested, "site/cluster/apps/app/point-1"} {
		if !ValidBackupStoragePath(p, "point-1") {
			t.Errorf("storage rejected %q", p)
		}
	}
	if ValidBackupPointPath(nested, "point-1") {
		t.Fatal("a merged disk set became a selectable recovery point")
	}
	for _, p := range []string{
		strings.Replace(nested, "/vms/", "/apps/", 1),
		strings.Replace(nested, digest, strings.ToUpper(digest), 1),
		strings.Replace(nested, digest, digest[:63], 1),
		strings.Replace(nested, digest, strings.Repeat("g", 64), 1),
		strings.Replace(nested, "point-1", "point-2", 1),
		strings.Replace(nested, "guest", "..", 1),
		nested + "/" + digest + "/point-1",
		point + "/" + digest + "/point-2",
	} {
		if ValidBackupStoragePath(p, "point-1") {
			t.Errorf("storage accepted %q", p)
		}
	}
}
