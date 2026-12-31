// SPDX-License-Identifier: AGPL-3.0-only
package version

import "testing"

func TestDisplayUsesReleaseForm(t *testing.T) {
	defer func(v string) { Version = v }(Version)
	for in, want := range map[string]string{
		"0.6.7~~dev.51": "0.6.7-dev.51", "0.1.6~alpha1": "0.1.6-alpha1", "0.6.8": "0.6.8", "0.1.0-dev": "0.1.0-dev",
	} {
		Version = in
		if got := Display(); got != want {
			t.Errorf("Display() for %q = %q, want %q", in, got, want)
		}
	}
}
