// SPDX-License-Identifier: AGPL-3.0-only
package version

import "strings"

// Version is the build version; packaging overrides it with -ldflags -X. Release builds stamp the
// Debian form (0.6.7~~dev.51); use Display for anything an operator reads.
var Version = "0.1.0-dev"

// Display is Version in the release form hosts and the CHANGELOG use (0.6.7-dev.51): Debian's
// "~" pre-release marker, doubled for development builds, becomes a hyphen.
func Display() string { return DisplayOf(Version) }

// DisplayOf is another host's version in the same form.
func DisplayOf(version string) string {
	return strings.Replace(strings.Replace(version, "~~", "-", 1), "~", "-", 1)
}
