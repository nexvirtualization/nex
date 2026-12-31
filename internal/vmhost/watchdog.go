// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

// A hardware watchdog resets even a hung host when Nex Core stops feeding it.
// Unknown drivers cannot establish fencing capability. Neither can softdog,
// whose software timer depends on a working kernel.
//
// Detect devices by sysfs name only. On most drivers, opening /dev/watchdog
// arms the timer and the host resets unless writes continue. A test guards
// against device path literals here so routine detection cannot arm a timer.

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// watchdogSysDir is where the kernel exposes every registered watchdog. A package variable so
// a test can point detection at a tree it built.
var watchdogSysDir = "/sys/class/watchdog"

// watchdogKinds lists recognized drivers by lowercase name or, for devices
// without a parent driver link, by the identity string the driver reports.
var watchdogKinds = map[string]string{
	"itco_wdt":          protocol.ClusterWatchdogHardware, // Intel chipset TCO.
	"sp5100_tco":        protocol.ClusterWatchdogHardware, // AMD SP5100/FCH TCO.
	"sp5100 tco timer":  protocol.ClusterWatchdogHardware,
	"ipmi_watchdog":     protocol.ClusterWatchdogHardware, // The management controller's own timer.
	"ipmi":              protocol.ClusterWatchdogHardware,
	"hpwdt":             protocol.ClusterWatchdogHardware,
	"wdat_wdt":          protocol.ClusterWatchdogHardware, // The ACPI WDAT table's device.
	"i6300esb":          protocol.ClusterWatchdogHardware, // Also what a QEMU guest sees.
	"i6300esb timer":    protocol.ClusterWatchdogHardware,
	"ib700wdt":          protocol.ClusterWatchdogHardware, // Likewise.
	"ib700":             protocol.ClusterWatchdogHardware,
	"mei_wdt":           protocol.ClusterWatchdogHardware,
	"sbsa_gwdt":         protocol.ClusterWatchdogHardware, // Arm SBSA generic watchdog.
	"softdog":           protocol.ClusterWatchdogSoftware,
	"software watchdog": protocol.ClusterWatchdogSoftware,
}

// watchdogVirtualVendors identifies virtual hosts by DMI vendor. Physical and
// emulated watchdogs can share a driver (i6300esb, ib700wdt or ACPI wdat_wdt).
// Core arms both, but a guest reset proves nothing about physical hardware.
var watchdogVirtualVendors = map[string]bool{
	"qemu": true, "bochs": true, "kvm": true, "vmware, inc.": true,
	"innotek gmbh": true, "oracle corporation": true, "xen": true,
	"microsoft corporation": true, "parallels software international inc.": true,
	"amazon ec2": true, "google": true, "alibaba cloud": true,
}

// dmiSysVendorPath is the one file that answers "is this host a virtual machine". It is read,
// never executed: detection on this path must stay a sequence of regular-file reads.
var dmiSysVendorPath = "/sys/class/dmi/id/sys_vendor"

func hostIsVirtual() bool {
	b, err := os.ReadFile(dmiSysVendorPath)
	return err == nil && watchdogVirtualVendors[strings.ToLower(strings.TrimSpace(string(b)))]
}

// LocalWatchdog is this host's own watchdog capability, for the report the master records. A
// host with several devices reports the one Nex Core would use: the first hardware one, else the
// first software one (disk leases accept both), else the first emulated one, else the first of
// any kind.
func LocalWatchdog() protocol.ClusterHostWatchdog {
	entries, err := os.ReadDir(watchdogSysDir)
	if err != nil {
		return protocol.ClusterHostWatchdog{Kind: protocol.ClusterWatchdogNone}
	}
	virtual := hostIsVirtual()
	found := []protocol.ClusterHostWatchdog{}
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), "watchdog") {
			continue
		}
		found = append(found, readWatchdog(filepath.Join(watchdogSysDir, entry.Name()), entry.Name(), virtual))
	}
	if len(found) == 0 {
		return protocol.ClusterHostWatchdog{Kind: protocol.ClusterWatchdogNone}
	}
	rank := map[string]int{protocol.ClusterWatchdogHardware: 0, protocol.ClusterWatchdogSoftware: 1, protocol.ClusterWatchdogEmulated: 2, protocol.ClusterWatchdogUnknown: 3}
	chosen := found[0]
	for _, w := range found[1:] {
		if rank[w.Kind] < rank[chosen.Kind] {
			chosen = w
		}
	}
	return chosen
}

// readWatchdog reads one device's sysfs directory. Every attribute is optional: drivers differ
// over which they expose, and an attribute that is not there is reported as not known rather
// than guessed at.
func readWatchdog(dir, name string, virtual bool) protocol.ClusterHostWatchdog {
	w := protocol.ClusterHostWatchdog{Device: name}
	identity := watchdogAttr(dir, "identity")
	// Devices such as the IPMI watchdog lack a parent driver link, so
	// classification falls back to the kernel's identity string.
	if link, err := os.Readlink(filepath.Join(dir, "device", "driver")); err == nil {
		w.Driver = filepath.Base(link)
	}
	w.Kind = watchdogKinds[strings.ToLower(w.Driver)]
	if w.Kind == "" {
		w.Kind = watchdogKinds[strings.ToLower(identity)]
	}
	if w.Kind == "" {
		w.Kind = protocol.ClusterWatchdogUnknown
	}
	if w.Kind == protocol.ClusterWatchdogHardware && virtual {
		w.Kind = protocol.ClusterWatchdogEmulated
	}
	if timeout, err := strconv.Atoi(watchdogAttr(dir, "timeout")); err == nil && timeout > 0 {
		w.TimeoutSeconds = timeout
	}
	w.NoWayOut = watchdogAttr(dir, "nowayout") == "1"
	// "active" is the kernel saying the timer is running, which means something already
	// holds this device open. It is read, never acted on: taking a device another program
	// is feeding would be two owners of one timer.
	w.InUse = watchdogAttr(dir, "state") == "active"
	return w
}

func watchdogAttr(dir, name string) string {
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
