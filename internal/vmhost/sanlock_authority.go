// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

type SanlockAuthorityState string

const (
	SanlockAuthorityHeld     SanlockAuthorityState = "held"
	SanlockAuthorityReleased SanlockAuthorityState = "released"
	SanlockAuthorityUnknown  SanlockAuthorityState = "unknown"
)

type SanlockAuthorityStatus struct {
	State    SanlockAuthorityState
	OwnerPID int
}

type SanlockWatchdogStatus struct {
	Device     string
	Kind       string
	OwnerPID   int
	DeviceOpen bool
}

// CheckSanlockWatchdogRunning confirms the expected watchdog, hardware or the kernel's software
// one, is still this host's device and that wdmd and sanlock run, and returns wdmd's process.
// wdmd opens the device only while sanlock has a lockspace, so before the first one is joined
// this is all that can be proved.
func CheckSanlockWatchdogRunning(ctx context.Context, expected protocol.ClusterHostWatchdog) (int, error) {
	if expected.Kind != protocol.ClusterWatchdogHardware && expected.Kind != protocol.ClusterWatchdogSoftware || expected.Device == "" || expected.TimeoutSeconds <= 0 {
		return 0, errors.New("storage leases require a reported hardware or software watchdog")
	}
	actual := LocalWatchdog()
	if actual.Kind != expected.Kind || actual.Device != expected.Device || actual.TimeoutSeconds != expected.TimeoutSeconds {
		return 0, errors.New("local watchdog does not match the recorded device and timeout")
	}
	wdmd, wdmdPID, err := systemdUnit(ctx, "wdmd.service")
	if err != nil || wdmd != "active" || wdmdPID <= 0 {
		return 0, errors.New("wdmd is not active with a verifiable process")
	}
	sanlockState, _, err := systemdUnit(ctx, "sanlock.service")
	if err != nil || sanlockState != "active" {
		return 0, errors.New("sanlock is not active")
	}
	return wdmdPID, nil
}

// CheckSanlockWatchdogReady adds to CheckSanlockWatchdogRunning that wdmd holds the device,
// which is true once sanlock has joined a lockspace.
func CheckSanlockWatchdogReady(ctx context.Context, expected protocol.ClusterHostWatchdog) (SanlockWatchdogStatus, error) {
	status := SanlockWatchdogStatus{Device: expected.Device, Kind: expected.Kind}
	wdmdPID, err := CheckSanlockWatchdogRunning(ctx, expected)
	if err != nil {
		return status, err
	}
	wanted := filepath.Join("/dev", expected.Device)
	fds, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", wdmdPID))
	if err != nil {
		return status, errors.New("cannot inspect wdmd watchdog ownership")
	}
	for _, fd := range fds {
		target, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/%s", wdmdPID, fd.Name()))
		if err == nil && target == wanted {
			status.OwnerPID = wdmdPID
			status.DeviceOpen = true
			return status, nil
		}
	}
	return status, errors.New("wdmd does not hold the recorded watchdog device")
}

// SetSanlockAuthorityLease supervises one non-restarting systemd service whose process
// lifetime owns the authority resource through sanlock. Callers must create the resource
// file in the master-authorized preparation operation before requesting hold.
func SetSanlockAuthorityLease(ctx context.Context, resource SanlockResource, hold bool) (SanlockAuthorityStatus, error) {
	status := SanlockAuthorityStatus{State: SanlockAuthorityUnknown}
	if !validSanlockResource(resource) {
		return status, errors.New("invalid sanlock authority resource")
	}
	unit := sanlockAuthorityUnit(resource)
	if !hold {
		state, _, err := systemdUnit(ctx, unit)
		if err != nil {
			return status, errors.New("cannot read the state of the cluster master's shared-storage lease")
		}
		if state == "not-found" {
			status.State = SanlockAuthorityReleased
			return status, nil
		}
		if state == "failed" {
			return status, errors.New("the service for the cluster master's shared-storage lease failed; the lease state is unknown")
		}
		if state == "active" {
			if _, err := run(ctx, "systemctl", "stop", unit); err != nil {
				return status, errors.New("releasing the cluster master's shared-storage lease did not finish")
			}
		}
		state, _, err = systemdUnit(ctx, unit)
		if err != nil || state != "inactive" && state != "not-found" {
			return status, errors.New("Core cannot confirm the cluster master's shared-storage lease was released")
		}
		status.State = SanlockAuthorityReleased
		return status, nil
	}
	if err := EnsureSanlockResource(ctx, SanlockResourceConfig{SanlockResource: resource}); err != nil {
		return status, err
	}
	if _, err := CheckSanlockWatchdogReady(ctx, LocalWatchdog()); err != nil {
		return status, err
	}
	state, pid, err := systemdUnit(ctx, unit)
	if err != nil {
		return status, errors.New("cannot read the state of the cluster master's shared-storage lease")
	}
	if state == "active" {
		if !sanlockOwnerProcess(pid) {
			return status, errors.New("the service for the cluster master's shared-storage lease is running without its sanlock process")
		}
		return SanlockAuthorityStatus{State: SanlockAuthorityHeld, OwnerPID: pid}, nil
	}
	if state == "failed" || state != "inactive" && state != "not-found" {
		return status, errors.New("Core cannot tell whether the cluster master's shared-storage lease is held")
	}
	resourceArg := fmt.Sprintf("%s:%s:%s:%d", resource.Lockspace, resource.Key, resource.Path, resource.Offset)
	// After=sanlock.service stops the holder before sanlock leaves this lockspace at shutdown.
	if _, err := run(ctx, "systemd-run", "--unit="+unit, "--collect", "--no-block", "--property=Restart=no", "--property=KillMode=control-group", "--property=After=sanlock.service", "/usr/sbin/sanlock", "client", "command", "-r", resourceArg, "-c", "/usr/bin/sleep", "infinity"); err != nil {
		return status, errors.New("could not start the cluster master's shared-storage lease")
	}
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		state, pid, err = systemdUnit(ctx, unit)
		if err == nil && state == "active" && sanlockOwnerProcess(pid) {
			return SanlockAuthorityStatus{State: SanlockAuthorityHeld, OwnerPID: pid}, nil
		}
		if err == nil && (state == "failed" || state == "inactive" || state == "not-found") {
			return status, errors.New("could not take the cluster master's shared-storage lease")
		}
		select {
		case <-ctx.Done():
			return status, errors.New("Core cannot tell whether it took the cluster master's shared-storage lease")
		case <-deadline.C:
			return status, errors.New("Core cannot confirm it took the cluster master's shared-storage lease")
		case <-ticker.C:
		}
	}
}

func sanlockAuthorityUnit(resource SanlockResource) string {
	digest := sha256.Sum256([]byte(resource.Lockspace + "\x00" + resource.Key + "\x00" + resource.Path + "\x00" + strconv.FormatUint(resource.Offset, 10)))
	return "nex-storage-authority-" + hex.EncodeToString(digest[:12]) + ".service"
}

// systemctlRun is the native seam of systemdUnit; a test replaces it with systemctl's behaviour.
var systemctlRun = run

func systemdUnit(ctx context.Context, unit string) (string, int, error) {
	// systemctl prints properties in its own order, not the order asked, so they are read by name.
	output, err := systemctlRun(ctx, "systemctl", "show", "--property=LoadState,ActiveState,MainPID", unit)
	if err != nil {
		return "", 0, err
	}
	properties := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(output)), "\n") {
		if key, value, ok := strings.Cut(line, "="); ok {
			properties[key] = value
		}
	}
	if len(properties) != 3 {
		return "", 0, errors.New("systemd unit status is invalid")
	}
	if properties["LoadState"] == "not-found" {
		return "not-found", 0, nil
	}
	pid, err := strconv.Atoi(properties["MainPID"])
	if err != nil || pid < 0 {
		return "", 0, errors.New("systemd unit process ID is invalid")
	}
	return properties["ActiveState"], pid, nil
}

func sanlockOwnerProcess(pid int) bool {
	if pid <= 0 {
		return false
	}
	comm, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	return err == nil && strings.TrimSpace(string(comm)) == "sleep"
}
