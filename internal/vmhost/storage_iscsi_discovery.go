// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

var (
	iscsiInspectHelper = "/usr/lib/nex/nex-iscsi-inspect"
	iscsiInitiatorPath = "/etc/iscsi/initiatorname.iscsi"
	iscsiInspectRun    = runInspectHelper
)

// runInspectHelper gives the read-only native helper no inherited proxy, LD_*, or Core environment.
func runInspectHelper(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	return runCommandEnv(ctx, "", []string{"LC_ALL=C"}, stdin, name, args...)
}

func discoveryInitiator() (string, error) {
	file, err := os.Open(iscsiInitiatorPath)
	if err != nil {
		return "", errors.New("iSCSI initiator identity is unavailable")
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 4097))
	if err != nil || len(data) > 4096 {
		return "", errors.New("iSCSI initiator identity is unavailable")
	}
	var initiator string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if name != "InitiatorName" || !ok {
			continue
		}
		if initiator != "" || !protocol.ValidISCSITarget(value) {
			return "", errors.New("iSCSI initiator identity is invalid")
		}
		initiator = value
	}
	if initiator == "" {
		return "", errors.New("iSCSI initiator identity is unavailable")
	}
	return initiator, nil
}

// ISCSIInspectionAvailable requires both the actual host initiator and a working native
// helper/library adapter. A missing runtime never advertises selected-target inspection.
func ISCSIInspectionAvailable(ctx context.Context) bool {
	if _, err := discoveryInitiator(); err != nil {
		return false
	}
	work, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	output, err := iscsiInspectRun(work, nil, iscsiInspectHelper, "--probe")
	return err == nil && strings.TrimSpace(string(output)) == protocol.ISCSIInspectCapability
}

func inspectISCSILUNs(ctx context.Context, request protocol.StorageDiscoveryRequest) ([]protocol.ISCSILUNDiscovery, error) {
	if request.Credentials != nil {
		return nil, errors.New("iSCSI inspection does not accept credentials")
	}
	initiator, err := discoveryInitiator()
	if err != nil {
		return nil, err
	}
	portal, err := canonicalISCSIPortal(request.Server)
	if err != nil {
		return nil, err
	}
	input := make([]byte, 0, len(initiator)+len(portal)+len(request.TargetIQN)+3)
	for _, field := range []string{initiator, portal, request.TargetIQN} {
		input = append(input, field...)
		input = append(input, '\n')
	}
	output, err := iscsiInspectRun(ctx, input, iscsiInspectHelper)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, errors.New("read-only iSCSI inspection is unavailable")
	}
	if len(output) > 64<<10 {
		return nil, errors.New("iSCSI inspection exceeded its result limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(output))
	decoder.DisallowUnknownFields()
	var observations []struct {
		LUN            *uint64  `json:"lun"`
		WWID           string   `json:"wwid,omitempty"`
		FilesystemUUID string   `json:"filesystem_uuid,omitempty"`
		FilesystemType string   `json:"filesystem_type,omitempty"`
		SizeBytes      uint64   `json:"size_bytes,omitempty"`
		Error          string   `json:"error,omitempty"`
		LeasesChecked  bool     `json:"leases_checked,omitempty"`
		LeaseHostIDs   []uint64 `json:"lease_host_ids,omitempty"`
	}
	if err := decoder.Decode(&observations); err != nil || len(observations) > protocol.MaxISCSILUNDiscoveries || bytes.Equal(bytes.TrimSpace(output), []byte("null")) {
		return nil, errors.New("iSCSI inspection returned invalid metadata")
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, errors.New("iSCSI inspection returned invalid metadata")
	}
	luns := make([]protocol.ISCSILUNDiscovery, 0, len(observations))
	seen := make(map[uint64]bool, len(observations))
	for _, observed := range observations {
		if observed.LUN == nil {
			return nil, errors.New("iSCSI inspection returned invalid metadata")
		}
		lun := protocol.ISCSILUNDiscovery{LUN: *observed.LUN, WWID: observed.WWID, FilesystemUUID: observed.FilesystemUUID, FilesystemType: observed.FilesystemType, SizeBytes: observed.SizeBytes, Error: observed.Error}
		if lun.FilesystemType == "LVM2_member" && sharedLVMPhysicalVolumeUUIDForm.MatchString(lun.FilesystemUUID) {
			// A physical volume UUID is not a filesystem UUID; it names the Nex volume group.
			lun.VolumeGroup, lun.FilesystemUUID = "nex_"+strings.ReplaceAll(lun.FilesystemUUID, "-", ""), ""
		} else if lun.FilesystemUUID != "" && !iscsiUUID.MatchString(lun.FilesystemUUID) {
			// One odd filesystem identity must not hide the target's other LUNs.
			lun.FilesystemUUID, lun.Error = "", "Filesystem UUID is not in a supported form; existing data may be present"
		}
		lun.LeasesChecked, lun.LeaseHostIDs = observed.LeasesChecked, observed.LeaseHostIDs
		if seen[lun.LUN] || (lun.WWID != "" && (!iscsiWWID.MatchString(lun.WWID) || len(lun.WWID) > 255)) ||
			!discoveryMetadata(lun.FilesystemUUID, 255) || !discoveryMetadata(lun.FilesystemType, 63) || !discoveryMetadata(lun.Error, 511) ||
			!protocol.ValidISCSILUNImportObservation(lun) {
			return nil, errors.New("iSCSI inspection returned invalid metadata")
		}
		seen[lun.LUN] = true
		luns = append(luns, lun)
	}
	sort.Slice(luns, func(i, j int) bool { return luns[i].LUN < luns[j].LUN })
	return luns, nil
}

// sharedLVMPhysicalVolumeUUIDForm matches sharedLVMPhysicalVolumeUUID output only.
var sharedLVMPhysicalVolumeUUIDForm = regexp.MustCompile(`^[0-9a-f]{6}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{6}$`)

func discoveryMetadata(value string, limit int) bool {
	if len(value) > limit {
		return false
	}
	for _, c := range value {
		if c < ' ' || c > '~' {
			return false
		}
	}
	return true
}
