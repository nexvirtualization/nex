// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

func (e *ManagedEngine) checkpointJournal(vmID string) string {
	return filepath.Join(e.stateDir, vmID+".cbt")
}

var backupCheckpointName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$`)

var checkpointListSocketEOF = regexp.MustCompile(`\A` +
	`(?:[0-9:.+ -]+: info : libvirt version: [^\r\n]+\n[0-9:.+ -]+: info : hostname: [^\r\n]+\n)?` +
	`[0-9:.+ -]+: error : virNetSocketReadWire:[0-9]+ : End of file while reading data: Input/output error\n\z`)

func nativeCheckpointNames(ctx context.Context, vmID string) ([]string, error) {
	if !uuidPattern.MatchString(vmID) {
		return nil, errors.New("invalid backup checkpoint domain")
	}
	ctx, cancel := context.WithTimeout(ctx, virshTimeout("checkpoint-list"))
	defer cancel()
	list := func() (string, string, error) {
		cmd := exec.CommandContext(ctx, "virsh", "--connect", "qemu:///system", "checkpoint-list", vmID, "--name")
		// virsh can skip a checkpoint whose XML lookup failed and still exit zero.
		cmd.Env = append(os.Environ(), "LC_ALL=C", "LIBVIRT_LOG_OUTPUTS=3:stderr", "LIBVIRT_LOG_FILTERS=3:util.error")
		var out, stderr cappedOutput
		cmd.WaitDelay = time.Second
		cmd.Stdout, cmd.Stderr = &out, &stderr
		err := cmd.Run()
		return out.String(), stderr.String(), err
	}
	out, stderr, err := list()
	if err == nil && ctx.Err() == nil && checkpointListSocketEOF.MatchString(stderr) {
		// The socket can close after printing a complete list. Verify the same
		// inventory over a fresh connection before trusting any of its rows.
		confirmed, diagnostic, retryErr := list()
		if retryErr == nil && diagnostic == "" && confirmed == out {
			stderr = ""
		}
	}
	if err != nil || ctx.Err() != nil || stderr != "" {
		return nil, errors.New("cannot read complete native checkpoint inventory")
	}
	// virsh writes one newline per raw name and one extra newline after the command.
	rows, ok := strings.CutSuffix(out, "\n")
	if !ok {
		return nil, errors.New("incomplete native checkpoint inventory")
	}
	if rows == "" {
		return nil, nil
	}
	rows, ok = strings.CutSuffix(rows, "\n")
	if !ok {
		return nil, errors.New("incomplete native checkpoint inventory")
	}
	names := strings.Split(rows, "\n")
	seen := make(map[string]bool, len(names))
	for _, name := range names {
		// A multiline name can impersonate only existing names that the caller
		// also verifies by exact XML lookup. Reject duplicate rows and unsafe names.
		if !backupCheckpointName.MatchString(name) || seen[name] {
			return nil, errors.New("ambiguous native checkpoint inventory")
		}
		seen[name] = true
	}
	return names, nil
}

// CheckStoppedVMCheckpoints is the read-only source preflight for a stopped move.
func (e *ManagedEngine) CheckStoppedVMCheckpoints(ctx context.Context, vmID string) error {
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(lock)
	if state, err := ManagedVMState(ctx, vmID); err != nil || state != "shut off" {
		return errors.New("VM must be shut off to verify its native checkpoints")
	}
	_, err = e.ownedCheckpointNames(ctx, vmID, nil)
	return err
}

func (e *ManagedEngine) ownedCheckpointNames(ctx context.Context, vmID string, excludeDisks []string) ([]string, error) {
	names, err := nativeCheckpointNames(ctx, vmID)
	if err != nil || len(names) == 0 {
		return nil, err
	}
	raw, err := os.ReadFile(e.checkpointJournal(vmID))
	if errors.Is(err, os.ErrNotExist) {
		return nil, errUnownedCheckpoint
	}
	var intents map[string]struct {
		Sources map[string]string `json:"sources"`
	}
	if err == nil {
		err = json.Unmarshal(raw, &intents)
	}
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		sources := intents[name].Sources
		if err := verifyOwnedCheckpoint(ctx, vmID, name, sources); err != nil {
			return nil, err
		}
		for _, source := range sources {
			for _, disk := range excludeDisks {
				if source == disk || sameFile(source, disk) {
					return nil, errors.New("native checkpoint belongs to a replacement disk")
				}
			}
		}
	}
	return names, nil
}

// RetireBackupCheckpoints clears a VM's remaining libvirt backup checkpoints before
// taking its snapshot. Verify the entire inventory before removing any checkpoint.
func (e *ManagedEngine) RetireBackupCheckpoints(ctx context.Context, vmID string) error {
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(lock)
	return e.retireCheckpointMetadata(ctx, vmID, nil)
}

func (e *ManagedEngine) retireCheckpointMetadata(ctx context.Context, vmID string, excludeDisks []string) error {
	names, err := e.ownedCheckpointNames(ctx, vmID, excludeDisks)
	if err != nil {
		return err
	}
	if len(names) != 0 {
		state, err := ManagedVMState(ctx, vmID)
		if err != nil {
			return err
		}
		for _, name := range names {
			args := []string{"checkpoint-delete", vmID, name}
			// libvirt can drop only the metadata while a guest is shut off.
			if state == "shut off" {
				args = append(args, "--metadata")
			}
			_, err := managedVirsh(ctx, args...)
			if err != nil && strings.Contains(err.Error(), "bitmap '"+name+"' not found in backing chain") {
				// QEMU loses the bitmap when it stops uncleanly. Only the metadata is left to drop.
				_, err = managedVirsh(ctx, append(args, "--metadata")...)
			}
			if err != nil {
				return err
			}
		}
		remaining, err := nativeCheckpointNames(ctx, vmID)
		if err != nil {
			return err
		}
		if len(remaining) != 0 {
			return errors.New("native checkpoint retirement is incomplete")
		}
	}
	return e.removeCheckpointJournal(vmID)
}

func (e *ManagedEngine) removeCheckpointJournal(vmID string) error {
	err := os.Remove(e.checkpointJournal(vmID))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

type nativeBackupCheckpoint struct {
	XMLName xml.Name  `xml:"domaincheckpoint"`
	Name    string    `xml:"name"`
	Domain  domainXML `xml:"domain"`
	Disks   []struct {
		Target string `xml:"name,attr"`
		Mode   string `xml:"checkpoint,attr"`
		Bitmap string `xml:"bitmap,attr"`
	} `xml:"disks>disk"`
}

func readNativeBackupCheckpoint(ctx context.Context, vmID, name string) (nativeBackupCheckpoint, error) {
	var checkpoint nativeBackupCheckpoint
	raw, err := managedVirsh(ctx, "checkpoint-dumpxml", vmID, name)
	if err != nil {
		return checkpoint, err
	}
	if xml.Unmarshal(raw, &checkpoint) != nil || checkpoint.Name != name ||
		checkpoint.Domain.UUID != vmID || len(checkpoint.Disks) == 0 {
		return checkpoint, errors.New("native checkpoint identity could not be verified")
	}
	return checkpoint, nil
}

var errUnownedCheckpoint = errors.New("This VM has a backup checkpoint Nex didn't make, so Nex won't change its disks. Remove that checkpoint on the host, then try again.")

func verifyOwnedCheckpoint(ctx context.Context, vmID, name string, sources map[string]string) error {
	if !strings.HasPrefix(name, "nex-cbt-") || len(sources) == 0 {
		return errUnownedCheckpoint
	}
	checkpoint, err := readNativeBackupCheckpoint(ctx, vmID, name)
	if err != nil {
		return err
	}
	return checkpoint.verifyOwnership(sources)
}

func (checkpoint nativeBackupCheckpoint) verifyOwnership(sources map[string]string) error {
	observed := map[string]string{}
	for _, disk := range checkpoint.Domain.Devices.Disks {
		if disk.Device == "disk" && disk.Readonly == nil {
			observed[disk.Target.Dev] = startupDiskSource(disk)
		}
	}
	if !maps.Equal(observed, sources) {
		return errors.New("native checkpoint identity does not match its Core journal")
	}
	tracked := map[string]bool{}
	for _, disk := range checkpoint.Disks {
		if disk.Mode == "no" {
			continue
		}
		if disk.Mode != "bitmap" || disk.Bitmap != checkpoint.Name || !filepath.IsAbs(sources[disk.Target]) || tracked[disk.Target] {
			return errors.New("native checkpoint bitmap does not match its Core journal")
		}
		tracked[disk.Target] = true
	}
	if len(tracked) != len(sources) {
		return errors.New("native checkpoint disk set does not match its Core journal")
	}
	return nil
}
