// SPDX-License-Identifier: AGPL-3.0-only
package hostimage

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// WithBootEntries holds system disk and ESP writers out while inspecting every
// retained boot entry and committing state those entries must be able to read.
func (h *Host) WithBootEntries(ctx context.Context, inspect func([]UKIEntry) error) error {
	unlockDisks, err := lockDisks(ctx, 0)
	if err != nil {
		return err
	}
	defer unlockDisks()
	unlockESP, err := lockESP(ctx)
	if err != nil {
		return err
	}
	defer unlockESP()
	nodes, err := h.compatibilityESPs()
	if err != nil {
		return err
	}
	if len(nodes) == 0 {
		return errors.New("no system boot partitions found")
	}
	var entries []UKIEntry
	for _, node := range nodes {
		if err := h.W.withESPMode(ctx, node, true, func(root string) error {
			found, err := h.W.method().entries(root, node)
			if err != nil {
				return err
			}
			if len(found) == 0 {
				return errors.New("no retained boot entries")
			}
			for _, entry := range found {
				if !rootHashRE.MatchString(entry.RootHash) {
					return errors.New("a boot entry has no valid root hash")
				}
			}
			entries = append(entries, found...)
			return nil
		}); err != nil {
			return fmt.Errorf("%s: %w", node, err)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return inspect(entries)
}

// Normal inventory tolerates missing disks. Irreversible state admission must
// instead prove the complete mirror, including a sibling that firmware may boot.
func (h *Host) compatibilityESPs() ([]string, error) {
	if h.ESPs != nil {
		return h.ESPs()
	}
	running, err := h.RunningDisk()
	if err != nil {
		return nil, err
	}
	table, err := bootCompatibilityTable(running)
	if err != nil {
		return nil, err
	}
	data, ok := table.Find(DataLabel)
	if !ok {
		return nil, errors.New("running disk has no Nex data partition")
	}
	if data.Type != mustGUID(typeData) && data.Type != mustGUID(typeRAID) {
		return nil, errors.New("running disk has an unknown Nex data partition type")
	}
	disks := []string{running}
	if data.Type == mustGUID(typeRAID) {
		array, err := readDataArray()
		if err != nil {
			return nil, err
		}
		disks, err = compatibleMirrorDisks(array)
		if err != nil {
			return nil, err
		}
		found := false
		for _, disk := range disks {
			found = found || disk == running
		}
		if !found {
			return nil, errors.New("running disk is not a verified system mirror member")
		}
	}
	var nodes []string
	for _, disk := range disks {
		table, err := bootCompatibilityTable(disk)
		if err != nil {
			return nil, err
		}
		esp, ok := table.Find(ESPLabel)
		if !ok {
			return nil, fmt.Errorf("%s has no system boot partition", disk)
		}
		nodes = append(nodes, NodeName(disk, esp.Index))
	}
	return nodes, nil
}

func bootCompatibilityTable(path string) (*Table, error) {
	disk, err := OpenDisk(path, false)
	if err != nil {
		return nil, err
	}
	defer disk.Close()
	return disk.ReadTable()
}

func compatibleMirrorDisks(array dataArray) ([]string, error) {
	count, err := strconv.Atoi(array.read("raid_disks"))
	if err != nil || count < 2 || array.read("degraded") != "0" || array.read("sync_action") != "idle" {
		return nil, errors.New("the system disk mirror is incomplete or still syncing; restore every system disk, then try again")
	}
	members, err := os.ReadDir(array.dir)
	if err != nil {
		return nil, err
	}
	var disks []string
	seen := map[string]bool{}
	for _, member := range members {
		part, ok := strings.CutPrefix(member.Name(), "dev-")
		if !ok {
			continue
		}
		state, err := os.ReadFile(filepath.Join(array.dir, member.Name(), "state"))
		if err != nil || strings.TrimSpace(string(state)) != "in_sync" {
			return nil, fmt.Errorf("system mirror member %s is not proven synchronized", part)
		}
		disk, err := diskOf(filepath.Join(devDir, part))
		if err != nil {
			return nil, err
		}
		if seen[disk] {
			return nil, errors.New("system mirror membership is ambiguous")
		}
		seen[disk] = true
		disks = append(disks, disk)
	}
	if len(disks) != count {
		return nil, errors.New("not every system mirror member can be inspected")
	}
	return disks, nil
}
