// SPDX-License-Identifier: AGPL-3.0-only
package hostimage

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ArmTries is the boot-assessment counter an armed entry starts with: after three failed boots the menu
// stops preferring it.
const ArmTries = 3

// crashPoint is nil in production. Tests set it to stop an operation at a named point, which stands
// for a power cut there: the function returns without undoing anything.
var crashPoint func(point string) error

// powerCut marks an error from a crash point: the process is gone at that moment, so nothing runs
// after it, undo included.
type powerCut struct{ error }

func (p powerCut) Unwrap() error { return p.error }

func crash(point string) error {
	if crashPoint != nil {
		if err := crashPoint(point); err != nil {
			return powerCut{err}
		}
	}
	return nil
}

// ErrArmNotUndone is wrapped by the error of an Arm that failed after it had touched an ESP and then
// could not take its entry back from every ESP it reached: some disk may still boot the release.
var ErrArmNotUndone = errors.New("arm failed and could not be undone on every ESP")

// ErrRollbackPartial is wrapped by the error of a Rollback that failed after it had changed an ESP: some
// disk may boot the previous release already and the others the running one. An error without it left every
// ESP as it was.
var ErrRollbackPartial = errors.New("rollback failed after it changed an ESP")

// UKIEntry is one boot entry on a boot partition: a slot's entry and its counter.
type UKIEntry struct {
	RootHash string // verity root selected by this entry
	Node     string // ESP partition node, empty for a bare name
	Name     string
	Label    string
	Sequence int
	Counted  bool // the entry has a boot counter: not blessed
	Tries    int  // tries left
	Done     int  // tries already used
}

// Bad is an entry whose tries are used up without a bless.
func (e UKIEntry) Bad() bool { return e.Counted && e.Tries == 0 }

// Blessed is an entry without a counter.
func (e UKIEntry) Blessed() bool { return !e.Counted }

// Host is this machine's disks and boot partitions for update operations. Nil functions use the
// sysfs discovery of the running system.
type Host struct {
	W         *Writer
	DiskPaths func() ([]string, error)
	ESPs      func() ([]string, error)
	// Running is the whole-disk node the running system started from; nil asks the boot method (RunningDisk).
	Running func() (string, error)
}

func (h *Host) espNodes() ([]string, error) {
	if h.ESPs != nil {
		return h.ESPs()
	}
	running, err := h.RunningDisk()
	if err != nil {
		return nil, err
	}
	return ownESPNodes(running)
}

// diskOf is the whole-disk node of a partition node: the parent directory of the partition in sysfs.
func diskOf(node string) (string, error) {
	real, err := filepath.EvalSymlinks(filepath.Join(sysClassBlock, filepath.Base(node)))
	if err != nil {
		return "", err
	}
	if _, err = os.Stat(filepath.Join(real, "partition")); err != nil {
		return "", fmt.Errorf("%s is not a partition", node)
	}
	return filepath.Join(devDir, filepath.Base(filepath.Dir(real))), nil
}

// openVerifiedInventory opens the disks of the complete verified system mirror and returns them with
// their ESP nodes, so slot checks and ESP writes cover the same set and no sibling is skipped.
func (h *Host) openVerifiedInventory() ([]*Disk, []string, error) {
	nodes, err := h.compatibilityESPs()
	if err != nil {
		return nil, nil, err
	}
	var paths []string
	if h.DiskPaths != nil {
		if paths, err = h.DiskPaths(); err != nil {
			return nil, nil, err
		}
	} else {
		for _, n := range nodes {
			p, err := diskOf(n)
			if err != nil {
				return nil, nil, err
			}
			paths = append(paths, p)
		}
	}
	if len(paths) == 0 {
		return nil, nil, errors.New("no image disks found")
	}
	if len(paths) != len(nodes) {
		return nil, nil, fmt.Errorf("boot partition inventory (%d) does not match system disk inventory (%d)", len(nodes), len(paths))
	}
	var disks []*Disk
	for _, p := range paths {
		d, err := OpenDisk(p, true)
		if err != nil {
			closeAll(disks)
			return nil, nil, fmt.Errorf("%s: %w", p, err)
		}
		disks = append(disks, d)
	}
	return disks, nodes, nil
}

// slotOf is the slot ("a" or "b") of the disk whose root partition carries the GUID, and the other one.
func slotOf(d *Disk, root GUID) (have, other string, err error) {
	t, err := d.ReadTable()
	if err != nil {
		return "", "", err
	}
	var found []string
	for _, s := range []string{"a", "b"} {
		rl, _ := slotLabels(s)
		if p, ok := t.Find(rl); ok && p.ID == root {
			found = append(found, s)
		}
	}
	if len(found) != 1 {
		return "", "", fmt.Errorf("%s: the running root hash is held by %d slots, not exactly one", d.Path, len(found))
	}
	if found[0] == "a" {
		return "a", "b", nil
	}
	return "b", "a", nil
}

// slotSelected reports whether both slot partitions of the disk carry the GUIDs of the root hash.
func slotSelected(d *Disk, rootHash string) (string, bool, error) {
	rootID, verityID, err := SlotIDs(rootHash)
	if err != nil {
		return "", false, err
	}
	t, err := d.ReadTable()
	if err != nil {
		return "", false, err
	}
	for _, s := range []string{"a", "b"} {
		rl, vl := slotLabels(s)
		r, ok1 := t.Find(rl)
		v, ok2 := t.Find(vl)
		if ok1 && ok2 && r.ID == rootID && v.ID == verityID {
			return s, true, nil
		}
	}
	return "", false, nil
}

// StageSlot makes room for the release and writes it into the slot the running system does not use,
// on every disk (in WriteSlot's order). Before the slot is touched, every entry on every ESP that does
// not belong to keepSequence (the running version) is removed: the entry is the commit point and a
// stale one would name a slot that is about to be torn. It returns the slot written. Nothing is armed.
func (h *Host) StageSlot(ctx context.Context, rel *Release, bootedRootHash string, keepSequence int) (string, error) {
	unlock, err := lockDisks(ctx, diskLockWait)
	if err != nil {
		return "", err
	}
	defer unlock()
	if err = h.W.checkRelease(rel); err != nil {
		return "", err
	}
	disks, nodes, err := h.openVerifiedInventory()
	if err != nil {
		return "", err
	}
	defer closeAll(disks)
	running, source, missing, err := h.runningCopies(disks, bootedRootHash)
	if err != nil {
		return "", err
	}
	target := "a"
	if running == "a" {
		target = "b"
	}
	// Every refusal of the write comes before the prune: a release that cannot be written must not cost the
	// retained previous version its entry.
	data, err := releaseData(rel)
	if err != nil {
		return "", err
	}
	if _, err = slotTargets(disks, target, data, bootedRootHash); err != nil {
		return "", err
	}
	if len(missing) > 0 {
		table, err := source.ReadTable()
		if err != nil {
			return "", err
		}
		data, err := h.W.sourceSlot(source, table, running)
		if err != nil {
			return "", fmt.Errorf("the running image cannot be verified for mirror repair: %w", err)
		}
		if data.hash != bootedRootHash {
			return "", errors.New("the mirror repair source does not hold the running image")
		}
		// Heal the running copy before pruning or overwriting any disk's fallback.
		// The source is never a target, and writeSlot verifies every copied byte before selecting it.
		if err = h.W.writeSlot(ctx, missing, running, data, ""); err != nil {
			return "", fmt.Errorf("repairing the running image on system mirror members: %w", err)
		}
	}
	sourceNode := NodeName(source.Path, ESPIndex)
	if err = h.W.WithESP(ctx, sourceNode, func(root string) error {
		method := h.W.method()
		entries, err := method.entries(root, sourceNode)
		if err != nil {
			return err
		}
		found := false
		for _, entry := range entries {
			found = found || entry.Sequence == keepSequence && entry.RootHash == bootedRootHash
		}
		if !found {
			return errors.New("the boot disk has no boot entry for the running image")
		}
		if err := method.prune(root, keepSequence); err != nil {
			return err
		}
		for _, node := range nodes {
			if node == sourceNode {
				continue
			}
			if err := h.W.withESP(ctx, node, func(dst string) error {
				entries, err := method.entries(dst, node)
				if err != nil {
					return err
				}
				for _, entry := range entries {
					if entry.Sequence == keepSequence && entry.RootHash == bootedRootHash {
						return method.prune(dst, keepSequence)
					}
				}
				// A repaired slot also needs its boot entry. Converge installs that
				// entry before removing the member's old fallback; retries inspect it again.
				return method.converge(ctx, h.W, node, dst, root)
			}); err != nil {
				return fmt.Errorf("%s: %w", node, err)
			}
		}
		return nil
	}); err != nil {
		return "", err
	}
	if err = crash("stage.pruned"); err != nil {
		return "", err
	}
	if err = h.W.WriteSlot(ctx, disks, target, rel, bootedRootHash); err != nil {
		return "", err
	}
	return target, nil
}

// runningCopies identifies the boot disk independently of the other members' slot identities.
// A member absent during an earlier update may still have an empty or stale running slot.
// Opposite slot assignments are ambiguous and are refused before any write.
func (h *Host) runningCopies(disks []*Disk, hash string) (string, *Disk, []*Disk, error) {
	path, err := h.RunningDisk()
	if err != nil {
		return "", nil, nil, err
	}
	boot, err := OpenDisk(path, false)
	if err != nil {
		return "", nil, nil, err
	}
	defer boot.Close()
	var source *Disk
	for _, d := range disks {
		if sameDisk(d, boot) {
			source = d
			break
		}
	}
	if source == nil {
		return "", nil, nil, errors.New("the boot disk is missing from the system disk inventory")
	}
	rootID, _, err := SlotIDs(hash)
	if err != nil {
		return "", nil, nil, err
	}
	running, _, err := slotOf(source, rootID)
	if err != nil {
		return "", nil, nil, err
	}
	var missing []*Disk
	for _, d := range disks {
		table, err := d.ReadTable()
		if err != nil {
			return "", nil, nil, err
		}
		other := "a"
		if running == "a" {
			other = "b"
		}
		label, _ := slotLabels(other)
		if p, ok := table.Find(label); ok && p.ID == rootID {
			return "", nil, nil, fmt.Errorf("%s: the disks disagree on which slot is running", d.Path)
		}
		slot, ok, err := slotSelected(d, hash)
		if err != nil {
			return "", nil, nil, err
		}
		if !ok || slot != running {
			if d == source {
				return "", nil, nil, errors.New("the boot disk does not identify the running image completely")
			}
			missing = append(missing, d)
		}
	}
	return running, source, missing, nil
}

// Entries lists the boot entries of every ESP.
func (h *Host) Entries(ctx context.Context) ([]UKIEntry, error) {
	nodes, err := h.espNodes()
	if err != nil {
		return nil, err
	}
	var out []UKIEntry
	for _, n := range nodes {
		if err = h.W.WithESPReadOnly(ctx, n, func(root string) error {
			us, err := h.W.method().entries(root, n)
			out = append(out, us...)
			return err
		}); err != nil {
			return nil, fmt.Errorf("%s: %w", n, err)
		}
	}
	return out, nil
}

// requireSlot refuses unless every disk holds the release's slot, selected by its root hash, and returns that slot:
// the disks must agree on it, the boot entry names it.
func requireSlot(disks []*Disk, rootHash string) (string, error) {
	slot := ""
	for _, d := range disks {
		s, ok, err := slotSelected(d, rootHash)
		if err != nil {
			return "", err
		} else if !ok {
			return "", fmt.Errorf("%s: no slot holds root hash %s", d.Path, rootHash)
		}
		if slot != "" && s != slot {
			return "", fmt.Errorf("%s: the disks disagree on the slot that holds root hash %s", d.Path, rootHash)
		}
		slot = s
	}
	return slot, nil
}

// Arm puts the release's entry on every ESP with ArmTries boot tries (on UEFI it refreshes the loader files
// first). The running version's entry stays beside it as the fallback. Per ESP the entry is written to a
// .new name (which the menu ignores), flushed, and renamed: the rename is the only moment the entry appears.
// The slot must already be staged on every disk; ESPs are armed one after the other, and an ESP that has not
// been reached boots its old, self-consistent slot.
//
// Arm is all or nothing as far as the disks allow: when an ESP fails, the entry is taken back from
// every ESP reached so far (the failed one included), so a failed Arm leaves the release staged. If
// that undo fails too, the error wraps ErrArmNotUndone and the caller must treat the release as armed.
func (h *Host) Arm(ctx context.Context, rel *Release) error {
	unlock, err := lockDisks(ctx, diskLockWait)
	if err != nil {
		return err
	}
	defer unlock()
	if err = h.W.checkRelease(rel); err != nil {
		return err
	}
	m := h.W.method()
	disks, nodes, err := h.openVerifiedInventory()
	if err != nil {
		return err
	}
	slot, err := requireSlot(disks, rel.Manifest.RootHash)
	closeAll(disks)
	if err != nil {
		return err
	}
	for i, n := range nodes {
		if err = h.W.WithESP(ctx, n, func(root string) error { return m.arm(root, rel, slot, ArmTries) }); err != nil {
			return h.undoArm(ctx, rel.Manifest.Sequence, nodes[:i+1], fmt.Errorf("%s: %w", n, err))
		}
		h.W.logf("armed %s", n)
		if err = crash("arm.esp-done"); err != nil {
			return err
		}
	}
	return nil
}

// undoArm takes the entry of a failed Arm back from the ESPs it reached and returns cause, or cause
// wrapped with ErrArmNotUndone when an ESP could not be cleaned. A power cut is not undone: nothing
// runs after it. The undo does not stop for a cancelled ctx: leaving the entry behind is the worse end.
func (h *Host) undoArm(ctx context.Context, sequence int, nodes []string, cause error) error {
	var pc powerCut
	if errors.As(cause, &pc) {
		return cause
	}
	ctx = context.WithoutCancel(ctx)
	var failed []error
	for _, n := range nodes {
		if err := h.W.WithESP(ctx, n, func(root string) error { return h.W.method().disarm(root, sequence) }); err != nil {
			failed = append(failed, fmt.Errorf("undo %s: %w", n, err))
		}
	}
	if len(failed) == 0 {
		return cause
	}
	return fmt.Errorf("%w: %w; %w", ErrArmNotUndone, cause, errors.Join(failed...))
}

// Rollback makes the retained previous version the next boot (see BootMethod.rollback). The slots and
// boot entries of both versions must be intact on every disk before any ESP is changed, since the
// running version stays the fallback.
// A failure before any ESP changed leaves every disk as it was; one after it wraps ErrRollbackPartial.
// Repeating the call finishes the ESPs that are left.
func (h *Host) Rollback(ctx context.Context, fromSequence int, fromRootHash string, toSequence int, toRootHash string) error {
	unlock, err := lockDisks(ctx, diskLockWait)
	if err != nil {
		return err
	}
	defer unlock()
	m := h.W.method()
	disks, nodes, err := h.openVerifiedInventory()
	if err != nil {
		return err
	}
	_, err = requireSlot(disks, toRootHash)
	if err == nil {
		_, err = requireSlot(disks, fromRootHash)
	}
	closeAll(disks)
	if err != nil {
		return err
	}
	// Check every ESP before touching any.
	for _, n := range nodes {
		if err = h.W.WithESPReadOnly(ctx, n, func(root string) error {
			us, err := m.entries(root, n)
			if err != nil {
				return err
			}
			hasTo, hasFrom := false, false
			for _, u := range us {
				if u.Sequence == toSequence && u.RootHash == toRootHash {
					hasTo = true
				}
				if u.Sequence == fromSequence && u.RootHash == fromRootHash {
					hasFrom = true
				}
			}
			if !hasTo {
				return fmt.Errorf("no boot entry of sequence %d to roll back to", toSequence)
			}
			if !hasFrom {
				return fmt.Errorf("no fallback boot entry of sequence %d on this disk", fromSequence)
			}
			return nil
		}); err != nil {
			return fmt.Errorf("%s: %w", n, err)
		}
	}
	for i, n := range nodes {
		changed := false
		if err = h.W.WithESP(ctx, n, func(root string) (err error) {
			changed, err = m.rollback(root, fromSequence, toSequence)
			return err
		}); err != nil {
			err = fmt.Errorf("%s: %w", n, err)
			var pc powerCut
			if (i > 0 || changed) && !errors.As(err, &pc) {
				return fmt.Errorf("%w: %w", ErrRollbackPartial, err)
			}
			return err
		}
		if err = crash("rollback.esp-done"); err != nil {
			return err
		}
	}
	return nil
}

// Disarm takes the entry of an armed release back from every boot partition, so that every disk boots what it booted
// before the Arm: the way out of an Arm that could not be undone (ErrArmNotUndone). Every one is tried; the
// error joins the ones that failed, and then the release may still boot.
func (h *Host) Disarm(ctx context.Context, sequence int) error {
	unlock, err := lockDisks(ctx, diskLockWait)
	if err != nil {
		return err
	}
	defer unlock()
	nodes, err := h.espNodes()
	if err != nil {
		return err
	}
	var failed []error
	for _, n := range nodes {
		if err = h.W.WithESP(ctx, n, func(root string) error { return h.W.method().disarm(root, sequence) }); err != nil {
			failed = append(failed, fmt.Errorf("%s: %w", n, err))
		}
	}
	return errors.Join(failed...)
}
