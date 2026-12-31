// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

// A VM's snapshot points move with it. libvirt keeps snapshot metadata on the host that made it
// and refuses to migrate a domain that has any, so the owner exports the VM's portable history at
// every snapshot settlement: each point's exact snapshot-dumpxml, the current point, and the
// settled snapshot-create and snapshot-revert journals later reverts and deletes rely on. The
// cluster master keeps it; the VM's next host installs the journals, redefines the points from the
// root down and binds what its own libvirt then holds on the move's migrate-in entry.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// managedSnapshotAdoption binds, on a migrate-in entry, the snapshot points the move
// re-established here. Epoch is above the reservation epoch of every journal the move
// installed, so a revert reserved since the move is told apart from one the history carried.
// Native is each point's metadata digest as this host's libvirt holds it.
type managedSnapshotAdoption struct {
	Epoch  uint64            `json:"epoch"`
	Native map[string]string `json:"native"`
}

func (a managedSnapshotAdoption) valid() bool {
	if a.Epoch == 0 || len(a.Native) == 0 {
		return false
	}
	for id, digest := range a.Native {
		if !protocol.ValidSnapshotOperationID(id) || !lowerSnapshotHash(digest) {
			return false
		}
	}
	return true
}

// nativeSHA256 is the adopted metadata digest of the point snapshotID, if the move carried it.
func (a *managedSnapshotAdoption) nativeSHA256(snapshotID string) (string, bool) {
	if a == nil {
		return "", false
	}
	digest, ok := a.Native[snapshotID]
	return digest, ok
}

// managedSnapshotAdoptionOf is vmID's latest adoption on this host, nil when every point of the
// VM was taken here.
func managedSnapshotAdoptionOf(js []managedJournal, vmID string) *managedSnapshotAdoption {
	var latest *managedSnapshotAdoption
	for _, j := range js {
		if j.SnapshotAdoption != nil && j.Command.VM != nil && j.Command.VM.ID == vmID && j.Result.Status == "succeeded" &&
			(latest == nil || j.SnapshotAdoption.Epoch > latest.Epoch) {
			latest = j.SnapshotAdoption
		}
	}
	return latest
}

// snapshotAwaitsSettlement reports a snapshot journal at its terminal outcome whose settlement
// the cluster master has not acknowledged yet.
func snapshotAwaitsSettlement(j managedJournal) bool {
	return snapshotClusterOp(j.Command.Kind) && !j.RecoverySettled && j.RecoveryReservation != nil &&
		(j.RecoveryStage == "completed" || j.RecoveryStage == "failed-before-effects")
}

func snapshotSettledCompleted(j managedJournal) bool {
	return j.RecoverySettled && j.RecoveryStage == "completed" && j.RecoveryOutcome == "completed" && j.Result.Status == "succeeded"
}

// snapshotReservedAfter reports whether reservation a was admitted after b: in a later execution
// epoch of the VM, or later on the same owner. A missing reservation counts as the earliest.
func snapshotReservedAfter(a, b *protocol.ClusterVMRecoveryReservation) bool {
	return a != nil && (b == nil || a.Epoch > b.Epoch || a.Epoch == b.Epoch && a.OwnerOperationOrder > b.OwnerOperationOrder)
}

func migrationHistoryDir(stateDir, operationID string) string {
	sum := sha256.Sum256([]byte(operationID))
	return filepath.Join(stateDir, "migrate-history-"+hex.EncodeToString(sum[:20]))
}

// snapshotDetachedPath keeps the metadata a live move detached from vmID until the move ends.
func snapshotDetachedPath(stateDir, vmID string) string {
	return filepath.Join(stateDir, "snapshot-detached-"+vmID)
}

// nativeSnapshotNames lists the names of vmID's snapshot points in libvirt.
func nativeSnapshotNames(ctx context.Context, vmID string) (map[string]bool, error) {
	b, err := managedSnapshotProbe(ctx, "snapshot-list", vmID, "--name")
	if err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for _, line := range strings.Split(string(b), "\n") {
		if name := strings.TrimSpace(line); name != "" {
			names[name] = true
		}
	}
	return names, nil
}

// nativeSnapshotPoints reads vmID's snapshot metadata from libvirt: each point's exact
// snapshot-dumpxml by catalog ID, and the current point's ID, "" for none. Metadata Core did not
// create cannot move with the VM and is refused.
func nativeSnapshotPoints(ctx context.Context, vmID string) (string, map[string][]byte, error) {
	names, err := nativeSnapshotNames(ctx, vmID)
	if err != nil {
		return "", nil, err
	}
	points := map[string][]byte{}
	for name := range names {
		id, ok := strings.CutPrefix(name, "nex-")
		if !ok || !protocol.ValidSnapshotOperationID(id) {
			return "", nil, errors.New("VM " + vmID + " has snapshot metadata Core did not create; remove it before moving the VM")
		}
		if points[id], err = managedSnapshotProbe(ctx, "snapshot-dumpxml", vmID, name); err != nil {
			return "", nil, err
		}
	}
	if len(points) == 0 {
		return "", points, nil
	}
	current, err := nativeSnapshotCurrent(ctx, vmID)
	if err != nil {
		return "", nil, err
	}
	if current != "" && points[current] == nil {
		return "", nil, errors.New("VM " + vmID + " current snapshot is not one of its points")
	}
	return current, points, nil
}

// nativeSnapshotCurrent is the catalog ID of vmID's current point in libvirt, "" for none.
func nativeSnapshotCurrent(ctx context.Context, vmID string) (string, error) {
	b, err := managedSnapshotProbe(ctx, "snapshot-current", vmID, "--name")
	if err != nil {
		if !errors.Is(err, ErrOwnershipUnconfirmed) && strings.Contains(err.Error(), "no current snapshot") {
			return "", nil
		}
		return "", err
	}
	name := strings.TrimSpace(string(b))
	if name == "" {
		return "", nil
	}
	id, ok := strings.CutPrefix(name, "nex-")
	if !ok || !protocol.ValidSnapshotOperationID(id) {
		return "", errors.New("VM " + vmID + " current snapshot is not one Core created")
	}
	return id, nil
}

func snapshotHistoryItems(points map[string][]byte) []protocol.ClusterVMSnapshotHistoryItem {
	items := make([]protocol.ClusterVMSnapshotHistoryItem, 0, len(points))
	for _, id := range slices.Sorted(maps.Keys(points)) {
		sum := sha256.Sum256(points[id])
		items = append(items, protocol.ClusterVMSnapshotHistoryItem{ID: id, SHA256: hex.EncodeToString(sum[:])})
	}
	return items
}

// snapshotNativeSHA256 is the history digest of points and current, "" for a VM without points.
func snapshotNativeSHA256(current string, points map[string][]byte) string {
	if len(points) == 0 {
		return ""
	}
	return protocol.ClusterVMSnapshotHistoryNativeSHA256(current, snapshotHistoryItems(points))
}

// snapshotPointsRootDown orders points so every point follows its parent: libvirt redefines a
// point only once its parent exists.
func snapshotPointsRootDown(points map[string][]byte) ([]string, error) {
	parents := make(map[string]string, len(points))
	for id, raw := range points {
		var point managedNativeSnapshotXML
		if xml.Unmarshal(raw, &point) != nil || point.Name != managedSnapshotNativeName(id) {
			return nil, errors.New("snapshot point " + id + " metadata is invalid")
		}
		parent := ""
		if point.Parent.Name != "" {
			parent, _ = strings.CutPrefix(point.Parent.Name, "nex-")
			if parent == point.Parent.Name || points[parent] == nil {
				return nil, errors.New("snapshot point " + id + " has a parent that is not one of the VM's points")
			}
		}
		parents[id] = parent
	}
	ids := slices.Sorted(maps.Keys(points))
	order := make([]string, 0, len(ids))
	placed := map[string]bool{"": true}
	for len(order) < len(ids) {
		progress := false
		for _, id := range ids {
			if !placed[id] && placed[parents[id]] {
				order, placed[id], progress = append(order, id), true, true
			}
		}
		if !progress {
			return nil, errors.New("snapshot points' parents form a cycle")
		}
	}
	return order, nil
}

// sameNativeSnapshot reports whether two renderings of a point's metadata define the same point:
// a host may format a redefined point differently from the host that captured it.
func sameNativeSnapshot(want, got []byte) bool {
	var a, b managedNativeSnapshotXML
	if xml.Unmarshal(want, &a) != nil || xml.Unmarshal(got, &b) != nil ||
		!sameSavedDomain(a.Domain.Type, a.Domain.Inner, b.Domain.Type, b.Domain.Inner) ||
		!sameSavedDomain(a.InactiveDomain.Type, a.InactiveDomain.Inner, b.InactiveDomain.Type, b.InactiveDomain.Inner) {
		return false
	}
	a.Domain, a.InactiveDomain = b.Domain, b.InactiveDomain
	return reflect.DeepEqual(a, b)
}

func sameSavedDomain(wantType, wantInner, gotType, gotInner string) bool {
	if wantType != gotType {
		return false
	}
	if wantType == "" {
		return true
	}
	want, wantErr := snapshotDefinitionDigest([]byte("<domain type=\"" + wantType + "\">" + wantInner + "</domain>"))
	got, gotErr := snapshotDefinitionDigest([]byte("<domain type=\"" + gotType + "\">" + gotInner + "</domain>"))
	return wantErr == nil && gotErr == nil && want == got
}

// redefineSnapshotPoints makes libvirt hold exactly points, redefined in order (root down), with
// current as the current point, and returns their metadata as libvirt renders it. Redefining a
// point replaces it, so a repeat is harmless. Making a point current clears the revert disks of
// the point current before it, so that point is redefined again afterwards; a point already
// current is never made current twice.
func redefineSnapshotPoints(ctx context.Context, stateDir, vmID, current string, order []string, points map[string][]byte) (map[string][]byte, error) {
	file := filepath.Join(stateDir, "snapshot-redefine-"+vmID+".xml")
	defer os.Remove(file)
	redefine := func() error {
		for _, id := range order {
			if err := atomicWrite(file, points[id]); err != nil {
				return err
			}
			if _, err := managedVirsh(ctx, "snapshot-create", vmID, "--redefine", "--xmlfile", file); err != nil {
				return fmt.Errorf("snapshot point %s could not be redefined on this host: %w", id, err)
			}
		}
		return nil
	}
	if err := redefine(); err != nil {
		return nil, err
	}
	was, err := nativeSnapshotCurrent(ctx, vmID)
	if err != nil {
		return nil, err
	}
	if current != "" && was != current {
		if _, err = managedVirsh(ctx, "snapshot-current", vmID, managedSnapshotNativeName(current)); err != nil {
			return nil, err
		}
		if was != "" {
			if err = redefine(); err != nil {
				return nil, err
			}
		}
	}
	observedCurrent, observed, err := nativeSnapshotPoints(ctx, vmID)
	if err != nil {
		return nil, err
	}
	if observedCurrent != current || len(observed) != len(points) {
		return nil, errors.New("VM " + vmID + " snapshot points on this host differ from the ones redefined")
	}
	for id, want := range points {
		if got, ok := observed[id]; !ok || !bytes.Equal(got, want) && !sameNativeSnapshot(want, got) {
			return nil, errors.New("snapshot point " + id + " of VM " + vmID + " differs on this host from the one redefined")
		}
	}
	return observed, nil
}

// ErrSnapshotHistoryUnportable is a snapshot history no retry can export: an item over its size
// limit, or a point without its settled capture journal.
var ErrSnapshotHistoryUnportable = errors.New("snapshot history cannot be exported")

// SnapshotHistory exports vmID's portable snapshot history: each point's exact metadata, the
// current point, the journals of its points' captures and the latest revert to each point, with
// every item keyed by its SHA-256. A later revert to a point supersedes the earlier ones, so a VM
// reverted often never outgrows the history's journal limit. settlingOp, when not "", is the
// snapshot operation the master is settling: its terminal journal is exported as it stands, the
// receipt the master checks, and counted as settled. Any other unresolved snapshot operation of
// the VM refuses the export. A VM without points exports a history with none.
func (e *ManagedEngine) SnapshotHistory(ctx context.Context, vmID, settlingOp string) (protocol.ClusterVMSnapshotHistory, map[string][]byte, error) {
	history := protocol.ClusterVMSnapshotHistory{VMID: vmID, Points: []protocol.ClusterVMSnapshotHistoryItem{}, Journals: []protocol.ClusterVMSnapshotHistoryItem{}}
	if !uuidPattern.MatchString(vmID) {
		return history, nil, errors.New("invalid VM identity")
	}
	// A new snapshot operation journals its intent under this lock before it changes libvirt's
	// metadata, so the export reads one consistent state.
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return history, nil, err
	}
	defer unlock(lock)
	js, err := e.journals()
	if err != nil {
		return history, nil, err
	}
	journals := map[string]managedJournal{}
	for _, j := range js {
		if !snapshotClusterOp(j.Command.Kind) || j.Command.VM == nil || j.Command.VM.ID != vmID {
			continue
		}
		if !j.RecoverySettled {
			if j.Command.OperationID != settlingOp || !snapshotAwaitsSettlement(j) {
				return history, nil, errors.New("VM " + vmID + " has an unresolved snapshot operation on this host")
			}
			markSnapshotSettled(&j)
		}
		journals[j.Command.OperationID] = j
	}
	current, points, err := nativeSnapshotPoints(ctx, vmID)
	if err != nil {
		return history, nil, err
	}
	items := map[string][]byte{}
	add := func(list *[]protocol.ClusterVMSnapshotHistoryItem, id string, b []byte) error {
		if len(b) == 0 || len(b) > protocol.ClusterVMSnapshotHistoryItemLimit {
			return fmt.Errorf("%w: snapshot history item %s of VM %s exceeds its size limit", ErrSnapshotHistoryUnportable, id, vmID)
		}
		sum := sha256.Sum256(b)
		digest := hex.EncodeToString(sum[:])
		*list = append(*list, protocol.ClusterVMSnapshotHistoryItem{ID: id, SHA256: digest})
		items[digest] = b
		return nil
	}
	addJournal := func(id string) error {
		raw, err := readSmall(filepath.Join(e.stateDir, id+".json"), managedSnapshotJournalLimit)
		if err != nil {
			return err
		}
		return add(&history.Journals, id, raw)
	}
	for _, id := range slices.Sorted(maps.Keys(points)) {
		if j, ok := journals[id]; !ok || j.Command.Kind != "snapshot-create" || !snapshotSettledCompleted(j) {
			return history, nil, fmt.Errorf("%w: snapshot %s of VM %s is not finished on this host", ErrSnapshotHistoryUnportable, id, vmID)
		}
		if err = add(&history.Points, id, points[id]); err != nil {
			return history, nil, err
		}
		if err = addJournal(id); err != nil {
			return history, nil, err
		}
	}
	latest := map[string]managedJournal{}
	for _, j := range journals {
		target := j.Command.Snapshot
		if j.Command.Kind != "snapshot-revert" || !snapshotSettledCompleted(j) || points[target.SnapshotID] == nil {
			continue
		}
		if prior, ok := latest[target.SnapshotID]; !ok || snapshotReservedAfter(j.RecoveryReservation, prior.RecoveryReservation) {
			latest[target.SnapshotID] = j
		}
	}
	for _, j := range latest {
		if err = addJournal(j.Command.OperationID); err != nil {
			return history, nil, err
		}
	}
	slices.SortFunc(history.Journals, func(a, b protocol.ClusterVMSnapshotHistoryItem) int { return strings.Compare(a.ID, b.ID) })
	history.Current = current
	history.NativeSHA256 = protocol.ClusterVMSnapshotHistoryNativeSHA256(current, history.Points)
	return history, items, nil
}

// SnapshotHistoryNative is the native digest of vmID's points as libvirt here holds them now,
// the NativeSHA256 of the history the VM would export; "" for a VM without points.
func (e *ManagedEngine) SnapshotHistoryNative(ctx context.Context, vmID string) (string, error) {
	if !uuidPattern.MatchString(vmID) {
		return "", errors.New("invalid VM identity")
	}
	current, points, err := nativeSnapshotPoints(ctx, vmID)
	if err != nil {
		return "", err
	}
	return snapshotNativeSHA256(current, points), nil
}

// SnapshotJournal returns the exact bytes of a snapshot operation's journal on this host.
func (e *ManagedEngine) SnapshotJournal(operationID string) ([]byte, error) {
	if !protocol.ValidSnapshotOperationID(operationID) {
		return nil, errors.New("invalid snapshot operation identity")
	}
	return readSmall(filepath.Join(e.stateDir, operationID+".json"), managedSnapshotJournalLimit)
}

// SnapshotImportState returns the first owner epoch and definition revision above everything
// the manifest carries, including an operation not yet resolved. Imported revert journals keep
// their original projections, so the new definition must outrank those projections as well.
func SnapshotImportState(vm SharedLVMManifestVM) (uint64, int, error) {
	if protocol.ValidateVMSpec(vm.Spec) != nil {
		return 0, 0, errors.New("VM import definition is invalid")
	}
	epoch, revision := uint64(0), vm.Spec.Revision
	if vm.SnapshotHistory != nil {
		history := *vm.SnapshotHistory
		if history.Valid() != nil || history.VMID != vm.Spec.ID {
			return 0, 0, errors.New("VM snapshot history is invalid")
		}
		items := make(map[string][]byte, len(vm.SnapshotHistoryItems))
		for _, item := range vm.SnapshotHistoryItems {
			if item.Valid() != nil {
				return 0, 0, errors.New("VM snapshot history item is invalid")
			}
			items[item.SHA256] = item.Data
		}
		for _, item := range history.Journals {
			var j managedJournal
			if json.Unmarshal(items[item.SHA256], &j) != nil || j.Command.OperationID != item.ID ||
				(j.Command.Kind != "snapshot-create" && j.Command.Kind != "snapshot-revert") ||
				j.Command.VM == nil || j.Command.VM.ID != vm.Spec.ID || protocol.ValidateVMSpec(*j.Command.VM) != nil ||
				j.RecoveryReservation == nil || j.RecoveryReservation.Valid() != nil ||
				j.RecoveryReservation.OperationID != item.ID || j.RecoveryReservation.Kind != j.Command.Kind ||
				j.RecoveryReservation.VMID != vm.Spec.ID || j.RecoveryReservation.ClusterID != j.Command.VM.ClusterID ||
				j.RecoveryReservation.OwnerHostID != j.Command.VM.HostID || j.RecoveryReservation.SpecRevision != j.Command.VM.Revision {
				return 0, 0, errors.New("VM snapshot history journal " + item.ID + " has no valid reservation")
			}
			epoch = max(epoch, j.RecoveryReservation.Epoch)
			revision = max(revision, j.Command.VM.Revision)
			if j.CurrentProjection != nil {
				if protocol.ValidateVMSpec(j.CurrentProjection.Spec) != nil || j.CurrentProjection.Spec.ID != vm.Spec.ID {
					return 0, 0, errors.New("VM snapshot history has an invalid current projection")
				}
				revision = max(revision, j.CurrentProjection.Spec.Revision)
			}
			if j.SnapshotRevert != nil {
				if protocol.ValidateVMSpec(j.SnapshotRevert.ResultSpec) != nil || j.SnapshotRevert.ResultSpec.ID != vm.Spec.ID {
					return 0, 0, errors.New("VM snapshot history has an invalid revert result")
				}
				revision = max(revision, j.SnapshotRevert.ResultSpec.Revision)
			}
		}
	}
	if p := vm.PendingOperation; p != nil {
		if p.Reservation.Valid() != nil || p.Reservation.VMID != vm.Spec.ID {
			return 0, 0, errors.New("VM pending snapshot reservation is invalid")
		}
		epoch = max(epoch, p.Reservation.Epoch)
		revision = max(revision, p.Reservation.SpecRevision)
		if p.ResultSpec != nil {
			if protocol.ValidateVMSpec(*p.ResultSpec) != nil || p.ResultSpec.ID != vm.Spec.ID {
				return 0, 0, errors.New("VM pending snapshot result is invalid")
			}
			revision = max(revision, p.ResultSpec.Revision)
		}
	}
	if epoch == math.MaxUint64 || revision == math.MaxInt {
		return 0, 0, errors.New("VM import owner epoch or definition revision is exhausted")
	}
	return epoch + 1, revision + 1, nil
}

// StageSnapshotHistory keeps the items of a VM's snapshot history, keyed by SHA-256, for the
// move operationID to adopt. The items stay until the adoption succeeds or the move is released
// or aborted here.
func (e *ManagedEngine) StageSnapshotHistory(operationID string, items map[string][]byte) error {
	if operationID == "" {
		return errors.New("invalid VM move identity")
	}
	dir := migrationHistoryDir(e.stateDir, operationID)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	for digest, b := range items {
		sum := sha256.Sum256(b)
		if len(b) == 0 || len(b) > protocol.ClusterVMSnapshotHistoryItemLimit || hex.EncodeToString(sum[:]) != digest {
			return errors.New("snapshot history item is invalid")
		}
		if err := atomicWrite(filepath.Join(dir, digest), b); err != nil {
			return err
		}
	}
	return nil
}

// adoptSnapshotHistory re-establishes history, staged for the move operationID, on this host for
// the VM j records arriving: it installs the journals, redefines the points from the root down,
// sets the current point, and binds what libvirt then holds on j. Every item is verified and
// every journal read with the journal validator before anything is installed: one unreadable
// journal would stop every journal read on this host. A journal the history carried before its
// settlement was acknowledged (the receipt of the VM's last settlement, and the journal of an
// operation its dead owner left that the move resolved) is installed settled. A repeat replaces
// nothing it installed.
func (e *ManagedEngine) adoptSnapshotHistory(ctx context.Context, operationID string, j *managedJournal, history protocol.ClusterVMSnapshotHistory) error {
	vmID := j.Command.VM.ID
	if history.Valid() != nil || history.VMID != vmID {
		return errors.New("VM " + vmID + " snapshot history is invalid")
	}
	dir := migrationHistoryDir(e.stateDir, operationID)
	item := func(it protocol.ClusterVMSnapshotHistoryItem) ([]byte, error) {
		return stagedSnapshotHistoryItem(dir, vmID, it)
	}
	points := map[string][]byte{}
	for _, point := range history.Points {
		b, err := item(point)
		if err != nil {
			return err
		}
		points[point.ID] = b
	}
	order, err := snapshotPointsRootDown(points)
	if err != nil {
		return err
	}
	staged := &ManagedEngine{stateDir: dir}
	journals := make([]managedJournal, len(history.Journals))
	raws := make([][]byte, len(history.Journals))
	captured := map[string]bool{}
	epoch := uint64(0)
	for i, it := range history.Journals {
		if raws[i], err = item(it); err != nil {
			return err
		}
		if err = atomicWrite(filepath.Join(dir, it.ID+".json"), raws[i]); err != nil {
			return err
		}
		parsed, err := staged.readJournal(it.ID + ".json")
		invalid := err != nil || parsed.Command.VM == nil || parsed.Command.VM.ID != vmID || parsed.RecoveryOutcome != "completed" ||
			!parsed.RecoverySettled && !snapshotAwaitsSettlement(parsed)
		switch {
		case invalid:
		case parsed.Command.Kind == "snapshot-create":
			invalid, captured[it.ID] = points[it.ID] == nil, true
		case parsed.Command.Kind == "snapshot-revert":
			invalid = points[parsed.Command.Snapshot.SnapshotID] == nil
		default:
			invalid = true
		}
		if invalid {
			return errors.New("snapshot history journal " + it.ID + " of VM " + vmID + " is invalid")
		}
		epoch = max(epoch, parsed.RecoveryReservation.Epoch)
		journals[i] = parsed
	}
	if len(captured) != len(points) {
		return errors.New("VM " + vmID + " snapshot history is incomplete")
	}
	if epoch == math.MaxUint64 {
		return errors.New("VM " + vmID + " snapshot history owner epoch is exhausted")
	}
	for _, parsed := range journals {
		if parsed.Command.Kind != "snapshot-create" {
			continue
		}
		ids, err := SnapshotMediaArtifactIDs(points[parsed.Command.OperationID], *parsed.Command.VM)
		if err != nil {
			return err
		}
		if len(ids) == 0 {
			continue
		}
		local, err := e.journals()
		if err != nil {
			return err
		}
		probe := protocol.VMCreateSpec{ClusterID: j.Command.VM.ClusterID, HostID: j.Command.VM.HostID}
		for _, id := range ids {
			probe.MediaID = id
			if err := placementMedia(ctx, local, probe, false); err != nil {
				return fmt.Errorf("retained snapshot CD overlay requires ISO %s on this host: %w", id, err)
			}
		}
	}
	for i, parsed := range journals {
		path := filepath.Join(e.stateDir, parsed.Command.OperationID+".json")
		existing, err := readSmall(path, managedSnapshotJournalLimit)
		if err == nil {
			// A journal the history carried before its settlement was acknowledged is installed
			// settled, so a repeat finds it settled.
			installed, readErr := e.readJournal(parsed.Command.OperationID + ".json")
			if bytes.Equal(existing, raws[i]) || readErr == nil && !parsed.RecoverySettled && installed.RecoverySettled &&
				reflect.DeepEqual(installed.RecoveryReservation, parsed.RecoveryReservation) {
				continue
			}
			return errors.New("snapshot journal " + parsed.Command.OperationID + " already differs on this host")
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if parsed.RecoverySettled {
			err = atomicWrite(path, raws[i])
		} else {
			markSnapshotSettled(&parsed)
			err = e.saveSnapshotJournal(parsed)
		}
		if err != nil {
			return err
		}
	}
	observed, err := redefineSnapshotPoints(ctx, e.stateDir, vmID, history.Current, order, points)
	if err != nil {
		return err
	}
	adoption := managedSnapshotAdoption{Epoch: epoch + 1, Native: make(map[string]string, len(observed))}
	for id, b := range observed {
		sum := sha256.Sum256(b)
		adoption.Native[id] = hex.EncodeToString(sum[:])
	}
	j.SnapshotAdoption = &adoption
	return e.save(*j)
}

type detachedSnapshotMetadata struct {
	Current string                  `json:"current,omitempty"`
	Points  []detachedSnapshotPoint `json:"points"`
}

type detachedSnapshotPoint struct {
	ID  string `json:"id"`
	XML []byte `json:"xml"`
}

func (d detachedSnapshotMetadata) points() ([]string, map[string][]byte) {
	order := make([]string, len(d.Points))
	points := make(map[string][]byte, len(d.Points))
	for i, point := range d.Points {
		order[i], points[point.ID] = point.ID, point.XML
	}
	return order, points
}

func readDetachedSnapshotMetadata(path string) (detachedSnapshotMetadata, bool, error) {
	var saved detachedSnapshotMetadata
	b, err := readSmall(path, 64<<20)
	if errors.Is(err, fs.ErrNotExist) {
		return saved, false, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &saved)
	}
	return saved, err == nil, err
}

// detachSnapshotMetadata removes vmID's snapshot metadata from libvirt so the VM can migrate,
// after saving every point's exact metadata and the current point to a local file: deleting a
// point's metadata rewrites its parent and moves the current point, so the bytes are saved before
// the first delete, and points go leaves first. want is the cluster master's binding of the points,
// "" for none: only the history the master holds leaves this host.
func (e *ManagedEngine) detachSnapshotMetadata(ctx context.Context, vmID, want string) error {
	lock, err := tryManagedSnapshotOperationLock(ctx, e.stateDir, vmID)
	if err != nil {
		return err
	}
	defer managedSnapshotUnlock(lock)
	path := snapshotDetachedPath(e.stateDir, vmID)
	saved, found, err := readDetachedSnapshotMetadata(path)
	if err != nil {
		return err
	}
	if found {
		_, points := saved.points()
		if snapshotNativeSHA256(saved.Current, points) != want {
			return errors.New("VM " + vmID + " snapshot points detached on this host differ from the history the cluster master holds")
		}
	} else {
		current, points, err := nativeSnapshotPoints(ctx, vmID)
		if err != nil {
			return err
		}
		if snapshotNativeSHA256(current, points) != want {
			return errors.New("VM " + vmID + " snapshot points on this host differ from the history the cluster master holds; wait for its owner to report them")
		}
		if len(points) == 0 {
			return nil
		}
		order, err := snapshotPointsRootDown(points)
		if err != nil {
			return err
		}
		saved.Current = current
		for _, id := range order {
			saved.Points = append(saved.Points, detachedSnapshotPoint{ID: id, XML: points[id]})
		}
		b, err := json.Marshal(saved)
		if err != nil {
			return err
		}
		if err = atomicWrite(path, b); err != nil {
			return err
		}
	}
	present, err := nativeSnapshotNames(ctx, vmID)
	if err != nil {
		return err
	}
	for i := len(saved.Points) - 1; i >= 0; i-- {
		name := managedSnapshotNativeName(saved.Points[i].ID)
		if !present[name] {
			continue
		}
		if _, err = managedVirsh(ctx, "snapshot-delete", vmID, name, "--metadata"); err != nil {
			return err
		}
	}
	return nil
}

// AttachSnapshotMetadata restores the snapshot metadata a live move detached from vmID when the
// guest stays on this host: the points are redefined from their saved bytes, root down, and the
// saved current point is current again. It does nothing when nothing is detached, or when libvirt
// here no longer defines the VM: the move succeeded, and releasing the VM drops the saved file.
func (e *ManagedEngine) AttachSnapshotMetadata(ctx context.Context, vmID string) error {
	if !uuidPattern.MatchString(vmID) {
		return errors.New("invalid VM identity")
	}
	lock, err := tryManagedSnapshotOperationLock(ctx, e.stateDir, vmID)
	if err != nil {
		return err
	}
	defer managedSnapshotUnlock(lock)
	path := snapshotDetachedPath(e.stateDir, vmID)
	saved, found, err := readDetachedSnapshotMetadata(path)
	if err != nil || !found {
		return err
	}
	state, err := MigrationDomainState(ctx, vmID)
	if err != nil || state == "absent" {
		return err
	}
	order, points := saved.points()
	if _, err = redefineSnapshotPoints(ctx, e.stateDir, vmID, saved.Current, order, points); err != nil {
		return err
	}
	if err = os.Remove(path); err != nil {
		return err
	}
	return syncManagedDir(e.stateDir)
}

// AttachDetachedSnapshotMetadata restores the snapshot metadata a live move left detached from
// any VM libvirt here shows shut off. Such a guest is not migrating, so its move failed, possibly
// while this host was powered off and the master could not ask it to restore the points. A guest
// that runs keeps its file until its move settles.
func (e *ManagedEngine) AttachDetachedSnapshotMetadata(ctx context.Context) error {
	entries, err := os.ReadDir(e.stateDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	var errs error
	for _, entry := range entries {
		vmID, detached := strings.CutPrefix(entry.Name(), "snapshot-detached-")
		if !detached || !uuidPattern.MatchString(vmID) {
			continue
		}
		if state, err := MigrationDomainState(ctx, vmID); err != nil {
			errs = errors.Join(errs, err)
		} else if state == "shut off" {
			errs = errors.Join(errs, e.AttachSnapshotMetadata(ctx, vmID))
		}
	}
	return errs
}

// removeSnapshotMoveFiles drops what the move operationID kept of vmID's snapshot history here:
// the staged history and the metadata a live move detached.
func (e *ManagedEngine) removeSnapshotMoveFiles(operationID, vmID string) error {
	if err := os.RemoveAll(migrationHistoryDir(e.stateDir, operationID)); err != nil {
		return err
	}
	if err := os.Remove(snapshotDetachedPath(e.stateDir, vmID)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// SnapshotMediaArtifactIDs identifies physical ISO dependencies, not historical
// attachments. Libvirt's older file revert could create external CD overlays;
// their backing ISOs remain required while the metadata still retains them.
// Callers supply integrity-verified native metadata and its captured specification.
func SnapshotMediaArtifactIDs(raw []byte, captured protocol.VMCreateSpec) ([]string, error) {
	var point managedNativeSnapshotXML
	var saved managedDomain
	if xml.Unmarshal(raw, &point) != nil || xml.Unmarshal([]byte(point.savedDefinition()), &saved) != nil || saved.UUID != captured.ID {
		return nil, errors.New("snapshot media artifact metadata is invalid")
	}
	drives := cdromDrives(saved)
	savedDisks := make(map[string]managedDisk, len(saved.Devices.Disks))
	for _, disk := range saved.Devices.Disks {
		savedDisks[disk.Target.Dev] = disk
	}
	var ids []string
	for _, disk := range slices.Concat(point.Disks, point.RevertDisks) {
		if disk.Snapshot != "external" {
			continue
		}
		savedDisk, ok := savedDisks[disk.Name]
		if !ok {
			return nil, errors.New("snapshot external artifact has no captured disk identity")
		}
		if savedDisk.Device != "cdrom" && savedDisk.Readonly == nil {
			continue
		}
		matched := false
		for drive, cd := range drives {
			if cd.Target.Dev != disk.Name {
				continue
			}
			matched = true
			id := captured.MediaID
			if drive == protocol.DriversDrive {
				id = captured.DriversMediaID
			}
			if id == "" || disk.Source.File == "" || cd.Source == nil || diskFile(*cd) == "" {
				return nil, errors.New("snapshot CD overlay has no captured media identity")
			}
			if !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
		if !matched {
			return nil, errors.New("snapshot read-only overlay has no managed media identity")
		}
	}
	slices.Sort(ids)
	return ids, nil
}

func (e *ManagedEngine) snapshotMediaArtifactRefusal(ctx context.Context, js []managedJournal, mediaID string) error {
	return e.snapshotMediaArtifactRefusalShared(ctx, sharedJournalsOf(js), mediaID)
}

func (e *ManagedEngine) snapshotMediaArtifactRefusalShared(ctx context.Context, js []*managedJournal, mediaID string) error {
	deletedVMs, deletedPoints := managedDeletedVMsShared(js), map[string]bool{}
	for _, j := range js {
		if j.Command.Kind == "snapshot-delete" && j.Command.Snapshot != nil && snapshotSettledCompleted(*j) {
			deletedPoints[j.Command.Snapshot.SnapshotID] = true
		}
	}
	var copied []managedJournal
	for _, j := range js {
		if j.Command.Kind != "snapshot-create" || j.Command.VM == nil || j.Snapshot == nil ||
			!snapshotSettledCompleted(*j) || deletedVMs[j.Command.VM.ID] || deletedPoints[j.Command.OperationID] {
			continue
		}
		spec := *j.Command.VM
		if spec.MediaID != mediaID && spec.DriversMediaID != mediaID {
			continue
		}
		if copied == nil {
			copied = copyJournalsFromShared(js)
		}
		if _, err := e.verifiedSnapshotRevertTargetDigest(ctx, copied, deepCopy(*j)); err != nil {
			return fmt.Errorf("cannot verify retained snapshot media artifacts before removing ISO %s: %w", mediaID, err)
		}
		_, raw, err := readManagedNativeSnapshotXML(ctx, spec.ID, managedSnapshotNativeName(j.Command.OperationID))
		if err != nil {
			return err
		}
		ids, err := SnapshotMediaArtifactIDs(raw, spec)
		if err != nil {
			return err
		}
		if slices.Contains(ids, mediaID) {
			return fmt.Errorf("ISO %s backs a retained snapshot CD overlay; detach the artifact before removing the ISO", mediaID)
		}
	}
	return nil
}

// placementSnapshotDependencies checks retained disk storage. Historical NIC and
// ISO selections are capture provenance, not executable recovery attachments.
func placementSnapshotDependencies(ctx context.Context, js []managedJournal, spec protocol.VMCreateSpec, points []protocol.ClusterVMSnapshotDependencies) error {
	for _, point := range points {
		for _, id := range point.StorageIDs {
			s, _, err := managedStorageByID(ctx, js, id, 0)
			if err != nil {
				return fmt.Errorf("storage %s a snapshot point of the VM uses is not available on this host: %w", id, err)
			}
			if s.ClusterID != spec.ClusterID || s.HostID != spec.HostID {
				return errors.New("storage scope does not match the VM")
			}
		}
	}
	return nil
}

// OrphanSnapshotResolution is how a VM's next host decided a snapshot operation its owner left
// unsettled: Outcome is "completed" or "failed-before-effects", Journal the operation's terminal
// journal, Layout the VM's layout after the outcome and Evidence the cluster master's settlement
// receipt for it. History is the VM's snapshot history after the outcome, nil for a VM left
// without points, and Items are the bytes it names that the history before it did not.
type OrphanSnapshotResolution struct {
	Outcome  string                                  `json:"outcome"`
	Journal  []byte                                  `json:"journal"`
	Layout   MigrationLayout                         `json:"layout"`
	Evidence protocol.ClusterVMRecoveryEvidence      `json:"evidence"`
	History  *protocol.ClusterVMSnapshotHistory      `json:"history,omitempty"`
	Items    []protocol.ClusterVMSnapshotHistoryBlob `json:"items,omitempty"`
}

// orphanHistory is a VM's snapshot history as a move staged it: each point's metadata and each
// journal by ID, and the current point.
type orphanHistory struct {
	current  string
	points   map[string][]byte
	journals map[string][]byte
}

// ResolveOrphanSnapshot decides, from shared storage alone, the snapshot operation reserved for
// spec when its owner stopped, and carries it to that outcome. The guest never ran on either
// side of it: a capture runs on a stopped VM or switches a running one in place, and no start
// is admitted while a reservation is held.
//   - A capture took effect when the guest wrote into one of its new layers: libvirt switched the
//     disks to them and the VM continues there. With every new layer empty or absent the base
//     was not written after any switch, so the layers and firmware copies go and nothing is lost.
//   - A revert on NFS took effect once a disk head it replaces is gone: libvirt removes those only
//     after the new layers over the point exist. One on shared LVM took effect once every layer
//     named for it lies over the point's disk: Core may replace no head at all there. It is then
//     finished: the firmware swap completed and the firmware state it set aside removed, the
//     replaced heads removed and the point made current over its new layers. Otherwise the new
//     layers and staged firmware go and the firmware set aside comes back: the VM is as it was.
//   - A delete of a stopped VM is always finished. It only consolidates and drops metadata, and
//     qemu-img commit writes the parent in place before it empties the point's layer, so a commit
//     that started cannot be told from one that did not. Repeating it is harmless, and the VM's
//     content ends on the parent either way. The point's firmware copies go with its layers. A
//     delete that merged the running VM's own layer is refused until the operator settles it:
//     the live pivot is not journaled, and the guest may have written to the parent since.
//     pivoted commits nothing and keeps the old layer as a retained file of the VM
//     (MigrationLayout.Retained); not_pivoted commits it, then finishes as above.
//
// intent is the journal the owner saved before its reservation, layout the VM's layout before
// the operation and history the VM's bound snapshot history, whose items the move staged here
// (nil for a VM without points). moveOperationID is the move this runs for. settlement is the
// operator's outcome for a delete the rule above refuses, "" otherwise. A repeat gives the same
// answer.
func (e *ManagedEngine) ResolveOrphanSnapshot(ctx context.Context, moveOperationID string, spec protocol.VMCreateSpec, layout MigrationLayout,
	reservation protocol.ClusterVMRecoveryReservation, intent []byte, history *protocol.ClusterVMSnapshotHistory, settlement string) (OrphanSnapshotResolution, error) {
	out := OrphanSnapshotResolution{Layout: layout, History: history}
	if moveOperationID == "" || reservation.Valid() != nil || !snapshotClusterOp(reservation.Kind) || reservation.AdmissionRefusal != "" ||
		reservation.VMID != spec.ID || layout.Spec.ID != spec.ID || len(layout.Targets) != len(layout.Disks) || len(layout.DiskChains) != len(layout.Disks) ||
		history != nil && (history.Valid() != nil || history.VMID != spec.ID) {
		return out, errors.New("snapshot operation to resolve is invalid")
	}
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return out, err
	}
	defer unlock(lock)
	js, err := e.journals()
	if err != nil {
		return out, err
	}
	ctx = withManagedSharedLVMImagePaths(ctx, js, spec.ID)
	dir := migrationHistoryDir(e.stateDir, moveOperationID)
	h, err := stagedOrphanHistory(dir, spec.ID, history)
	if err != nil {
		return out, err
	}
	name := reservation.OperationID + ".json"
	if err = os.MkdirAll(dir, 0700); err == nil {
		err = atomicWrite(filepath.Join(dir, name), intent)
	}
	if err != nil {
		return out, err
	}
	staged := &ManagedEngine{stateDir: dir}
	j, err := staged.readJournal(name)
	if err == nil && (j.Command.Kind != reservation.Kind || j.RecoveryStage != "local-intent") {
		err = errors.New("not a snapshot intent")
	}
	if err == nil {
		switch {
		case j.Snapshot != nil:
			err = validateManagedSnapshotReservation(j.Command, *j.Snapshot, reservation)
		case j.SnapshotRevert != nil:
			err = validateManagedSnapshotRevertReservation(j.Command, *j.SnapshotRevert, reservation)
		default:
			err = validateManagedSnapshotDeleteReservation(j.Command, *j.SnapshotDelete, reservation)
		}
	}
	if err != nil {
		return out, errors.New("snapshot intent does not match its reservation")
	}
	vms := []protocol.VMCreateSpec{*j.Command.VM}
	if j.SnapshotRevert != nil {
		// The point's disks can lie in volume groups the current definition no longer uses.
		vms = append(vms, j.SnapshotRevert.CapturedSpec)
	}
	for _, v := range vms {
		if err = activateVMVolumes(ctx, js, v, "ey"); err != nil {
			return out, err
		}
		defer deactivateStoppedVMVolumes(ctx, js, v)
	}
	if clusterImportOperationMatches(moveOperationID, spec.ID) {
		if err = relinkImportedLayers(ctx, js, spec, h.journals, &j, layout.Retained, nil); err != nil {
			return out, err
		}
	}
	j.RecoveryReservation = &reservation
	if settlement != "" && reservation.Kind != "snapshot-delete" {
		return out, errors.New("only a snapshot delete takes a settlement")
	}
	switch reservation.Kind {
	case "snapshot-create":
		err = e.resolveOrphanCapture(ctx, &j, &out.Layout, &h)
	case "snapshot-revert":
		err = e.resolveOrphanRevert(ctx, &j, &out.Layout, &h)
	default:
		err = resolveOrphanDelete(ctx, &j, &out.Layout, &h, settlement)
	}
	if err != nil {
		return out, err
	}
	if out.Journal, err = json.Marshal(j); err != nil {
		return out, err
	}
	if len(out.Journal) > managedSnapshotJournalLimit {
		return out, errors.New("this VM has too many snapshot records to save")
	}
	if err = atomicWrite(filepath.Join(dir, name), out.Journal); err != nil {
		return out, err
	}
	if _, err = staged.readJournal(name); err != nil {
		return out, err
	}
	sum := sha256.Sum256(out.Journal)
	out.Outcome = j.RecoveryOutcome
	out.Evidence = protocol.ClusterVMRecoveryEvidence{Reservation: reservation, Outcome: j.RecoveryOutcome, JournalSHA256: hex.EncodeToString(sum[:])}
	if out.Outcome == "completed" {
		// Later reverts and deletes rely on the journals of captures and of reverts; a delete's
		// journal is only its receipt.
		switch reservation.Kind {
		case "snapshot-create":
			descriptor, err := managedSnapshotDescriptor(j.Command, reservation, *j.Snapshot)
			if err != nil {
				return out, err
			}
			out.Evidence.Snapshot = &descriptor
			h.journals[reservation.OperationID] = out.Journal
		case "snapshot-revert":
			result := j.SnapshotRevert.ResultSpec
			out.Evidence.ResultSpec = &result
			h.journals[reservation.OperationID] = out.Journal
		}
		out.History, out.Items = h.manifest(spec.ID, history)
	}
	return out, out.Evidence.Valid()
}

// stagedOrphanHistory reads history, whose items a move staged in dir; empty for a VM without
// points.
func stagedOrphanHistory(dir, vmID string, history *protocol.ClusterVMSnapshotHistory) (orphanHistory, error) {
	h := orphanHistory{points: map[string][]byte{}, journals: map[string][]byte{}}
	if history == nil {
		return h, nil
	}
	h.current = history.Current
	for _, list := range []struct {
		items []protocol.ClusterVMSnapshotHistoryItem
		into  map[string][]byte
	}{{history.Points, h.points}, {history.Journals, h.journals}} {
		for _, it := range list.items {
			b, err := stagedSnapshotHistoryItem(dir, vmID, it)
			if err != nil {
				return h, err
			}
			list.into[it.ID] = b
		}
	}
	return h, nil
}

// stagedSnapshotHistoryItem is the item it of vmID's history a move staged in dir.
func stagedSnapshotHistoryItem(dir, vmID string, it protocol.ClusterVMSnapshotHistoryItem) ([]byte, error) {
	b, err := readSmall(filepath.Join(dir, it.SHA256), protocol.ClusterVMSnapshotHistoryItemLimit)
	sum := sha256.Sum256(b)
	if err != nil || hex.EncodeToString(sum[:]) != it.SHA256 {
		return nil, errors.New("snapshot history item " + it.ID + " of VM " + vmID + " is not staged on this host")
	}
	return b, nil
}

// manifest is h as vmID's history, nil without points, with the items it names that before,
// the history h started from, did not.
func (h orphanHistory) manifest(vmID string, before *protocol.ClusterVMSnapshotHistory) (*protocol.ClusterVMSnapshotHistory, []protocol.ClusterVMSnapshotHistoryBlob) {
	if len(h.points) == 0 {
		return nil, nil
	}
	next := &protocol.ClusterVMSnapshotHistory{VMID: vmID, Current: h.current, Points: snapshotHistoryItems(h.points), Journals: snapshotHistoryItems(h.journals)}
	next.NativeSHA256 = protocol.ClusterVMSnapshotHistoryNativeSHA256(next.Current, next.Points)
	known := map[string]bool{}
	if before != nil {
		for _, it := range slices.Concat(before.Points, before.Journals) {
			known[it.SHA256] = true
		}
	}
	var items []protocol.ClusterVMSnapshotHistoryBlob
	for _, set := range []map[string][]byte{h.points, h.journals} {
		for _, id := range slices.Sorted(maps.Keys(set)) {
			sum := sha256.Sum256(set[id])
			if digest := hex.EncodeToString(sum[:]); !known[digest] {
				known[digest] = true
				items = append(items, protocol.ClusterVMSnapshotHistoryBlob{SHA256: digest, Data: set[id]})
			}
		}
	}
	return next, items
}

// references are the layers h's points keep (see snapshotPointFiles).
func (h orphanHistory) references() (map[string]bool, error) {
	refs := map[string]bool{}
	for id, raw := range h.points {
		var point managedNativeSnapshotXML
		if xml.Unmarshal(raw, &point) != nil {
			return nil, errors.New("snapshot point " + id + " metadata is invalid")
		}
		files, err := snapshotPointFiles(point)
		if err != nil {
			return nil, errors.New("snapshot point " + id + " saved definition is invalid")
		}
		for _, file := range files {
			refs[file.Path] = true
		}
	}
	return refs, nil
}

// orphanLayoutMatches checks layout is the one a snapshot operation's before-state records.
func orphanLayoutMatches(layout MigrationLayout, before managedSnapshotObservation) error {
	if len(before.Disks) != len(layout.Disks) {
		return errors.New("VM " + layout.Spec.ID + " layout is not the one its snapshot operation started from")
	}
	for _, disk := range before.Disks {
		i := slices.Index(layout.Targets, disk.Target)
		if i < 0 || layout.Disks[i] != disk.Source {
			return errors.New("VM " + layout.Spec.ID + " layout is not the one its snapshot operation started from")
		}
	}
	return nil
}

// resolveOrphanCapture applies the dead-owner rule to a capture (ResolveOrphanSnapshot).
func (e *ManagedEngine) resolveOrphanCapture(ctx context.Context, j *managedJournal, layout *MigrationLayout, h *orphanHistory) error {
	record := j.Snapshot
	if err := orphanLayoutMatches(*layout, record.Before); err != nil {
		return err
	}
	present, written := 0, false
	var inspected map[string][]string
	for _, disk := range record.ExpectedAfter.Disks {
		exists, err := snapshotLayerExists(ctx, disk.Source)
		if err != nil {
			return err
		}
		if !exists {
			continue
		}
		present++
		if managedDiskChainPathCheck(ctx, disk.Source) != nil {
			chain, err := observeManagedDiskChain(ctx, disk.Source)
			if err != nil {
				var inspection *managedImageInspectionError
				if errors.As(err, &inspection) && inspection.Path == disk.Source && strings.Contains(err.Error(), "Image is not in qcow2 format") {
					continue
				}
				return err
			}
			if inspected == nil {
				inspected = map[string][]string{}
			}
			inspected[disk.Source] = chain
		}
		layerWritten, err := snapshotLayerWritten(ctx, disk.Source)
		if err != nil {
			return err
		}
		written = written || layerWritten
	}
	if !written {
		if err := e.removeSnapshotFirmwareCopies(ctx, *record); err != nil {
			return err
		}
		for _, disk := range record.ExpectedAfter.Disks {
			if err := removeSnapshotLayer(ctx, disk.Source); err != nil {
				return err
			}
		}
		j.Disks, j.DiskChains = snapshotProjection(*record, false)
		j.RecoveryStage, j.RecoveryOutcome, j.Stage = "failed-before-effects", "failed-before-effects", "snapshot-failed-before-effects"
		j.Result.Error = "the VM's host stopped before the snapshot took effect"
		return nil
	}
	if present != len(record.ExpectedAfter.Disks) {
		return errors.New("VM " + layout.Spec.ID + " has a snapshot layer written into while another is missing; inspect its disks")
	}
	for _, disk := range record.ExpectedAfter.Disks {
		chain, ok := inspected[disk.Source]
		var err error
		if !ok {
			chain, err = observeManagedDiskChain(ctx, disk.Source)
		}
		if err != nil || !slices.Equal(chain, disk.Layers) {
			return errors.New("snapshot layer " + disk.Source + " does not lie over the disk it was taken of; inspect it")
		}
	}
	for i, artifact := range record.Firmware {
		manifest, err := managedSnapshotManifest(ctx, artifact.SnapshotPath)
		if err != nil || !manifest.Exists || !snapshotManifestsEqual(manifest, artifact.SourceManifest) {
			return errors.New("snapshot firmware copy " + artifact.SnapshotPath + " is incomplete; inspect it")
		}
		record.Firmware[i].SnapshotManifest = manifest
	}
	native := orphanSnapshotNativeXML(*record, h.current)
	sum := sha256.Sum256(native)
	record.ObservedAfter = cloneSnapshotObservation(&record.ExpectedAfter)
	record.NativeXMLSHA256 = hex.EncodeToString(sum[:])
	j.Disks, j.DiskChains = snapshotProjection(*record, true)
	j.RecoveryStage, j.RecoveryOutcome, j.Stage = "completed", "completed", "snapshot-completed"
	layout.Disks, layout.DiskChains = slices.Clone(layout.Disks), cloneDiskChains(layout.DiskChains)
	for _, disk := range record.ExpectedAfter.Disks {
		i := slices.Index(layout.Targets, disk.Target)
		layout.Disks[i], layout.DiskChains[i] = disk.Source, slices.Clone(disk.Layers)
	}
	h.points[record.SnapshotID], h.current = native, record.SnapshotID
	return nil
}

// resolveOrphanRevert applies the dead-owner rule to a revert (ResolveOrphanSnapshot).
func (e *ManagedEngine) resolveOrphanRevert(ctx context.Context, j *managedJournal, layout *MigrationLayout, h *orphanHistory) error {
	record, command := j.SnapshotRevert, j.Command
	target, current := record.TargetSnapshotID, ""
	if h.current != "" {
		current = managedSnapshotNativeName(h.current)
	}
	var point managedNativeSnapshotXML
	var saved managedDomain
	domain := ""
	if raw, ok := h.points[target]; ok && xml.Unmarshal(raw, &point) == nil {
		domain = point.savedDefinition()
	}
	if domain == "" || record.CurrentSnapshotBefore != current || xml.Unmarshal([]byte(domain), &saved) != nil || saved.UUID != command.VM.ID {
		return errors.New("snapshot revert of VM " + command.VM.ID + " does not match its snapshot history")
	}
	if err := validateRecoveryDefinition([]byte(domain), nil); err != nil {
		return err
	}
	if len(record.ResultDomain) != 0 {
		domain = string(record.ResultDomain)
		if xml.Unmarshal(record.ResultDomain, &saved) != nil || saved.UUID != command.VM.ID {
			return errors.New("snapshot revert executable definition is invalid")
		}
	}
	if err := orphanLayoutMatches(*layout, record.Before); err != nil {
		return err
	}
	refs, err := h.references()
	if err != nil {
		return err
	}
	for _, retained := range layout.Retained {
		refs[retained.Path] = true
	}
	volumes := snapshotRevertUsesCoreTips(*record)
	// libvirt's revert (NFS) removes the heads it replaces once its new layers exist, so a missing
	// head proves the revert took effect. Core's on shared LVM removes only the heads earlier
	// reverts left over the current point, none for a VM on its capture's layer, but it names the
	// tips it puts over the point: the revert took effect once every one of them lies there.
	heads, effect := map[string]bool{}, volumes
	if !volumes {
		for _, disk := range record.Before.Disks {
			exists, err := snapshotLayerExists(ctx, disk.Source)
			if err != nil {
				return err
			}
			heads[disk.Source], effect = true, effect || !exists
		}
	}
	tips := make([][]string, len(record.Target.Disks))
	inspected := make([][]string, len(record.Target.Disks))
	for i, disk := range record.Target.Disks {
		if !volumes {
			if tips[i], err = libvirtRevertTips(ctx, disk.Source, refs, heads); err != nil {
				return err
			}
			continue
		}
		tip, err := snapshotRevertTip(command, disk)
		if err != nil {
			return err
		}
		exists, err := snapshotLayerExists(ctx, tip)
		if err != nil {
			return err
		}
		if !exists {
			effect = false
			continue
		}
		tips[i] = []string{tip}
		allowed := managedDiskChainPathCheck(ctx, tip)
		if allowed == nil {
			allowed = func(path string) error {
				if path != tip && !slices.Contains(disk.Layers, path) {
					return errors.New("reverted disk image is outside the selected retained chain")
				}
				return nil
			}
		}
		chain, err := observeManagedDiskChainAllowed(ctx, tip, allowed)
		if err != nil {
			var inspection *managedImageInspectionError
			if errors.As(err, &inspection) && inspection.Path == tip && strings.Contains(err.Error(), "Image is not in qcow2 format") {
				effect = false
				continue
			}
			return err
		}
		if !slices.Equal(chain, append([]string{tip}, disk.Layers...)) {
			return errors.New("reverted disk chain does not preserve the selected retained point")
		}
		inspected[i] = chain
	}
	if !effect {
		// Absence or an unfinished header does not prove another tip was never used.
		// Validate every readable tip before removing any layer or rolling firmware back.
		for i, found := range tips {
			if len(inspected[i]) == 0 {
				continue
			}
			for _, tip := range found {
				written, err := snapshotLayerWritten(ctx, tip)
				if err != nil {
					return err
				}
				if written {
					return errors.New("the revert stopped partway and kept disk data the VM wrote; check it before retrying")
				}
			}
		}
		for _, found := range tips {
			for _, tip := range found {
				if err := removeSnapshotLayer(ctx, tip); err != nil {
					return err
				}
			}
		}
		if err := rollbackSnapshotRevertFirmware(ctx, *record); err != nil {
			return err
		}
		j.RecoveryStage, j.RecoveryOutcome, j.Stage = "failed-before-effects", "failed-before-effects", "snapshot-revert-failed-before-effects"
		j.Result.Error = "the VM's host stopped before the snapshot revert took effect"
		return nil
	}
	savedDisks := map[string]managedDisk{}
	for _, disk := range saved.Devices.Disks {
		savedDisks[disk.Target.Dev] = disk
	}
	observation := managedSnapshotObservation{DomainState: "shut off"}
	for i, disk := range record.Target.Disks {
		captured, ok := savedDisks[disk.Target]
		if len(tips[i]) != 1 || !ok {
			return errors.New("the layer the revert of VM " + command.VM.ID + " put over disk " + disk.Target + " cannot be identified; inspect it")
		}
		tip, chain := tips[i][0], append([]string{tips[i][0]}, disk.Layers...)
		observed := inspected[i]
		var err error
		if !volumes {
			observed, err = observeManagedDiskChain(ctx, tip)
		}
		if err == nil && !slices.Equal(observed, chain) {
			err = errors.New("reverted disk chain does not preserve the selected retained point")
		}
		if _, _, volume := lvmVolumeOf(tip); err == nil && volumes && !volume {
			err = verifyRevertTip(ctx, captured, tip)
		} else if err == nil && !volumes {
			err = verifyLibvirtRevertDiskOverlay(ctx, captured, tip)
		}
		if err != nil {
			return err
		}
		var swapped bool
		if domain, swapped = swapDefinitionDisk(domain, diskFile(captured), tip); !swapped {
			return errors.New("selected snapshot saved definition does not name its disk exactly once")
		}
		observation.Disks = append(observation.Disks, managedSnapshotDiskObservation{Target: disk.Target, StorageID: disk.StorageID,
			StorageGeneration: disk.StorageGeneration, StorageIdentitySHA256: disk.StorageIdentitySHA256, Source: tip, Layers: chain})
	}
	domain = renameDefinition(domain, saved.Name, record.ResultSpec.Name)
	if domain, err = withoutRecoveryRuntimeXML(domain); err != nil {
		return err
	}
	if err = e.finishSnapshotRevertFirmware(ctx, *record); err != nil {
		return err
	}
	if err = removeSnapshotRevertFirmwareCopies(ctx, *record); err != nil {
		return err
	}
	if volumes {
		for _, head := range record.ReplacedHeads {
			if !refs[head] {
				if err = removeSnapshotLayer(ctx, head); err != nil {
					return err
				}
			}
		}
	} else {
		// libvirt's revert removes the heads it replaces over the current point and clears that
		// point's revert disks, then records the new layers on the point it reverts to
		// (qemuSnapshotRevertExternalFinish, libvirt 11.3).
		for head := range heads {
			if err = removeSnapshotLayer(ctx, head); err != nil {
				return err
			}
		}
		if h.current != "" {
			h.points[h.current] = withRevertDisks(h.points[h.current], nil)
		}
		if h.points[target] = withRevertDisks(h.points[target], observation.Disks); h.points[target] == nil {
			return errors.New("snapshot point " + target + " metadata records no disks")
		}
	}
	h.current = target
	raw := []byte(domain)
	if observation.DefinitionSHA256, err = snapshotDefinitionDigest(raw); err != nil {
		return err
	}
	sum := sha256.Sum256(h.points[target])
	record.ObservedTargetNativeXMLSHA256 = hex.EncodeToString(sum[:])
	record.ObservedAfter, record.ObservedDomain = &observation, raw
	j.Disks, j.DiskChains = snapshotObservationProjection(observation)
	j.Domain = raw
	targets, media, drivers := revertedTargets(observation, raw)
	j.CurrentProjection = &managedSnapshotCurrentProjection{Spec: record.ResultSpec, Disks: slices.Clone(j.Disks), DiskChains: cloneDiskChains(j.DiskChains),
		Domain: raw, Targets: targets, MediaTarget: media, DriversTarget: drivers}
	retainSnapshotRevertDisks(j)
	retained := slices.Clone(layout.Retained)
	for _, path := range j.Retained {
		if !slices.ContainsFunc(retained, func(r MigrationRetained) bool { return r.Path == path }) {
			retained = append(retained, MigrationRetained{Path: path, StorageID: j.RetainedStorage[path]})
		}
	}
	j.RecoveryStage, j.RecoveryOutcome, j.Stage = "completed", "completed", "snapshot-revert-completed"
	var resultDomain managedDomain
	if err = xml.Unmarshal(raw, &resultDomain); err != nil {
		return err
	}
	// Firmware swaps by name, so the VM keeps its variable store and TPM container paths.
	nicPlacements := append([]NICPlacement(nil), layout.NICPlacements...)
	if placements, observeErr := observeNICPlacements(record.ResultSpec, resultDomain); observeErr == nil {
		nicPlacements = placements
	}
	*layout = MigrationLayout{Spec: record.ResultSpec, Disks: slices.Clone(j.Disks), DiskChains: cloneDiskChains(j.DiskChains),
		Targets: targets, MediaTarget: media, DriversTarget: drivers, Retained: retained, NICPlacements: nicPlacements,
		GuestTiming: guestTimingFromDomain(resultDomain)}
	for _, artifact := range record.Firmware {
		if artifact.Kind == "nvram" {
			layout.NVRAM = artifact.SourcePath
		} else if artifact.Kind == "swtpm" && tpmContainer(artifact.SourcePath) {
			layout.TPM, j.TPMContainer = artifact.SourcePath, artifact.SourcePath
		}
	}
	return nil
}

// libvirtRevertTips lists the layers libvirt's revert of external snapshots may have put over
// base, named <base stem>.<uuid> beside it (libvirt 11.3), that nothing else accounts for: the
// history names none of them, none is one of the VM's heads, and no guest wrote into them.
func libvirtRevertTips(ctx context.Context, base string, refs, heads map[string]bool) ([]string, error) {
	dir, stem := filepath.Dir(base), strings.TrimSuffix(filepath.Base(base), filepath.Ext(base))+"."
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var tips []string
	for _, entry := range entries {
		path := filepath.Join(dir, entry.Name())
		if suffix, ok := strings.CutPrefix(entry.Name(), stem); !ok || !nativeSnapshotUUID(suffix) || refs[path] || heads[path] {
			continue
		}
		chain, err := observeManagedDiskChain(ctx, path)
		if err != nil {
			return nil, err
		}
		if len(chain) < 2 || chain[1] != base {
			continue
		}
		written, err := snapshotLayerWritten(ctx, path)
		if err != nil {
			return nil, err
		}
		if !written {
			tips = append(tips, path)
		}
	}
	return tips, nil
}

var revertDisksElement = regexp.MustCompile(`(?s)\s*<revertDisks(?:/>|>.*?</revertDisks>)`)

func xmlEscapeAttr(s string) string {
	r := strings.NewReplacer(`&`, "&amp;", `'`, "&apos;", `"`, "&quot;", `<`, "&lt;", `>`, "&gt;")
	return r.Replace(s)
}

// withRevertDisks is a point's metadata recording disks as the layers a revert put over it, as
// libvirt records them, or recording none for no disks; nil when the metadata names no disks.
func withRevertDisks(raw []byte, disks []managedSnapshotDiskObservation) []byte {
	text := revertDisksElement.ReplaceAllString(string(raw), "")
	if len(disks) == 0 {
		return []byte(text)
	}
	at := strings.Index(text, "</disks>")
	if at < 0 {
		return nil
	}
	at += len("</disks>")
	var b strings.Builder
	b.WriteString("\n  <revertDisks>\n")
	for _, disk := range disks {
		fmt.Fprintf(&b, "    <disk name='%s' snapshot='external' type='file'>\n      <driver type='qcow2'/>\n      <source file='%s'/>\n    </disk>\n",
			xmlEscapeAttr(disk.Target), xmlEscapeAttr(disk.Source))
	}
	b.WriteString("  </revertDisks>")
	return []byte(text[:at] + b.String() + text[at:])
}

// resolveOrphanDelete finishes a delete (ResolveOrphanSnapshot) as the owner's delete does: each
// merge of its plan carried out with qemu-img, the retained points' metadata rewritten for it, the
// point gone from the history with its journals, and the layers nothing names any longer and the
// point's firmware copies removed. settlement is the operator's outcome (protocol.SnapshotSettle*)
// of a delete that merged the layer a running VM wrote into, required for exactly that delete.
func resolveOrphanDelete(ctx context.Context, j *managedJournal, layout *MigrationLayout, h *orphanHistory, settlement string) error {
	record := j.SnapshotDelete
	id := record.TargetSnapshotID
	var point managedNativeSnapshotXML
	if raw, ok := h.points[id]; !ok || xml.Unmarshal(raw, &point) != nil || record.WasCurrent != (h.current == id) {
		return errors.New("snapshot delete of VM " + j.Command.VM.ID + " does not match its snapshot history")
	}
	if err := orphanLayoutMatches(*layout, record.Before); err != nil {
		return err
	}
	// A merge of the layer a running VM writes into is a live commit and pivot; the journal keeps
	// no sign of the pivot, so the guest may already run on the parent and have written there, and
	// committing the stale layer over it would lose that data. Only the operator can tell.
	switch live := orphanDeleteLiveMerges(record); {
	case settlement != "" && (live == 0 || settlement != protocol.SnapshotSettlePivoted && settlement != protocol.SnapshotSettleNotPivoted):
		return errors.New("snapshot delete of VM " + j.Command.VM.ID + " takes no such settlement")
	case live > 1 && settlement != protocol.SnapshotSettlePivoted:
		return multiDiskSettlementRefusal(j.Command.VM.ID, live)
	case live == 1 && settlement == "":
		return errors.New("snapshot delete of VM " + j.Command.VM.ID + " merged a layer its running VM wrote into; whether the VM already moved to the parent cannot be told from shared storage. Inspect the VM, then tell Core which happened with Settle interrupted snapshot delete (POST /api/v1/vms/" + j.Command.VM.ID + "/snapshot-recovery/settle, outcome pivoted or not_pivoted)")
	}
	pivoted := settlement == protocol.SnapshotSettlePivoted
	domain, observation := string(record.BeforeDomain), *cloneSnapshotObservation(&record.Before)
	layout.Disks, layout.DiskChains, layout.Retained = slices.Clone(layout.Disks), cloneDiskChains(layout.DiskChains), slices.Clone(layout.Retained)
	for _, overlay := range record.TargetOverlays {
		kind := snapshotDeleteMergeKind(record, overlay)
		if kind == "" {
			continue
		}
		i, k := slices.Index(layout.Targets, overlay.Target), snapshotTargetIndex(observation, overlay.Target)
		if i < 0 || k < 0 {
			return errors.New("snapshot delete of VM " + j.Command.VM.ID + " names disk " + overlay.Target + " its layout does not hold")
		}
		// The parent of a pivoted layer already holds its data and the guest's later writes.
		if !pivoted || kind != "active" {
			if err := commitSnapshotLayer(ctx, overlay); err != nil {
				return err
			}
		}
		if err := repointSnapshotChildren(ctx, overlay); err != nil {
			return err
		}
		if kind == "active" {
			var swapped bool
			if domain, swapped = swapDefinitionDisk(domain, overlay.Path, overlay.Parent); !swapped {
				return errors.New("snapshot delete of VM " + j.Command.VM.ID + " names disk " + overlay.Target + " its layout does not hold")
			}
			layout.Disks[i], observation.Disks[k].Source = overlay.Parent, overlay.Parent
		}
		chain, err := observeManagedDiskChain(ctx, layout.Disks[i])
		if err != nil {
			return err
		}
		layout.DiskChains[i], observation.Disks[k].Layers = chain, chain
	}
	if len(record.ParentSources) > 0 {
		for _, overlay := range record.MediaOverlays {
			var swapped bool
			if domain, swapped = swapDefinitionDisk(domain, overlay.Path, overlay.Parent); !swapped {
				return errors.New("current leaf snapshot media overlay cannot be restored")
			}
		}
	}
	for _, retained := range record.RewrittenPoints {
		raw, ok := h.points[retained]
		if !ok {
			return errors.New("snapshot delete of VM " + j.Command.VM.ID + " rewrites point " + retained + " its history does not hold")
		}
		h.points[retained], _ = rewriteRetainedPoint(raw, *record, managedSnapshotNativeName(id), point.Parent.Name)
	}
	if record.WasCurrent {
		// libvirt makes the parent of a deleted current point current.
		h.current = strings.TrimPrefix(point.Parent.Name, "nex-")
	}
	delete(h.points, id)
	var firmware []managedSnapshotFirmwareArtifact
	for journalID, raw := range h.journals {
		var journal managedJournal
		if json.Unmarshal(raw, &journal) != nil {
			return errors.New("snapshot history journal " + journalID + " is invalid")
		}
		if journalID == id && journal.Snapshot != nil {
			firmware = journal.Snapshot.Firmware
		}
		if journalID == id || journal.Command.Kind == "snapshot-revert" && journal.Command.Snapshot != nil && journal.Command.Snapshot.SnapshotID == id {
			delete(h.journals, journalID)
		}
	}
	refs, err := h.references()
	if err != nil {
		return err
	}
	for _, chain := range layout.DiskChains {
		for _, path := range chain {
			refs[path] = true
		}
	}
	for _, retained := range layout.Retained {
		refs[retained.Path] = true
	}
	var unlinked []string
	for _, overlay := range slices.Concat(record.TargetOverlays, record.MediaOverlays, record.DiscardedOverlays) {
		if refs[overlay.Path] || slices.Contains(unlinked, overlay.Path) {
			continue
		}
		if i := slices.IndexFunc(record.TargetOverlays, func(o managedSnapshotDeleteOverlay) bool { return o.Path == overlay.Path }); pivoted && i >= 0 && snapshotDeleteMergeKind(record, overlay) == "active" {
			// Kept, so that a wrong answer stays recoverable: a retained file of the VM, on the
			// storage of the disk it was a layer of.
			exists, err := snapshotLayerExists(ctx, overlay.Path)
			if err != nil {
				return err
			}
			disk := slices.Index(layout.Targets, overlay.Target)
			if exists && (disk < 0 || disk >= len(layout.Spec.Disks)) {
				return errors.New("snapshot delete of VM " + j.Command.VM.ID + " names disk " + overlay.Target + " its layout does not hold")
			}
			if exists && !slices.ContainsFunc(layout.Retained, func(r MigrationRetained) bool { return r.Path == overlay.Path }) {
				layout.Retained = append(layout.Retained, MigrationRetained{Path: overlay.Path, StorageID: layout.Spec.Disks[disk].StorageID})
			}
			continue
		}
		if err = removeSnapshotLayer(ctx, overlay.Path); err != nil {
			return err
		}
		unlinked = append(unlinked, overlay.Path)
	}
	if err = removeSnapshotPointFirmware(ctx, firmware); err != nil {
		return err
	}
	if observation.DefinitionSHA256, err = snapshotDefinitionDigest([]byte(domain)); err != nil {
		return err
	}
	record.MetadataDeleted, record.UnlinkedPaths = true, unlinked
	record.ObservedAfter, record.ObservedDomain = &observation, []byte(domain)
	j.Disks, j.DiskChains = snapshotObservationProjection(observation)
	j.Domain = []byte(domain)
	j.RecoveryStage, j.RecoveryOutcome, j.Stage = "completed", "completed", "snapshot-delete-completed"
	return nil
}

// orphanDeleteLiveMerges counts the disks whose layer a running VM writes into a delete merged.
func orphanDeleteLiveMerges(record *managedSnapshotDeleteRecord) int {
	if record.Before.DomainState == "shut off" {
		return 0
	}
	live := 0
	for _, overlay := range record.TargetOverlays {
		if snapshotDeleteMergeKind(record, overlay) == "active" {
			live++
		}
	}
	return live
}

// multiDiskSettlementRefusal refuses all but pivoted for a delete that merged the live layers of
// several disks: the owner merges and pivots them one at a time, so a dead owner may leave some
// disks moved to their parent and others not. pivoted commits nothing and keeps every old top
// layer, so it destroys nothing; not_pivoted would commit over a parent the guest wrote to.
func multiDiskSettlementRefusal(vmID string, disks int) error {
	return fmt.Errorf("snapshot delete of VM %s merged the layers its running VM wrote into on %d disks, one disk at a time; some may already have moved to their parent and others not, which shared storage cannot tell and no single outcome describes. "+
		"Settle it as pivoted with Settle interrupted snapshot delete (POST /api/v1/vms/%s/snapshot-recovery/settle, outcome pivoted): Core then commits no layer and keeps every old top layer as a retained file. "+
		"Then check each disk: one that had not moved runs on an incompletely merged parent and must be repaired from its retained layer", vmID, disks, vmID)
}

// OrphanDeleteNeedsSettlement reports whether intent, the journal a dead owner saved before its
// reservation, is a snapshot delete that ResolveOrphanSnapshot refuses until the operator
// settles it.
func OrphanDeleteNeedsSettlement(intent []byte) bool {
	j := orphanDeleteIntent(intent)
	return j != nil && orphanDeleteLiveMerges(j.SnapshotDelete) > 0
}

// OrphanDeleteSettlementRefusal is why the snapshot delete intent, one OrphanDeleteNeedsSettlement
// reports, cannot be settled as outcome; nil when it can. The cluster master asks before it records
// an outcome, which is final.
func OrphanDeleteSettlementRefusal(intent []byte, outcome string) error {
	if j := orphanDeleteIntent(intent); j != nil && outcome != protocol.SnapshotSettlePivoted {
		if live := orphanDeleteLiveMerges(j.SnapshotDelete); live > 1 {
			return multiDiskSettlementRefusal(j.Command.VM.ID, live)
		}
	}
	return nil
}

// orphanDeleteIntent decodes intent as a snapshot delete journal; nil when it is not one.
func orphanDeleteIntent(intent []byte) *managedJournal {
	var j managedJournal
	if json.Unmarshal(intent, &j) != nil || j.Command.Kind != "snapshot-delete" || j.Command.VM == nil || j.SnapshotDelete == nil {
		return nil
	}
	return &j
}

// removeSnapshotLayer removes a snapshot layer, a volume or a file; one already gone is removed.
func removeSnapshotLayer(ctx context.Context, path string) error {
	if _, _, ok := lvmVolumeOf(path); ok {
		return lvmRemoveVolume(ctx, path)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func snapshotLayerExists(ctx context.Context, path string) (bool, error) {
	if _, _, ok := lvmVolumeOf(path); ok {
		return lvmVolumeExists(ctx, path)
	}
	if _, err := os.Lstat(path); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// snapshotLayerWritten reports whether a guest wrote into the qcow2 layer at path: qemu-img map
// reports a region at depth 0 only when the layer itself holds it, data or zeroes. A layer that
// is not qcow2 was never formatted (its owner stopped between creating the volume and the
// image), so no disk was ever switched to it.
func snapshotLayerWritten(ctx context.Context, path string) (bool, error) {
	b, err := run(ctx, "qemu-img", "map", "--force-share", "--output=json", "-f", "qcow2", path)
	if err != nil {
		if strings.Contains(err.Error(), "Image is not in qcow2 format") {
			return false, nil
		}
		return false, err
	}
	var extents []struct {
		Depth int `json:"depth"`
	}
	if err = json.Unmarshal(b, &extents); err != nil {
		return false, err
	}
	for _, extent := range extents {
		if extent.Depth == 0 {
			return true, nil
		}
	}
	return false, nil
}

// orphanSnapshotNativeXML is the metadata libvirt would have recorded for record's capture, the
// point's only description once its owner's libvirt is gone: external layers over the captured
// disks, read-only media left out, and the captured definition as the point's saved one.
func orphanSnapshotNativeXML(record managedSnapshotRecord, parent string) []byte {
	text := func(s string) string {
		var b strings.Builder
		_ = xml.EscapeText(&b, []byte(s))
		return b.String()
	}
	state := "shutoff"
	if record.Before.DomainState == "running" {
		state = "disk-snapshot"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "<domainsnapshot>\n  <name>%s</name>\n", managedSnapshotNativeName(record.SnapshotID))
	if record.Description != "" {
		fmt.Fprintf(&b, "  <description>%s</description>\n", text(record.Description))
	}
	fmt.Fprintf(&b, "  <state>%s</state>\n", state)
	if parent != "" {
		fmt.Fprintf(&b, "  <parent>\n    <name>%s</name>\n  </parent>\n", managedSnapshotNativeName(parent))
	}
	fmt.Fprintf(&b, "  <creationTime>%d</creationTime>\n  <memory snapshot='no'/>\n  <disks>\n", record.CreatedAt.Unix())
	writable := map[string]bool{}
	for _, disk := range record.ExpectedAfter.Disks {
		writable[disk.Target] = true
		kind, source := "file", "file"
		if _, _, ok := lvmVolumeOf(disk.Source); ok {
			kind, source = "block", "dev"
		}
		fmt.Fprintf(&b, "    <disk name='%s' snapshot='external' type='%s'>\n      <driver type='qcow2'/>\n      <source %s='%s'/>\n    </disk>\n",
			text(disk.Target), kind, source, text(disk.Source))
	}
	for _, target := range snapshotReadonlyDiskTargets(record.BeforeDomain, writable) {
		fmt.Fprintf(&b, "    <disk name='%s' snapshot='no'/>\n", text(target))
	}
	fmt.Fprintf(&b, "  </disks>\n%s\n</domainsnapshot>\n", strings.TrimSpace(string(record.BeforeDomain)))
	return []byte(b.String())
}
