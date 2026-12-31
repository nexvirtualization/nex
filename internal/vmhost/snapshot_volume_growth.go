// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// SnapshotGrowthVolumeTag is the allocator opt-in for a compact, default-format
// external qcow2 overlay. Existing fully reserved overlays carry no such tag.
const SnapshotGrowthVolumeTag = "nex-snapshot-growable"

type snapshotGrowthNode struct {
	File  string `json:"file"`
	Drv   string `json:"drv"`
	RO    *bool  `json:"ro"`
	Image struct {
		Virtual uint64 `json:"virtual-size"`
	} `json:"image"`
}

type snapshotGrowthBlock struct {
	Status   string             `json:"io-status"`
	Inserted snapshotGrowthNode `json:"inserted"`
}

func snapshotGrowthQMP(ctx context.Context, vmID, command string, result any) error {
	out, err := managedVirsh(ctx, "qemu-monitor-command", vmID, fmt.Sprintf(`{"execute":%q}`, command))
	if err != nil {
		return err
	}
	var reply struct {
		Return json.RawMessage `json:"return"`
		Error  json.RawMessage `json:"error"`
	}
	if json.Unmarshal(out, &reply) != nil || reply.Error != nil || len(reply.Return) == 0 ||
		string(reply.Return) == "null" || json.Unmarshal(reply.Return, result) != nil {
		return fmt.Errorf("QEMU did not return usable %s evidence", command)
	}
	return nil
}

// snapshotGrowthFailedHeads returns the writable qcow2 heads QEMU stopped on for ENOSPC, in
// block order. Any other error, or a head on more than one disk, refuses them all.
func snapshotGrowthFailedHeads(blocks []snapshotGrowthBlock) ([]snapshotGrowthNode, error) {
	var failed []snapshotGrowthNode
	for _, b := range blocks {
		switch b.Status {
		case "", "ok":
			continue
		case "nospace":
			if b.Inserted.File != "" && b.Inserted.Drv == "qcow2" &&
				b.Inserted.RO != nil && !*b.Inserted.RO && b.Inserted.Image.Virtual != 0 {
				failed = append(failed, b.Inserted)
				continue
			}
		}
		return nil, errors.New("QEMU did not isolate writable qcow2 ENOSPC errors")
	}
	if len(failed) == 0 {
		return nil, errors.New("QEMU did not report a qcow2 ENOSPC error")
	}
	for _, head := range failed {
		if len(slices.DeleteFunc(slices.Clone(blocks), func(b snapshotGrowthBlock) bool { return b.Inserted.File != head.File })) != 1 {
			return nil, errors.New("QEMU reports the failed head on more than one disk")
		}
	}
	return failed, nil
}

type SnapshotGrowthOutcome uint8

const (
	SnapshotGrowthUncertain SnapshotGrowthOutcome = iota
	SnapshotGrowthWaiting
	SnapshotGrowthSettled
	SnapshotGrowthWriterGone
)

// ReconcileSnapshotVolumeGrowth checks a pending writer even when it no longer
// appears in the paused-domain list. Settlement is reported outside native locks.
func (e *ManagedEngine) ReconcileSnapshotVolumeGrowth(ctx context.Context, pending []string, owner func(string) (protocol.VMCreateSpec, bool), report func(string, SnapshotGrowthOutcome)) error {
	paused, err := e.SnapshotGrowthPaused(ctx)
	return errors.Join(err, e.SnapshotGrowthReconciler()(ctx, paused, pending, owner, report))
}

// SnapshotGrowthReconciler keeps the last attempted VM across single-flight
// passes, so an operation that uses the entire pass cannot starve the next VM.
func (e *ManagedEngine) SnapshotGrowthReconciler() func(context.Context, []string, []string, func(string) (protocol.VMCreateSpec, bool), func(string, SnapshotGrowthOutcome)) error {
	var last string
	return func(ctx context.Context, paused, pending []string, owner func(string) (protocol.VMCreateSpec, bool), report func(string, SnapshotGrowthOutcome)) error {
		return e.reconcileSnapshotVolumeGrowth(ctx, paused, pending, owner, report, &last)
	}
}

// SnapshotGrowthPaused discovers new work without spending the retry budget.
func (e *ManagedEngine) SnapshotGrowthPaused(ctx context.Context) ([]string, error) {
	out, err := managedVirsh(ctx, "list", "--uuid", "--state-paused")
	if err != nil {
		return nil, err
	}
	paused := strings.Fields(string(out))
	e.retainPausedSnapshotGrowthVMs(paused)
	return paused, nil
}

func (e *ManagedEngine) reconcileSnapshotVolumeGrowth(ctx context.Context, paused, pending []string, owner func(string) (protocol.VMCreateSpec, bool), report func(string, SnapshotGrowthOutcome), last *string) error {
	recover := func(id string, retry bool) error {
		outcome, err := e.recoverSnapshotVolume(ctx, id, retry, owner)
		if outcome == SnapshotGrowthSettled || outcome == SnapshotGrowthWriterGone {
			e.clearSnapshotGrowthPause(id)
		}
		report(id, outcome)
		if err != nil {
			return fmt.Errorf("VM %s snapshot capacity: %w", id, err)
		}
		return nil
	}
	var ids []string
	var failures error
	for _, id := range paused {
		if uuidPattern.MatchString(id) && !slices.Contains(pending, id) {
			ids = append(ids, id)
		}
	}
	for _, id := range pending {
		if uuidPattern.MatchString(id) {
			ids = append(ids, id)
		}
	}
	start := slices.Index(ids, *last) + 1
	for offset := range ids {
		if ctx.Err() != nil {
			break
		}
		id := ids[(start+offset)%len(ids)]
		*last = id
		failures = errors.Join(failures, recover(id, slices.Contains(pending, id)))
	}
	return failures
}

type snapshotGrowthBinding struct {
	Domain, Target, Path string
	Storage              protocol.StorageRegistration
	Virtual              uint64
	liveXML              []byte
}

func snapshotGrowthObserve(ctx context.Context, js []managedJournal, vm protocol.VMCreateSpec) (snapshotGrowthBinding, error) {
	var binding snapshotGrowthBinding
	cur, err := managedCurrent(js, vm.ID)
	if err != nil || cur.Command.VM.HostID != vm.HostID || cur.Command.VM.ClusterID != vm.ClusterID ||
		cur.Command.VM.Revision != vm.Revision || !slices.Equal(cur.Command.VM.Disks, vm.Disks) ||
		len(cur.Targets) != len(vm.Disks) || len(cur.Disks) != len(vm.Disks) {
		return binding, errors.New("local managed definition does not match the cluster owner")
	}
	state, err := managedVirsh(ctx, "domstate", "--reason", vm.ID)
	if err != nil || strings.TrimSpace(string(state)) != "paused (I/O error)" {
		return binding, err
	}
	var status struct {
		Status string `json:"status"`
	}
	if err := snapshotGrowthQMP(ctx, vm.ID, "query-status", &status); err != nil || status.Status != "io-error" {
		return binding, err
	}
	var blocks []snapshotGrowthBlock
	if err := snapshotGrowthQMP(ctx, vm.ID, "query-block", &blocks); err != nil {
		return binding, err
	}
	heads, err := snapshotGrowthFailedHeads(blocks)
	if err != nil {
		return binding, nil
	}
	// QEMU can stop on several disks at once. Grow the first compact layer; the resume then
	// stops again on the next, which a later pass grows.
	var head snapshotGrowthNode
	var storage protocol.StorageRegistration
	var target string
	var i int
	for _, candidate := range heads {
		if i = slices.Index(cur.Disks, candidate.File); i < 0 {
			continue
		}
		vg, _, ok := lvmVolumeOf(candidate.File)
		if !ok {
			continue
		}
		storage, err = managedStorage(js, vm.Disks[i].StorageID)
		if err != nil || sharedLVMVolumeGroup(storage) != vg {
			return binding, errors.New("snapshot head does not match its applied shared iSCSI repository")
		}
		target = cur.Targets[i]
		if slices.ContainsFunc(js, func(j managedJournal) bool {
			if j.Command.VM == nil || j.Command.VM.ID != vm.ID || j.Command.Kind != "snapshot-create" ||
				j.Snapshot == nil || !j.Snapshot.GrowableVolumes || !j.RecoverySettled || j.Result.Status != "succeeded" {
				return false
			}
			path, err := snapshotOverlayPath(filepath.Dir(candidate.File), vm.ID, j.Command.OperationID, target)
			return err == nil && path == candidate.File && slices.ContainsFunc(j.Snapshot.ExpectedAfter.Disks, func(d managedSnapshotDiskObservation) bool {
				return d.Target == target && d.Source == path && d.StorageID == storage.ID
			})
		}) {
			head = candidate
			break
		}
	}
	if head.File == "" {
		return binding, nil
	}
	raw, err := managedVirsh(ctx, "dumpxml", vm.ID)
	if err != nil {
		return binding, err
	}
	var live struct {
		ID string `xml:"id,attr"`
		managedDomain
	}
	if xml.Unmarshal(raw, &live) != nil || live.ID == "" || live.UUID != vm.ID || len(live.Devices.Leases) != 0 {
		return binding, errors.New("cannot confirm live shared LVM domain identity and lease profile")
	}
	matches := 0
	for _, d := range live.Devices.Disks {
		if d.Target.Dev != target {
			if d.Source != nil && d.Source.Dev == head.File {
				return binding, errors.New("live snapshot head is attached to more than one target")
			}
			continue
		}
		if d.Type != "block" || d.Device != "disk" || d.Driver.Type != "qcow2" || d.Driver.ErrorPolicy != "stop" ||
			d.Source == nil || d.Source.Dev != head.File || d.Readonly != nil || d.Shareable != nil {
			return binding, errors.New("live disk does not match the managed writable block head")
		}
		matches++
	}
	if matches != 1 || vm.Disks[i].SizeGiB <= 0 || uint64(vm.Disks[i].SizeGiB) > math.MaxUint64>>30 ||
		head.Image.Virtual != uint64(vm.Disks[i].SizeGiB)<<30 {
		return binding, errors.New("live disk target or virtual capacity differs from the managed disk")
	}
	job, err := managedVirsh(ctx, "domjobinfo", vm.ID, "--rawstats")
	if err != nil {
		return binding, err
	}
	if kind, err := domainJobType(string(job)); err != nil || kind != "none" {
		return binding, errors.New("domain job state is busy or unknown")
	}
	var jobs []json.RawMessage
	if err := snapshotGrowthQMP(ctx, vm.ID, "query-jobs", &jobs); err != nil || len(jobs) != 0 {
		return binding, errors.New("QEMU job state is busy or unknown")
	}
	return snapshotGrowthBinding{live.ID, target, head.File, storage, head.Image.Virtual, raw}, nil
}

type snapshotGrowthLV struct {
	UUID   string
	Bytes  uint64
	Tagged bool
}

func snapshotGrowthVolume(ctx context.Context, b snapshotGrowthBinding) (snapshotGrowthLV, error) {
	if _, err := inspectSharedLVM(ctx, b.Storage); err != nil {
		return snapshotGrowthLV{}, err
	}
	if err := checkManagedVolume(b.Path); err != nil {
		return snapshotGrowthLV{}, err
	}
	vg, name, _ := lvmVolumeOf(b.Path)
	out, err := nativeRun(ctx, "lvs", "--noheadings", "--binary", "--nosuffix", "--units", "b", "--separator", "|",
		"-o", "lv_uuid,lv_size,lv_active_locally,lv_active_exclusively,lv_layout,vg_lock_type,lv_tags", vg+"/"+name)
	if err != nil {
		return snapshotGrowthLV{}, err
	}
	return parseSnapshotGrowthLV(string(out))
}

func parseSnapshotGrowthLV(out string) (snapshotGrowthLV, error) {
	f := strings.Split(strings.TrimSpace(out), "|")
	if len(f) != 7 || strings.Contains(strings.TrimSpace(out), "\n") {
		return snapshotGrowthLV{}, errors.New("ambiguous snapshot LV report")
	}
	for i := range f {
		f[i] = strings.TrimSpace(f[i])
	}
	if !slices.Contains(strings.Split(f[6], ","), SnapshotGrowthVolumeTag) {
		return snapshotGrowthLV{}, nil
	}
	size, err := strconv.ParseUint(f[1], 10, 64)
	if !identifier.MatchString(f[0]) || err != nil || size == 0 || f[2] != "1" || f[3] != "1" ||
		f[4] != "linear" || f[5] != "sanlock" {
		return snapshotGrowthLV{}, errors.New("snapshot LV lacks confirmed local exclusive sanlock activation")
	}
	return snapshotGrowthLV{f[0], size, true}, nil
}

type snapshotGrowthIntent struct {
	Boot, Runtime, Domain, Target, Path, LV string
	Writer                                  string
	Revision                                int
	Before, Full, After                     uint64
}

// Replay a matching receipt at either side of the metadata update.
func (intent snapshotGrowthIntent) plan(data []byte, extent uint64) (snapshotGrowthIntent, error) {
	var saved snapshotGrowthIntent
	if len(data) != 0 && json.Unmarshal(data, &saved) != nil {
		return snapshotGrowthIntent{}, errors.New("invalid snapshot growth receipt")
	}
	if extent == 0 || intent.Full == 0 || intent.Full%extent != 0 || intent.Before == 0 || intent.Before%extent != 0 {
		return snapshotGrowthIntent{}, errors.New("snapshot LV capacity is not extent aligned")
	}
	const increment = 2 << 30
	step := max(uint64(1), increment/extent) * extent
	current := intent.Before
	binding := intent
	binding.Before, binding.After = saved.Before, saved.After
	if saved == binding {
		if saved.Before == 0 || saved.Before >= saved.Full || saved.Before%extent != 0 {
			return snapshotGrowthIntent{}, errors.New("invalid starting capacity in snapshot growth receipt")
		}
		target := saved.Before + min(step, saved.Full-saved.Before)
		if saved.After != target || (current != saved.Before && current != saved.After) {
			return snapshotGrowthIntent{}, errors.New("snapshot LV does not match its growth receipt")
		}
		return saved, nil
	}
	if current < intent.Full {
		intent.After = current + min(step, intent.Full-current)
	}
	return intent, nil
}

// The domain ID survives a libvirt reconnect but can be reused. Bind an intent
// to the kernel identity of vCPU 0 as well, so a fresh QEMU cannot inherit it.
func snapshotGrowthRuntime(ctx context.Context, id string) (string, error) {
	var cpus []struct {
		Index *int `json:"cpu-index"`
		TID   int  `json:"thread-id"`
	}
	if err := snapshotGrowthQMP(ctx, id, "query-cpus-fast", &cpus); err != nil {
		return "", err
	}
	for _, cpu := range cpus {
		if cpu.Index == nil || *cpu.Index != 0 || cpu.TID <= 0 {
			continue
		}
		return snapshotGrowthProcessIdentity(cpu.TID)
	}
	return "", errors.New("cannot identify the running QEMU process")
}

func snapshotGrowthProcessIdentity(pid int) (string, error) {
	stat, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return "", err
	}
	// The command name is parenthesized and may contain whitespace.
	end := strings.LastIndex(string(stat), ") ")
	if end >= 0 {
		fields := strings.Fields(string(stat[end+2:]))
		if len(fields) > 19 {
			start, err := strconv.ParseUint(fields[19], 10, 64)
			if err == nil && start > 0 {
				return fmt.Sprintf("%d:%d", pid, start), nil
			}
		}
	}
	return "", errors.New("cannot identify the snapshot growth process")
}

func snapshotGrowthWriter(runtime string) (string, error) {
	tid, _, _ := strings.Cut(runtime, ":")
	status, err := os.ReadFile(filepath.Join("/proc", tid, "status"))
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(status), "\n") {
		if value, ok := strings.CutPrefix(line, "Tgid:"); ok {
			pid, err := strconv.Atoi(strings.TrimSpace(value))
			if err == nil && pid > 0 {
				return snapshotGrowthProcessIdentity(pid)
			}
			break
		}
	}
	return "", errors.New("cannot identify the snapshot growth writer process")
}

func (e *ManagedEngine) recoverSnapshotVolume(ctx context.Context, id string, retry bool, owner func(string) (protocol.VMCreateSpec, bool)) (SnapshotGrowthOutcome, error) {
	once, cancel := context.WithCancel(ctx)
	cancel()
	// Never leave a paused writer waiting for an upload of the frozen layers.
	snapshotLock, err := managedSnapshotLock(once, e.stateDir, id, syscall.LOCK_SH)
	if err != nil {
		return SnapshotGrowthUncertain, nil
	}
	defer managedSnapshotUnlock(snapshotLock)
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(once)
	if err != nil {
		return SnapshotGrowthUncertain, nil
	}
	defer unlock(lock)

	intentPath := filepath.Join(e.stateDir, "snapshot-growth-"+id+".intent")
	data, err := readSmall(intentPath, 4096)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return SnapshotGrowthUncertain, err
	}
	var saved snapshotGrowthIntent
	if err == nil && (json.Unmarshal(data, &saved) != nil || saved.Boot == "" || saved.Runtime == "" || saved.After <= saved.Before) {
		return SnapshotGrowthUncertain, errors.New("invalid snapshot growth receipt")
	}
	if retry && len(data) == 0 {
		// Sync again if the previous pass removed the intent but failed its directory sync.
		if err := syncManagedDir(e.stateDir); err != nil {
			return SnapshotGrowthUncertain, err
		}
		return SnapshotGrowthWaiting, nil
	}
	if len(data) == 0 {
		state, err := managedVirsh(ctx, "domstate", "--reason", id)
		if err != nil {
			return SnapshotGrowthWaiting, err
		}
		if strings.TrimSpace(string(state)) != "paused (I/O error)" {
			e.clearSnapshotGrowthPause(id)
			return SnapshotGrowthWaiting, nil
		}
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return SnapshotGrowthUncertain, err
	}
	bootID := strings.TrimSpace(string(boot))
	outcome := SnapshotGrowthWaiting
	if len(data) != 0 {
		outcome = SnapshotGrowthUncertain
		observation, err := observeSnapshotGrowthSettlement(ctx, id, bootID, saved)
		if err != nil {
			return outcome, err
		}
		if observation != SnapshotGrowthUncertain {
			if err := retireSnapshotGrowthIntent(intentPath); err != nil {
				return outcome, err
			}
			return observation, nil
		}
	}
	err = e.applySnapshotVolumeGrowth(ctx, id, intentPath, bootID, data, saved, owner, &outcome)
	return outcome, err
}

func observeSnapshotGrowthSettlement(ctx context.Context, id, boot string, saved snapshotGrowthIntent) (SnapshotGrowthOutcome, error) {
	if saved.Boot != boot {
		return SnapshotGrowthWriterGone, nil
	}
	pidText, startText, _ := strings.Cut(saved.Writer, ":")
	pid, err := strconv.Atoi(pidText)
	start, startErr := strconv.ParseUint(startText, 10, 64)
	if err != nil || pid <= 0 || startErr != nil || start == 0 {
		return SnapshotGrowthUncertain, errors.New("invalid snapshot growth writer identity")
	}
	writer, err := snapshotGrowthProcessIdentity(pid)
	if errors.Is(err, os.ErrNotExist) || err == nil && writer != saved.Writer {
		return SnapshotGrowthWriterGone, nil
	}
	if err != nil {
		return SnapshotGrowthUncertain, err
	}
	var status struct {
		Status string `json:"status"`
	}
	if err := snapshotGrowthQMP(ctx, id, "query-status", &status); err != nil {
		return SnapshotGrowthUncertain, err
	}
	switch status.Status {
	case "running":
	case "io-error":
		// A lost resume reply can be followed by an ENOSPC pause on a different disk.
		// Settle the previous extension only if QEMU now reports that original head healthy.
		var blocks []snapshotGrowthBlock
		if err := snapshotGrowthQMP(ctx, id, "query-block", &blocks); err != nil {
			return SnapshotGrowthUncertain, err
		}
		failed, err := snapshotGrowthFailedHeads(blocks)
		if err != nil || slices.ContainsFunc(failed, func(n snapshotGrowthNode) bool { return n.File == saved.Path }) || !slices.ContainsFunc(blocks, func(b snapshotGrowthBlock) bool {
			return b.Inserted.File == saved.Path && b.Inserted.Drv == "qcow2" && b.Inserted.RO != nil && !*b.Inserted.RO && b.Status == "ok"
		}) {
			return SnapshotGrowthUncertain, nil
		}
	default:
		return SnapshotGrowthUncertain, nil
	}
	runtime, err := snapshotGrowthRuntime(ctx, id)
	if err != nil || runtime != saved.Runtime {
		return SnapshotGrowthUncertain, errors.New("cannot confirm the snapshot growth writer")
	}
	if err := snapshotGrowthCapacityVisible(ctx, id, saved.Path, saved.After, saved.Before); err != nil {
		return SnapshotGrowthUncertain, err
	}
	return SnapshotGrowthSettled, nil
}

func (e *ManagedEngine) applySnapshotVolumeGrowth(ctx context.Context, id, intentPath, boot string, data []byte, saved snapshotGrowthIntent, owner func(string) (protocol.VMCreateSpec, bool), outcome *SnapshotGrowthOutcome) error {
	vm, ok := owner(id)
	authorized := ok && vm.ID == id && vm.HostID != "" && vm.ClusterID != ""
	js, err := e.journals()
	if err != nil {
		return err
	}
	if !authorized {
		return e.observeLocalSnapshotGrowthPause(ctx, js, id)
	}
	b, err := snapshotGrowthObserve(ctx, js, vm)
	if err != nil || b.Path == "" {
		return err
	}
	e.recordSnapshotGrowthPause(id, vm.Name, b.Storage.Name, 0)
	lv, err := snapshotGrowthVolume(ctx, b)
	if err != nil || !lv.Tagged {
		return err
	}
	vg, name, _ := lvmVolumeOf(b.Path)
	full, extent, err := lvmFullImageReserve(ctx, vg, b.Virtual)
	if err != nil {
		return err
	}
	runtime, err := snapshotGrowthRuntime(ctx, id)
	if err != nil {
		return err
	}
	writer, err := snapshotGrowthWriter(runtime)
	if err != nil {
		return err
	}
	intent, err := (snapshotGrowthIntent{
		Boot: boot, Writer: writer, Runtime: runtime, Domain: b.Domain,
		Target: b.Target, Path: b.Path, LV: lv.UUID, Revision: vm.Revision, Before: lv.Bytes, Full: full,
	}).plan(data, extent)
	if err != nil || intent.After == 0 {
		return err
	}
	confirm := func(expected uint64) error {
		if err := confirmSnapshotGrowthBinding(ctx, js, vm, b, runtime, owner); err != nil {
			return err
		}
		current, err := snapshotGrowthVolume(ctx, b)
		if err != nil {
			return err
		}
		if !current.Tagged || current.UUID != lv.UUID || current.Bytes != expected {
			return errors.New("snapshot LV capacity or identity changed during growth")
		}
		return nil
	}
	if len(data) != 0 && intent != saved {
		return errors.New("snapshot growth receipt belongs to a different writer or disk")
	}
	unapplied := func(failure error) error {
		var err error
		*outcome, err = settleUnappliedSnapshotGrowth(ctx, id, intentPath, intent, func() error {
			return confirm(intent.Before)
		})
		return errors.Join(failure, err)
	}
	if lv.Bytes == intent.Before {
		free, err := vgFreeBytes(ctx, vg)
		if err != nil {
			return fmt.Errorf("cannot confirm free capacity for snapshot growth: %w", err)
		}
		if needed := intent.After - intent.Before; free < needed {
			e.recordSnapshotGrowthPause(id, vm.Name, b.Storage.Name, needed-free)
			failure := fmt.Errorf("snapshot growth needs %d bytes but volume group %s has %d bytes free", needed, vg, free)
			if len(data) != 0 {
				return unapplied(failure)
			}
			return failure
		}
		if err := snapshotGrowthCapacityVisible(ctx, id, b.Path, intent.Before, intent.Before); err != nil {
			return err
		}
		if err := confirm(intent.Before); err != nil {
			return err
		}
		data, err := json.Marshal(intent)
		if err != nil {
			return err
		}
		*outcome = SnapshotGrowthUncertain
		if err := atomicWrite(intentPath, data); err != nil {
			return err
		}
		if _, err := nativeRun(ctx, "lvextend", "--yes", "--size", strconv.FormatUint(intent.After, 10)+"b", vg+"/"+name); err != nil {
			return unapplied(err)
		}
	}

	err = resumeSnapshotGrowth(ctx, id, intentPath, intent, func() error {
		return confirm(intent.After)
	})
	if err == nil {
		*outcome = SnapshotGrowthSettled
	}
	return err
}

// A failed command can still commit LVM metadata or reload the active mapping.
// Release its receipt only after fresh proof that the same paused writer and
// exclusive LV still see the original capacity.
func settleUnappliedSnapshotGrowth(ctx context.Context, id, intentPath string, intent snapshotGrowthIntent, confirm func() error) (SnapshotGrowthOutcome, error) {
	if err := confirm(); err != nil {
		return SnapshotGrowthUncertain, err
	}
	if err := snapshotGrowthCapacityVisible(ctx, id, intent.Path, intent.Before, intent.Before); err != nil {
		return SnapshotGrowthUncertain, err
	}
	if err := retireSnapshotGrowthIntent(intentPath); err != nil {
		return SnapshotGrowthUncertain, err
	}
	return SnapshotGrowthWaiting, nil
}

func resumeSnapshotGrowth(ctx context.Context, id, intentPath string, intent snapshotGrowthIntent, confirm func() error) error {
	vg, name, _ := lvmVolumeOf(intent.Path)
	kernel, err := snapshotGrowthKernelBytes(ctx, intent.Path)
	if err != nil {
		return err
	}
	if kernel == intent.Before {
		// An interrupted lvextend can commit new metadata before reloading the
		// active device mapper table. Refresh only that exact old mapping.
		if err := confirm(); err != nil {
			return err
		}
		if _, err := nativeRun(ctx, "lvchange", "--refresh", vg+"/"+name); err != nil {
			return err
		}
	}
	if err := snapshotGrowthCapacityVisible(ctx, id, intent.Path, intent.After, intent.Before); err != nil {
		return err
	}
	if err := confirm(); err != nil {
		return err
	}
	// Keep the receipt across an interrupted resume. If QEMU resumed and
	// paused again before Core could acknowledge it, retry the same resume
	// without extending the LV again.
	if _, err := managedVirsh(ctx, "resume", id); err != nil {
		return err
	}
	return retireSnapshotGrowthIntent(intentPath)
}

func retireSnapshotGrowthIntent(intentPath string) error {
	if err := os.Remove(intentPath); err != nil {
		return err
	}
	return syncManagedDir(filepath.Dir(intentPath))
}

func snapshotGrowthKernelBytes(ctx context.Context, path string) (uint64, error) {
	physical, err := nativeRun(ctx, "blockdev", "--getsize64", path)
	if err != nil {
		return 0, err
	}
	bytes, err := strconv.ParseUint(strings.TrimSpace(string(physical)), 10, 64)
	if err != nil || bytes == 0 {
		return 0, errors.New("kernel returned an invalid snapshot LV capacity")
	}
	return bytes, nil
}

func snapshotGrowthCapacityVisible(ctx context.Context, id, path string, bytesExpected, bytesBefore uint64) error {
	if bytes, err := snapshotGrowthKernelBytes(ctx, path); err != nil || bytes != bytesExpected {
		return errors.New("kernel has not confirmed snapshot LV capacity")
	}
	var nodes []snapshotGrowthNode
	if err := snapshotGrowthQMP(ctx, id, "query-named-block-nodes", &nodes); err != nil {
		return err
	}
	matches := 0
	for _, n := range nodes {
		if n.File != path || n.Drv != "host_device" {
			continue
		}
		// The protocol node can cache its geometry until I/O runs again. The
		// kernel must already report the extended size on that same device.
		if n.RO == nil || *n.RO || (n.Image.Virtual != bytesExpected && n.Image.Virtual != bytesBefore) {
			return errors.New("QEMU has not confirmed snapshot LV capacity")
		}
		matches++
	}
	if matches != 1 {
		return errors.New("QEMU has not confirmed snapshot LV capacity")
	}
	return nil
}

func confirmSnapshotGrowthBinding(ctx context.Context, js []managedJournal, vm protocol.VMCreateSpec, b snapshotGrowthBinding, runtime string, owner func(string) (protocol.VMCreateSpec, bool)) error {
	id := vm.ID
	current, ok := owner(id)
	if !ok || current.Revision != vm.Revision || current.HostID != vm.HostID || current.ClusterID != vm.ClusterID {
		return errors.New("cluster owner changed during snapshot growth")
	}
	now, err := snapshotGrowthObserve(ctx, js, current)
	if err != nil || now.Domain != b.Domain || now.Target != b.Target || now.Path != b.Path || now.Virtual != b.Virtual {
		return errors.New("domain or ENOSPC head changed during snapshot growth")
	}
	if runtimeNow, err := snapshotGrowthRuntime(ctx, id); err != nil || runtimeNow != runtime {
		return errors.New("QEMU process changed during snapshot growth")
	}
	return nil
}
