// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const crossSiteLabVM = "33333333-3333-4333-8333-333333333333"

// crossSiteLabFolder is crossSiteLabVM's folder on file storage.
const crossSiteLabFolder = "Shared-guest-" + crossSiteLabVM

// fakeCrossSitePlane stands in for the disk-transfer data plane: it records the reservations the
// destination hosts make and what the source hosts send, and answers progress as the lab sets it.
// It enforces what the real plane does: a send must match the live reservation's token and files.
type fakeCrossSitePlane struct {
	mu           sync.Mutex
	next         int
	reservations map[string]fakeCrossSiteReservation
	sends        map[string]diskTransferSendJob
	hold, fail   bool
	// loseReserve reserves, then answers as a lost reply does; finishFails refuses that many finishes.
	loseReserve bool
	finishFails int
	aborted     []string
	finished    []string
	reserved    [][]diskTransferFile
	// importing are the import attempts, by transfer, that began to use its files: they are never aborted.
	importing map[string]string
	// retired are the import attempts an undo named, which are never marked.
	retired map[string]bool
}

type fakeCrossSiteReservation struct {
	token   string
	files   []diskTransferFile
	expires time.Time
}

func (p *fakeCrossSitePlane) reserve(_ *Store, r diskTransferReservation) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	// A host never reserves a transfer it finished or aborted again.
	if slices.Contains(p.aborted, r.TransferID) || slices.Contains(p.finished, r.TransferID) {
		return "", fmt.Errorf("disk transfer %s has already ended on this host: %w", r.TransferID, errDiskTransferGone)
	}
	if _, held := p.reservations[r.TransferID]; r.Renew && !held {
		return "", fmt.Errorf("disk transfer %s is not reserved on this host: %w", r.TransferID, errDiskTransferGone)
	}
	p.next++
	token := fmt.Sprintf("data-token-%04d-%s", p.next, strings.Repeat("d", 32))
	p.reservations[r.TransferID] = fakeCrossSiteReservation{token: token, files: r.Files, expires: r.ExpiresAt}
	p.reserved = append(p.reserved, r.Files)
	if p.loseReserve {
		return "", errors.New("the answer was lost")
	}
	return token, nil
}

func (p *fakeCrossSitePlane) send(_ *Store, job diskTransferSendJob) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	reservation, ok := p.reservations[job.TransferID]
	if !ok || reservation.token != job.Token || len(reservation.files) != len(job.Files) {
		return errors.New("the receiver does not hold this reservation")
	}
	for i, file := range job.Files {
		if file.Source == "" || file.Target != reservation.files[i].Target || file.Size != reservation.files[i].Size {
			return fmt.Errorf("file %d differs from the reservation", i)
		}
	}
	p.sends[job.TransferID] = job
	return nil
}

func (p *fakeCrossSitePlane) sendStatus(_ *Store, id string) (diskTransferProgress, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	job, ok := p.sends[id]
	if !ok {
		return diskTransferProgress{}, errDiskTransferUnknown
	}
	var total int64
	for _, file := range job.Files {
		total += file.Size
	}
	switch {
	case p.fail:
		return diskTransferProgress{State: "failed", Total: total, Error: "link down", Retryable: true}, nil
	case p.hold:
		return diskTransferProgress{State: "running", Bytes: total / 2, Total: total}, nil
	}
	return diskTransferProgress{State: "done", Bytes: total, Total: total}, nil
}

func (p *fakeCrossSitePlane) abort(_ *Store, id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.aborted = append(p.aborted, id)
	delete(p.reservations, id)
	return nil
}

// markImport marks, or clears, an import attempt of transfer id's files, as the host does.
func (p *fakeCrossSitePlane) markImport(_ *Store, id, attempt string, begun bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, held := p.reservations[id]; !held {
		if begun {
			return errDiskTransferUnknown
		}
		return nil
	}
	if p.importing == nil {
		p.importing, p.retired = map[string]string{}, map[string]bool{}
	}
	switch {
	case begun && p.retired[attempt]:
		return errors.New("the import attempt was undone")
	case begun:
		p.importing[id] = attempt
		return nil
	}
	p.retired[attempt] = true
	switch p.importing[id] {
	case attempt:
		delete(p.importing, id)
	case "":
	default:
		return errDiskTransferImporting
	}
	return nil
}

func (p *fakeCrossSitePlane) imported(id string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.importing[id] != ""
}

// ended is whether the host finished or aborted transfer id.
func (p *fakeCrossSitePlane) ended(id string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Contains(p.aborted, id) || slices.Contains(p.finished, id)
}

// valid is the deadline of a reservation that has not expired; zero when there is none.
func (p *fakeCrossSitePlane) valid(id string) time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	if r, ok := p.reservations[id]; ok && r.expires.After(time.Now()) {
		return r.expires
	}
	return time.Time{}
}

func (p *fakeCrossSitePlane) receiveStatus(_ *Store, id string) (diskTransferProgress, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.sends[id]; ok && !p.hold {
		return diskTransferProgress{State: "done"}, nil
	}
	return diskTransferProgress{State: "running"}, nil
}

func (p *fakeCrossSitePlane) receipts(_ *Store, id string) (map[int]string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := map[int]string{}
	if job, ok := p.sends[id]; ok && !p.hold {
		for _, file := range job.Files {
			out[file.Index] = strings.Repeat("a", 64)
		}
	}
	return out, nil
}

func (p *fakeCrossSitePlane) finish(_ *Store, id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.finishFails > 0 {
		p.finishFails--
		return errors.New("the host restarted")
	}
	p.finished = append(p.finished, id)
	delete(p.importing, id)
	return nil
}

// probe answers the data-path GET the source makes before it touches the VM.
func (p *fakeCrossSitePlane) probe(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	rest := strings.TrimPrefix(r.URL.Path, diskTransferPath)
	id, _, _ := strings.Cut(rest, "/")
	if reservation, ok := p.reservations[id]; !ok || r.Header.Get("Authorization") != "Bearer "+reservation.token {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	_, _ = w.Write([]byte("{}"))
}

// fakeCrossSiteHost is the native work of both labs' hosts: libvirt domains are the migrate lab's
// fake, so a VM defined by the destination's import step is the one the cross-site steps see.
type fakeCrossSiteHost struct {
	t       *testing.T
	libvirt *fakeMigrateLibvirt
	mu      sync.Mutex
	calls   []string
	// layers is how many images the one disk's chain has; layerBytes their size, which grows by
	// grow once the guest has been shut down, as a flushed image does.
	layers     int
	layerBytes int64
	grow       int64
	// honorShutdown makes a shutdown request stop the guest.
	honorShutdown bool
	uefi          bool
	specs         map[string]protocol.VMCreateSpec
	stopped       map[string]bool
	removed       [][]string
	released      []string
	installed     []string
	liveInstalls  []bool
	// firmware is the VM firmware the destination holds, by path, with the transfer that installed
	// it; discarded is what the transfer's abort removed there.
	firmware     map[string]string
	discarded    []string
	failRelease  error
	failShutdown error
	storage      []vmhost.MigrationStorage
	hostNetworks map[string][]protocol.NetworkRegistration
	cpuVerdict   error
	// lvm makes the disk's chain logical volumes of shared LVM; sharedFirmware names the VM's
	// variable store and TPM container as volumes beside them; tpm adds TPM state to the export.
	lvm            bool
	sharedFirmware bool
	tpm            bool
	// extras are the firmware copies the VM's snapshot points keep on the source host, with their
	// sizes there.
	extras        []vmhost.MigrationExtra
	removedExtras []string
	// What the destination host was asked to build, which transfer built each copy and what the
	// transfer's abort removed, and what the source staged.
	snapshotExports      []string
	snapshotInstalls     []string
	snapshotOwners       map[string]string
	snapshotRemoved      []string
	installSnapshotFails error
	// held is set while the volumes are active for a copy.
	held bool
	// during runs at the start of each native call, before it does anything.
	during func(call string)
}

func (f *fakeCrossSiteHost) note(call string) {
	if f.during != nil {
		f.during(call)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
}

func (f *fakeCrossSiteHost) called(call string) int {
	return countCall(&f.mu, &f.calls, call)
}

func (f *fakeCrossSiteHost) state(_ context.Context, s *Store, vmID string) (string, error) {
	return f.libvirt.state(s.State.HostID, vmID), nil
}

func (f *fakeCrossSiteHost) chain(vmID string) []string {
	if f.lvm {
		chain := []string{"/dev/nex_vg/nex-" + vmID + "-disk0"}
		for k := 1; k < f.layers; k++ {
			chain = append(chain, fmt.Sprintf("/dev/nex_vg/nex-%s-snap-%d", vmID, k))
		}
		return chain
	}
	dir := "/srv/src/nex/vms/" + protocol.StorageFolder("Shared guest", vmID)
	chain := []string{dir + "/disk-0.qcow2"}
	for k := 1; k < f.layers; k++ {
		chain = append(chain, fmt.Sprintf("%s/disk-0.layer-%d.qcow2", dir, k))
	}
	return chain
}

func (f *fakeCrossSiteHost) layout(_ context.Context, _ *Store, vmID string) (vmhost.MigrationLayout, error) {
	chain := f.chain(vmID)
	layout := vmhost.MigrationLayout{Spec: f.specs[vmID], Disks: []string{chain[0]}, DiskChains: [][]string{chain}, Targets: []string{"vda"}, MediaTarget: "sda", DriversTarget: "sdb"}
	if f.sharedFirmware {
		layout.NVRAM, layout.TPM = "/dev/nex_vg/nex-"+vmID+"-nvram", "/dev/nex_vg/nex-"+vmID+"-tpm"
	}
	return layout, nil
}

func (f *fakeCrossSiteHost) diskSources(_ context.Context, _ *Store, spec protocol.VMCreateSpec, layout vmhost.MigrationLayout) ([]vmhost.MigrationDiskSource, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	size := f.layerBytes
	if f.stopped[spec.ID] {
		size += f.grow
	}
	source := vmhost.MigrationDiskSource{Index: 0, Storage: protocol.StorageRegistration{ID: "src-store", Name: "Source store", Kind: "local", Path: "/srv/src"}}
	if f.lvm {
		source.Storage = protocol.StorageRegistration{ID: "src-store", Name: "Shared volumes", Kind: protocol.StorageKindISCSI, Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Mode: protocol.ISCSIModeSharedLVM}}}
	}
	for _, path := range layout.DiskChains[0] {
		source.Layers = append(source.Layers, vmhost.MigrationDiskLayer{Path: path, Bytes: size})
	}
	return []vmhost.MigrationDiskSource{source}, nil
}

func (f *fakeCrossSiteHost) shutdown(_ context.Context, s *Store, _, vmID string) error {
	f.note("shutdown")
	if f.failShutdown != nil {
		return f.failShutdown
	}
	if f.honorShutdown {
		f.libvirt.set(s.State.HostID, vmID, "shut off")
		f.mu.Lock()
		f.stopped[vmID] = true
		f.mu.Unlock()
	}
	return nil
}

func (f *fakeCrossSiteHost) exportFirmware(_ context.Context, _ *Store, _ string, layout vmhost.MigrationLayout, _ string) ([]protocol.BackupFirmwareArtifact, error) {
	f.note("export")
	var artifacts []protocol.BackupFirmwareArtifact
	if f.uefi {
		artifacts = append(artifacts, protocol.BackupFirmwareArtifact{Kind: "nvram", Filename: "nvram", Size: 540})
	}
	if f.tpm {
		artifacts = append(artifacts, protocol.BackupFirmwareArtifact{Kind: "swtpm", Filename: "swtpm.tar", Size: 2048})
	}
	return artifacts, nil
}

func (f *fakeCrossSiteHost) discardExport(_ *Store, _ string) error { return nil }

func (f *fakeCrossSiteHost) release(_ context.Context, s *Store, _ string, spec protocol.VMCreateSpec) error {
	f.note("release")
	if f.failRelease != nil {
		return f.failRelease
	}
	f.libvirt.set(s.State.HostID, spec.ID, "")
	f.mu.Lock()
	f.released = append(f.released, spec.ID)
	f.mu.Unlock()
	return nil
}

// abortOwned removes what transfer id's reservation records making on the destination, as the
// reservation's abort does: the firmware and the snapshot copies its installs made.
func (f *fakeCrossSiteHost) abortOwned(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, path := range slices.Sorted(maps.Keys(f.firmware)) {
		if f.firmware[path] == id {
			delete(f.firmware, path)
			f.discarded = append(f.discarded, path)
		}
	}
	for _, path := range slices.Sorted(maps.Keys(f.snapshotOwners)) {
		if f.snapshotOwners[path] == id {
			delete(f.snapshotOwners, path)
			f.snapshotRemoved = append(f.snapshotRemoved, path)
		}
	}
}

func (f *fakeCrossSiteHost) removeCopy(_ context.Context, _ *Store, _ string, chains [][]string, extras []string) error {
	f.note("remove")
	f.mu.Lock()
	f.removed = append(f.removed, chains...)
	f.removedExtras = append(f.removedExtras, extras...)
	f.mu.Unlock()
	return nil
}

func (f *fakeCrossSiteHost) extraSizes(_ context.Context, _ *Store, _ string, extras []crossSiteExtra) ([]int64, error) {
	f.note("extra-sizes")
	out := make([]int64, len(extras))
	for i, extra := range extras {
		k := slices.IndexFunc(f.extras, func(e vmhost.MigrationExtra) bool { return e.Path == extra.Path })
		if k < 0 {
			return nil, errors.New(extra.Path + " is missing")
		}
		out[i] = f.extras[k].Bytes
	}
	return out, nil
}

// exportSnapshotFirmware stages a copy in its neutral form: a raw variable store, or a tar.
func (f *fakeCrossSiteHost) exportSnapshotFirmware(_ context.Context, _ *Store, _, kind, path, _, _ string) (int64, error) {
	f.note("export-snapshot")
	f.mu.Lock()
	f.snapshotExports = append(f.snapshotExports, kind+":"+path)
	f.mu.Unlock()
	if kind == "tpm" {
		return 2048, nil
	}
	return 512, nil
}

func (f *fakeCrossSiteHost) activate(context.Context, *Store, protocol.VMCreateSpec) error {
	f.note("activate")
	f.mu.Lock()
	f.held = true
	f.mu.Unlock()
	return nil
}

func (f *fakeCrossSiteHost) deactivate(context.Context, *Store, protocol.VMCreateSpec) error {
	f.note("deactivate")
	f.mu.Lock()
	f.held = false
	f.mu.Unlock()
	return nil
}

// abandon gives the volumes back only while a copy holds them, as the engine does.
func (f *fakeCrossSiteHost) abandon(ctx context.Context, s *Store, spec protocol.VMCreateSpec) error {
	f.note("abandon")
	f.mu.Lock()
	held := f.held
	f.mu.Unlock()
	if !held {
		return nil
	}
	return f.deactivate(ctx, s, spec)
}

// installSnapshotFirmware builds a copy at dst, records it as the transfer's, and answers a
// manifest that names it.
func (f *fakeCrossSiteHost) installSnapshotFirmware(_ context.Context, _ *Store, transferID, _, kind, name, dst string) (vmhost.SnapshotFirmwareManifest, error) {
	f.note("install-snapshot")
	if f.installSnapshotFails != nil {
		return vmhost.SnapshotFirmwareManifest{}, f.installSnapshotFails
	}
	f.mu.Lock()
	f.snapshotInstalls = append(f.snapshotInstalls, kind+":"+name+"->"+dst)
	f.snapshotOwners[dst] = transferID
	f.mu.Unlock()
	return vmhost.SnapshotFirmwareManifest{Exists: true, SHA256: strings.Repeat("c", 64)}, nil
}

func (f *fakeCrossSiteHost) liveFirmware(_ context.Context, _ *Store, _ protocol.VMCreateSpec, layout vmhost.MigrationLayout) (string, string, error) {
	f.note("live-firmware")
	dir := filepath.Dir(layout.Disks[0])
	return dir + "/nvram.fd", dir + "/tpm.img", nil
}

func (f *fakeCrossSiteHost) targetStorage(context.Context, *Store) ([]vmhost.MigrationStorage, error) {
	return slices.Clone(f.storage), nil
}

func (f *fakeCrossSiteHost) networks(s *Store) ([]protocol.NetworkRegistration, error) {
	return slices.Clone(f.hostNetworks[s.State.HostID]), nil
}

// installFirmware accepts its own earlier result again and refuses firmware another move left, as
// the engine's install does.
func (f *fakeCrossSiteHost) installFirmware(ctx context.Context, s *Store, operationID, _ string, spec protocol.VMCreateSpec, layout vmhost.MigrationLayout, artifacts []protocol.BackupFirmwareArtifact, running bool) error {
	f.note("install")
	nvram, tpm, _ := f.liveFirmware(ctx, s, spec, layout)
	f.mu.Lock()
	for _, path := range []string{nvram, tpm} {
		if by, ok := f.firmware[path]; ok && by != operationID {
			f.mu.Unlock()
			return errors.New(path + " already exists with other contents")
		}
		f.firmware[path] = operationID
	}
	f.installed = append(f.installed, spec.ID)
	f.liveInstalls = append(f.liveInstalls, running)
	f.mu.Unlock()
	return nil
}

func (f *fakeCrossSiteHost) start(_ context.Context, s *Store, _, vmID string) error {
	f.note("start")
	f.libvirt.set(s.State.HostID, vmID, "running")
	return nil
}

func (f *fakeCrossSiteHost) cpuCompatible(context.Context, *Store, string, string) error {
	return f.cpuVerdict
}

// crossSiteLab is two independent single-host clusters, each with its own certificate authority
// and state, listening on real TLS peer listeners, and one VM running on the first.
type crossSiteLab struct {
	t        *testing.T
	src, dst *Store
	srcURL   string
	dstURL   string
	host     *fakeCrossSiteHost
	plane    *fakeCrossSitePlane
	libvirt  *fakeMigrateLibvirt
	// dropCommitReply processes a commit but never answers it, as a connection lost mid-reply does.
	dropCommitReply bool
	// demoted, once set, answers on the destination master's listener in its place: the host it
	// became after a master change.
	demoted atomic.Pointer[Store]
	// results is the last result the tick reported for each operation.
	results map[string]protocol.Result
}

func newCrossSiteLab(t *testing.T, state string) *crossSiteLab {
	return newCrossSiteLabOn(t, state, nil, "src-1")
}

// newCrossSiteLabOn is the lab with the VM running on owner in the cluster whose master is src; a nil
// src makes the single-host source cluster, where the master owns the VM.
func newCrossSiteLabOn(t *testing.T, state string, src *Store, owner string) *crossSiteLab {
	t.Helper()
	l := &crossSiteLab{t: t, results: map[string]protocol.Result{}, plane: &fakeCrossSitePlane{reservations: map[string]fakeCrossSiteReservation{}, sends: map[string]diskTransferSendJob{}}}
	made := src == nil
	if made {
		src = peerStore(t, "src-1", "cluster-src")
	}
	l.src, l.dst = src, peerStore(t, "dst-1", "cluster-dst")
	for _, s := range []*Store{l.src, l.dst} {
		if err := EnsureClusterMembership(s); err != nil {
			t.Fatal(err)
		}
	}
	dstStorage := protocol.StorageRegistration{ID: "dst-local", Name: "Local store", Kind: "local", ClusterID: "cluster-dst", HostID: "dst-1", Path: "/srv/dst"}
	l.libvirt = newFakeMigrateLibvirt(t, dstStorage)
	l.host = &fakeCrossSiteHost{t: t, libvirt: l.libvirt, layers: 2, layerBytes: 4 << 20, grow: 1 << 20, honorShutdown: true, specs: map[string]protocol.VMCreateSpec{}, stopped: map[string]bool{}, firmware: map[string]string{}, snapshotOwners: map[string]string{},
		storage: []vmhost.MigrationStorage{
			{Registration: dstStorage, FreeBytes: 64 << 30},
			{Registration: protocol.StorageRegistration{ID: "dst-nfs", Name: "Shared NFS", Kind: "nfs", ClusterID: "cluster-dst", HostID: "dst-1", Path: "/srv/nfs"}, FreeBytes: 512 << 30},
		},
		hostNetworks: map[string][]protocol.NetworkRegistration{"dst-1": {{ID: "dst-lan", Name: "Office LAN", Kind: "vlan", VLAN: 10}, {ID: "dst-dmz", Name: "DMZ", Kind: "vlan", VLAN: 20}}}}
	previousNative, previousHistory := crossSiteNative, clusterVMSnapshotHistoryHost
	crossSiteNative = l.host
	// The lab's owner shows exactly the snapshot history the source master records.
	clusterVMSnapshotHistoryHost = labRecordedSnapshotHistory{lab: l}
	previousStopPoll, previousStopPolls := crossSiteStopPoll, crossSiteStopPolls
	crossSiteStopPoll, crossSiteStopPolls = time.Millisecond, 3
	plane := l.plane
	previous := [9]any{crossSiteCreateReservation, crossSiteStartSend, crossSiteSendStatus, crossSiteAbortTransfer, crossSiteReceiveStatus, crossSiteReceiptsOf, crossSiteFinishTransfer, crossSiteExpireTransfer, crossSiteMarkImport}
	crossSiteCreateReservation, crossSiteStartSend, crossSiteSendStatus, crossSiteMarkImport = plane.reserve, plane.send, plane.sendStatus, plane.markImport
	crossSiteAbortTransfer = func(_ context.Context, s *Store, id string) error {
		if plane.imported(id) {
			return errDiskTransferImporting
		}
		// A transfer that ended on the host has no reservation left, so its abort removes nothing.
		if s.State.HostID == "dst-1" && !plane.ended(id) {
			l.host.abortOwned(id)
		}
		return plane.abort(s, id)
	}
	// As a host does, an expired-only abort keeps a reservation still valid and answers its deadline.
	crossSiteExpireTransfer = func(s *Store, id string) (time.Time, error) {
		if valid := plane.valid(id); !valid.IsZero() {
			return valid, errors.New("the reservation of disk transfer " + id + " is valid on this host")
		}
		return time.Time{}, crossSiteAbortTransfer(context.Background(), s, id)
	}
	crossSiteReceiveStatus, crossSiteReceiptsOf, crossSiteFinishTransfer = plane.receiveStatus, plane.receipts, plane.finish
	t.Cleanup(func() {
		crossSiteNative, clusterVMSnapshotHistoryHost = previousNative, previousHistory
		crossSiteStopPoll, crossSiteStopPolls = previousStopPoll, previousStopPolls
		crossSiteCreateReservation, crossSiteStartSend, crossSiteSendStatus, crossSiteAbortTransfer = previous[0].(func(*Store, diskTransferReservation) (string, error)), previous[1].(func(*Store, diskTransferSendJob) error), previous[2].(func(*Store, string) (diskTransferProgress, error)), previous[3].(func(context.Context, *Store, string) error)
		crossSiteReceiveStatus, crossSiteReceiptsOf, crossSiteFinishTransfer = previous[4].(func(*Store, string) (diskTransferProgress, error)), previous[5].(func(*Store, string) (map[int]string, error)), previous[6].(func(*Store, string) error)
		crossSiteExpireTransfer = previous[7].(func(*Store, string) (time.Time, error))
		crossSiteMarkImport = previous[8].(func(*Store, string, string, bool) error)
	})
	l.dstURL = l.serve(l.dst)
	if made {
		l.srcURL = l.serve(l.src)
		setMemberPeerOrigin(t, l.src, "src-1", l.srcURL)
	}
	setMemberPeerOrigin(t, l.dst, "dst-1", l.dstURL)

	spec := *clusterVMTestSpec(crossSiteLabVM, owner)
	spec.ClusterID, spec.Name, spec.Autostart = l.src.State.ClusterID, "Billing", true
	spec.Disks = []protocol.VMDisk{{StorageID: "src-store", Name: "system", SizeGiB: 8, Bus: "virtio", BootOrder: 1}}
	spec.NICs = []protocol.VMNIC{{NetworkID: "src-lan", Model: "virtio"}}
	l.host.specs[crossSiteLabVM] = spec
	// The source host's own networks, which its prepare step reports.
	l.host.hostNetworks[owner] = []protocol.NetworkRegistration{{ID: "src-lan", Name: "Office LAN", Kind: "vlan", VLAN: 10}}
	record := clusterVMRecord{ClusterID: l.src.State.ClusterID, VMID: crossSiteLabVM, HostID: owner, State: state, Epoch: 7, Spec: spec, Autostart: true}
	writeClusterVMRecord(t, l.src, record)
	l.libvirt.set(owner, crossSiteLabVM, map[string]string{"running": "running", "stopped": "shut off"}[state])
	return l
}

// serve listens as the master's peer listener does and answers the data-path probe from the
// fake plane.
func (l *crossSiteLab) serve(s *Store) string {
	l.t.Helper()
	peer := ClusterPeerHandler(s)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, diskTransferPath):
			l.plane.probe(w, r)
		case l.dropCommitReply && s == l.dst && strings.HasSuffix(r.URL.Path, "/commit"):
			peer.ServeHTTP(httptest.NewRecorder(), r)
			panic(http.ErrAbortHandler)
		case s == l.dst && l.demoted.Load() != nil:
			ClusterPeerHandler(l.demoted.Load()).ServeHTTP(w, r)
		default:
			peer.ServeHTTP(w, r)
		}
	}))
	config, err := ClusterPeerTLSConfig(s)
	if err != nil {
		l.t.Fatal(err)
	}
	server.TLS = config
	server.StartTLS()
	l.t.Cleanup(server.Close)
	return server.URL
}

// preflight runs the source and destination preflights and returns both answers.
func (l *crossSiteLab) preflight(storageMap, networkMap map[string]string) (protocol.CrossSiteSourceAnswer, protocol.CrossSitePlan) {
	l.t.Helper()
	source := l.sourceAnswer()
	return source, l.plan(source, storageMap, networkMap)
}

func (l *crossSiteLab) request(s *Store, action string, body protocol.CrossSiteRequest) protocol.ClusterResult {
	l.t.Helper()
	return ExecuteClusterCrossSiteRequest(context.Background(), s, protocol.ClusterRequest{RequestID: fmt.Sprintf("req-%s-%d", action, time.Now().UnixNano()), ClusterID: s.State.ClusterID, HostID: s.State.HostID, Action: action, CrossSite: &body})
}

func (l *crossSiteLab) sourceAnswer() protocol.CrossSiteSourceAnswer {
	l.t.Helper()
	result := l.request(l.src, protocol.CrossSiteActionSourcePreflight, protocol.CrossSiteRequest{VMID: crossSiteLabVM})
	if result.Status != "succeeded" || result.CrossSite == nil || result.CrossSite.Source == nil {
		l.t.Fatalf("source preflight = %+v", result)
	}
	if err := result.CrossSite.Valid(protocol.CrossSiteActionSourcePreflight); err != nil {
		l.t.Fatal(err)
	}
	return *result.CrossSite.Source
}

func (l *crossSiteLab) plan(source protocol.CrossSiteSourceAnswer, storageMap, networkMap map[string]string) protocol.CrossSitePlan {
	l.t.Helper()
	result := l.request(l.dst, protocol.CrossSiteActionDestinationPreflight, protocol.CrossSiteRequest{DestinationHostID: "dst-1", Source: &source, StorageMap: storageMap, NetworkMap: networkMap})
	if result.Status != "succeeded" || result.CrossSite == nil || result.CrossSite.Destination == nil {
		l.t.Fatalf("destination preflight = %+v", result)
	}
	if err := result.CrossSite.Valid(protocol.CrossSiteActionDestinationPreflight); err != nil {
		l.t.Fatal(err)
	}
	return *result.CrossSite.Destination
}

// accept reserves the transfer at the destination, as the Controller brokers it.
func (l *crossSiteLab) accept(requestID string, source protocol.CrossSiteSourceAnswer) protocol.ClusterResult {
	l.t.Helper()
	return ExecuteClusterCrossSiteRequest(context.Background(), l.dst, protocol.ClusterRequest{RequestID: requestID, ClusterID: "cluster-dst", HostID: "dst-1", Action: protocol.CrossSiteActionAccept,
		CrossSite: &protocol.CrossSiteRequest{DestinationHostID: "dst-1", Source: &source}})
}

func (l *crossSiteLab) mustAccept(requestID string) protocol.CrossSiteAccept {
	l.t.Helper()
	result := l.accept(requestID, l.sourceAnswer())
	if result.Status != "succeeded" || result.CrossSite == nil || result.CrossSite.Accept == nil {
		l.t.Fatalf("accept = %+v", result)
	}
	if err := result.CrossSite.Valid(protocol.CrossSiteActionAccept); err != nil {
		l.t.Fatal(err)
	}
	return *result.CrossSite.Accept
}

func (l *crossSiteLab) command(kind, action, operationID string, body protocol.CrossSiteCommand) protocol.Command {
	return protocol.Command{OperationID: operationID, Kind: kind, Cluster: &protocol.ClusterCommand{RequestID: "request-" + operationID, Action: action,
		Membership: protocol.ClusterMembership{MasterHostID: l.src.State.HostID}, CrossSite: &body}}
}

func (l *crossSiteLab) migrate(operationID string, accept protocol.CrossSiteAccept) protocol.Result {
	l.t.Helper()
	return ExecuteClusterCrossSite(context.Background(), l.src, l.command(protocol.CrossSiteKindMigrate, protocol.CrossSiteActionMigrate, operationID, protocol.CrossSiteCommand{VMID: crossSiteLabVM, Accept: &accept}))
}

func (l *crossSiteLab) cancel(operationID string) protocol.Result {
	job, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM)
	moveID := "move-absent"
	if job != nil {
		moveID = job.OperationID
	}
	return ExecuteClusterCrossSite(context.Background(), l.src, l.command(protocol.CrossSiteKindCancel, protocol.CrossSiteActionCancel, operationID, protocol.CrossSiteCommand{VMID: crossSiteLabVM, OperationID: moveID}))
}

func (l *crossSiteLab) cleanup(operationID string) protocol.Result {
	job, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM)
	moveID := "move-absent"
	if job != nil {
		moveID = job.OperationID
	}
	return ExecuteClusterCrossSite(context.Background(), l.src, l.command(protocol.CrossSiteKindCleanup, protocol.CrossSiteActionCleanup, operationID, protocol.CrossSiteCommand{VMID: crossSiteLabVM, OperationID: moveID}))
}

// tick is one master tick of the source cluster, answering the results it reports by operation.
func (l *crossSiteLab) tick(s *Store) map[string]protocol.Result {
	l.t.Helper()
	out := map[string]protocol.Result{}
	for _, result := range ReconcileClusterCrossSites(context.Background(), s) {
		out[result.OperationID] = result
		l.results[result.OperationID] = result
	}
	return out
}

// run ticks until the job of the VM ended or until reaches the wanted stage, failing after a bound.
func (l *crossSiteLab) run(s *Store, until func(*crossSiteOutgoing) bool) *crossSiteOutgoing {
	l.t.Helper()
	for range 40 {
		l.tick(s)
		job, err := loadCrossSiteOutgoing(s, crossSiteLabVM)
		if err != nil || job == nil {
			l.t.Fatalf("job = %+v, %v", job, err)
		}
		if until(job) {
			return job
		}
	}
	job, _ := loadCrossSiteOutgoing(s, crossSiteLabVM)
	l.t.Fatalf("the move did not reach the wanted state: %+v", job)
	return nil
}

func (l *crossSiteLab) srcRecord() (clusterVMRecord, bool) {
	records := clusterVMRecords(l.t, l.src)
	record, ok := records[crossSiteLabVM]
	return record, ok
}

func (l *crossSiteLab) dstRecord() (clusterVMRecord, bool) {
	records := clusterVMRecords(l.t, l.dst)
	record, ok := records[crossSiteLabVM]
	return record, ok
}

func crossSiteEnded(job *crossSiteOutgoing) bool { return job.Done }

// term is the destination master's term, which a control request is admitted in.
func (l *crossSiteLab) term() uint64 {
	l.t.Helper()
	membership, err := Membership(l.dst)
	if err != nil {
		l.t.Fatal(err)
	}
	return membership.Generation
}

// labRecordedSnapshotHistory is an owner whose libvirt shows the history its source master records.
type labRecordedSnapshotHistory struct{ lab *crossSiteLab }

func (h labRecordedSnapshotHistory) native(_ context.Context, _ *Store, vmID string) (string, error) {
	record, err := loadClusterVMMigration(h.lab.src, vmID)
	return clusterVMHistoryNative(record), err
}

func (labRecordedSnapshotHistory) export(context.Context, *Store, string, string) (protocol.ClusterVMSnapshotHistory, map[string][]byte, error) {
	return protocol.ClusterVMSnapshotHistory{}, nil, nil
}
