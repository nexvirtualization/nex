// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func newCacheTestEngine(t *testing.T) *ManagedEngine {
	t.Helper()
	e := NewManaged(filepath.Join(t.TempDir(), "state"))
	if err := os.MkdirAll(e.stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	return e
}

func saveCacheTestJournal(t *testing.T, e *ManagedEngine, id string) {
	t.Helper()
	req := protocol.StorageRegistration{ID: "s-" + id, ClusterID: "p", HostID: "h", Path: t.TempDir()}
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: id, Kind: "storage-register", Storage: &req}, Result: protocol.Result{OperationID: id, Status: "succeeded"}, AppliedStorage: &req}); err != nil {
		t.Fatal(err)
	}
}

func TestSettledJournalsAreValidatedOnce(t *testing.T) {
	e := newCacheTestEngine(t)
	const n = 500
	for i := 0; i < n; i++ {
		saveCacheTestJournal(t, e, fmt.Sprintf("op-%03d", i))
	}
	before := journalValidations.Load()
	for pass := 0; pass < 5; pass++ {
		if js, bad := e.readable(); len(js) != n || len(bad) != 0 {
			t.Fatalf("pass %d: %d readable, bad %v", pass, len(js), bad)
		}
	}
	if got := journalValidations.Load() - before; got > n {
		t.Fatalf("%d validations over 5 passes of %d journals, want at most %d", got, n, n)
	}
}

// Unchanged journals are decoded once; each read still hands its caller a private copy.
func TestUnchangedJournalIsDecodedOnceAndCopiedPerRead(t *testing.T) {
	e := newCacheTestEngine(t)
	saveCacheTestJournal(t, e, "op-1")
	before := journalValidations.Load()
	first, err := e.readJournal("op-1.json")
	if err != nil {
		t.Fatal(err)
	}
	first.Command.Storage.Path = "/changed"
	first.AppliedStorage.ID = "changed"
	first.Disks = append(first.Disks, "/changed")
	second, err := e.readJournal("op-1.json")
	if err != nil {
		t.Fatal(err)
	}
	if got := journalValidations.Load() - before; got != 1 {
		t.Fatalf("an unchanged journal was decoded and validated %d times over two reads", got)
	}
	if second.Command.Storage.Path == "/changed" || second.AppliedStorage.ID == "changed" || len(second.Disks) != 0 {
		t.Fatalf("a caller's change reached the cached journal: %+v", second)
	}
	if second.Command.Storage == first.Command.Storage {
		t.Fatal("two reads share one storage registration")
	}
	cached, ok := decodedJournals.Load(filepath.Join(e.stateDir, "op-1.json"))
	if !ok || cached.(decodedJournal).journal.Command.OperationID != "op-1" {
		t.Fatal("the decoded journal was not cached")
	}
}

func TestDeepCopySharesNoMutableMemory(t *testing.T) {
	type inner struct{ B []byte }
	type outer struct {
		P *inner
		M map[string][]string
		S []*inner
		I any
	}
	src := outer{P: &inner{B: []byte("ab")}, M: map[string][]string{"k": {"v"}}, S: []*inner{{B: []byte("c")}}, I: &inner{B: []byte("d")}}
	dst := deepCopy(src)
	dst.P.B[0], dst.M["k"][0], dst.S[0].B[0], dst.I.(*inner).B[0] = 'x', "x", 'x', 'x'
	if string(src.P.B) != "ab" || src.M["k"][0] != "v" || string(src.S[0].B) != "c" || string(src.I.(*inner).B) != "d" {
		t.Fatalf("copy changed the source: %+v", src)
	}
}

func TestChangedJournalIsRevalidated(t *testing.T) {
	e := newCacheTestEngine(t)
	saveCacheTestJournal(t, e, "op-1")
	if _, bad := e.readable(); len(bad) != 0 {
		t.Fatal(bad)
	}
	path := filepath.Join(e.stateDir, "op-1.json")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(path)
	// Same size and mtime, different content: the result status becomes invalid.
	bad := []byte(string(b))
	i := indexOf(bad, `"succeeded"`)
	copy(bad[i:], `"succeedXd"`)
	if err := os.WriteFile(path, bad, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if js, bad := e.readable(); len(js) != 0 || len(bad) != 1 {
		t.Fatalf("rewritten journal accepted: %d readable, bad %v", len(js), bad)
	}
}

func indexOf(b []byte, s string) int {
	for i := range b {
		if string(b[i:min(i+len(s), len(b))]) == s {
			return i
		}
	}
	return -1
}

// An engine over a temporary staging directory keeps no decoded journal, so deleting the
// directory leaves nothing behind in memory.
func TestStagedEngineDoesNotCacheJournals(t *testing.T) {
	e := newCacheTestEngine(t)
	saveCacheTestJournal(t, e, "op-1")
	staged := &ManagedEngine{stateDir: e.stateDir}
	path := filepath.Join(e.stateDir, "op-1.json")
	if _, err := staged.readJournal("op-1.json"); err != nil {
		t.Fatal(err)
	}
	if _, ok := decodedJournals.Load(path); ok {
		t.Fatal("a staging engine cached a decoded journal")
	}
}

// A journal that leaves the state directory, deleted or archived, leaves the cache at the next
// listing, so the cache stays within the directory's journal limit.
func TestRemovedJournalLeavesTheCache(t *testing.T) {
	e := newCacheTestEngine(t)
	saveCacheTestJournal(t, e, "op-1")
	saveCacheTestJournal(t, e, "op-2")
	if js, bad := e.readable(); len(js) != 2 || len(bad) != 0 {
		t.Fatalf("%d readable, bad %v", len(js), bad)
	}
	gone := filepath.Join(e.stateDir, "op-1.json")
	if err := os.Remove(gone); err != nil {
		t.Fatal(err)
	}
	if _, err := e.journals(); err != nil {
		t.Fatal(err)
	}
	if _, ok := decodedJournals.Load(gone); ok {
		t.Fatal("a removed journal stayed in the cache")
	}
	if _, ok := decodedJournals.Load(filepath.Join(e.stateDir, "op-2.json")); !ok {
		t.Fatal("a journal still in the directory left the cache")
	}
}

func waitForJournalSettle() {
	time.Sleep(journalStatSettleWindow + 5*time.Millisecond)
}

func testRichJournals(t testing.TB, e *ManagedEngine) (clusterID, hostID, vmID, vmOpID string) {
	t.Helper()
	clusterID, hostID = "cluster-1", "host-1"
	vmID = "11111111-1111-4111-8111-111111111111"
	vmOpID = "vm-create-1"
	storageDir := t.TempDir()
	avail := uint64(42 << 30)
	quota := uint64(80 << 30)
	zfsAvail := uint64(10 << 30)

	storageReq := protocol.StorageRegistration{
		ID:        "storage-nfs-1",
		ClusterID: clusterID,
		HostID:    hostID,
		Name:      "NFS Primary",
		Kind:      protocol.StorageKindNFS,
		Source: protocol.StorageSource{
			NFS: &protocol.NFSStorageSource{Server: "192.0.2.10", Export: "/exports/vms"},
		},
		Generation: 1,
		Capabilities: protocol.StorageCapabilities{
			VMDisk:          true,
			ISO:             true,
			Thin:            true,
			Thick:           true,
			Shared:          true,
			EligibleHostIDs: []string{hostID, "host-2"},
		},
	}
	appliedStorage := storageReq
	appliedStorage.Path = storageDir
	appliedStorage.Identity = protocol.StorageIdentity{
		NFS: &protocol.NFSStorageIdentity{Server: "192.0.2.10", Export: "/exports/vms", FilesystemID: "fs-1"},
	}
	appliedStorage.Access = protocol.StorageAccess{
		Status:              "ready",
		Readable:            true,
		Writable:            true,
		TotalBytes:          100 << 30,
		AvailableBytes:      &avail,
		EffectiveQuotaBytes: &quota,
		ZFSPool: &protocol.ZFSPoolStatus{
			Name:    "tank",
			State:   "ONLINE",
			Scan:    &protocol.ZFSPoolScan{Function: "scrub", State: "finished"},
			Devices: []protocol.ZFSPoolDevice{{Name: "sda", State: "ONLINE"}},
		},
	}
	appliedStorage.MemberAccess = []protocol.ClusterStorageAccess{
		{RepositoryID: storageReq.ID, HostID: hostID, Generation: 1, Readable: true, Writable: true},
	}
	appliedStorage.RecoveryManifest = &protocol.StorageRecoveryManifest{
		VMs: 1,
		Pending: []protocol.StorageImportPendingVM{
			{
				VMID:                vmID,
				Name:                "app-vm",
				Networks:            []protocol.StorageImportNetwork{{ID: "net-old", Name: "LAN", Kind: "vlan", VLAN: 20}},
				MissingRepositories: []protocol.StorageImportRepository{{ID: "repo-miss", Name: "Missing"}},
				UnrecordedVolumes:   []string{"vol-1"},
			},
		},
	}
	appliedStorage.ZFSHostAccess = []protocol.ZFSHostAccess{
		{
			HostID:         hostID,
			AvailableBytes: &zfsAvail,
			Pool:           &protocol.ZFSPoolStatus{Name: "tank", State: "ONLINE", Devices: []protocol.ZFSPoolDevice{{Name: "sdb", State: "ONLINE"}}},
		},
	}
	if err := e.save(managedJournal{
		Command:        protocol.Command{OperationID: "storage-1", Kind: "storage-register", Storage: &storageReq},
		Result:         protocol.Result{OperationID: "storage-1", Status: "succeeded"},
		AppliedStorage: &appliedStorage,
	}); err != nil {
		t.Fatal(err)
	}

	vlanNet := protocol.NetworkRegistration{
		ID:          "net-vlan-1",
		ClusterID:   clusterID,
		HostID:      hostID,
		Name:        "VLAN 100",
		Kind:        "vlan",
		Uplink:      "eth0",
		VLAN:        100,
		Source:      protocol.GuestBridge("eth0", 100),
		Generation:  1,
		HostUplinks: []protocol.HostUplink{{HostID: "host-2", Uplink: "eth1", Method: "manual"}},
	}
	if err := e.save(managedJournal{
		Command: protocol.Command{OperationID: "net-1", Kind: "network-register", Network: &vlanNet},
		Result:  protocol.Result{OperationID: "net-1", Status: "succeeded"},
	}); err != nil {
		t.Fatal(err)
	}

	privBridge, _ := PrivateNetworkDevices("net-priv-1")
	privNet := protocol.NetworkRegistration{
		ID:         "net-priv-1",
		ClusterID:  clusterID,
		HostID:     hostID,
		Name:       "Private Overlay",
		Kind:       "private",
		Source:     privBridge,
		Generation: 1,
		Private: &protocol.PrivateNetwork{
			VNI: 1001,
			MTU: 1450,
			Bindings: []protocol.PrivateBinding{
				{HostID: hostID, Interface: "eth0", Address: "192.0.2.11"},
			},
		},
	}
	if err := e.save(managedJournal{
		Command: protocol.Command{OperationID: "net-2", Kind: "network-register", Network: &privNet},
		Result:  protocol.Result{OperationID: "net-2", Status: "succeeded"},
	}); err != nil {
		t.Fatal(err)
	}

	writeTestISO(t, filepath.Join(storageDir, "nex/iso", "debian.iso"), 65536)
	media := protocol.Media{
		ID:        protocol.MediaIDForFile(storageReq.ID, "nex/iso/debian.iso"),
		ClusterID: clusterID,
		HostID:    hostID,
		StorageID: storageReq.ID,
		Name:      "debian.iso",
		File:      "nex/iso/debian.iso",
		SizeBytes: 65536,
		SHA256:    strings.Repeat("a", 64),
	}
	if err := e.save(managedJournal{
		Command:   protocol.Command{OperationID: "media-1", Kind: "iso-import", Media: &media},
		Result:    protocol.Result{OperationID: "media-1", Status: "succeeded"},
		MediaPath: filepath.Join(storageDir, "nex/iso", "debian.iso"),
	}); err != nil {
		t.Fatal(err)
	}

	bondV1 := protocol.Bond{
		ID:         "bond-1",
		ClusterID:  clusterID,
		Name:       "Primary Bond",
		Mode:       "active-backup",
		Generation: 1,
		Bindings: []protocol.BondBinding{
			{
				HostID: hostID,
				Device: "bond0",
				MAC:    "02:00:00:00:00:10",
				MTU:    1500,
				Members: []protocol.BondMember{
					{Name: "eth2", PermanentMAC: "02:00:00:00:00:11"},
					{Name: "eth3", PermanentMAC: "02:00:00:00:00:12"},
				},
			},
		},
	}
	bondCreateReq := protocol.BondRequest{OperationID: "bond-create-1", HostID: hostID, Action: "create", Bond: bondV1}
	bondCreateRes := protocol.BondRegistration{
		Bond:            bondV1,
		OperationID:     "bond-create-1",
		Status:          "succeeded",
		MemberAccess:    []protocol.BondStatus{},
		EjectedBindings: map[string]uint64{"host-old": 1},
	}
	if err := e.save(managedJournal{
		Command: protocol.Command{OperationID: "bond-create-1", Kind: "bond-create", Bond: &bondCreateReq},
		Result:  protocol.Result{OperationID: "bond-create-1", Status: "succeeded", Bond: &bondCreateRes},
		Stage:   "bond-desired",
	}); err != nil {
		t.Fatal(err)
	}

	bondV2 := bondV1
	bondV2.Name = "Primary Bond v2"
	bondV2.Generation = 2
	bindingDigest, err := protocol.BondBindingDigest(bondV2.Bindings[0])
	if err != nil {
		t.Fatal(err)
	}
	bondUpdateReq := protocol.BondRequest{OperationID: "bond-update-1", HostID: hostID, Action: "update", ExpectedGeneration: 1, Bond: bondV2}
	bondUpdateRes := protocol.BondRegistration{
		Bond:        bondV2,
		Previous:    &bondV1,
		OperationID: "bond-update-1",
		Status:      "succeeded",
		MemberAccess: []protocol.BondStatus{
			{
				BondID:          bondV2.ID,
				ClusterID:       clusterID,
				HostID:          hostID,
				OperationID:     "bond-local-1",
				Action:          "create",
				Status:          "succeeded",
				Device:          "bond0",
				Generation:      1,
				AppliedRevision: 1,
				Mode:            "active-backup",
				MTU:             1500,
				Usable:          true,
				Health:          "healthy",
				Members:         []protocol.BondMemberStatus{{Name: "eth2", PermanentMAC: "02:00:00:00:00:11", Carrier: true}},
			},
		},
		Reservations: []protocol.BondChildReservation{
			{
				BondID:               bondV2.ID,
				HostID:               hostID,
				OperationID:          "bond-local-2",
				Action:               "update",
				Generation:           2,
				MembershipGeneration: 1,
				BindingSHA256:        bindingDigest,
				Binding:              bondV2.Bindings[0],
				ReservedResultBytes:  protocol.BondChildResultReservation,
				Status:               "completed",
			},
		},
		EjectedBindings: map[string]uint64{"host-old": 1},
	}
	if err := e.save(managedJournal{
		Command: protocol.Command{OperationID: "bond-update-1", Kind: "bond-update", Bond: &bondUpdateReq},
		Result:  protocol.Result{OperationID: "bond-update-1", Status: "succeeded", Bond: &bondUpdateRes},
		Stage:   "bond-desired",
	}); err != nil {
		t.Fatal(err)
	}

	localBondReq := protocol.BondRequest{OperationID: "bond-local-1", HostID: hostID, Action: "create", Bond: bondV1}
	localBondStatus := protocol.BondStatus{
		BondID:          bondV1.ID,
		ClusterID:       clusterID,
		HostID:          hostID,
		OperationID:     "bond-local-1",
		Action:          "create",
		Status:          "succeeded",
		Device:          "bond0",
		Generation:      1,
		AppliedRevision: 1,
		Mode:            "active-backup",
		MTU:             1500,
		Usable:          true,
		Health:          "healthy",
		Members:         []protocol.BondMemberStatus{{Name: "eth2", PermanentMAC: "02:00:00:00:00:11", Carrier: true}},
	}
	localBondRes := protocol.BondRegistration{
		Bond:         bondV1,
		OperationID:  "bond-local-1",
		Status:       "succeeded",
		MemberAccess: []protocol.BondStatus{localBondStatus},
	}
	if err := e.save(managedJournal{
		Command: protocol.Command{OperationID: "bond-local-1", Kind: "bond-local-create", Bond: &localBondReq},
		Result:  protocol.Result{OperationID: "bond-local-1", Status: "succeeded", Bond: &localBondRes},
		BondRecord: &managedBondRecord{
			Local:   true,
			Binding: bondV1.Bindings[0],
			Members: []bondMemberBefore{
				{Name: "eth2", PermanentMAC: "02:00:00:00:00:11", MAC: "02:00:00:00:00:11", MTU: 1500},
				{Name: "eth3", PermanentMAC: "02:00:00:00:00:12", MAC: "02:00:00:00:00:12", MTU: 1500},
			},
			Stage:  "applied",
			Config: bondConfig(bondV1, bondV1.Bindings[0]),
		},
	}); err != nil {
		t.Fatal(err)
	}

	vmSpec := protocol.VMCreateSpec{
		ID:          vmID,
		ClusterID:   clusterID,
		HostID:      hostID,
		Name:        "app-vm",
		Description: "test VM",
		GuestOS:     "linux",
		CPU: protocol.VMCPU{
			Count:    2,
			Sockets:  1,
			Cores:    2,
			Threads:  1,
			Model:    "EPYC",
			Features: []protocol.CPUFeature{{Name: "aes", Policy: "disable"}},
			Limit:    []protocol.CPUFeature{{Name: "aes", Policy: "require"}},
		},
		Memory: protocol.VMMemory{Mode: "dedicated", SizeMiB: 2048},
		Disks: []protocol.VMDisk{
			{StorageID: storageReq.ID, Name: "disk-0", SizeGiB: 20, Bus: "virtio", Thin: true, BootOrder: 1},
		},
		NICs: []protocol.VMNIC{
			{NetworkID: vlanNet.ID, Model: "virtio", MAC: "52:54:00:12:34:56"},
		},
		Boot: protocol.VMBoot{Firmware: "uefi", Machine: "q35", MediaBootOrder: 2},
		Tags: []string{"prod", "web"},
		Devices: []protocol.VMDevice{
			{Address: "0000:01:00.0", VendorID: "10de", DeviceID: "1234", Name: "GPU"},
		},
		USBDevices: []protocol.VMUSBDevice{
			{ID: "usb-dev-1", Name: "Dongle", Device: &protocol.USBDeviceSelector{VendorID: "1234", ProductID: "5678", Serial: "SER-1"}},
			{ID: "usb-port-1", Name: "Port", Port: &protocol.USBPortSelector{Controller: "0000:00:14.0", VendorID: "8086", DeviceID: "abcd", RootHub: "usb1:01", Ports: "1.2"}},
		},
		Revision: 0,
	}
	if err := e.save(managedJournal{
		Command: protocol.Command{OperationID: vmOpID, Kind: "vm-create", VM: &vmSpec},
		Result:  protocol.Result{OperationID: vmOpID, Status: "succeeded"},
		Stage:   "defined",
		Disks:   []string{filepath.Join(storageDir, "nex/vms", protocol.StorageFolder("guest", vmID), "disk-0.qcow2")},
		Targets: []string{"vda"},
	}); err != nil {
		t.Fatal(err)
	}
	return clusterID, hostID, vmID, vmOpID
}

func TestJournalStatFastPathZeroFileReadsAndValidations(t *testing.T) {
	e := newCacheTestEngine(t)
	testRichJournals(t, e)

	waitForJournalSettle()
	// One post-settle verifying pass upgrades statTrustable on all entries and the directory.
	if js, bad := e.readableShared(); len(js) != 8 || len(bad) != 0 {
		t.Fatalf("warmup: %d readable, bad %v", len(js), bad)
	}

	readsBefore := journalFileReads.Load()
	valsBefore := journalValidations.Load()

	for pass := 0; pass < 3; pass++ {
		if js, bad := e.readableShared(); len(js) != 8 || len(bad) != 0 {
			t.Fatalf("readableShared pass %d: %d readable, bad %v", pass, len(js), bad)
		}
		if storage, checks := e.AppliedStorage(); len(storage) != 1 || checks[0].Status != "healthy" {
			t.Fatalf("AppliedStorage pass %d: storage=%d checks=%+v", pass, len(storage), checks)
		}
		if networks, err := e.AppliedNetworks(); err != nil || len(networks) != 2 {
			t.Fatalf("AppliedNetworks pass %d: networks=%d err=%v", pass, len(networks), err)
		}
		if bonds, err := e.AppliedBonds(); err != nil || len(bonds) != 1 {
			t.Fatalf("AppliedBonds pass %d: bonds=%d err=%v", pass, len(bonds), err)
		}
		if state, checks := e.Applied(context.Background()); len(state.Storage) != 1 || len(state.Networks) != 2 || len(state.Bonds) != 1 || len(state.VMs) != 1 || checks[0].Status != "healthy" {
			t.Fatalf("Applied pass %d: unexpected state=%+v checks=%+v", pass, state, checks)
		}
	}

	if got := journalFileReads.Load() - readsBefore; got != 0 {
		t.Fatalf("settled stat fast-path performed %d file reads, want 0", got)
	}
	if got := journalValidations.Load() - valsBefore; got != 0 {
		t.Fatalf("settled stat fast-path performed %d validations, want 0", got)
	}
}

func TestJournalSameTickInPlaceOverwriteNotBlindlyPromoted(t *testing.T) {
	for _, mode := range []string{"immediate", "after settle"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := newCacheTestEngine(t)
				saveCacheTestJournal(t, e, "op-1")
				path := filepath.Join(e.stateDir, "op-1.json")
				info, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				stat, ok := journalStatFromInfo(info)
				if !ok {
					t.Fatal("journal stat unavailable")
				}
				// Align the virtual clock with the real filesystem before the first read.
				time.Sleep(time.Until(stat.ctime()))
				if _, err := e.readJournalShared("op-1.json"); err != nil {
					t.Fatal(err)
				}
				cached, ok := decodedJournals.Load(path)
				if !ok || cached.(decodedJournal).statTrustable {
					t.Fatal("expected an unsettled cached entry before the settle window")
				}

				bad, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				idx := indexOf(bad, `"succeeded"`)
				if idx < 0 {
					t.Fatal("status marker missing")
				}
				copy(bad[idx:], `"succeedXd"`)
				if err := os.WriteFile(path, bad, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
					t.Fatal(err)
				}
				info, err = os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				rewritten, ok := journalStatFromInfo(info)
				if !ok {
					t.Fatal("rewritten journal stat unavailable")
				}
				// Model a filesystem where both writes have the same ctime.
				entry := cached.(decodedJournal)
				entry.stat.ctimeSec, entry.stat.ctimeNsec = rewritten.ctimeSec, rewritten.ctimeNsec
				if entry.stat != rewritten {
					t.Fatal("in-place rewrite changed the journal stat beyond ctime")
				}
				decodedJournals.Store(path, entry)
				time.Sleep(time.Until(rewritten.ctime()))
				if mode == "after settle" {
					time.Sleep(journalStatSettleWindow)
				}
				readsBefore := journalFileReads.Load()
				if _, err := e.readJournalShared("op-1.json"); err == nil {
					t.Fatal("same-tick in-place overwrite was accepted")
				}
				if journalFileReads.Load() == readsBefore {
					t.Fatal("expected a verifying byte read for the unsettled cached entry")
				}
				if _, ok := decodedJournals.Load(path); ok {
					t.Fatal("corrupted journal remained in decodedJournals")
				}
			})
		})
	}
}

func TestJournalPostSettleInPlaceOverwriteInvalidatesViaCtime(t *testing.T) {
	e := newCacheTestEngine(t)
	saveCacheTestJournal(t, e, "op-1")
	waitForJournalSettle()

	if _, err := e.readJournalShared("op-1.json"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(e.stateDir, "op-1.json")
	cached, ok := decodedJournals.Load(path)
	if !ok || !cached.(decodedJournal).statTrustable {
		t.Fatal("op-1 should be statTrustable after post-settle read")
	}

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	bad := append([]byte(nil), b...)
	idx := indexOf(bad, `"succeeded"`)
	copy(bad[idx:], `"succeedXd"`)
	if err := os.WriteFile(path, bad, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}

	js, badList := e.readableShared()
	if len(js) != 0 || len(badList) != 1 {
		t.Fatalf("post-settle in-place overwrite not detected via ctime: js=%d bad=%v", len(js), badList)
	}
	if _, ok := decodedJournals.Load(path); ok {
		t.Fatal("stale cache entry was not evicted after invalidation")
	}
}

func TestJournalPostSettleAtomicSaveInvalidatesViaIno(t *testing.T) {
	e := newCacheTestEngine(t)
	dir := t.TempDir()
	req := protocol.StorageRegistration{ID: "s-1", ClusterID: "p", HostID: "h", Name: "before", Path: dir}
	if err := e.save(managedJournal{
		Command:        protocol.Command{OperationID: "op-1", Kind: "storage-register", Storage: &req},
		Result:         protocol.Result{OperationID: "op-1", Status: "succeeded"},
		AppliedStorage: &req,
	}); err != nil {
		t.Fatal(err)
	}
	waitForJournalSettle()
	first, err := e.readJournalShared("op-1.json")
	if err != nil {
		t.Fatal(err)
	}
	if first.AppliedStorage.Name != "before" {
		t.Fatalf("unexpected initial name %q", first.AppliedStorage.Name)
	}
	path := filepath.Join(e.stateDir, "op-1.json")
	cached, ok := decodedJournals.Load(path)
	if !ok || !cached.(decodedJournal).statTrustable {
		t.Fatal("op-1 should be statTrustable after post-settle read")
	}
	oldStat := cached.(decodedJournal).stat

	reqAfter := req
	reqAfter.Name = "after"
	if err := e.save(managedJournal{
		Command:        protocol.Command{OperationID: "op-1", Kind: "storage-register", Storage: &reqAfter},
		Result:         protocol.Result{OperationID: "op-1", Status: "succeeded"},
		AppliedStorage: &reqAfter,
	}); err != nil {
		t.Fatal(err)
	}
	// Restore original mtime to prove inode change alone invalidates immediately.
	if err := os.Chtimes(path, oldStat.mtime(), oldStat.mtime()); err != nil {
		t.Fatal(err)
	}
	newInfo, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	newStat, ok := journalStatFromInfo(newInfo)
	if !ok || newStat.ino == oldStat.ino {
		t.Fatalf("expected atomicWrite to replace inode: old=%d new=%d", oldStat.ino, newStat.ino)
	}

	second, err := e.readJournalShared("op-1.json")
	if err != nil {
		t.Fatal(err)
	}
	if second.AppliedStorage.Name != "after" {
		t.Fatalf("atomic save did not invalidate cache via ino: got %q, want %q", second.AppliedStorage.Name, "after")
	}
}

func TestJournalCorruptionEvictsCachedEntry(t *testing.T) {
	e := newCacheTestEngine(t)
	saveCacheTestJournal(t, e, "op-1")
	saveCacheTestJournal(t, e, "op-2")
	waitForJournalSettle()
	if js, bad := e.readableShared(); len(js) != 2 || len(bad) != 0 {
		t.Fatalf("warmup: %d readable, bad %v", len(js), bad)
	}
	corruptPath := filepath.Join(e.stateDir, "op-1.json")
	if err := os.WriteFile(corruptPath, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	js, bad := e.readableShared()
	if len(js) != 1 || len(bad) != 1 || !strings.Contains(bad[0], "op-1.json") {
		t.Fatalf("expected 1 good and 1 bad for op-1.json, got js=%d bad=%v", len(js), bad)
	}
	if _, ok := decodedJournals.Load(corruptPath); ok {
		t.Fatal("corrupted journal remained in decodedJournals")
	}
	if _, ok := decodedJournals.Load(filepath.Join(e.stateDir, "op-2.json")); !ok {
		t.Fatal("uncorrupted sibling journal was unexpectedly evicted")
	}
}

func TestJournalReadOnlyMutationIsolation(t *testing.T) {
	e := newCacheTestEngine(t)
	clusterID, _, vmID, vmOpID := testRichJournals(t, e)
	waitForJournalSettle()
	if js, bad := e.readableShared(); len(js) != 8 || len(bad) != 0 {
		t.Fatalf("warmup: %d readable, bad %v", len(js), bad)
	}

	st1, _ := e.AppliedStorage()
	st1[0].Source.NFS.Server = "mutated"
	st1[0].Identity.NFS.Server = "mutated"
	st1[0].Capabilities.EligibleHostIDs[0] = "mutated"
	*st1[0].Access.AvailableBytes = 0
	*st1[0].Access.EffectiveQuotaBytes = 0
	st1[0].Access.ZFSPool.State = "FAULTED"
	st1[0].Access.ZFSPool.Scan.State = "mutated"
	st1[0].Access.ZFSPool.Devices[0].State = "OFFLINE"
	st1[0].MemberAccess[0].HostID = "mutated"
	st1[0].RecoveryManifest.Pending[0].Networks[0].Name = "mutated"
	st1[0].RecoveryManifest.Pending[0].MissingRepositories[0].Name = "mutated"
	st1[0].RecoveryManifest.Pending[0].UnrecordedVolumes[0] = "mutated"
	*st1[0].ZFSHostAccess[0].AvailableBytes = 0
	st1[0].ZFSHostAccess[0].Pool.State = "FAULTED"
	st2, _ := e.AppliedStorage()
	if st2[0].Source.NFS.Server != "192.0.2.10" ||
		st2[0].Identity.NFS.Server != "192.0.2.10" ||
		st2[0].Capabilities.EligibleHostIDs[0] != "host-1" ||
		*st2[0].Access.AvailableBytes != 42<<30 ||
		*st2[0].Access.EffectiveQuotaBytes != 80<<30 ||
		st2[0].Access.ZFSPool.State != "ONLINE" ||
		st2[0].Access.ZFSPool.Scan.State != "finished" ||
		st2[0].Access.ZFSPool.Devices[0].State != "ONLINE" ||
		st2[0].MemberAccess[0].HostID != "host-1" ||
		st2[0].RecoveryManifest.Pending[0].Networks[0].Name != "LAN" ||
		st2[0].RecoveryManifest.Pending[0].MissingRepositories[0].Name != "Missing" ||
		st2[0].RecoveryManifest.Pending[0].UnrecordedVolumes[0] != "vol-1" ||
		*st2[0].ZFSHostAccess[0].AvailableBytes != 10<<30 ||
		st2[0].ZFSHostAccess[0].Pool.State != "ONLINE" {
		t.Fatalf("AppliedStorage mutation leaked into cache: %+v", st2[0])
	}

	nets1, err := e.AppliedNetworks()
	if err != nil {
		t.Fatal(err)
	}
	for i := range nets1 {
		if nets1[i].Private != nil {
			nets1[i].Private.VNI = 9999
			nets1[i].Private.Bindings[0].Address = "mutated"
		}
		if len(nets1[i].HostUplinks) > 0 {
			nets1[i].HostUplinks[0].Uplink = "mutated"
		}
	}
	nets2, err := e.AppliedNetworks()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range nets2 {
		if n.Private != nil && (n.Private.VNI != 1001 || n.Private.Bindings[0].Address != "192.0.2.11") {
			t.Fatalf("AppliedNetworks private mutation leaked: %+v", n.Private)
		}
		if len(n.HostUplinks) > 0 && n.HostUplinks[0].Uplink != "eth1" {
			t.Fatalf("AppliedNetworks HostUplinks mutation leaked: %+v", n.HostUplinks)
		}
	}

	med1, err := e.AppliedMedia(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	med1[0].Name = "mutated"
	med2, err := e.AppliedMedia(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if med2[0].Name != "debian.iso" {
		t.Fatalf("AppliedMedia mutation leaked: %+v", med2[0])
	}

	bonds1, err := e.AppliedBonds()
	if err != nil {
		t.Fatal(err)
	}
	bonds1[0].Bond.Bindings[0].Members[0].Name = "mutated"
	bonds1[0].Previous.Bindings[0].Members[0].Name = "mutated"
	bonds1[0].MemberAccess[0].Members[0].Name = "mutated"
	bonds1[0].Reservations[0].Binding.Members[0].Name = "mutated"
	bonds1[0].EjectedBindings["host-old"] = 999
	bonds2, err := e.AppliedBonds()
	if err != nil {
		t.Fatal(err)
	}
	if bonds2[0].Bond.Bindings[0].Members[0].Name != "eth2" ||
		bonds2[0].Previous.Bindings[0].Members[0].Name != "eth2" ||
		bonds2[0].MemberAccess[0].Members[0].Name != "eth2" ||
		bonds2[0].Reservations[0].Binding.Members[0].Name != "eth2" ||
		bonds2[0].EjectedBindings["host-old"] != 1 {
		t.Fatalf("AppliedBonds mutation leaked: %+v", bonds2[0])
	}

	cbonds1, err := e.AppliedBondsForCluster(clusterID)
	if err != nil {
		t.Fatal(err)
	}
	cbonds1[0].Bond.Bindings[0].Members[0].Name = "mutated"
	cbonds1[0].EjectedBindings["host-old"] = 777
	cbonds2, err := e.AppliedBondsForCluster(clusterID)
	if err != nil {
		t.Fatal(err)
	}
	if cbonds2[0].Bond.Bindings[0].Members[0].Name != "eth2" || cbonds2[0].EjectedBindings["host-old"] != 1 {
		t.Fatalf("AppliedBondsForCluster mutation leaked: %+v", cbonds2[0])
	}

	local1, err := e.LocalBondOutcomes()
	if err != nil {
		t.Fatal(err)
	}
	local1[0].Members[0].Name = "mutated"
	local2, err := e.LocalBondOutcomes()
	if err != nil {
		t.Fatal(err)
	}
	if local2[0].Members[0].Name != "eth2" {
		t.Fatalf("LocalBondOutcomes mutation leaked: %+v", local2[0])
	}

	state1, _ := e.Applied(context.Background())
	state1.Storage[0].Source.NFS.Server = "mutated"
	for i := range state1.Networks {
		if state1.Networks[i].Private != nil {
			state1.Networks[i].Private.Bindings[0].Address = "mutated"
		}
		if len(state1.Networks[i].HostUplinks) > 0 {
			state1.Networks[i].HostUplinks[0].Uplink = "mutated"
		}
	}
	state1.Bonds[0].Bond.Bindings[0].Members[0].Name = "mutated"
	state1.Bonds[0].EjectedBindings["host-old"] = 555
	state1.BondLocalOutcomes[0].Members[0].Name = "mutated"
	state1.VMs[0].CPU.Features[0].Name = "mutated"
	state1.VMs[0].CPU.Limit[0].Name = "mutated"
	state1.VMs[0].Disks[0].Name = "mutated"
	state1.VMs[0].NICs[0].NetworkID = "mutated"
	state1.VMs[0].Tags[0] = "mutated"
	state1.VMs[0].Devices[0].Address = "mutated"
	state1.VMs[0].USBDevices[0].Device.Serial = "mutated"
	state1.VMs[0].USBDevices[1].Port.Ports = "mutated"

	state2, _ := e.Applied(context.Background())
	if state2.Storage[0].Source.NFS.Server != "192.0.2.10" ||
		state2.Bonds[0].Bond.Bindings[0].Members[0].Name != "eth2" ||
		state2.Bonds[0].EjectedBindings["host-old"] != 1 ||
		state2.BondLocalOutcomes[0].Members[0].Name != "eth2" ||
		state2.VMs[0].CPU.Features[0].Name != "aes" ||
		state2.VMs[0].CPU.Limit[0].Name != "aes" ||
		state2.VMs[0].Disks[0].Name != "disk-0" ||
		state2.VMs[0].NICs[0].NetworkID != "net-vlan-1" ||
		state2.VMs[0].Tags[0] != "prod" ||
		state2.VMs[0].Devices[0].Address != "0000:01:00.0" ||
		state2.VMs[0].USBDevices[0].Device.Serial != "SER-1" ||
		state2.VMs[0].USBDevices[1].Port.Ports != "1.2" {
		t.Fatalf("Applied mutation leaked into cache: %+v", state2.VMs[0])
	}

	cmd1, ok := e.JournaledCommand(vmOpID)
	if !ok {
		t.Fatal("JournaledCommand missed")
	}
	cmd1.VM.Disks[0].Name = "mutated"
	cmd1.VM.USBDevices[0].Device.VendorID = "mutated"
	cmd2, ok := e.JournaledCommand(vmOpID)
	if !ok || cmd2.VM.Disks[0].Name != "disk-0" || cmd2.VM.USBDevices[0].Device.VendorID != "1234" {
		t.Fatalf("JournaledCommand mutation leaked: %+v", cmd2.VM)
	}

	vm1, err := e.VMDefinition(vmID)
	if err != nil {
		t.Fatal(err)
	}
	vm1.CPU.Features[0].Name = "mutated"
	vm1.CPU.Limit[0].Name = "mutated"
	vm1.Disks[0].Name = "mutated"
	vm1.NICs[0].MAC = "mutated"
	vm1.Tags[0] = "mutated"
	vm1.Devices[0].VendorID = "mutated"
	vm1.USBDevices[0].Device.ProductID = "mutated"
	vm1.USBDevices[1].Port.Controller = "mutated"
	vm2, err := e.VMDefinition(vmID)
	if err != nil {
		t.Fatal(err)
	}
	if vm2.CPU.Features[0].Name != "aes" ||
		vm2.CPU.Limit[0].Name != "aes" ||
		vm2.Disks[0].Name != "disk-0" ||
		vm2.NICs[0].MAC != "52:54:00:12:34:56" ||
		vm2.Tags[0] != "prod" ||
		vm2.Devices[0].VendorID != "10de" ||
		vm2.USBDevices[0].Device.ProductID != "5678" ||
		vm2.USBDevices[1].Port.Controller != "0000:00:14.0" {
		t.Fatalf("VMDefinition mutation leaked: %+v", vm2)
	}
}

func TestJournalCacheConcurrentReadersAndWriters(t *testing.T) {
	e := newCacheTestEngine(t)
	clusterID, _, _, _ := testRichJournals(t, e)
	// Remove the VM create so Applied doesn't shell out to stub virsh in tight race loops.
	if err := os.Remove(filepath.Join(e.stateDir, "vm-create-1.json")); err != nil {
		t.Fatal(err)
	}
	waitForJournalSettle()
	if _, bad := e.readableShared(); len(bad) != 0 {
		t.Fatal(bad)
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	errCh := make(chan error, 32)
	reportErr := func(err error) {
		select {
		case errCh <- err:
		default:
		}
	}

	// Parallel readers mutating their returned values to catch any shared-memory data races.
	for r := 0; r < 5; r++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ctx := context.Background()
			for {
				select {
				case <-stop:
					return
				default:
				}
				switch id {
				case 0:
					state, _ := e.Applied(ctx)
					if len(state.Storage) > 0 && state.Storage[0].Source.NFS != nil {
						state.Storage[0].Source.NFS.Server = "r0"
					}
					if len(state.Bonds) > 0 {
						state.Bonds[0].EjectedBindings["k"] = 99
					}
				case 1:
					st, _ := e.AppliedStorage()
					for i := range st {
						if st[i].Source.NFS != nil {
							st[i].Source.NFS.Server = "r1"
						}
					}
				case 2:
					nets, err := e.AppliedNetworks()
					if err != nil && err != ErrManagedJournalIncomplete {
						reportErr(err)
						return
					}
					for i := range nets {
						if nets[i].Private != nil && len(nets[i].Private.Bindings) > 0 {
							nets[i].Private.Bindings[0].Address = "r2"
						}
					}
				case 3:
					bonds, err := e.AppliedBondsForCluster(clusterID)
					if err != nil && err != ErrManagedJournalIncomplete {
						reportErr(err)
						return
					}
					for i := range bonds {
						if len(bonds[i].Bond.Bindings) > 0 && len(bonds[i].Bond.Bindings[0].Members) > 0 {
							bonds[i].Bond.Bindings[0].Members[0].Name = "r3"
						}
					}
				case 4:
					outcomes, err := e.LocalBondOutcomes()
					if err != nil && err != ErrManagedJournalIncomplete {
						reportErr(err)
						return
					}
					for i := range outcomes {
						if len(outcomes[i].Members) > 0 {
							outcomes[i].Members[0].Name = "r4"
						}
					}
				}
			}
		}(r)
	}

	// Concurrent writer saving and removing journals.
	wg.Add(1)
	go func() {
		defer wg.Done()
		storageDir := t.TempDir()
		for i := 0; i < 60; i++ {
			op := fmt.Sprintf("churn-%d", i%4)
			req := protocol.StorageRegistration{
				ID:        fmt.Sprintf("s-churn-%d", i%4),
				ClusterID: clusterID,
				HostID:    "host-1",
				Name:      fmt.Sprintf("churn-%d", i),
				Path:      storageDir,
			}
			if err := e.save(managedJournal{
				Command:        protocol.Command{OperationID: op, Kind: "storage-register", Storage: &req},
				Result:         protocol.Result{OperationID: op, Status: "succeeded"},
				AppliedStorage: &req,
			}); err != nil {
				reportErr(err)
				return
			}
			if i%3 == 0 {
				_ = os.Remove(filepath.Join(e.stateDir, fmt.Sprintf("churn-%d.json", (i+1)%4)))
			}
			time.Sleep(2 * time.Millisecond)
		}
		close(stop)
	}()

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// Remove remaining churn files and confirm cache eviction.
	for i := 0; i < 4; i++ {
		_ = os.Remove(filepath.Join(e.stateDir, fmt.Sprintf("churn-%d.json", i)))
	}
	if _, bad := e.readableShared(); len(bad) != 0 {
		t.Fatalf("unexpected bad journals after churn: %v", bad)
	}
	for i := 0; i < 4; i++ {
		path := filepath.Join(e.stateDir, fmt.Sprintf("churn-%d.json", i))
		if _, ok := decodedJournals.Load(path); ok {
			t.Fatalf("removed journal %s remained in decodedJournals", path)
		}
	}
}

func setupBenchmark208Journals(b *testing.B) *ManagedEngine {
	b.Helper()
	e := NewManaged(filepath.Join(b.TempDir(), "state"))
	if err := os.MkdirAll(e.stateDir, 0o700); err != nil {
		b.Fatal(err)
	}
	const clusterID, hostID = "cluster-bench", "host-bench"
	baseDir := b.TempDir()
	total := 0
	save := func(j managedJournal) {
		b.Helper()
		if err := e.save(j); err != nil {
			b.Fatal(err)
		}
		total++
	}

	// 6 storage registrations
	for i := 0; i < 6; i++ {
		op := fmt.Sprintf("storage-%03d", i)
		req := protocol.StorageRegistration{
			ID:        fmt.Sprintf("s-%03d", i),
			ClusterID: clusterID,
			HostID:    hostID,
			Name:      fmt.Sprintf("Storage %d", i),
			Kind:      protocol.StorageKindLocal,
			Path:      filepath.Join(baseDir, op),
		}
		if err := os.MkdirAll(req.Path, 0o700); err != nil {
			b.Fatal(err)
		}
		save(managedJournal{
			Command:        protocol.Command{OperationID: op, Kind: "storage-register", Storage: &req},
			Result:         protocol.Result{OperationID: op, Status: "succeeded"},
			AppliedStorage: &req,
		})
	}

	// 8 network registrations (6 VLAN + 2 private)
	for i := 0; i < 6; i++ {
		op := fmt.Sprintf("net-vlan-%03d", i)
		netReg := protocol.NetworkRegistration{
			ID:          fmt.Sprintf("n-vlan-%03d", i),
			ClusterID:   clusterID,
			HostID:      hostID,
			Name:        fmt.Sprintf("VLAN %d", 100+i),
			Kind:        "vlan",
			Uplink:      "eth0",
			VLAN:        100 + i,
			Source:      protocol.GuestBridge("eth0", 100+i),
			Generation:  1,
			HostUplinks: []protocol.HostUplink{{HostID: "host-2", Uplink: "eth1", Method: "manual"}},
		}
		save(managedJournal{
			Command: protocol.Command{OperationID: op, Kind: "network-register", Network: &netReg},
			Result:  protocol.Result{OperationID: op, Status: "succeeded"},
		})
	}
	for i := 0; i < 2; i++ {
		op := fmt.Sprintf("net-priv-%03d", i)
		id := fmt.Sprintf("n-priv-%03d", i)
		bridge, _ := PrivateNetworkDevices(id)
		netReg := protocol.NetworkRegistration{
			ID:         id,
			ClusterID:  clusterID,
			HostID:     hostID,
			Name:       fmt.Sprintf("Private %d", i),
			Kind:       "private",
			Source:     bridge,
			Generation: 1,
			Private: &protocol.PrivateNetwork{
				VNI:      uint32(2000 + i),
				MTU:      1450,
				Bindings: []protocol.PrivateBinding{{HostID: hostID, Interface: "eth0", Address: fmt.Sprintf("192.0.2.%d", 20+i)}},
			},
		}
		save(managedJournal{
			Command: protocol.Command{OperationID: op, Kind: "network-register", Network: &netReg},
			Result:  protocol.Result{OperationID: op, Status: "succeeded"},
		})
	}

	// 4 media imports
	for i := 0; i < 4; i++ {
		op := fmt.Sprintf("media-%03d", i)
		m := protocol.Media{
			ID:        fmt.Sprintf("m-%03d", i),
			ClusterID: clusterID,
			HostID:    hostID,
			StorageID: "s-000",
			Name:      fmt.Sprintf("iso-%d.iso", i),
			SizeBytes: 65536,
			SHA256:    strings.Repeat("b", 64),
		}
		save(managedJournal{
			Command:   protocol.Command{OperationID: op, Kind: "iso-import", Media: &m},
			Result:    protocol.Result{OperationID: op, Status: "succeeded"},
			MediaPath: filepath.Join(baseDir, "storage-000", "nex/iso", m.ID+".iso"),
		})
	}

	// 2 bonds + 2 local bond outcomes
	for i := 0; i < 2; i++ {
		bond := protocol.Bond{
			ID:         fmt.Sprintf("bond-%03d", i),
			ClusterID:  clusterID,
			Name:       fmt.Sprintf("Bond %d", i),
			Mode:       "active-backup",
			Generation: 1,
			Bindings: []protocol.BondBinding{
				{
					HostID: hostID,
					Device: fmt.Sprintf("bond%d", i),
					MAC:    fmt.Sprintf("02:00:00:00:01:%02x", i*4+1),
					MTU:    1500,
					Members: []protocol.BondMember{
						{Name: fmt.Sprintf("eth%d", i*2+2), PermanentMAC: fmt.Sprintf("02:00:00:00:01:%02x", i*4+2)},
						{Name: fmt.Sprintf("eth%d", i*2+3), PermanentMAC: fmt.Sprintf("02:00:00:00:01:%02x", i*4+3)},
					},
				},
			},
		}
		op := fmt.Sprintf("bond-create-%03d", i)
		req := protocol.BondRequest{OperationID: op, HostID: hostID, Action: "create", Bond: bond}
		res := protocol.BondRegistration{Bond: bond, OperationID: op, Status: "succeeded", MemberAccess: []protocol.BondStatus{}}
		save(managedJournal{
			Command: protocol.Command{OperationID: op, Kind: "bond-create", Bond: &req},
			Result:  protocol.Result{OperationID: op, Status: "succeeded", Bond: &res},
			Stage:   "bond-desired",
		})
		lop := fmt.Sprintf("bond-local-%03d", i)
		lreq := protocol.BondRequest{OperationID: lop, HostID: hostID, Action: "create", Bond: bond}
		lstatus := protocol.BondStatus{
			BondID:          bond.ID,
			ClusterID:       clusterID,
			HostID:          hostID,
			OperationID:     lop,
			Action:          "create",
			Status:          "succeeded",
			Device:          bond.Bindings[0].Device,
			Generation:      1,
			AppliedRevision: 1,
			Mode:            bond.Mode,
			MTU:             1500,
			Usable:          true,
			Health:          "healthy",
			Members:         []protocol.BondMemberStatus{{Name: bond.Bindings[0].Members[0].Name, PermanentMAC: bond.Bindings[0].Members[0].PermanentMAC, Carrier: true}},
		}
		lres := protocol.BondRegistration{Bond: bond, OperationID: lop, Status: "succeeded", MemberAccess: []protocol.BondStatus{lstatus}}
		save(managedJournal{
			Command: protocol.Command{OperationID: lop, Kind: "bond-local-create", Bond: &lreq},
			Result:  protocol.Result{OperationID: lop, Status: "succeeded", Bond: &lres},
			BondRecord: &managedBondRecord{
				Local:   true,
				Binding: bond.Bindings[0],
				Members: []bondMemberBefore{
					{Name: bond.Bindings[0].Members[0].Name, PermanentMAC: bond.Bindings[0].Members[0].PermanentMAC, MAC: bond.Bindings[0].Members[0].PermanentMAC, MTU: 1500},
					{Name: bond.Bindings[0].Members[1].Name, PermanentMAC: bond.Bindings[0].Members[1].PermanentMAC, MAC: bond.Bindings[0].Members[1].PermanentMAC, MTU: 1500},
				},
				Stage:  "applied",
				Config: bondConfig(bond, bond.Bindings[0]),
			},
		})
	}

	// Remaining 186 historical vm-power operations to reach 208 journals total.
	for total < 208 {
		op := fmt.Sprintf("power-%03d", total)
		save(managedJournal{
			Command: protocol.Command{
				OperationID: op,
				Kind:        "vm-power",
				Power:       &protocol.VMPowerRequest{VMID: "11111111-1111-4111-8111-111111111111", ClusterID: clusterID, HostID: hostID, Action: "start"},
			},
			Result: protocol.Result{OperationID: op, Status: "succeeded"},
			Stage:  "powering",
		})
	}

	waitForJournalSettle()
	if js, bad := e.readableShared(); len(js) != 208 || len(bad) != 0 {
		b.Fatalf("warmup: got %d readable, bad %v", len(js), bad)
	}
	return e
}

func BenchmarkAppliedStorage208Journals(b *testing.B) {
	e := setupBenchmark208Journals(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		st, checks := e.AppliedStorage()
		if len(st) != 6 || checks[0].Status != "healthy" {
			b.Fatalf("unexpected AppliedStorage: %d %+v", len(st), checks)
		}
	}
}

func BenchmarkAppliedNetworks208Journals(b *testing.B) {
	e := setupBenchmark208Journals(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		nets, err := e.AppliedNetworks()
		if err != nil || len(nets) != 8 {
			b.Fatalf("unexpected AppliedNetworks: %d %v", len(nets), err)
		}
	}
}

func BenchmarkApplied208Journals(b *testing.B) {
	e := setupBenchmark208Journals(b)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		state, checks := e.Applied(ctx)
		if len(state.Storage) != 6 || len(state.Networks) != 8 || len(state.Bonds) != 2 || checks[0].Status != "healthy" {
			b.Fatalf("unexpected Applied: %+v %+v", state, checks)
		}
	}
}

func BenchmarkReadableShared208Journals(b *testing.B) {
	e := setupBenchmark208Journals(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		js, bad := e.readableShared()
		if len(js) != 208 || len(bad) != 0 {
			b.Fatalf("unexpected readableShared: %d %v", len(js), bad)
		}
	}
}
