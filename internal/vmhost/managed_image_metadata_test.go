// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func registerOrphanTestLVM(t *testing.T, e *ManagedEngine, vm protocol.VMCreateSpec) {
	t.Helper()
	storage := authoritySharedLVMStorage()
	storage.ID, storage.ClusterID, storage.HostID, storage.Generation = "lvm", vm.ClusterID, vm.HostID, 1
	request := storage
	request.Path, request.Identity = "", protocol.StorageIdentity{}
	command := protocol.Command{OperationID: "storage-lvm", Kind: "storage-register", Storage: &request}
	if err := validateManaged(command); err != nil {
		t.Fatalf("invalid storage request fixture: %v", err)
	}
	saveMigrationJournal(t, e, managedJournal{Command: command, AppliedStorage: &storage})
}

func TestOrphanSnapshotDeleteRejectsRedirectedImageMetadata(t *testing.T) {
	for _, lvm := range []bool{false, true} {
		for _, unsafeLayer := range []string{"", "head", "parent", "encrypted parent"} {
			name := "files/" + unsafeLayer
			if lvm {
				name = "shared LVM/" + unsafeLayer
			}
			t.Run(name, func(t *testing.T) {
				l := newOrphanLab(t, lvm)
				base := filepath.Join(l.dir, "disk-0.qcow2")
				if lvm {
					base = lvmVolumePath(lvmTestVG, lvmDiskName(l.vm.ID, 0))
				}
				parent, head := l.layer("snapshot-p"), l.layer("snapshot-c")
				l.image(base, "")
				l.image(parent, base)
				l.image(head, parent)
				l.point("snapshot-p", "", parent, base)
				l.point("snapshot-c", "snapshot-p", head, parent)
				l.current = "snapshot-c"
				chain := []string{head, parent, base}
				record := managedSnapshotDeleteRecord{
					TargetSnapshotID: "snapshot-c", TargetNativeXMLSHA256: sha256Hex(l.points["snapshot-c"]),
					TargetNativeIdentity:  &managedSnapshotNativeIdentity{CreationTime: "1700000000", ParentName: "nex-snapshot-p"},
					CurrentSnapshotBefore: "nex-snapshot-c", WasCurrent: true, CreatedAt: time.Unix(1700000100, 0).UTC(),
					BeforeDomain: l.domain(head), Before: l.observation(chain...),
					TargetOverlays: []managedSnapshotDeleteOverlay{{Target: "vda", Path: head, Parent: parent}},
					ParentSources:  []managedSnapshotDeleteOverlay{{Target: "vda", Path: parent}},
				}
				intent, reservation, _ := l.operation("snapshot-delete", "snapshot-c", record, nil)
				history := l.stage()
				sentinel := filepath.Join(t.TempDir(), "outside-vm.raw")
				original := []byte("unrelated host file must not change")
				if err := os.WriteFile(sentinel, original, 0600); err != nil {
					t.Fatal(err)
				}
				metadata, _ := json.Marshal(map[string]any{"type": "qcow2", "data": map[string]any{"data-file": sentinel}})
				path := ""
				switch unsafeLayer {
				case "head":
					path = head
				case "parent":
					path = parent
				case "encrypted parent":
					path, metadata = parent, []byte(`{"type":"qcow2","data":{"encrypted":true}}`)
				}
				t.Setenv("VMHOST_UNSAFE_LAYER", path)
				t.Setenv("VMHOST_UNSAFE_METADATA", string(metadata))
				script := strings.Replace(orphanImages, `out="$out${out:+,}$entry}"`, `[ "$p" = "$VMHOST_UNSAFE_LAYER" ] && entry="$entry,\"format-specific\":$VMHOST_UNSAFE_METADATA"
    out="$out${out:+,}$entry}"`, 1)
				fakeCommand(t, "qemu-img", script)
				out, err := l.target.ResolveOrphanSnapshot(context.Background(), "move-1", l.vm, l.layout(chain...), reservation, intent, history, "")
				log, _ := os.ReadFile(filepath.Join(l.images, "log"))
				if unsafeLayer == "" {
					if err != nil || out.Outcome != "completed" || !strings.Contains(string(log), "commit "+head) || l.exists(head) {
						t.Fatalf("ordinary qcow2 recovery: outcome=%s err=%v log=%q", out.Outcome, err, log)
					}
				} else if err == nil || !strings.Contains(err.Error(), "external data files or encrypted images") || len(log) != 0 || !l.exists(head) {
					t.Fatalf("unsafe recovery: err=%v log=%q head exists=%v", err, log, l.exists(head))
				}
				if got, err := os.ReadFile(sentinel); err != nil || !bytes.Equal(got, original) {
					t.Fatalf("unrelated sentinel changed: %q, %v", got, err)
				}
			})
		}
	}
}

func TestAdoptMigratedVMRejectsRedirectedImageMetadata(t *testing.T) {
	for _, unsafeLayer := range []string{"", "head", "parent", "encrypted parent"} {
		t.Run(unsafeLayer, func(t *testing.T) {
			e := migrationEngine(t)
			vm := managedTestVM()
			vm.NICs, vm.MediaID, vm.Boot.Firmware = nil, "", "bios"
			vm.HostID, vm.Revision = "host-target", 1
			dir := t.TempDir()
			head, parent := filepath.Join(dir, "head.qcow2"), filepath.Join(dir, "parent.qcow2")
			images := []map[string]any{
				{"filename": head, "format": "qcow2", "backing-filename": parent},
				{"filename": parent, "format": "qcow2"},
			}
			sentinel := filepath.Join(t.TempDir(), "outside-vm.raw")
			original := []byte("unrelated host file must not change")
			if err := os.WriteFile(sentinel, original, 0600); err != nil {
				t.Fatal(err)
			}
			switch unsafeLayer {
			case "head":
				images[0]["format-specific"] = map[string]any{"data": map[string]any{"data-file": sentinel}}
			case "parent":
				images[1]["format-specific"] = map[string]any{"data": map[string]any{"data-file": sentinel}}
			case "encrypted parent":
				images[1]["format-specific"] = map[string]any{"data": map[string]any{"encrypted": true}}
			}
			body, err := json.Marshal(images)
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv("VMHOST_CHAIN_JSON", string(body))
			fakeCommand(t, "qemu-img", `printf '%s\n' "$VMHOST_CHAIN_JSON"`)
			log := filepath.Join(t.TempDir(), "virsh.log")
			t.Setenv("VMHOST_ADOPT_LOG", log)
			fakeCommand(t, "virsh", `case "$3" in define|autostart) printf '%s\n' "$3" >> "$VMHOST_ADOPT_LOG";; dominfo) echo 'Autostart: disable';; *) exit 2;; esac`)
			targets, media, drivers := managedTargets(vm)
			layout := MigrationLayout{Spec: vm, Disks: []string{head}, DiskChains: [][]string{{head, parent}}, Targets: targets, MediaTarget: media, DriversTarget: drivers}
			_, err = e.AdoptMigratedVM(context.Background(), "metadata-move", vm, layout, nil, nil)
			native, _ := os.ReadFile(log)
			_, definitionErr := e.VMDefinition(vm.ID)
			if unsafeLayer == "" {
				if err != nil || definitionErr != nil || !strings.Contains(string(native), "define") {
					t.Fatalf("ordinary qcow2 adoption: err=%v definition=%v native=%q", err, definitionErr, native)
				}
			} else if err == nil || !strings.Contains(err.Error(), "does not match the layout") || definitionErr == nil || len(native) != 0 {
				t.Fatalf("unsafe adoption: err=%v definition=%v native=%q", err, definitionErr, native)
			}
			if got, err := os.ReadFile(sentinel); err != nil || !bytes.Equal(got, original) {
				t.Fatalf("unrelated sentinel changed: %q, %v", got, err)
			}
		})
	}
}

// Native coverage uses only regular files under t.TempDir; simulated shared-LVM recovery is
// covered above. No block device, libvirt connection, or storage registration is involved.
func TestCommitSnapshotLayerImageMetadataNative(t *testing.T) {
	qemu, err := exec.LookPath("qemu-img")
	if err != nil {
		t.Skip("qemu-img not installed")
	}
	for _, unsafeLayer := range []string{"", "head", "parent"} {
		t.Run(unsafeLayer, func(t *testing.T) {
			ctx := context.Background()
			qemuImage := func(args ...string) []byte {
				t.Helper()
				out, err := exec.CommandContext(ctx, qemu, args...).CombinedOutput()
				if err != nil {
					t.Fatalf("qemu-img %v: %v: %s", args, err, out)
				}
				return out
			}
			dir := t.TempDir()
			parent, head := filepath.Join(dir, "parent.qcow2"), filepath.Join(dir, "head.qcow2")
			external := filepath.Join(t.TempDir(), "external.raw")
			source := filepath.Join(dir, "source.raw")
			content := bytes.Repeat([]byte{0x5a}, 1<<20)
			if err := os.WriteFile(source, content, 0600); err != nil {
				t.Fatal(err)
			}
			create := []string{"create", "-f", "qcow2"}
			if unsafeLayer == "parent" {
				create = append(create, "-o", "data_file="+external+",data_file_raw=on")
			}
			qemuImage(append(create, parent, "1M")...)
			convert := []string{"convert", "-f", "raw", "-O", "qcow2", "-F", "qcow2", "-B", parent}
			if unsafeLayer == "head" {
				convert = append(convert, "-o", "data_file="+external)
			}
			qemuImage(append(convert, source, head)...)
			ctx = withManagedDiskChainPaths(ctx, func(path string) error {
				if path != head && path != parent {
					return errors.New("image is outside the authorized VM chain")
				}
				return nil
			})
			var externalBefore []byte
			if unsafeLayer != "" {
				externalBefore, err = os.ReadFile(external)
				if err != nil {
					t.Fatal(err)
				}
				// Info must report unsafe metadata without opening even a missing data file.
				if err := os.Rename(external, external+".kept"); err != nil {
					t.Fatal(err)
				}
				_, inspectErr := observeManagedDiskChain(ctx, head)
				if err := os.Rename(external+".kept", external); err != nil {
					t.Fatal(err)
				}
				if inspectErr == nil || !strings.Contains(inspectErr.Error(), "external data files") {
					t.Fatalf("single-image inspection opened the missing data file: %v", inspectErr)
				}
			}
			sentinel := filepath.Join(t.TempDir(), "unrelated")
			original := []byte("unrelated sentinel")
			if err := os.WriteFile(sentinel, original, 0600); err != nil {
				t.Fatal(err)
			}
			err := commitSnapshotLayer(ctx, managedSnapshotDeleteOverlay{Path: head, Parent: parent})
			if unsafeLayer == "" {
				if err != nil {
					t.Fatal(err)
				}
				qemuImage("compare", "-f", "raw", "-F", "qcow2", source, parent)
			} else {
				if err == nil || !strings.Contains(err.Error(), "external data files") {
					t.Fatalf("native redirected chain accepted: %v", err)
				}
				if got, err := os.ReadFile(external); err != nil || !bytes.Equal(got, externalBefore) {
					t.Fatalf("external data file changed: %v", err)
				}
			}
			if got, err := os.ReadFile(sentinel); err != nil || !bytes.Equal(got, original) {
				t.Fatalf("unrelated sentinel changed: %q, %v", got, err)
			}
		})
	}
}

func TestCommitSnapshotLayerAuthorizesEveryHeader(t *testing.T) {
	for _, kind := range []string{"ordinary", "external head", "external parent", "foreign parent", "protocol parent", "raw parent format", "cycle"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			head, parent := filepath.Join(dir, "head.qcow2"), filepath.Join(dir, "parent.qcow2")
			if err := os.WriteFile(head, []byte("qcow2"), 0600); err != nil {
				t.Fatal(err)
			}
			headInfo := map[string]any{"filename": head, "format": "qcow2", "backing-filename": parent}
			parentInfo := map[string]any{"filename": parent, "format": "qcow2"}
			switch kind {
			case "external head":
				headInfo["format-specific"] = map[string]any{"data": map[string]any{"data-file": "/outside/data.raw"}}
			case "external parent":
				parentInfo["format-specific"] = map[string]any{"data": map[string]any{"data-file": "/outside/data.raw"}}
			case "foreign parent":
				headInfo["backing-filename"] = filepath.Join(t.TempDir(), "foreign.qcow2")
			case "protocol parent":
				headInfo["backing-filename"] = "nbd://host.example.test:10809/disk"
				headInfo["full-backing-filename"] = "nbd://host.example.test:10809/disk"
			case "raw parent format":
				headInfo["backing-filename-format"] = "raw"
			case "cycle":
				parentInfo["backing-filename"] = head
			}
			for key, value := range map[string]any{"VMHOST_HEAD_INFO": headInfo, "VMHOST_PARENT_INFO": parentInfo} {
				body, err := json.Marshal(value)
				if err != nil {
					t.Fatal(err)
				}
				t.Setenv(key, string(body))
			}
			log := filepath.Join(t.TempDir(), "image.log")
			t.Setenv("VMHOST_IMAGE_LOG", log)
			t.Setenv("VMHOST_HEAD", head)
			t.Setenv("VMHOST_PARENT", parent)
			fakeCommand(t, "qemu-img", `printf '%s\n' "$*" >> "$VMHOST_IMAGE_LOG"
case "$*" in *--backing-chain*) exit 2;; esac
for last; do :; done
case "$1" in
info) case "$last" in "$VMHOST_HEAD") printf '%s\n' "$VMHOST_HEAD_INFO";; "$VMHOST_PARENT") printf '%s\n' "$VMHOST_PARENT_INFO";; *) exit 3;; esac;;
commit) exit 0;;
*) exit 4;;
esac`)
			ctx := withManagedDiskChainPaths(context.Background(), func(path string) error {
				if path != head && path != parent {
					return errors.New("image is outside the authorized VM chain")
				}
				return nil
			})
			err := commitSnapshotLayer(ctx, managedSnapshotDeleteOverlay{Path: head, Parent: parent})
			calls, readErr := os.ReadFile(log)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if kind == "ordinary" {
				if err != nil || !strings.Contains(string(calls), "commit") {
					t.Fatalf("ordinary commit: %v, calls=%s", err, calls)
				}
			} else {
				inspections := 1
				if kind == "external parent" || kind == "cycle" {
					inspections = 2
				}
				if err == nil || strings.Contains(string(calls), "commit") || strings.Count(string(calls), "info ") != inspections {
					t.Fatalf("unsafe commit: %v, calls=%s", err, calls)
				}
			}
		})
	}
}

func TestAuthorizedImageInspectionDoesNotConnectToBackingProtocolNative(t *testing.T) {
	qemu, err := exec.LookPath("qemu-img")
	if err != nil {
		t.Skip("qemu-img not installed")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dir := t.TempDir()
	head := filepath.Join(dir, "head.qcow2")
	for _, args := range [][]string{
		{"create", "-f", "qcow2", head, "1M"},
		{"rebase", "-u", "-f", "qcow2", "-F", "qcow2", "-b", "nbd://" + listener.Addr().String() + "/disk", head},
	} {
		if out, err := exec.CommandContext(ctx, qemu, args...).CombinedOutput(); err != nil {
			t.Fatalf("qemu-img %v: %v: %s", args, err, out)
		}
	}
	_, err = observeManagedDiskChainAllowed(ctx, head, func(path string) error {
		if path != head {
			return errors.New("image is outside the authorized VM chain")
		}
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "outside the authorized VM chain") {
		t.Fatalf("unauthorized protocol backing reference accepted: %v", err)
	}
	if err := listener.(*net.TCPListener).SetDeadline(time.Now().Add(25 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	conn, err := listener.Accept()
	if err == nil {
		conn.Close()
		t.Fatal("inspection connected to the unauthorized backing protocol")
	}
	if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
		t.Fatal(err)
	}
}

func TestOrphanSnapshotCaptureInspectsBeforeMapping(t *testing.T) {
	for _, kind := range []string{"external head", "external parent", "protocol parent", "foreign parent", "unregistered parent", "noncanonical parent"} {
		t.Run(kind, func(t *testing.T) {
			l := newOrphanLab(t, true)
			base := lvmVolumePath(lvmTestVG, lvmDiskName(l.vm.ID, 0))
			head := l.layer("snapshot-orphan")
			l.image(base, "")
			l.image(head, base)
			intent, reservation, layout := orphanCaptureForTest(t, l.vm, base, head, nil)
			headInfo := map[string]any{"filename": head, "format": "qcow2", "backing-filename": base}
			baseInfo := map[string]any{"filename": base, "format": "qcow2"}
			sentinel := filepath.Join(t.TempDir(), "unrelated")
			original := []byte("unrelated sentinel")
			if err := os.WriteFile(sentinel, original, 0600); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "external head":
				headInfo["format-specific"] = map[string]any{"data": map[string]any{"data-file": sentinel}}
			case "external parent":
				baseInfo["format-specific"] = map[string]any{"data": map[string]any{"data-file": sentinel}}
			case "protocol parent":
				headInfo["backing-filename"] = "nbd://host.example.test:10809/disk"
				headInfo["full-backing-filename"] = "nbd://host.example.test:10809/disk"
			case "foreign parent":
				headInfo["backing-filename"] = lvmVolumePath(lvmTestVG, lvmDiskName("11111111-1111-4111-8111-111111111111", 0))
			case "unregistered parent":
				headInfo["backing-filename"] = lvmVolumePath("nex_fedcba9876543210fedcba9876543210", lvmDiskName(l.vm.ID, 0))
			case "noncanonical parent":
				headInfo["backing-filename"] = "/dev/" + lvmTestVG + "/../" + lvmTestVG + "/" + filepath.Base(base)
			}
			for key, value := range map[string]any{"VMHOST_HEAD_INFO": headInfo, "VMHOST_PARENT_INFO": baseInfo} {
				body, err := json.Marshal(value)
				if err != nil {
					t.Fatal(err)
				}
				t.Setenv(key, string(body))
			}
			log := filepath.Join(t.TempDir(), "image.log")
			t.Setenv("VMHOST_IMAGE_LOG", log)
			t.Setenv("VMHOST_HEAD", head)
			t.Setenv("VMHOST_PARENT", base)
			t.Setenv("VMHOST_SENTINEL", sentinel)
			fakeCommand(t, "qemu-img", `printf '%s\n' "$*" >> "$VMHOST_IMAGE_LOG"
for last; do :; done
case "$1" in
info) case "$last" in "$VMHOST_HEAD") printf '%s\n' "$VMHOST_HEAD_INFO";; "$VMHOST_PARENT") printf '%s\n' "$VMHOST_PARENT_INFO";; *) exit 3;; esac;;
map) printf tampered > "$VMHOST_SENTINEL"; echo '[{"start":0,"length":65536,"depth":0}]';;
*) exit 4;;
esac`)
			_, err := l.target.ResolveOrphanSnapshot(context.Background(), "move-1", l.vm, layout, reservation, intent, nil, "")
			calls, readErr := os.ReadFile(log)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if err == nil || strings.Contains(string(calls), "map ") || strings.Contains(string(calls), "--backing-chain") || !l.exists(head) {
				t.Fatalf("unsafe capture mapped before authorization: %v, calls=%s", err, calls)
			}
			if got, err := os.ReadFile(sentinel); err != nil || !bytes.Equal(got, original) {
				t.Fatalf("unrelated sentinel changed: %q, %v", got, err)
			}
		})
	}
}

func TestAdoptMigratedVMSharedLVMScopesImageInspection(t *testing.T) {
	for _, kind := range []string{"ordinary", "foreign parent", "unregistered parent", "unrecorded parent", "noncanonical parent", "protocol parent"} {
		t.Run(kind, func(t *testing.T) {
			e := migrationEngine(t)
			vm := managedTestVM()
			vm.NICs, vm.MediaID, vm.Boot.Firmware = nil, "", "bios"
			vm.HostID, vm.Revision = "host-target", 1
			vm.Disks[0].StorageID = "lvm"
			registerOrphanTestLVM(t, e, vm)
			head := lvmVolumePath(lvmTestVG, lvmVolumeName(vm.ID, "snap-current-vda"))
			parent := lvmVolumePath(lvmTestVG, lvmDiskName(vm.ID, 0))
			fakeLVM(t, map[string]bool{filepath.Base(head): true, filepath.Base(parent): true})
			setForTest(t, &managedStorageReadyFn, func(context.Context, protocol.StorageRegistration, uint64) (storageAccess, error) {
				return storageAccess{Path: "/dev/" + lvmTestVG}, nil
			})
			backing := parent
			expected := []string{head, parent}
			switch kind {
			case "foreign parent":
				backing = lvmVolumePath(lvmTestVG, lvmDiskName("11111111-1111-4111-8111-111111111111", 0))
				expected[1] = backing
			case "unregistered parent":
				backing = lvmVolumePath("nex_fedcba9876543210fedcba9876543210", lvmDiskName(vm.ID, 0))
				expected[1] = backing
			case "unrecorded parent":
				backing = lvmVolumePath(lvmTestVG, lvmDiskName(vm.ID, 1))
			case "noncanonical parent":
				backing = "/dev/" + lvmTestVG + "/../" + lvmTestVG + "/" + filepath.Base(parent)
			case "protocol parent":
				backing = "nbd://host.example.test:10809/disk"
			}
			headInfo, err := json.Marshal(map[string]any{"filename": head, "format": "qcow2", "backing-filename": backing, "full-backing-filename": backing})
			if err != nil {
				t.Fatal(err)
			}
			parentInfo, err := json.Marshal(map[string]any{"filename": parent, "format": "qcow2"})
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv("VMHOST_HEAD_INFO", string(headInfo))
			t.Setenv("VMHOST_PARENT_INFO", string(parentInfo))
			t.Setenv("VMHOST_HEAD", head)
			t.Setenv("VMHOST_PARENT", parent)
			log := filepath.Join(t.TempDir(), "native.log")
			t.Setenv("VMHOST_SCOPED_LOG", log)
			fakeCommand(t, "qemu-img", `printf 'image %s\n' "$*" >> "$VMHOST_SCOPED_LOG"
case "$*" in *--backing-chain*) exit 2;; esac
for last; do :; done
case "$last" in "$VMHOST_HEAD") printf '%s\n' "$VMHOST_HEAD_INFO";; "$VMHOST_PARENT") printf '%s\n' "$VMHOST_PARENT_INFO";; *) exit 3;; esac`)
			fakeCommand(t, "virsh", `case "$3" in define|autostart) printf '%s\n' "$3" >> "$VMHOST_SCOPED_LOG";; dominfo) echo 'Autostart: disable';; *) exit 2;; esac`)
			targets, media, drivers := managedTargets(vm)
			layout := MigrationLayout{Spec: vm, Disks: []string{head}, DiskChains: [][]string{expected}, Targets: targets, MediaTarget: media, DriversTarget: drivers}
			_, err = e.AdoptMigratedVM(context.Background(), "scoped-move", vm, layout, nil, nil)
			calls, readErr := os.ReadFile(log)
			if readErr != nil {
				t.Fatalf("native inspection log unavailable: %v (adoption error: %v)", readErr, err)
			}
			if kind == "ordinary" {
				if err != nil || !strings.Contains(string(calls), "define") || strings.Count(string(calls), "image ") != 2 {
					t.Fatalf("ordinary shared-LVM adoption: %v, calls=%s", err, calls)
				}
			} else if err == nil || strings.Contains(string(calls), "define") || strings.Count(string(calls), "image ") != 1 {
				t.Fatalf("unscoped shared-LVM adoption: %v, calls=%s", err, calls)
			}
		})
	}
}

func TestOrphanSnapshotCaptureDistinguishesUnformattedHeadAndParent(t *testing.T) {
	for _, unformatted := range []string{"head", "parent"} {
		t.Run(unformatted, func(t *testing.T) {
			l := newOrphanLab(t, true)
			base := lvmVolumePath(lvmTestVG, lvmDiskName(l.vm.ID, 0))
			head := l.layer("snapshot-orphan")
			l.image(base, "")
			l.image(head, base)
			intent, reservation, layout := orphanCaptureForTest(t, l.vm, base, head, nil)
			t.Setenv("VMHOST_HEAD", head)
			t.Setenv("VMHOST_BASE", base)
			path := head
			if unformatted == "parent" {
				path = base
			}
			t.Setenv("VMHOST_UNFORMATTED", path)
			log := filepath.Join(t.TempDir(), "native.log")
			t.Setenv("VMHOST_CAPTURE_LOG", log)
			fakeCommand(t, "qemu-img", `printf '%s\n' "$*" >> "$VMHOST_CAPTURE_LOG"
for last; do :; done
if [ "$last" = "$VMHOST_UNFORMATTED" ]; then
  echo "qemu-img: Could not open '$last': Image is not in qcow2 format" >&2
  exit 1
fi
test "$1" = info && test "$last" = "$VMHOST_HEAD" || exit 2
printf '{"filename":"%s","format":"qcow2","backing-filename":"%s"}' "$last" "$VMHOST_BASE"`)
			out, err := l.target.ResolveOrphanSnapshot(context.Background(), "move-1", l.vm, layout, reservation, intent, nil, "")
			if unformatted == "head" {
				if err != nil || out.Outcome != "failed-before-effects" || l.exists(head) {
					t.Fatalf("unformatted capture head: outcome=%s err=%v exists=%v", out.Outcome, err, l.exists(head))
				}
			} else if err == nil || !l.exists(head) {
				t.Fatalf("unformatted parent discarded a formatted head: %v, exists=%v", err, l.exists(head))
			}
			calls, err := os.ReadFile(log)
			if err != nil || strings.Contains(string(calls), "map ") {
				t.Fatalf("unformatted chain was mapped: %v, calls=%s", err, calls)
			}
		})
	}
}
