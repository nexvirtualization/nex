//go:build fixturegen

// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// TestGenerateV098BackupFixtures writes testdata/backup-repository/v098 with the code that wrote
// 0.9.8 repositories: BuildBackupManifest, the repository backend's Publish and the application
// manifest builder. The tree is committed once and never regenerated, so the test refuses to run
// over an existing one. Generation requires qemu-img and qemu-io.
//
//	go test -tags fixturegen -run TestGenerateV098BackupFixtures ./internal/agent
//
// Every image is a sparse qcow2 (4 KiB clusters) as large as its captured definition, 1 GiB,
// whose first bytes follow a known pattern:
//
//	bios-full    vda: 0xa1 in [0,128K)
//	uefi-full    vda: 0xa2 in [0,128K); nvram is 64 KiB of 0xe1; swtpm.tar holds one small file
//	chain root   vda: 0xb0 in [0,256K), vdb: 0xc0 in [0,256K)
//	chain inc 1  vda: 0xb1 in [64K,128K), vdb: 0xc1 in [128K,192K), backed by the root
//	chain inc 2  vda: 0xb2 in [128K,192K), vdb: 0xc2 in [0,64K), backed by incremental 1
func TestGenerateV098BackupFixtures(t *testing.T) {
	generateBackupFixtures(t, "v098", "pt-fixture-", "pt-fixture-app-v2", "pt-fixture-app-v4")
}

// TestGenerateV1BackupFixtures writes testdata/backup-repository/v1 using the first v1
// writers and the v098 disk patterns and point set. Never regenerate committed fixtures.
//
//	go test -tags fixturegen -run TestGenerateV1BackupFixtures ./internal/agent
func TestGenerateV1BackupFixtures(t *testing.T) {
	generateBackupFixtures(t, "v1", "pt-v1-", "pt-v1-app", "pt-v1-swarm-app")
}

// go test -tags fixturegen -run '^TestGenerateBackupReferencesFixture$' ./internal/agent
func TestGenerateBackupReferencesFixture(t *testing.T) {
	dest := filepath.Join("testdata", "backup-repository", "references")
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatalf("%s already exists or cannot be checked", dest)
	}
	mount := t.TempDir()
	s, backend := fixtureStore(t, mount)
	g := fixtureGen{t: t, backend: backend, work: t.TempDir()}
	spec := fixtureVMSpec("00000000-0000-4000-8000-000000000003", "fixture-references", false, 1)
	spec.NICs = []protocol.VMNIC{{ID: "00000000-0000-4000-8000-000000000001", NetworkID: "net-lan", Model: "virtio", MAC: "52:54:00:ab:cd:01"}}
	writeAppliedClusterStorage(t, s, protocol.StorageRegistration{ID: spec.Disks[0].StorageID, Name: "Local", Kind: "local", HostID: spec.HostID, ClusterID: fixtureCluster, Path: t.TempDir()})
	dir := filepath.Join(s.dir, vmhost.JournalDir)
	writeManagedJournal(t, dir, "net-lan-op", protocol.Command{OperationID: "net-lan-op", Kind: "network-register", Network: &protocol.NetworkRegistration{ID: "net-lan", Name: "LAN", Kind: "bridge", Source: "br0", ClusterID: fixtureCluster, HostID: spec.HostID}})
	image := g.disk("bios", "vda.qcow2", "", map[int]int{0: 0xa3})
	disks := []protocol.BackupDiskArtifact{g.artifact("vda", "vda.qcow2", image)}
	const id = "pt-references"
	manifest := g.manifest(id, spec, protocol.BackupCaptureStopped, time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC), disks, nil)
	var notes []protocol.BackupAdvisory
	manifest.References, notes = backupReferences(t.Context(), s, vmhost.NewManaged(dir), spec)
	if len(notes) != 0 {
		t.Fatalf("fixture references: %+v", notes)
	}
	g.publish(fixtureVMPath(spec, id), manifest, map[string]string{"vda.qcow2": image})
	copyFixtureTree(t, mount, dest)
}

// generateBackupFixtures writes the testdata/backup-repository/<name> tree: the point IDs of the
// VM scenarios begin with prefix, and the two application points are plain and Swarm-networked.
func generateBackupFixtures(t *testing.T, name, prefix, appPoint, swarmAppPoint string) {
	dest := filepath.Join("testdata", "backup-repository", name)
	if _, err := os.Stat(dest); err == nil {
		t.Fatalf("%s exists: fixtures are committed once and never regenerated", dest)
	}
	for _, tool := range []string{"qemu-img", "qemu-io"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is needed to write fixture disks", tool)
		}
	}
	mount := t.TempDir()
	_, backend := fixtureStore(t, mount)
	g := fixtureGen{t: t, backend: backend, work: t.TempDir(), prefix: prefix}

	g.biosFull()
	g.uefiFull()
	g.chain()
	g.app("fixture-app", "00000000-0000-4000-8000-0000000000f1", appPoint, false)
	g.app("fixture-swarm-app", "00000000-0000-4000-8000-0000000000f2", swarmAppPoint, true)

	if err := os.MkdirAll(dest, 0755); err != nil {
		t.Fatal(err)
	}
	copyFixtureTree(t, mount, dest)
}

// TestRepairBackupFixtures grows undersized images from 1 MiB to the declared 1 GiB,
// preserving backing files and checking content with qemu-img compare. It restores the
// tpm2/ folder required by the v098 firmware archive layout. Only file sizes, digests
// and parent manifest digests change in the manifests. Repeating the repair has no effect.
//
//	go test -tags fixturegen -run TestRepairBackupFixtures ./internal/agent
func TestRepairBackupFixtures(t *testing.T) {
	for _, tool := range []string{"qemu-img", "qemu-io"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is needed to repair fixture disks", tool)
		}
	}
	repairBackupFixture(t, "v098", true)
	repairBackupFixture(t, "v1", false)
}

func repairBackupFixture(t *testing.T, name string, archives bool) {
	root := filepath.Join("testdata", "backup-repository", name)
	original := t.TempDir()
	copyFixtureTree(t, root, original)
	g := fixtureGen{t: t, work: t.TempDir()}
	_, firmware := g.firmware("repair")
	var points []protocol.BackupManifest
	files := map[string]string{} // by point ID: its manifest file
	err := filepath.WalkDir(filepath.Join(root, fixtureSite, fixtureCluster, "vms"), func(file string, entry fs.DirEntry, err error) error {
		if err != nil || entry.Name() != "manifest.json" {
			return err
		}
		raw, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		var manifest protocol.BackupManifest
		if err := json.Unmarshal(raw, &manifest); err != nil {
			return err
		}
		points, files[manifest.RecoveryPointID] = append(points, manifest), file
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// A chain's parent first, so its child records the parent's new digest.
	depth := func(m protocol.BackupManifest) int {
		if m.CBT == nil {
			return 0
		}
		return m.CBT.Depth
	}
	slices.SortFunc(points, func(a, b protocol.BackupManifest) int { return depth(a) - depth(b) })
	digests := map[string]string{}
	for _, manifest := range points {
		file := files[manifest.RecoveryPointID]
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		replace := func(old, new string) {
			if bytes.Count(raw, []byte(old)) != 1 {
				t.Fatalf("%s holds %q %d times", file, old, bytes.Count(raw, []byte(old)))
			}
			raw = bytes.Replace(raw, []byte(old), []byte(new), 1)
		}
		spec, err := manifest.Spec()
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Dir(file)
		for i, disk := range manifest.Disks {
			image := filepath.Join(dir, disk.Filename)
			// Growing an image over a backing file zeroes the new area in megabytes of tables, so
			// the backing file is taken off for the resize and put back as it was.
			var info struct {
				Backing string `json:"backing-filename"`
			}
			out, err := exec.Command("qemu-img", "info", "--output=json", image).Output()
			if err != nil || json.Unmarshal(out, &info) != nil {
				t.Fatalf("qemu-img info %s: %v", image, err)
			}
			if info.Backing != "" {
				g.run("qemu-img", "rebase", "-u", "-f", "qcow2", "-b", "", image)
			}
			g.run("qemu-img", "resize", "-q", "-f", "qcow2", image, fmt.Sprintf("%dG", spec.Disks[i].SizeGiB))
			if info.Backing != "" {
				g.run("qemu-img", "rebase", "-u", "-f", "qcow2", "-F", "qcow2", "-b", info.Backing, image)
			}
			rel, err := filepath.Rel(root, image)
			if err != nil {
				t.Fatal(err)
			}
			g.run("qemu-img", "compare", "-q", filepath.Join(original, rel), image)
			sum, size := g.digest(image)
			replace(fmt.Sprintf(`"size":%d,"sha256":"%s"`, disk.Size, disk.SHA256), fmt.Sprintf(`"size":%d,"sha256":"%s"`, size, sum))
		}
		for _, fw := range manifest.Firmware {
			if fw.Kind != "swtpm" || !archives {
				continue
			}
			archive, err := os.ReadFile(firmware["swtpm.tar"])
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, fw.Filename), archive, 0644); err != nil {
				t.Fatal(err)
			}
			sum, size := g.digest(filepath.Join(dir, fw.Filename))
			replace(fmt.Sprintf(`"sha256":"%s","size":%d`, fw.SHA256, fw.Size), fmt.Sprintf(`"sha256":"%s","size":%d`, sum, size))
		}
		if manifest.CBT != nil && manifest.CBT.ParentID != "" {
			replace(`"parent_sha256":"`+manifest.CBT.ParentSHA256+`"`, `"parent_sha256":"`+digests[manifest.CBT.ParentID]+`"`)
		}
		if err := os.WriteFile(file, raw, 0644); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		digests[manifest.RecoveryPointID] = hex.EncodeToString(sum[:])
	}
}

type fixtureGen struct {
	t       *testing.T
	backend backupRepositoryStorage
	work    string
	prefix  string // begins every VM point ID
}

func (g fixtureGen) run(name string, args ...string) {
	g.t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		g.t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
}

// disk writes a 1 GiB qcow2 at <work>/<dir>/<name>, over backing when given (a path relative to
// the image, as the capture records it), and fills each range of pattern with its byte.
func (g fixtureGen) disk(dir, name, backing string, pattern map[int]int) string {
	g.t.Helper()
	if err := os.MkdirAll(filepath.Join(g.work, dir), 0755); err != nil {
		g.t.Fatal(err)
	}
	image := filepath.Join(g.work, dir, name)
	args := []string{"create", "-f", "qcow2", "-o", "cluster_size=4096"}
	if backing != "" {
		args = append(args, "-b", backing, "-F", "qcow2")
	}
	g.run("qemu-img", append(args, image, "1G")...)
	for offsetKiB, fill := range pattern {
		g.run("qemu-io", "-f", "qcow2", "-c", fmt.Sprintf("write -P 0x%x %dk 64k", fill, offsetKiB), image)
	}
	return image
}

func (g fixtureGen) artifact(target, filename, file string) protocol.BackupDiskArtifact {
	g.t.Helper()
	sum, size := g.digest(file)
	return protocol.BackupDiskArtifact{Target: target, Filename: filename, Format: "qcow2", Size: size, SHA256: sum}
}

func (g fixtureGen) digest(file string) (string, int64) {
	g.t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		g.t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), int64(len(raw))
}

// firmware writes the NVRAM file and the TPM archive as capture stages them.
func (g fixtureGen) firmware(dir string) ([]protocol.BackupFirmwareArtifact, map[string]string) {
	g.t.Helper()
	if err := os.MkdirAll(filepath.Join(g.work, dir), 0755); err != nil {
		g.t.Fatal(err)
	}
	nvram := filepath.Join(g.work, dir, "nvram")
	if err := os.WriteFile(nvram, bytes.Repeat([]byte{0xe1}, 64<<10), 0600); err != nil {
		g.t.Fatal(err)
	}
	var archive bytes.Buffer
	tw := tar.NewWriter(&archive)
	state := []byte("fixture swtpm state\n")
	for _, header := range []*tar.Header{
		{Name: "swtpm-tree/", Typeflag: tar.TypeDir, Mode: 0750},
		{Name: "swtpm-tree/tpm2/", Typeflag: tar.TypeDir, Mode: 0750},
		{Name: "swtpm-tree/tpm2/tpm2-00.permall", Typeflag: tar.TypeReg, Mode: 0640, Size: int64(len(state))},
	} {
		header.ModTime = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
		if err := tw.WriteHeader(header); err != nil {
			g.t.Fatal(err)
		}
		if header.Size > 0 {
			if _, err := tw.Write(state); err != nil {
				g.t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		g.t.Fatal(err)
	}
	swtpm := filepath.Join(g.work, dir, "swtpm.tar")
	if err := os.WriteFile(swtpm, archive.Bytes(), 0600); err != nil {
		g.t.Fatal(err)
	}
	var artifacts []protocol.BackupFirmwareArtifact
	for _, fw := range []struct{ kind, name, file string }{{"nvram", "nvram", nvram}, {"swtpm", "swtpm.tar", swtpm}} {
		sum, size := g.digest(fw.file)
		artifacts = append(artifacts, protocol.BackupFirmwareArtifact{Kind: fw.kind, Filename: fw.name, SHA256: sum, Size: size})
	}
	return artifacts, map[string]string{"nvram": nvram, "swtpm.tar": swtpm}
}

func fixtureVMSpec(id, name string, uefi bool, disks int) protocol.VMCreateSpec {
	spec := protocol.VMCreateSpec{
		ID: id, ClusterID: fixtureCluster, HostID: "host-fixture-a", Name: name, GuestOS: "linux",
		CPU: protocol.VMCPU{Count: 2, Model: "host-model"}, Memory: protocol.VMMemory{Mode: "dedicated", SizeMiB: 512},
		Boot: protocol.VMBoot{Firmware: "bios"},
	}
	if uefi {
		spec.Boot = protocol.VMBoot{Firmware: "uefi", Machine: "q35", TPM: protocol.TPM20}
	}
	for i := range disks {
		spec.Disks = append(spec.Disks, protocol.VMDisk{StorageID: "storage-fixture-1", Name: fmt.Sprintf("disk%d", i), SizeGiB: 1, Bus: "virtio", BootOrder: i + 1})
	}
	return spec
}

// manifest builds a VM point's manifest as the stopped and online captures do.
func (g fixtureGen) manifest(pointID string, spec protocol.VMCreateSpec, consistency string, capturedAt time.Time, disks []protocol.BackupDiskArtifact, firmware []protocol.BackupFirmwareArtifact) protocol.BackupManifest {
	g.t.Helper()
	heads := sha256.New()
	for _, disk := range disks {
		fmt.Fprintf(heads, "%s\x00/var/lib/nex/vms/%s/%s.qcow2\x00", disk.Target, spec.ID, disk.Target)
	}
	manifest, err := vmhost.BuildBackupManifest(pointID, fixtureRepo, fixtureCluster, spec.ID, spec.Name, consistency, hex.EncodeToString(heads.Sum(nil)), spec, disks, firmware)
	if err != nil {
		g.t.Fatal(err)
	}
	manifest.CapturedAt = capturedAt
	return manifest
}

func (g fixtureGen) publish(pointPath string, manifest protocol.BackupManifest, stage map[string]string) string {
	g.t.Helper()
	digest, err := g.backend.Publish(context.Background(), pointPath, manifest, stage)
	if err != nil {
		g.t.Fatalf("publish %s: %v", pointPath, err)
	}
	return digest
}

func fixtureVMPath(spec protocol.VMCreateSpec, pointID string) string {
	return path.Join(fixtureSite, fixtureCluster, "vms", protocol.BackupNameSegment(spec.Name, spec.ID), pointID)
}

// biosFull is a stopped BIOS VM with one disk and no firmware files: manifest version 1.
func (g fixtureGen) biosFull() {
	spec := fixtureVMSpec("vm-fixture-1", "fixture-bios", false, 1)
	image := g.disk("bios", "vda.qcow2", "", map[int]int{0: 0xa1, 64: 0xa1})
	disks := []protocol.BackupDiskArtifact{g.artifact("vda", "vda.qcow2", image)}
	id := g.prefix + "bios-full"
	manifest := g.manifest(id, spec, protocol.BackupCaptureStopped, time.Date(2026, 11, 1, 2, 0, 0, 0, time.UTC), disks, nil)
	g.publish(fixtureVMPath(spec, id), manifest, map[string]string{"vda.qcow2": image})
}

// uefiFull is a stopped UEFI VM with a TPM: manifest version 1 with an NVRAM file and a TPM archive.
func (g fixtureGen) uefiFull() {
	spec := fixtureVMSpec("vm-fixture-2", "fixture-uefi", true, 1)
	image := g.disk("uefi", "vda.qcow2", "", map[int]int{0: 0xa2, 64: 0xa2})
	disks := []protocol.BackupDiskArtifact{g.artifact("vda", "vda.qcow2", image)}
	firmware, files := g.firmware("uefi")
	id := g.prefix + "uefi-full"
	manifest := g.manifest(id, spec, protocol.BackupCaptureStopped, time.Date(2026, 11, 2, 2, 0, 0, 0, time.UTC), disks, firmware)
	files["vda.qcow2"] = image
	g.publish(fixtureVMPath(spec, id), manifest, files)
}

// chain is an online UEFI VM with two disks backed up three times: a full and two incrementals,
// manifest version 3 at checkpoint depths 0, 1 and 2, as the incremental capture publishes them.
func (g fixtureGen) chain() {
	spec := fixtureVMSpec("vm-fixture-3", "fixture-chain", true, 2)
	generations := []struct {
		id      string
		pattern map[string]map[int]int // by disk name: offset in KiB to fill byte
	}{
		{g.prefix + "chain-0", map[string]map[int]int{"vda": {0: 0xb0, 64: 0xb0, 128: 0xb0, 192: 0xb0}, "vdb": {0: 0xc0, 64: 0xc0, 128: 0xc0, 192: 0xc0}}},
		{g.prefix + "chain-1", map[string]map[int]int{"vda": {64: 0xb1}, "vdb": {128: 0xc1}}},
		{g.prefix + "chain-2", map[string]map[int]int{"vda": {128: 0xb2}, "vdb": {0: 0xc2}}},
	}
	firmware, firmwareFiles := g.firmware("chain")
	var parentID, parentSHA string
	for depth, gen := range generations {
		var disks []protocol.BackupDiskArtifact
		files := map[string]string{"nvram": firmwareFiles["nvram"], "swtpm.tar": firmwareFiles["swtpm.tar"]}
		heads := map[string]string{}
		for _, target := range []string{"vda", "vdb"} {
			backing := ""
			if depth > 0 {
				backing = "../" + parentID + "/" + target + ".qcow2"
			}
			image := g.disk(gen.id, target+".qcow2", backing, gen.pattern[target])
			disks = append(disks, g.artifact(target, target+".qcow2", image))
			files[target+".qcow2"] = image
			head := sha256.Sum256([]byte("fixture source head " + gen.id + " " + target))
			heads[target] = hex.EncodeToString(head[:])
		}
		sources := make([]vmhost.BackupDiskSource, len(disks))
		for i, disk := range disks {
			sources[i] = vmhost.BackupDiskSource{Target: disk.Target, Source: "/var/lib/nex/vms/" + spec.ID + "/" + disk.Target + ".qcow2", Bytes: 1 << 30}
		}
		manifest := g.manifest(gen.id, spec, protocol.BackupCaptureOnline, time.Date(2026, 11, 3+depth, 2, 0, 0, 0, time.UTC), disks, firmware)
		manifest.PolicyID = "policy-fixture-1"
		manifest.DiskIdentitySHA256 = backupCBTDiskIdentity(spec, sources)
		// The v098 tree holds source_journal_sha256 from the code of its day; Core writes disk_generation.
		manifest.CBT = &protocol.BackupCBT{
			DiskGeneration: 1, SourceHeads: heads,
			Checkpoint: fmt.Sprintf("nex-cbt-fixture-%d", depth), RootID: generations[0].id, Depth: depth,
		}
		if depth > 0 {
			manifest.CBT.ParentID, manifest.CBT.ParentSHA256 = parentID, parentSHA
		}
		if err := manifest.Valid(); err != nil {
			g.t.Fatal(err)
		}
		parentSHA = g.publish(fixtureVMPath(spec, gen.id), manifest, files)
		parentID = gen.id
	}
}

// app publishes an application point: manifest version 2, or 4 when the application attaches a
// custom Docker Swarm network. One host folder, CONFIG, is read into volumes/config.tar.
func (g fixtureGen) app(name, appID, pointID string, swarm bool) {
	app := backupTestApplication(appID, name)
	app.Settings.Answers = map[string]string{"PORT": "8080", "SECRET": "fixture-answer"}
	if swarm {
		app.Settings.SwarmNetworks = []protocol.AppSwarmAttachment{{NetworkID: "00000000-0000-4000-8000-0000000000f4", Aliases: []string{"fixture-alias"}}}
	}
	var archive bytes.Buffer
	tw := tar.NewWriter(&archive)
	body := []byte("fixture application folder " + name + "\n")
	header := &tar.Header{Name: "settings.conf", Typeflag: tar.TypeReg, Mode: 0640, Size: int64(len(body)), ModTime: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)}
	if err := tw.WriteHeader(header); err != nil {
		g.t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		g.t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		g.t.Fatal(err)
	}
	file := filepath.Join(g.work, pointID+".tar")
	if err := os.WriteFile(file, archive.Bytes(), 0600); err != nil {
		g.t.Fatal(err)
	}
	sum, size := g.digest(file)
	folder := appBackupFolder{volume: protocol.BackupAppVolume{
		Variable: "CONFIG", Label: "Configuration", Storage: protocol.AppStorageHost, Filename: protocol.BackupAppVolumeFilename("CONFIG"),
	}}
	run := protocol.BackupRun{RecoveryPointID: pointID, RepositoryID: fixtureRepo, PolicyID: "policy-fixture-1"}
	manifest, err := buildAppBackupManifest(run, fixtureCluster, app, protocol.BackupCaptureStopped, []appBackupFolder{folder},
		map[string]vmhost.AppFolderCopy{"CONFIG": {SHA256: sum, Bytes: size, Files: 1}})
	if err != nil {
		g.t.Fatal(err)
	}
	manifest.CapturedAt = time.Date(2026, 11, 6, 2, 0, 0, 0, time.UTC)
	pointPath := path.Join(fixtureSite, fixtureCluster, "apps", protocol.BackupNameSegment(name, appID), pointID)
	g.publish(pointPath, manifest, map[string]string{protocol.BackupAppVolumeFilename("CONFIG"): file})
}
