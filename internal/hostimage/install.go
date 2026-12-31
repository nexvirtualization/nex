// SPDX-License-Identifier: AGPL-3.0-only
package hostimage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	// DataMDName is the md array name and /dev/md/<name> link of a mirrored nex-data.
	DataMDName = "nex-data"
	// DataIndex is the partition number of nex-data on every disk.
	DataIndex = 6
	// SlotA is the slot an install writes; slot B is laid out empty.
	SlotA = "a"
	// etcUpper is where the persistent /etc overlay keeps its upper layer, relative to the data volume
	// (which the host mounts as /var).
	etcUpper = "lib/nex/etc/upper"
	etcWork  = "lib/nex/etc/work"
	// releaseRecords is where the host keeps the signed manifest of each base it can boot, relative to the
	// data volume (vmhost's layers directory /var/lib/nex/layers, then releases/<label>-<sequence>).
	releaseRecords = "lib/nex/layers/releases"
)

// mountBase is where transient mounts of the installer and the slot writer live; tests replace it.
var (
	mountBase      = "/run/nex"
	mdDevDir       = "/dev/md"
	mountInfoPath  = "/proc/self/mountinfo"
	swapsPath      = "/proc/swaps"
	installRelease = ReadRelease
	installDisk    = OpenDisk
)

func mdDevice() string { return filepath.Join(mdDevDir, DataMDName) }

// Options select the disks and inputs of Install and Repair.
type Options struct {
	Layout   string
	Disks    []string
	ImageDir string
	EtcSeed  string // Install only: tree copied into the /etc overlay upper layer
	// SignedManifest and SignedManifestSig are the release-key signed manifest.json and its raw 64-byte
	// signature, which the installer keeps on nex-data so that, once an update has made this release the
	// fallback slot, the storage boot-compatibility proof can verify it. Install only; both or neither.
	SignedManifest    string
	SignedManifestSig string
}

// Install wipes the disks, lays the GPT on each, builds nex-data (md RAID1 for the raid1 layout),
// writes slot A with its hash tree, converges every ESP and seeds /etc. Slot B stays empty. Nothing
// is written before the release and the disks have been validated.
func (w *Writer) Install(ctx context.Context, o Options) error {
	signed, err := readSignedManifest(o)
	if err != nil {
		return err
	}
	rel, disks, err := w.open(o)
	if err != nil {
		return err
	}
	if signed != nil && (signed.Label != rel.Manifest.Label || signed.Sequence != rel.Manifest.Sequence || signed.RootHash != rel.Manifest.RootHash) {
		closeAll(disks)
		return errors.New("the signed manifest does not describe the release being installed")
	}
	defer closeAll(disks)
	for _, d := range disks {
		w.logf("laying out %s", d.Path)
		if err = LayDisk(ctx, w.Runner, d, o.Layout); err != nil {
			return err
		}
	}
	if err = w.makeData(ctx, disks, o.Layout); err != nil {
		return err
	}
	if err = w.finishDisks(ctx, disks, rel); err != nil {
		return err
	}
	return w.seedEtc(ctx, disks, o, rel, signed)
}

// signedManifest is the release-key signed manifest the installer keeps for the slot it writes. The host
// verifies the signature when it needs the proof (nexupdate); here only the identity is checked, so a
// manifest of another release is refused before any disk is touched.
type signedManifest struct {
	raw, sig []byte
	Label    string
	Sequence int
	RootHash string
}

// readSignedManifest loads Options.SignedManifest and SignedManifestSig; nil when neither is given.
func readSignedManifest(o Options) (*signedManifest, error) {
	if o.SignedManifest == "" && o.SignedManifestSig == "" {
		return nil, nil
	}
	if o.SignedManifest == "" || o.SignedManifestSig == "" {
		return nil, errors.New("the signed manifest and its signature are given together")
	}
	s := &signedManifest{}
	var err error
	if s.raw, err = os.ReadFile(o.SignedManifest); err != nil {
		return nil, err
	}
	if s.sig, err = os.ReadFile(o.SignedManifestSig); err != nil {
		return nil, err
	}
	if len(s.sig) != 64 {
		return nil, errors.New("the manifest signature is not a raw 64-byte Ed25519 signature")
	}
	var m struct {
		Label      string `json:"label"`
		Sequence   int    `json:"sequence"`
		Components []struct {
			Kind           string `json:"kind"`
			VerityRootHash string `json:"verity_root_hash"`
		} `json:"components"`
	}
	if err = json.Unmarshal(s.raw, &m); err != nil {
		return nil, fmt.Errorf("signed manifest: %w", err)
	}
	s.Label, s.Sequence = m.Label, m.Sequence
	for _, c := range m.Components {
		if c.Kind == "slot-image" {
			if s.RootHash != "" {
				return nil, errors.New("signed manifest: more than one slot-image component")
			}
			s.RootHash = c.VerityRootHash
		}
	}
	return s, nil
}

// Repair re-lays everything except nex-data on each disk (GPT entries 1-5 are wiped and rewritten,
// entry 6 keeps its GUID, position and content), writes slot A and converges the ESPs. The data
// volume is never formatted, assembled or written.
func (w *Writer) Repair(ctx context.Context, o Options) error {
	if o.EtcSeed != "" || o.SignedManifest != "" || o.SignedManifestSig != "" {
		return errors.New("repair keeps /etc and nex-data: no /etc seed or signed manifest is accepted")
	}
	rel, disks, err := w.open(o)
	if err != nil {
		return err
	}
	defer closeAll(disks)
	tables := make([]*Table, len(disks))
	for i, d := range disks {
		if tables[i], err = repairTable(d, o.Layout); err != nil {
			return err
		}
	}
	for i, d := range disks {
		w.logf("re-laying %s, keeping %s", d.Path, DataLabel)
		if err = d.relay(ctx, w.Runner, tables[i]); err != nil {
			return err
		}
	}
	return w.finishDisks(ctx, disks, rel)
}

// open validates the options and opens the release and the disks for writing.
func (w *Writer) open(o Options) (*Release, []*Disk, error) {
	if err := ValidateLayout(o.Layout, len(o.Disks)); err != nil {
		return nil, nil, err
	}
	w.logf("verifying the release in %s", o.ImageDir)
	rel, err := installRelease(o.ImageDir)
	if err == nil {
		err = w.checkRelease(rel)
	}
	if err != nil {
		return nil, nil, err
	}
	var disks []*Disk
	for _, p := range o.Disks {
		d, err := installDisk(p, true)
		if err == nil {
			var plan []Planned
			plan, err = Plan(d.Size, o.Layout)
			if err == nil && (rel.Manifest.Files["root.erofs"].Size > plan[1].Size ||
				rel.Manifest.Files["root.verity"].Size > plan[2].Size) {
				err = fmt.Errorf("release (%d + %d bytes) does not fit slot a (%d + %d bytes)",
					rel.Manifest.Files["root.erofs"].Size, rel.Manifest.Files["root.verity"].Size,
					plan[1].Size, plan[2].Size)
			}
			for _, prior := range disks {
				if err == nil && sameDisk(prior, d) {
					err = fmt.Errorf("disk %s is listed twice (also %s)", p, prior.Path)
				}
			}
		}
		if err != nil {
			closeAll(disks)
			if d != nil {
				d.Close()
			}
			return nil, nil, fmt.Errorf("%s: %w", p, err)
		}
		disks = append(disks, d)
	}
	if err = validateOffline(disks); err != nil {
		closeAll(disks)
		return nil, nil, err
	}
	return rel, disks, nil
}

// validateOffline observes kernel identities, not mount source names (which may be aliases,
// UUIDs or /dev/root). Any holder means the disk is in use, even if that holder is not mounted.
func validateOffline(disks []*Disk) error {
	devices := map[string]string{}
	for _, d := range disks {
		if !d.block {
			continue
		}
		nodes := []string{d.sysPath}
		children, err := os.ReadDir(d.sysPath)
		if err != nil {
			return fmt.Errorf("%s: inspect disk: %w", d.Path, err)
		}
		for _, child := range children {
			if !child.IsDir() {
				continue
			}
			node := filepath.Join(d.sysPath, child.Name())
			if _, err := os.Stat(filepath.Join(node, "partition")); err == nil {
				nodes = append(nodes, node)
			} else if !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("%s: inspect partition: %w", d.Path, err)
			}
		}
		for _, node := range nodes {
			dev, err := os.ReadFile(filepath.Join(node, "dev"))
			if err != nil {
				return fmt.Errorf("%s: inspect device identity: %w", d.Path, err)
			}
			devices[strings.TrimSpace(string(dev))] = d.Path
			holders, err := os.ReadDir(filepath.Join(node, "holders"))
			if err != nil {
				return fmt.Errorf("%s: inspect holders: %w", d.Path, err)
			}
			if len(holders) != 0 {
				return fmt.Errorf("%s: in use by holder %s", d.Path, holders[0].Name())
			}
		}
	}
	if len(devices) == 0 {
		return nil
	}
	mounts, err := os.ReadFile(mountInfoPath)
	if err != nil {
		return fmt.Errorf("inspect mounts: %w", err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(mounts)), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			return errors.New("cannot inspect malformed mountinfo")
		}
		if disk := devices[fields[2]]; disk != "" {
			return fmt.Errorf("%s: in use by mount %s", disk, fields[4])
		}
	}
	swaps, err := os.ReadFile(swapsPath)
	if err != nil {
		return fmt.Errorf("inspect swap: %w", err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(swaps)), "\n")[1:] {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			return errors.New("cannot inspect malformed swaps")
		}
		path := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(fields[0])
		f, err := os.Open(path)
		if err != nil {
			// A swap file lives on a mounted filesystem, which the mount check above already covers.
			// /proc/swaps is not namespaced, so inside a container it can name a host file we cannot see.
			if fields[1] == "file" && errors.Is(err, os.ErrNotExist) {
				continue
			}
			return fmt.Errorf("inspect swap %s: %w", path, err)
		}
		st, err := diskFileInfo(f)
		f.Close()
		if err != nil {
			return fmt.Errorf("inspect swap %s: %w", path, err)
		}
		if st.Mode()&os.ModeDevice != 0 && st.Mode()&os.ModeCharDevice == 0 {
			if stat, ok := st.Sys().(*syscall.Stat_t); ok {
				if disk := devices[deviceNumber(stat.Rdev)]; disk != "" {
					return fmt.Errorf("%s: in use by swap %s", disk, path)
				}
			} else {
				return fmt.Errorf("inspect swap %s: no block device identity", path)
			}
		}
	}
	return nil
}

func closeAll(disks []*Disk) {
	for _, d := range disks {
		d.Close()
	}
}

// repairTable plans the GPT of a repaired disk: the existing nex-data entry is carried over unchanged.
func repairTable(d *Disk, layout string) (*Table, error) {
	old, err := d.ReadTable()
	if err != nil {
		return nil, fmt.Errorf("%s: nothing to repair: %w", d.Path, err)
	}
	data, ok := old.Find(DataLabel)
	if !ok || data.Index != DataIndex {
		return nil, fmt.Errorf("%s: no %s partition %d to keep", d.Path, DataLabel, DataIndex)
	}
	plan, err := Plan(d.Size, layout)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", d.Path, err)
	}
	want := plan[DataIndex-1]
	if old.Offset(data) != want.Offset || old.SectorSize != d.SectorSize {
		return nil, fmt.Errorf("%s: the existing %s does not start where the image layout puts it (%d, not %d); repair cannot keep it",
			d.Path, DataLabel, old.Offset(data), want.Offset)
	}
	if t := mustGUID(want.Type); data.Type != t {
		return nil, fmt.Errorf("%s: %s is not a %s partition for layout %s", d.Path, DataLabel, typeNames[want.Type], layout)
	}
	t := tableFor(slices.Concat(plan[:DataIndex-1], plan[DataIndex:]), d.SectorSize)
	t.DiskID = old.DiskID
	t.Parts = append(t.Parts, data)
	return t, nil
}

// relay replaces the partition table with t, wiping the signatures of every partition except nex-data.
func (d *Disk) relay(ctx context.Context, r Runner, t *Table) error {
	for _, p := range t.Parts {
		if p.Label == DataLabel {
			continue
		}
		off, size := t.Offset(p), t.Size(p)
		for _, g := range [][2]int64{{off, MiB}, {off + size - MiB, MiB}} {
			if err := d.zero(g[0], g[1]); err != nil {
				return fmt.Errorf("%s: wipe: %w", d.Path, err)
			}
		}
	}
	if err := d.WriteTable(t); err != nil {
		return err
	}
	if err := d.Reread(); err != nil {
		return err
	}
	if err := r.Run(ctx, "udevadm", "settle"); err != nil {
		return err
	}
	return waitNodes(ctx, d, len(t.Parts))
}

// makeData formats nex-data: ext4 on the partition, or ext4 on a new md RAID1 over every disk's partition.
func (w *Writer) makeData(ctx context.Context, disks []*Disk, layout string) error {
	dev := NodeName(disks[0].Path, DataIndex)
	if layout == LayoutRAID1 {
		// No --assume-clean: the members hold whatever the disks held before, so the two copies of every block that was
		// never written differ and a scrub would report them as mismatches. The initial resync makes them identical; it
		// runs in the background and carries on at the first boot when the installer stops the array before it ends.
		args := []string{"--create", mdDevice(), "--run", "--level=1", "--metadata=1.2",
			"--name=" + DataMDName, "--bitmap=internal", "--raid-devices=" + strconv.Itoa(len(disks))}
		for _, d := range disks {
			args = append(args, NodeName(d.Path, DataIndex))
		}
		w.logf("creating the %s mirror over %d disks", DataMDName, len(disks))
		if err := w.Runner.Run(ctx, "mdadm", args...); err != nil {
			return err
		}
		dev = mdDevice()
		if err := waitPath(ctx, dev, 30*time.Second); err != nil {
			return err
		}
	}
	w.logf("creating the %s file system on %s", DataLabel, dev)
	return w.Runner.Run(ctx, "mkfs.ext4", "-F", "-q", "-L", DataLabel, dev)
}

// finishDisks formats the boot partitions, writes slot A on every disk in WriteSlot's order, writes each boot partition
// through the boot method and makes the disk start from it.
func (w *Writer) finishDisks(ctx context.Context, disks []*Disk, rel *Release) error {
	m := w.method()
	for _, d := range disks {
		if err := w.Runner.Run(ctx, "mkfs.fat", "-F", "32", "-n", "NEXESP", NodeName(d.Path, ESPIndex)); err != nil {
			return err
		}
	}
	if err := w.WriteSlot(ctx, disks, SlotA, rel, ""); err != nil {
		return err
	}
	for _, d := range disks {
		node := NodeName(d.Path, ESPIndex)
		w.logf("writing the %s boot partition %s", m.Name(), node)
		if err := w.WithESP(ctx, node, func(root string) error {
			if err := m.place(root, rel, SlotA); err != nil {
				return err
			}
			return m.install(ctx, w, d.Path, root)
		}); err != nil {
			return fmt.Errorf("%s: %w", node, err)
		}
	}
	return nil
}

// shimPath is the loader the firmware starts on a UEFI host: shim, at the removable-media path.
const shimPath = "EFI/BOOT/BOOTX64.EFI"

// registerBootEntry adds a firmware boot entry for the shim on the ESP of a disk. The removable-path loader still
// boots without it, so a failure (no efivarfs in a chroot, a read-only variable store) is reported, not fatal.
func (w *Writer) registerBootEntry(ctx context.Context, disk string) {
	err := w.Runner.Run(ctx, "efibootmgr", "--create", "--disk", disk, "--part", strconv.Itoa(ESPIndex),
		"--label", "Nex Core "+filepath.Base(disk), "--loader", `\`+strings.ReplaceAll(shimPath, "/", `\`))
	if err != nil {
		w.logf("warning: no firmware boot entry for %s (the removable-path loader remains): %v", disk, err)
	}
}

// seedEtc copies the /etc seed into the overlay upper layer on nex-data and leaves the volume unmounted.
func (w *Writer) seedEtc(ctx context.Context, disks []*Disk, o Options, rel *Release, signed *signedManifest) error {
	dev := NodeName(disks[0].Path, DataIndex)
	if o.Layout == LayoutRAID1 {
		dev = mdDevice()
	}
	mp := filepath.Join(mountBase, "data")
	if err := os.MkdirAll(mp, 0o700); err != nil {
		return err
	}
	if err := w.Runner.Run(ctx, "mount", "-t", "ext4", dev, mp); err != nil {
		return err
	}
	err := func() error {
		for _, dir := range []string{etcUpper, etcWork} {
			if err := os.MkdirAll(filepath.Join(mp, dir), 0o755); err != nil {
				return err
			}
		}
		if signed != nil {
			dir := filepath.Join(mp, releaseRecords, fmt.Sprintf("%s-%d", rel.Manifest.Label, rel.Manifest.Sequence))
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(dir, "manifest.json"), signed.raw, 0o600); err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(dir, "manifest.sig"), signed.sig, 0o600); err != nil {
				return err
			}
		}
		if o.EtcSeed == "" {
			return nil
		}
		w.logf("seeding /etc from %s", o.EtcSeed)
		return SeedEtc(o.EtcSeed, filepath.Join(mp, etcUpper))
	}()
	if uerr := w.Runner.Run(ctx, "umount", mp); err == nil {
		err = uerr
	}
	if err == nil && o.Layout == LayoutRAID1 {
		err = w.Runner.Run(ctx, "mdadm", "--stop", mdDevice())
	}
	return err
}
