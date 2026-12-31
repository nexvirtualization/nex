// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"cmp"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// nativeSnapshotPoint is one of a VM's native snapshot points as libvirt holds it.
type nativeSnapshotPoint struct {
	Name string
	XML  managedNativeSnapshotXML
	Raw  []byte
}

// readNativeSnapshotPoints reads every native point of vmID except the one named except.
func readNativeSnapshotPoints(ctx context.Context, vmID, except string) ([]nativeSnapshotPoint, error) {
	names, err := managedSnapshotProbe(ctx, "snapshot-list", vmID, "--name")
	if err != nil {
		return nil, err
	}
	var points []nativeSnapshotPoint
	for _, name := range strings.Fields(string(names)) {
		if name == except {
			continue
		}
		snapshot, raw, err := readManagedNativeSnapshotXML(ctx, vmID, name)
		if err != nil {
			return nil, err
		}
		points = append(points, nativeSnapshotPoint{Name: name, XML: snapshot, Raw: raw})
	}
	return points, nil
}

// snapshotImageRoots lists the images other points keep for disk target: the layer a capture
// created, the layers a revert put over it and the head of its saved definitions. Each must keep
// reading the same content, so each is a root of the layers a merge must leave alone. A revert's
// layer may be gone with nothing left using it (snapshotPointFile): then it roots nothing.
func snapshotImageRoots(ctx context.Context, points []nativeSnapshotPoint, target string) ([]string, error) {
	var roots []string
	add := func(path string) {
		if path != "" && !slices.Contains(roots, path) {
			roots = append(roots, path)
		}
	}
	for _, point := range points {
		for _, disk := range point.XML.Disks {
			if disk.Name == target && disk.Snapshot == "external" {
				add(disk.Source.File)
			}
		}
		for _, disk := range point.XML.RevertDisks {
			if disk.Name != target || disk.Source.File == "" {
				continue
			}
			if exists, err := snapshotLayerExists(ctx, disk.Source.File); err != nil {
				return nil, err
			} else if exists {
				add(disk.Source.File)
			}
		}
		for _, saved := range []struct{ kind, inner string }{{point.XML.Domain.Type, point.XML.Domain.Inner}, {point.XML.InactiveDomain.Type, point.XML.InactiveDomain.Inner}} {
			var domain managedDomain
			if saved.kind == "" || xml.Unmarshal([]byte("<domain type=\""+saved.kind+"\">"+saved.inner+"</domain>"), &domain) != nil {
				continue
			}
			for _, disk := range domain.Devices.Disks {
				if disk.Target.Dev == target && disk.Readonly == nil && disk.Device != "cdrom" {
					add(diskFile(disk))
				}
			}
		}
	}
	return roots, nil
}

// snapshotPointFile is an image a native point keeps. Revert is set for a layer a revert put over
// the point's disk, which may be gone once nothing uses it; Media for a read-only disk or an ISO,
// which has no layers of its own to follow.
type snapshotPointFile struct {
	Path          string
	Revert, Media bool
}

// snapshotPointFiles lists every image a native point keeps: the layers its capture made, the layers
// a revert put over them, and the disks of its saved definitions, the live one and the persistent
// one of a running capture. A layer named only in one of them is still in use, so every cleanup of
// layers asks this one function, whether it reads libvirt's metadata or a moved VM's history.
func snapshotPointFiles(point managedNativeSnapshotXML) ([]snapshotPointFile, error) {
	var files []snapshotPointFile
	for _, disk := range point.Disks {
		files = append(files, snapshotPointFile{Path: cmp.Or(disk.Source.File, disk.Source.Dev)})
	}
	for _, disk := range point.RevertDisks {
		files = append(files, snapshotPointFile{Path: cmp.Or(disk.Source.File, disk.Source.Dev), Revert: true})
	}
	for _, saved := range []struct{ kind, inner string }{{point.Domain.Type, point.Domain.Inner}, {point.InactiveDomain.Type, point.InactiveDomain.Inner}} {
		if saved.kind == "" {
			continue
		}
		var domain managedDomain
		if xml.Unmarshal([]byte("<domain type=\""+saved.kind+"\">"+saved.inner+"</domain>"), &domain) != nil {
			return nil, errors.New("saved definition is invalid")
		}
		for _, disk := range domain.Devices.Disks {
			files = append(files, snapshotPointFile{Path: diskFile(disk), Media: disk.Device == "cdrom" || disk.Readonly != nil})
		}
	}
	return slices.DeleteFunc(files, func(f snapshotPointFile) bool { return f.Path == "" }), nil
}

// snapshotLayerGraph is the backing relation of every image the roots reach.
type snapshotLayerGraph struct {
	backing map[string]string
}

// newSnapshotLayerGraph observes the chain of each root. A root that cannot be read is an error:
// a merge must never run beside an image whose place in the chains is unknown.
func newSnapshotLayerGraph(ctx context.Context, roots []string) (snapshotLayerGraph, error) {
	graph := snapshotLayerGraph{backing: map[string]string{}}
	for _, root := range roots {
		chain, err := observeManagedDiskChain(ctx, root)
		if err != nil {
			return graph, err
		}
		for i, path := range chain {
			below := ""
			if i+1 < len(chain) {
				below = chain[i+1]
			}
			graph.backing[path] = below
		}
	}
	return graph, nil
}

// dependents lists the images backed directly by path.
func (g snapshotLayerGraph) dependents(path string) []string {
	var found []string
	for image, below := range g.backing {
		if below == path {
			found = append(found, image)
		}
	}
	slices.Sort(found)
	return found
}

func (g snapshotLayerGraph) reaches(path string) bool {
	_, ok := g.backing[path]
	return ok
}

var diskElementStart = regexp.MustCompile(`<disk[\s>/]`)

// rewriteDefinitionLayer takes the layer from out of every disk of a definition or snapshot
// metadata that names it: a disk whose source is from is pointed at to, and each such disk's
// <backingStore>, which libvirt records for the chain under the source, is dropped, as the chain
// is read from the image headers when it is absent. It reports whether anything changed. A disk
// that is not named is left byte for byte as it was.
func rewriteDefinitionLayer(definition, from, to string) (string, bool) {
	var out strings.Builder
	rest, changed := definition, false
	for {
		loc := diskElementStart.FindStringIndex(rest)
		if loc == nil {
			out.WriteString(rest)
			return out.String(), changed
		}
		start := loc[0]
		tagEnd := strings.Index(rest[start:], ">")
		if tagEnd < 0 {
			out.WriteString(rest)
			return out.String(), changed
		}
		tagEnd += start
		if rest[tagEnd-1] == '/' { // <disk .../> names no source
			out.WriteString(rest[:tagEnd+1])
			rest = rest[tagEnd+1:]
			continue
		}
		end := strings.Index(rest[tagEnd:], "</disk>")
		if end < 0 {
			out.WriteString(rest)
			return out.String(), changed
		}
		end += tagEnd + len("</disk>")
		block := rest[start:end]
		out.WriteString(rest[:start])
		if namesLayer(block, from) {
			block = diskWithoutBackingStore(swapOwnSource(block, from, to))
			changed = true
		}
		out.WriteString(block)
		rest = rest[end:]
	}
}

// layerAttribute is each spelling of an element attribute naming path.
func layerAttributes(path string) []string {
	var found []string
	for _, attr := range []string{"file", "dev"} {
		for _, quote := range []string{"'", `"`} {
			found = append(found, attr+"="+quote+path+quote)
		}
	}
	return found
}

// namesLayer reports whether text has an element attribute naming path.
func namesLayer(text, path string) bool {
	return slices.ContainsFunc(layerAttributes(path), func(attribute string) bool { return strings.Contains(text, attribute) })
}

// swapOwnSource points the source of a disk element at to when it is from: the first <source>,
// provided it comes before the disk's <backingStore>, which holds the chain below it.
func swapOwnSource(block, from, to string) string {
	source := strings.Index(block, "<source")
	if source < 0 {
		return block
	}
	if store := strings.Index(block, "<backingStore"); store >= 0 && store < source {
		return block
	}
	closing := strings.Index(block[source:], ">")
	if closing < 0 {
		return block
	}
	closing += source
	tag := block[source:closing]
	for _, attr := range layerAttributes(from) {
		if strings.Contains(tag, attr) {
			replacement := strings.Replace(attr, from, to, 1)
			return block[:source] + strings.Replace(tag, attr, replacement, 1) + block[closing:]
		}
	}
	return block
}

// diskWithoutBackingStore drops the <backingStore> of a disk element, nested ones included.
func diskWithoutBackingStore(block string) string {
	start := strings.Index(block, "<backingStore")
	if start < 0 {
		return block
	}
	depth, pos := 0, start
	for pos < len(block) {
		rest := block[pos:]
		open, closing := strings.Index(rest, "<backingStore"), strings.Index(rest, "</backingStore>")
		switch {
		case open >= 0 && (closing < 0 || open < closing):
			tag := strings.Index(rest[open:], ">")
			if tag < 0 {
				return block
			}
			pos += open + tag + 1
			if rest[open+tag-1] != '/' {
				depth++
			} else if depth == 0 {
				return block[:start] + block[pos:]
			}
		case closing >= 0:
			pos += closing + len("</backingStore>")
			if depth--; depth == 0 {
				return block[:start] + block[pos:]
			}
		default:
			return block
		}
	}
	return block
}

var snapshotParentElement = regexp.MustCompile(`(?s)[ \t]*<parent>\s*<name>([^<]*)</name>\s*</parent>[ \t]*\n?`)

// rewriteSnapshotParent gives a point whose parent is the point named from, parent, or none for
// an empty parent, as libvirt does to a deleted point's children. It reports whether it changed
// anything.
func rewriteSnapshotParent(metadata, from, parent string) (string, bool) {
	changed := false
	out := snapshotParentElement.ReplaceAllStringFunc(metadata, func(element string) string {
		match := snapshotParentElement.FindStringSubmatch(element)
		if match[1] != from {
			return element
		}
		changed = true
		if parent == "" {
			return ""
		}
		return strings.Replace(element, "<name>"+from+"</name>", "<name>"+parent+"</name>", 1)
	})
	return out, changed
}

// validateSavedDefinition checks the definition a point's metadata saves against the one its
// capture recorded. A delete that merged a layer away rewrote the saved source of every retained
// point that named it, so the writable disks' sources are the one thing that may differ.
func validateSavedDefinition(saved, captured []byte) error {
	var got, want managedDomain
	if xml.Unmarshal(saved, &got) != nil || xml.Unmarshal(captured, &want) != nil {
		return errors.New("invalid persistent VM definition")
	}
	sources := make(map[string]*sourceXML, len(got.Devices.Disks))
	for _, disk := range got.Devices.Disks {
		if disk.Readonly == nil && disk.Device != "cdrom" {
			sources[disk.Target.Dev] = disk.Source
		}
	}
	for i := range want.Devices.Disks {
		disk := &want.Devices.Disks[i]
		if source := sources[disk.Target.Dev]; source != nil && disk.Readonly == nil && disk.Device != "cdrom" && disk.Source != nil {
			disk.Source.File, disk.Source.Dev = source.File, source.Dev
		}
	}
	expected, err := xml.MarshalIndent(want, "", "  ")
	if err != nil {
		return err
	}
	return validateManagedDefinition(saved, expected)
}

// effectiveSnapshotTarget is the observation of a point's saved disks as they are now. A capture
// recorded the chain under its head; a delete that merged a layer of that chain away left the
// point's saved head naming the layer below, whose chain is the recorded one without the layers
// merged away. Layers are only ever removed, never added or reordered, so anything else is a
// chain Core did not make.
func effectiveSnapshotTarget(ctx context.Context, recorded managedSnapshotObservation, savedXML []byte) (managedSnapshotObservation, error) {
	var saved managedDomain
	if xml.Unmarshal(savedXML, &saved) != nil {
		return recorded, errors.New("selected snapshot saved definition cannot be read")
	}
	effective := *cloneSnapshotObservation(&recorded)
	for i, disk := range effective.Disks {
		var head string
		for _, candidate := range saved.Devices.Disks {
			if candidate.Target.Dev == disk.Target && candidate.Readonly == nil && candidate.Device != "cdrom" {
				head = diskFile(candidate)
			}
		}
		if head == "" || head == disk.Source {
			continue
		}
		chain, err := observeManagedDiskChain(ctx, head)
		if err != nil {
			return recorded, err
		}
		next := 0
		for _, layer := range chain {
			at := slices.Index(disk.Layers[next:], layer)
			if at < 0 {
				return recorded, errors.New("selected snapshot's disk chain is not the one its capture recorded")
			}
			next += at + 1
		}
		if chain[len(chain)-1] != disk.Layers[len(disk.Layers)-1] {
			return recorded, errors.New("selected snapshot's disk chain is not the one its capture recorded")
		}
		effective.Disks[i].Source, effective.Disks[i].Layers = head, chain
	}
	return effective, nil
}

// snapshotMergeNone is the Merge of a plan's overlay that nothing is merged from.
const snapshotMergeNone = "none"

// snapshotDeleteMergeKind is what the delete does to overlay: its Merge, "" for none, or for the
// journal of an earlier Core, which wrote no Merge and merged only the layer a stopped VM ran on,
// "active" for a current point. Only a record with no Merge anywhere is that: a plan written now
// marks every overlay, so a skipped disk of a multi-disk delete is never read as an active merge.
func snapshotDeleteMergeKind(record *managedSnapshotDeleteRecord, overlay managedSnapshotDeleteOverlay) string {
	if overlay.Merge == snapshotMergeNone {
		return ""
	}
	if overlay.Merge == "" && record.WasCurrent && len(record.ParentSources) > 0 &&
		!slices.ContainsFunc(record.TargetOverlays, func(o managedSnapshotDeleteOverlay) bool { return o.Merge != "" }) {
		return "active"
	}
	return overlay.Merge
}

// snapshotDeletePlansEffects reports whether the plan changes anything before the point's own
// metadata goes. Once such a step may have run, the delete rolls forward: a merge that started
// has changed the layer below it, which is the very state the point being deleted names.
func snapshotDeletePlansEffects(record *managedSnapshotDeleteRecord) bool {
	return len(record.RewrittenPoints) > 0 ||
		slices.ContainsFunc(record.TargetOverlays, func(overlay managedSnapshotDeleteOverlay) bool {
			return snapshotDeleteMergeKind(record, overlay) != ""
		})
}

// snapshotMergePoll is how often a running merge's block job is read.
var snapshotMergePoll = 2 * time.Second

// snapshotMergeAttempts bounds how often one drive of a delete starts the same block job again
// after libvirt reports it gone with the layer still unmerged.
const snapshotMergeAttempts = 3

// mergeSnapshotDeleteLayers carries out the merges of the plan and brings the persistent
// definition in line with them.
func mergeSnapshotDeleteLayers(ctx context.Context, vmID string, record *managedSnapshotDeleteRecord) error {
	// A stopped VM can reserve every destination before the first disk is committed.
	for _, overlay := range record.TargetOverlays {
		kind := snapshotDeleteMergeKind(record, overlay)
		if _, _, shared := lvmVolumeOf(overlay.Parent); !shared || kind == "" {
			continue
		}
		power, err := snapshotDeletePower(ctx, vmID)
		if err != nil {
			return err
		}
		if power != "shut off" {
			break
		}
		if kind == "active" {
			head, err := diskHead(ctx, vmID, overlay.Target, true)
			if err != nil {
				return err
			}
			if head == overlay.Parent {
				continue
			}
			if head != overlay.Path {
				return fmt.Errorf("disk %s is no longer defined on %s", overlay.Target, overlay.Path)
			}
		}
		if exists, err := snapshotCommitSource(ctx, overlay); err != nil {
			return err
		} else if exists {
			if err := prepareSnapshotCommitCapacity(ctx, overlay); err != nil {
				return err
			}
		}
	}
	for _, overlay := range record.TargetOverlays {
		if kind := snapshotDeleteMergeKind(record, overlay); kind != "" {
			if overlay.Parent == "" {
				return errors.New("snapshot layer " + overlay.Path + " has no layer below it to merge into")
			}
			if err := mergeSnapshotLayer(ctx, vmID, overlay, kind); err != nil {
				return err
			}
		}
	}
	if err := syncSnapshotDeleteDefinition(ctx, vmID, record); err != nil {
		return err
	}
	if len(record.ParentSources) == 0 {
		return nil
	}
	// The VM went back to the parents: a media overlay of the point goes back to its ISO.
	if len(record.MediaOverlays) > 0 {
		if power, err := snapshotDeletePower(ctx, vmID); err != nil || power != "shut off" {
			return errors.Join(errors.New("VM must remain stopped to restore the point's media overlay"), err)
		}
	}
	return restoreSnapshotDeleteMediaOverlays(ctx, vmID, record.MediaOverlays)
}

// mergeSnapshotLayer merges one layer by the means its VM's power state allows now. A guest that
// stops while a live merge runs ends the job; the same merge is then taken up with qemu-img.
func mergeSnapshotLayer(ctx context.Context, vmID string, overlay managedSnapshotDeleteOverlay, kind string) error {
	for {
		power, err := snapshotDeletePower(ctx, vmID)
		if err != nil {
			return err
		}
		if power == "shut off" {
			return mergeSnapshotLayerOffline(ctx, vmID, overlay, kind)
		}
		if stopped, err := mergeSnapshotLayerLive(ctx, vmID, overlay, kind); err != nil || !stopped {
			return err
		}
	}
}

// mergeSnapshotLayerOffline commits the layer into the one below it and points the layers that
// sat on it there. qemu-img commit empties the layer and leaves it over its parent, so a repeat
// finds it empty. An "active" layer is committed only while the VM's persistent head is still
// that layer: once the VM runs on the parent, the layer holds older data than the parent.
func mergeSnapshotLayerOffline(ctx context.Context, vmID string, overlay managedSnapshotDeleteOverlay, kind string) error {
	if kind == "active" {
		head, err := diskHead(ctx, vmID, overlay.Target, true)
		if err != nil {
			return err
		}
		if head == overlay.Parent {
			return nil
		}
		if head != overlay.Path {
			return errors.New("the VM's disk " + overlay.Target + " is defined on " + head + ", not on the layer being merged")
		}
	}
	if err := commitSnapshotLayer(ctx, overlay); err != nil {
		return err
	}
	return repointSnapshotChildren(ctx, overlay)
}

// commitSnapshotLayer commits a layer into the one below it. qemu-img writes the parent before it
// empties the layer, so a layer already committed commits nothing more, and one already gone was
// committed and removed.
func commitSnapshotLayer(ctx context.Context, overlay managedSnapshotDeleteOverlay) error {
	exists, err := snapshotCommitSource(ctx, overlay)
	if err != nil || !exists {
		return err
	}
	if err := prepareSnapshotCommitCapacity(ctx, overlay); err != nil {
		return err
	}
	_, err = runUncapped(ctx, "qemu-img", "commit", "-f", "qcow2", overlay.Path)
	return err
}

func snapshotCommitSource(ctx context.Context, overlay managedSnapshotDeleteOverlay) (bool, error) {
	exists, err := snapshotLayerExists(ctx, overlay.Path)
	if err != nil || !exists {
		return exists, err
	}
	return true, verifySnapshotCommitParent(ctx, overlay)
}

func verifySnapshotCommitParent(ctx context.Context, overlay managedSnapshotDeleteOverlay) error {
	chain, err := observeManagedDiskChain(ctx, overlay.Path)
	if err != nil {
		return err
	}
	if len(chain) < 2 || chain[1] != overlay.Parent {
		return errors.New("snapshot layer " + overlay.Path + " does not lie over " + overlay.Parent + "; inspect it")
	}
	return nil
}

// Reserve a fully allocated qcow2 before copying. The on-disk change is monotonic: a retry
// can keep a successful extension even if the commit or another destination failed.
func prepareSnapshotCommitCapacity(ctx context.Context, overlay managedSnapshotDeleteOverlay) error {
	vg, name, ok := lvmVolumeOf(overlay.Parent)
	if !ok {
		return nil
	}
	topBytes, err := diskVirtualBytes(ctx, "", overlay.Path, "", false)
	if err != nil {
		return err
	}
	baseBytes, err := diskVirtualBytes(ctx, "", overlay.Parent, "", false)
	if err != nil {
		return err
	}
	size, _, err := lvmFullImageReserve(ctx, vg, max(topBytes, baseBytes))
	if err != nil {
		return err
	}
	if err := lvmGrowToBytes(ctx, vg, name, size); err != nil {
		return fmt.Errorf("cannot reserve snapshot merge capacity in %s: %w", overlay.Parent, err)
	}
	visible, err := snapshotGrowthKernelBytes(ctx, overlay.Parent)
	if err != nil {
		return err
	}
	if visible < size {
		if _, err := nativeRun(ctx, "lvchange", "--refresh", vg+"/"+name); err != nil {
			return err
		}
		visible, err = snapshotGrowthKernelBytes(ctx, overlay.Parent)
		if err != nil || visible < size {
			return fmt.Errorf("kernel has not confirmed merge capacity on %s", overlay.Parent)
		}
	}
	return nil
}

// repointSnapshotLayer makes the layer over from sit on to, which holds from's content; an image
// already on to is left alone.
func repointSnapshotLayer(ctx context.Context, layer, from, to string) error {
	chain, err := observeManagedDiskChain(ctx, layer)
	if err != nil {
		return err
	}
	switch {
	case len(chain) > 1 && chain[1] == to:
		return nil
	case len(chain) > 1 && chain[1] == from:
		_, err = run(ctx, "qemu-img", "rebase", "-u", "-F", "qcow2", "-b", to, layer)
		return err
	}
	return errors.New("snapshot layer " + layer + " lies over neither " + from + " nor " + to + "; inspect it")
}

// diskHead is the image the VM's disk target runs on in its live definition, or in the
// persistent one when inactive is set.
func diskHead(ctx context.Context, vmID, target string, inactive bool) (string, error) {
	args := []string{"dumpxml", vmID}
	if inactive {
		args = append(args, "--inactive")
	}
	raw, err := managedSnapshotProbe(ctx, args...)
	if err != nil {
		return "", err
	}
	var domain managedDomain
	if xml.Unmarshal(raw, &domain) != nil || domain.UUID != vmID {
		return "", errors.New("VM definition is invalid during a snapshot merge")
	}
	for _, disk := range domain.Devices.Disks {
		if disk.Target.Dev == target && disk.Readonly == nil && disk.Device != "cdrom" {
			return diskFile(disk), nil
		}
	}
	return "", errors.New("VM has no disk " + target)
}

// BlockJobActive reports whether libvirt has any block job on disk target of the domain vmID.
func BlockJobActive(ctx context.Context, vmID, target string) (bool, error) {
	if !uuidPattern.MatchString(vmID) {
		return false, errors.New("block job VM ID is invalid")
	}
	job, err := snapshotBlockJob(ctx, vmID, target)
	return job.Type != "", err
}

// blockJob is the block job libvirt reports for one disk.
type blockJob struct {
	// Type is "" without a job, else libvirt's label for it, such as "Block Commit".
	Type string
	// Ready is set once a commit has copied everything and awaits its pivot.
	Ready bool
}

// snapshotBlockJob reads the block job of disk target. virsh prints the human-readable form of
// blockjob --info, a job's progress line, on stderr, where a successful call's output is never
// read, so the job is read from --raw, which prints it on stdout as exact byte counts.
func snapshotBlockJob(ctx context.Context, vmID, target string) (blockJob, error) {
	out, err := managedSnapshotProbe(ctx, "blockjob", vmID, target, "--raw")
	if err != nil {
		return blockJob{}, err
	}
	return parseBlockJob(string(out))
}

// parseBlockJob reads virsh's blockjob --raw output: nothing at all without a job, else one
// "key=value" line each for the job's type ("Active Block Commit"), bandwidth, cur and end. A
// commit that has copied everything has cur at end; libvirt may still be a moment from calling it
// ready, which the pivot reports, so the caller treats that answer as "not yet".
func parseBlockJob(out string) (blockJob, error) {
	fields := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if key, value, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			fields[key] = value
		}
	}
	if len(fields) == 0 && strings.TrimSpace(out) == "" {
		return blockJob{}, nil
	}
	cur, curErr := strconv.ParseUint(fields["cur"], 10, 64)
	end, endErr := strconv.ParseUint(fields["end"], 10, 64)
	if fields["type"] == "" || curErr != nil || endErr != nil {
		return blockJob{}, errors.New("virsh blockjob reported an unreadable job: " + strings.TrimSpace(out))
	}
	return blockJob{Type: fields["type"], Ready: cur >= end}, nil
}

// pivotNotReady reports whether libvirt refused a pivot only because its commit is not ready yet:
// "block copy still active: block job 'commit-vda-libvirt-9-format' not ready for pivot yet".
func pivotNotReady(err error) bool {
	return err != nil && strings.Contains(err.Error(), "not ready for pivot")
}

// isCommit reports whether the job is a block commit, the only job a merge starts.
func (j blockJob) isCommit() bool {
	return j.Type == "Block Commit" || j.Type == "Active Block Commit"
}

// mergeSnapshotLayerLive merges a layer of the running guest's chain with libvirt's block commit.
// It reports true when the guest stopped meanwhile, which ends the job; the caller then merges
// offline. Every pass observes the guest's chain and the disk's block job first, so a drive that
// finds the job running, ready or gone goes on from there and never starts a second one.
func mergeSnapshotLayerLive(ctx context.Context, vmID string, overlay managedSnapshotDeleteOverlay, kind string) (bool, error) {
	merged := func() (bool, error) {
		head, err := diskHead(ctx, vmID, overlay.Target, false)
		if err != nil {
			return false, err
		}
		if kind == "active" {
			return head == overlay.Parent, nil
		}
		chain, err := observeManagedDiskChain(ctx, head)
		return !slices.Contains(chain, overlay.Path), err
	}
	head, err := diskHead(ctx, vmID, overlay.Target, false)
	if err != nil {
		return false, err
	}
	if kind == "active" && head != overlay.Parent && head != overlay.Path {
		return false, errors.New("the VM's disk " + overlay.Target + " runs on " + head + ", not on the layer being merged")
	}
	if kind == "layer" {
		chain, err := observeManagedDiskChain(ctx, head)
		if err != nil {
			return false, err
		}
		if !slices.Contains(chain, overlay.Path) {
			if slices.Contains(chain, overlay.Parent) {
				// An earlier drive merged it on the guest's chain. The layers over it are the
				// guest's own, which libvirt pointed at the parent.
				return false, repointSnapshotChildren(ctx, overlay)
			}
			return false, mergeSnapshotLayerOffline(ctx, vmID, overlay, kind)
		}
	}
	started := 0
	_, _, shared := lvmVolumeOf(overlay.Parent)
	prepared := !shared
	for settled := false; ; {
		done, err := merged()
		if err != nil {
			return false, err
		}
		if done {
			return false, repointSnapshotChildren(ctx, overlay)
		}
		job, err := snapshotBlockJob(ctx, vmID, overlay.Target)
		if err != nil {
			return false, err
		}
		if !prepared && (job.isCommit() || job.Type == "" && settled) {
			if err := verifySnapshotCommitParent(ctx, overlay); err != nil {
				return false, err
			}
			if err := prepareSnapshotCommitCapacity(ctx, overlay); err != nil {
				return false, err
			}
			prepared = true
		}
		switch {
		case job.Type == "" && !settled:
			// The job may have ended an instant before libvirt's definition caught up.
			settled = true
		case job.Type == "":
			if started++; started > snapshotMergeAttempts {
				return false, errors.New("libvirt ended the block commit of " + overlay.Path + " without merging it")
			}
			if err := startSnapshotBlockCommit(ctx, vmID, overlay, kind); err != nil {
				return false, err
			}
			settled = false
		case !job.isCommit():
			return false, errors.New("disk " + overlay.Target + " has a " + job.Type + " job running; the merge waits for it")
		case kind == "active" && job.Ready:
			if _, err := managedVirsh(ctx, "blockjob", vmID, overlay.Target, "--pivot"); err != nil && !pivotNotReady(err) {
				return false, err
			}
			settled = false
		default:
			settled = false
		}
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-time.After(snapshotMergePoll):
		}
		if power, err := snapshotDeletePower(ctx, vmID); err != nil {
			return false, err
		} else if power == "shut off" {
			return true, nil
		}
	}
}

// startSnapshotBlockCommit starts the block commit of a layer and returns once libvirt has the
// job; it does not wait for the copy.
func startSnapshotBlockCommit(ctx context.Context, vmID string, overlay managedSnapshotDeleteOverlay, kind string) error {
	args := []string{"blockcommit", vmID, overlay.Target, "--base", overlay.Parent}
	if kind == "active" {
		args = append(args, "--active")
	} else {
		args = append(args, "--top", overlay.Path)
	}
	_, err := managedVirsh(ctx, args...)
	return err
}

// repointSnapshotChildren points each layer that sat on the merged layer at its parent. A layer
// libvirt already pointed there is left alone; one in the guest's chain it did not point there
// is an error, since an open image cannot be rebased.
func repointSnapshotChildren(ctx context.Context, overlay managedSnapshotDeleteOverlay) error {
	for _, child := range overlay.Children {
		if err := repointSnapshotLayer(ctx, child, overlay.Path, overlay.Parent); err != nil {
			return err
		}
	}
	return nil
}

// syncSnapshotDeleteDefinition brings the VM's persistent definition in line with the merges: a
// disk whose head was merged away names the layer below, and a disk whose recorded chain still
// names a merged layer drops that record, as libvirt reads the chain from the image headers.
func syncSnapshotDeleteDefinition(ctx context.Context, vmID string, record *managedSnapshotDeleteRecord) error {
	raw, err := managedSnapshotProbe(ctx, "dumpxml", vmID, "--inactive")
	if err != nil {
		return errors.New("persistent VM definition is unavailable during snapshot delete")
	}
	var domain managedDomain
	if xml.Unmarshal(raw, &domain) != nil || domain.UUID != vmID {
		return errors.New("persistent VM definition is invalid during snapshot delete")
	}
	updated := string(raw)
	for _, overlay := range record.TargetOverlays {
		switch snapshotDeleteMergeKind(record, overlay) {
		case "active":
			if namesLayer(updated, overlay.Path) {
				var swapped bool
				if updated, swapped = swapDefinitionDisk(updated, overlay.Path, overlay.Parent); !swapped {
					return errors.New("persistent VM definition does not name the snapshot overlay exactly once")
				}
			}
		case "layer":
			updated, _ = rewriteDefinitionLayer(updated, overlay.Path, overlay.Parent)
		}
	}
	if updated != string(raw) {
		tmp, err := os.CreateTemp("", "nex-snapshot-delete-*.xml")
		if err != nil {
			return err
		}
		defer os.Remove(tmp.Name())
		_, err = tmp.WriteString(updated)
		if err = errors.Join(err, tmp.Close()); err != nil {
			return err
		}
		if _, err = managedVirsh(ctx, "define", tmp.Name()); err != nil {
			return errors.New("persistent VM definition could not be updated after snapshot consolidation")
		}
	}
	return ensureInactiveSourcesAreParents(ctx, vmID, record.ParentSources)
}

// rewriteRetainedSnapshotPoints redefines each retained point the delete rewrites, as the
// metadata libvirt holds for it now would read without the point being deleted, and keeps the
// current point the one it was. libvirt replaces a point it is given again, so a repeat finds
// every point already rewritten and changes nothing.
func rewriteRetainedSnapshotPoints(ctx context.Context, stateDir, vmID string, record *managedSnapshotDeleteRecord) error {
	if len(record.RewrittenPoints) == 0 {
		return nil
	}
	deleted, parent := managedSnapshotNativeName(record.TargetSnapshotID), ""
	if record.TargetNativeIdentity != nil {
		parent = record.TargetNativeIdentity.ParentName
	}
	file := filepath.Join(stateDir, "snapshot-delete-"+vmID+".xml")
	defer os.Remove(file)
	for _, id := range record.RewrittenPoints {
		name := managedSnapshotNativeName(id)
		_, raw, err := readManagedNativeSnapshotXML(ctx, vmID, name)
		if err != nil {
			return err
		}
		rewritten, changed := rewriteRetainedPoint(raw, *record, deleted, parent)
		if !changed {
			continue
		}
		if err = atomicWrite(file, rewritten); err != nil {
			return err
		}
		if _, err = managedVirsh(ctx, "snapshot-create", vmID, "--redefine", "--xmlfile", file); err != nil {
			return errors.New("retained snapshot point " + id + " could not be redefined: " + err.Error())
		}
		if _, raw, err = readManagedNativeSnapshotXML(ctx, vmID, name); err != nil {
			return err
		}
		for _, overlay := range record.TargetOverlays {
			if overlay.Merge == "layer" && namesLayer(string(raw), overlay.Path) {
				return errors.New("retained snapshot point " + id + " still names the merged layer " + overlay.Path)
			}
		}
	}
	current, err := nativeSnapshotCurrent(ctx, vmID)
	if err != nil {
		return err
	}
	if want := strings.TrimPrefix(record.CurrentSnapshotBefore, "nex-"); want != "" && want != current {
		_, err = managedVirsh(ctx, "snapshot-current", vmID, managedSnapshotNativeName(want))
		return err
	}
	return nil
}
