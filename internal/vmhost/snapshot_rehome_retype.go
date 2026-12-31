// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"errors"
	"fmt"
	"html"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// A VM's snapshot points move between file storage and shared LVM with the VM. A disk, overlay
// or UEFI store then changes form: a file becomes a logical volume or the reverse, and every
// document that names it must read as libvirt would hold it for the new form.

var (
	xmlDiscardUnmap     = regexp.MustCompile(`\sdiscard=(?:"unmap"|'unmap')`)
	xmlPathAttribute    = regexp.MustCompile(`\b(?:file|dev|path)=(?:"[^"]*"|'[^']*')`)
	xmlTypeAttribute    = regexp.MustCompile(`(\stype=)(["'])[^"']*(["'])`)
	xmlStoreAttributes  = regexp.MustCompile(`\s(?:type|format)=(?:"[^"]*"|'[^']*')`)
	xmlSurroundingSpace = regexp.MustCompile(`(?s)^(\s*)(.*?)(\s*)$`)
	xmlEscaper          = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	// xmlStoreElements are the elements whose <source> says whether a store is a file or a block device.
	xmlStoreElements = []string{"disk", "backingStore", "nvram"}
)

// isVolumePath reports whether p is a Nex logical volume rather than a file.
func isVolumePath(p string) bool {
	_, _, ok := lvmVolumeOf(p)
	return ok
}

// xmlElement is an element still open while a document is rewritten. start is where its start
// tag lies in the output. When its <source> moved to the other form, to is "file" or "block" and
// moved the source's new path.
type xmlElement struct {
	name, to, moved string
	start, driver   int
}

type xmlRewrite struct {
	h       *snapshotRehomer
	quote   string // the quote the document writes its attributes with
	parts   []string
	open    []xmlElement
	failure error
}

// xml moves every path a domain or snapshot metadata document names: the file, dev and path
// attributes and a file-backed NVRAM store. A disk, backing store or NVRAM store that changes
// between a file and a logical volume is retyped with its path: type 'file' and <source file>
// become type 'block' and <source dev>, a file NVRAM's text becomes a qcow2 block <source>, and
// the reverse. A volume becoming a thick file loses guest discard.
func (h *snapshotRehomer) xml(raw []byte) ([]byte, error) {
	doc := string(raw)
	d := xmlRewrite{h: h, quote: "'"}
	if i := strings.IndexAny(doc, `'"`); i >= 0 {
		d.quote = doc[i : i+1]
	}
	for rest := doc; rest != ""; {
		token, isTag := xmlToken(rest)
		rest = rest[len(token):]
		if isTag {
			d.tag(token)
		} else {
			d.parts = append(d.parts, token)
		}
	}
	if d.failure != nil {
		return nil, d.failure
	}
	if out := strings.Join(d.parts, ""); out != doc {
		return []byte(out), nil
	}
	return raw, nil
}

// xmlToken cuts the first token off doc: one tag, or a run of text. A comment, CDATA section,
// declaration or processing instruction is text here, since none of them names a path to move.
func xmlToken(doc string) (token string, isTag bool) {
	if doc[0] != '<' {
		if i := strings.IndexByte(doc, '<'); i >= 0 {
			return doc[:i], false
		}
		return doc, false
	}
	for _, special := range [...]struct{ open, close string }{{"<!--", "-->"}, {"<![CDATA[", "]]>"}, {"<?", "?>"}, {"<!", ">"}} {
		if strings.HasPrefix(doc, special.open) {
			if i := strings.Index(doc[len(special.open):], special.close); i >= 0 {
				return doc[:len(special.open)+i+len(special.close)], false
			}
			return doc, false
		}
	}
	var quote byte
	for i := 1; i < len(doc); i++ {
		switch c := doc[i]; {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '>':
			return doc[:i+1], true
		}
	}
	return doc, false
}

// path is p after the move; a path with no new location fails the rewrite.
func (d *xmlRewrite) path(p string) string {
	moved, err := d.h.path(p)
	if err != nil {
		if d.failure == nil {
			d.failure = err
		}
		return p
	}
	return moved
}

func (d *xmlRewrite) tag(tag string) {
	name := strings.TrimPrefix(tag[1:], "/")
	if i := strings.IndexAny(name, " \t\r\n/>"); i >= 0 {
		name = name[:i]
	}
	if strings.HasPrefix(tag, "</") {
		d.end(name, tag)
		return
	}
	if n := len(d.open); n > 0 && name == "driver" && d.open[n-1].name == "disk" {
		d.open[n-1].driver = len(d.parts)
	}
	tag = d.attributes(name, tag)
	d.parts = append(d.parts, tag)
	if !strings.HasSuffix(tag, "/>") {
		d.open = append(d.open, xmlElement{name: name, start: len(d.parts) - 1})
	}
}

// attributes moves the paths a start tag names. A <source> of a store whose path changes form
// has its attribute renamed and its store element told, which retypes a disk or backing store
// at once and an NVRAM store when it ends.
func (d *xmlRewrite) attributes(name, tag string) string {
	var store *xmlElement
	if n := len(d.open); n > 0 && name == "source" && slices.Contains(xmlStoreElements, d.open[n-1].name) {
		store = &d.open[n-1]
	}
	return xmlPathAttribute.ReplaceAllStringFunc(tag, func(attr string) string {
		eq := strings.IndexByte(attr, '=')
		old := html.UnescapeString(attr[eq+2 : len(attr)-1])
		moved := d.path(old)
		attribute := attr[:eq]
		if store != nil && (attribute == "file" || attribute == "dev") && isVolumePath(old) != isVolumePath(moved) {
			attribute, store.to = "file", "file"
			if isVolumePath(moved) {
				attribute, store.to = "dev", "block"
			}
			store.moved = moved
			if store.name != "nvram" {
				d.parts[store.start] = xmlTypeAttribute.ReplaceAllString(d.parts[store.start], "${1}${2}"+store.to+"${3}")
			}
		}
		if moved == old && attribute == attr[:eq] {
			return attr
		}
		return attribute + attr[eq:eq+2] + xmlEscaper.Replace(moved) + attr[len(attr)-1:]
	})
}

func (d *xmlRewrite) end(name, tag string) {
	if n := len(d.open) - 1; n >= 0 && d.open[n].name == name {
		e := d.open[n]
		if name == "nvram" {
			d.nvram(e)
		}
		// Shared LVM disks are always thick. On a file, TRIM would release reserved space.
		if name == "disk" && e.to == "file" && e.driver != 0 {
			d.parts[e.driver] = xmlDiscardUnmap.ReplaceAllString(d.parts[e.driver], "")
		}
		d.open = d.open[:n]
	}
	d.parts = append(d.parts, tag)
}

// nvram settles an NVRAM element at its end tag. A file store keeps its path as the element's
// text, a volume store is a qcow2 block <source>; only the text is moved when the form stays.
func (d *xmlRewrite) nvram(e xmlElement) {
	children := d.parts[e.start+1:]
	switch {
	case e.to == "file":
		d.parts[e.start] = d.nvramTag(d.parts[e.start], false)
		d.parts = append(d.parts[:e.start+1], xmlEscaper.Replace(e.moved))
	case len(children) == 1 && !strings.HasPrefix(children[0], "<"):
		text := xmlSurroundingSpace.FindStringSubmatch(children[0])
		old := html.UnescapeString(text[2])
		moved := d.path(old)
		switch {
		case isVolumePath(moved) && !isVolumePath(old):
			d.parts[e.start] = d.nvramTag(d.parts[e.start], true)
			d.parts = append(d.parts[:e.start+1], "<source dev="+d.quote+xmlEscaper.Replace(moved)+d.quote+"/>")
		case moved != old:
			children[0] = text[1] + xmlEscaper.Replace(moved) + text[3]
		}
	}
}

// nvramTag is the start tag of an NVRAM element whose store changed form. A volume store is
// type 'block' with format 'qcow2'; a file store has neither attribute. Others (the template)
// stay.
func (d *xmlRewrite) nvramTag(tag string, block bool) string {
	tag = xmlStoreAttributes.ReplaceAllString(tag, "")
	if !block {
		return tag
	}
	rest := strings.TrimSuffix(strings.TrimPrefix(tag, "<nvram"), ">")
	return "<nvram type=" + d.quote + "block" + d.quote + rest + " format=" + d.quote + "qcow2" + d.quote + ">"
}

// firmwareLabel names a firmware kind the way an operator does.
func firmwareLabel(kind string) string {
	if kind == "swtpm" {
		return "TPM"
	}
	return "UEFI"
}

// convertedManifest is the manifest of the copy of point's firmware that now lies at path in the
// other form. Only the host that holds the converted bytes can compute it, so it comes from
// SnapshotRehome.Manifests; with Check it may be missing and old stays.
func (h *snapshotRehomer) convertedManifest(point, label, path string, old SnapshotFirmwareManifest) (SnapshotFirmwareManifest, error) {
	if manifest, ok := h.manifests[path]; ok {
		return manifest, nil
	}
	if h.check {
		return old, nil
	}
	return old, fmt.Errorf("snapshot point %s's %s state copy %s changes between file and volume storage but its new manifest is not known", point, label, path)
}

// captureFirmware moves a capture's firmware artifact. A copy that changes form is a copy of the
// state the point was taken from, so both manifests become the converted copy's; a copy that
// differs from its source cannot be shown to be that state after the conversion.
func (h *snapshotRehomer) captureFirmware(point string, f *managedSnapshotFirmwareArtifact) error {
	var err error
	if f.SourcePath, err = h.path(f.SourcePath); err != nil {
		return err
	}
	old := f.SnapshotPath
	if f.SnapshotPath, err = h.path(old); err != nil {
		return err
	}
	if isVolumePath(old) == isVolumePath(f.SnapshotPath) {
		return nil
	}
	label := firmwareLabel(f.Kind)
	if !snapshotManifestsEqual(f.SourceManifest, f.SnapshotManifest) {
		return fmt.Errorf("it keeps a copy of its %s state that differs from the state it was taken from, so it cannot be converted between file and volume storage", label)
	}
	manifest, err := h.convertedManifest(point, label, f.SnapshotPath, f.SnapshotManifest)
	f.SourceManifest, f.SnapshotManifest = manifest, manifest
	return err
}

// revertFirmware moves a revert's firmware artifact. The target is the point's copy, so its
// manifest follows the copy; BeforeManifest is the live state before the revert, historical
// evidence nothing reads once the revert settled, and stays as it was.
func (h *snapshotRehomer) revertFirmware(point string, f *managedSnapshotRevertFirmware) error {
	old := f.TargetPath
	for _, p := range []*string{&f.SourcePath, &f.TargetPath, &f.TemporaryPath, &f.PreviousPath} {
		var err error
		if *p, err = h.path(*p); err != nil {
			return err
		}
	}
	if isVolumePath(old) == isVolumePath(f.TargetPath) {
		return nil
	}
	var err error
	f.TargetManifest, err = h.convertedManifest(point, firmwareLabel(f.Kind), f.TargetPath, f.TargetManifest)
	return err
}

// SnapshotFirmwareTarget is the path where the copy file lives once its VM's disks are on
// registration s: on shared LVM the Nex-named snapshot volume (NVRAM or TPM container), on a
// file registration snapshot-<point>-nvram or snapshot-<point>-swtpm in dir, the VM's directory
// there. dir is ignored for shared LVM.
func SnapshotFirmwareTarget(s protocol.StorageRegistration, vmID string, file SnapshotHistoryFile, dir string) (string, error) {
	if !protocol.ValidSnapshotOperationID(file.Point) || (file.Kind != "nvram" && file.Kind != "tpm") {
		return "", errors.New("the snapshot firmware copy " + file.Path + " is not the NVRAM or TPM state of a snapshot point")
	}
	if vg := sharedLVMVolumeGroup(s); vg != "" {
		path := snapshotNVRAMVolume(vg, vmID, file.Point, "")
		if file.Kind == "tpm" {
			path = snapshotTPMVolume(vg, vmID, file.Point, "")
		}
		if !isVolumePath(path) {
			return "", errors.New("VM " + vmID + " has no valid snapshot volume name")
		}
		return path, nil
	}
	switch s.StorageKind() {
	case protocol.StorageKindLocal, protocol.StorageKindNFS, protocol.StorageKindZFS, protocol.StorageKindSMB:
	default:
		return "", errors.New("storage " + s.ID + " is neither a file repository nor shared LVM")
	}
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return "", errors.New("the VM directory " + dir + " on storage " + s.ID + " is not an absolute path")
	}
	suffix := "-nvram"
	if file.Kind == "tpm" {
		suffix = "-swtpm"
	}
	return filepath.Join(dir, "snapshot-"+file.Point+suffix), nil
}
