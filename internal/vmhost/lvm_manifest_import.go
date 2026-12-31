// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// ValidateSharedLVMManifestImport confines every snapshot recovery effect to this VM's
// canonical volumes on its listed repositories, with every file path root-relative
// (RelativeRecoveryVM). It performs no host operations. The caller must verify those repository
// identities against its attached registrations before import.
func ValidateSharedLVMManifestImport(v SharedLVMManifestVM) error {
	if !uuidPattern.MatchString(v.Spec.ID) {
		return errors.New("recovery manifest VM identity is invalid")
	}
	for _, check := range []func() error{v.validLayoutPaths, v.validHistory, v.validPendingOperation} {
		if err := check(); err != nil {
			return err
		}
	}
	check := sharedLVMImportPaths{vm: v}
	if err := check.spec(v.Spec); err != nil {
		return err
	}
	if err := check.spec(v.Layout.Spec); err != nil {
		return err
	}
	if p := v.PendingOperation; p != nil {
		if p.ResultSpec != nil {
			if err := check.spec(*p.ResultSpec); err != nil {
				return err
			}
		}
		if err := check.journal(p.Intent); err != nil {
			return err
		}
	}
	if h := v.SnapshotHistory; h != nil {
		items := make(map[string][]byte, len(v.SnapshotHistoryItems))
		for _, item := range v.SnapshotHistoryItems {
			items[item.SHA256] = item.Data
		}
		for _, item := range h.Journals {
			if err := check.journal(items[item.SHA256]); err != nil {
				return err
			}
		}
		for _, item := range h.Points {
			if err := check.point(items[item.SHA256]); err != nil {
				return err
			}
		}
	}
	return nil
}

type sharedLVMImportPaths struct{ vm SharedLVMManifestVM }

func (c sharedLVMImportPaths) paths(paths ...string) error {
	for _, path := range paths {
		if path == "" {
			continue
		}
		if !slices.ContainsFunc(c.vm.Repositories, func(repo SharedLVMManifestRepository) bool { return repo.ownsVolume(path, c.vm.Spec) }) {
			return fmt.Errorf("recovery manifest VM %s snapshot path %q is outside its own volumes", c.vm.Spec.ID, path)
		}
	}
	return nil
}

// lease reports whether e is the storage lease Core derives for the VM on one of its NFS
// repositories (managedSanlockVMLeases): its key and root-relative resource file
// (recordLeasePath), at offset 0. The lockspace is the writing cluster's, so only its form is
// checked; an import into another cluster drops the lease (rebindDefinition).
func (c sharedLVMImportPaths) lease(e recoveryXMLElement) bool {
	var lockspace, key, path, offset string
	for _, child := range e.Children {
		switch child.XMLName.Local {
		case "lockspace":
			lockspace = child.Text
		case "key":
			key = child.Text
		case "target":
			path, offset = child.attr("path"), child.attr("offset")
		}
	}
	if !sanlockName(lockspace) || offset != "" && offset != "0" {
		return false
	}
	return slices.ContainsFunc(c.vm.Repositories, func(repo SharedLVMManifestRepository) bool {
		wantKey, keyErr := SanlockVMResourceKey(c.vm.Spec.ID, repo.ID)
		wantPath, pathErr := recordLeasePath(repo.ID, c.vm.Spec.ID)
		return repo.Kind == protocol.StorageKindNFS && keyErr == nil && pathErr == nil && key == wantKey && path == wantPath
	})
}

// recordLeasePath is the resource file of the VM's storage lease on an NFS repository as a record
// names it: relative to the repository's data root, like every file path a record holds.
func recordLeasePath(repoID, vmID string) (string, error) {
	path, err := SanlockVMResourcePath("/"+repoID, vmID, repoID)
	return strings.TrimPrefix(path, "/"), err
}

// recordRevertTip is the layer a revert writes over disk, named as the record names the disk.
func recordRevertTip(command protocol.Command, disk managedSnapshotDiskObservation) (string, error) {
	if filepath.IsAbs(disk.Source) {
		return snapshotRevertTip(command, disk)
	}
	disk.Source = "/" + disk.Source
	tip, err := snapshotRevertTip(command, disk)
	return strings.TrimPrefix(tip, "/"), err
}

func (c sharedLVMImportPaths) spec(spec protocol.VMCreateSpec) error {
	if spec.ID != "" && spec.ID != c.vm.Spec.ID {
		return errors.New("recovery manifest snapshot names another VM")
	}
	// A VM's folder never changes, so no definition of it in the manifest names another one.
	if spec.Folder != "" && spec.Folder != c.vm.Spec.Folder {
		return errors.New("recovery manifest names another storage folder for VM " + c.vm.Spec.ID)
	}
	for _, disk := range spec.Disks {
		if !slices.ContainsFunc(c.vm.Repositories, func(repo SharedLVMManifestRepository) bool { return repo.ID == disk.StorageID }) {
			return errors.New("recovery manifest snapshot names an unlisted repository")
		}
	}
	return nil
}

func (c sharedLVMImportPaths) domain(raw []byte) error {
	if len(raw) == 0 {
		return nil
	}
	if err := validateRecoveryDefinition(raw, &c); err != nil {
		return err
	}
	var domain managedDomain
	if xml.Unmarshal(raw, &domain) != nil || domain.UUID != c.vm.Spec.ID {
		return errors.New("recovery manifest snapshot saved definition is invalid")
	}
	if domain.Devices.TPM != nil {
		_, err := managedTPMStateSource(domain, c.vm.Spec.ID)
		return err
	}
	return nil
}

func (c sharedLVMImportPaths) point(raw []byte) error {
	if err := validateRecoveryDefinition(raw, &c); err != nil {
		return err
	}
	var point managedNativeSnapshotXML
	if xml.Unmarshal(raw, &point) != nil {
		return errors.New("recovery manifest snapshot point is invalid")
	}
	for _, disk := range point.Disks {
		if err := c.paths(disk.Source.File, disk.Source.Dev); err != nil {
			return err
		}
	}
	for _, disk := range point.RevertDisks {
		if err := c.paths(disk.Source.File, disk.Source.Dev); err != nil {
			return err
		}
	}
	for _, saved := range []struct{ kind, inner string }{{point.Domain.Type, point.Domain.Inner}, {point.InactiveDomain.Type, point.InactiveDomain.Inner}} {
		if saved.kind != "" {
			if err := c.domain([]byte("<domain type=\"" + saved.kind + "\">" + saved.inner + "</domain>")); err != nil {
				return err
			}
		}
	}
	return nil
}

// recordJournalRefs are the fields of a snapshot journal a recovery import acts on: every volume
// path, the disks and layers of every observation included, every saved definition and every
// observation. The import check confines them and the root-relative rewrite moves them, so both
// cover the same fields.
type recordJournalRefs struct {
	paths        []*string
	domains      []*[]byte
	observations []*managedSnapshotObservation
}

func journalRecordRefs(j *managedJournal) recordJournalRefs {
	var r recordJournalRefs
	add := func(paths ...*string) { r.paths = append(r.paths, paths...) }
	each := func(list []string) {
		for i := range list {
			add(&list[i])
		}
	}
	chains := func(chains [][]string) {
		for _, chain := range chains {
			each(chain)
		}
	}
	observe := func(observations ...*managedSnapshotObservation) {
		for _, o := range observations {
			if o == nil {
				continue
			}
			r.observations = append(r.observations, o)
			for i := range o.Disks {
				add(&o.Disks[i].Source)
				each(o.Disks[i].Layers)
			}
		}
	}
	each(j.Disks)
	chains(j.DiskChains)
	add(&j.TPMContainer, &j.NVRAMPath)
	each(j.Retained)
	r.domains = append(r.domains, &j.Domain)
	if p := j.CurrentProjection; p != nil {
		each(p.Disks)
		chains(p.DiskChains)
		r.domains = append(r.domains, &p.Domain)
	}
	if capture := j.Snapshot; capture != nil {
		observe(&capture.Before, &capture.ExpectedAfter, capture.ObservedAfter)
		r.domains = append(r.domains, &capture.BeforeDomain)
		for i := range capture.Firmware {
			add(&capture.Firmware[i].SourcePath, &capture.Firmware[i].SnapshotPath)
		}
	}
	if revert := j.SnapshotRevert; revert != nil {
		observe(&revert.Before, &revert.TargetBefore, &revert.Target, revert.ObservedAfter)
		r.domains = append(r.domains, &revert.BeforeDomain, &revert.TargetDomain, &revert.ObservedDomain)
		each(revert.ReplacedHeads)
		for i := range revert.Firmware {
			f := &revert.Firmware[i]
			add(&f.SourcePath, &f.TargetPath, &f.TemporaryPath, &f.PreviousPath)
		}
	}
	if deletion := j.SnapshotDelete; deletion != nil {
		observe(&deletion.Before, deletion.ObservedAfter)
		r.domains = append(r.domains, &deletion.BeforeDomain, &deletion.ObservedDomain)
		for _, overlays := range [][]managedSnapshotDeleteOverlay{deletion.TargetOverlays, deletion.ParentSources, deletion.MediaOverlays, deletion.DiscardedOverlays} {
			for i := range overlays {
				add(&overlays[i].Path, &overlays[i].Parent)
				each(overlays[i].Children)
			}
		}
		each(deletion.UnlinkedPaths)
	}
	return r
}

func (c sharedLVMImportPaths) journal(raw []byte) error {
	var journal managedJournal
	if json.Unmarshal(raw, &journal) != nil {
		return errors.New("recovery manifest snapshot journal is invalid")
	}
	refs := journalRecordRefs(&journal)
	for _, path := range refs.paths {
		if err := c.paths(*path); err != nil {
			return err
		}
	}
	for _, domain := range refs.domains {
		if err := c.domain(*domain); err != nil {
			return err
		}
	}
	if journal.Command.VM != nil {
		if err := c.spec(*journal.Command.VM); err != nil {
			return err
		}
	}
	if projection := journal.CurrentProjection; projection != nil {
		if err := c.spec(projection.Spec); err != nil {
			return err
		}
	}
	if capture := journal.Snapshot; capture != nil {
		for _, firmware := range capture.Firmware {
			if err := c.paths(nvramCopyPartial(firmware.SnapshotPath)); err != nil {
				return err
			}
		}
		for _, dependency := range capture.StorageDependencies {
			if !slices.ContainsFunc(c.vm.Repositories, func(repo SharedLVMManifestRepository) bool {
				return repo.ID == dependency.StorageID && dependency.SnapshotArtifactPath == repo.artifactDirectory(c.vm.Spec)
			}) {
				return errors.New("recovery manifest snapshot artifact directory is outside its repositories")
			}
		}
	}
	if revert := journal.SnapshotRevert; revert != nil {
		if err := c.spec(revert.ResultSpec); err != nil {
			return err
		}
		if err := c.spec(revert.CapturedSpec); err != nil {
			return err
		}
		for _, disk := range revert.Target.Disks {
			if journal.Command.VM == nil {
				return errors.New("recovery manifest snapshot revert has no VM")
			}
			tip, err := recordRevertTip(journal.Command, disk)
			if err != nil {
				return err
			}
			if err := c.paths(tip); err != nil {
				return err
			}
		}
	}
	return nil
}

// Recovery XML is executable input, not just the fields snapshotDefinitionDigest happens to
// hash. Derive its vocabulary from the domain generator's types, and explicitly admit only
// understood libvirt additions. Unknown devices, attributes and namespaces fail closed.
type recoveryXMLRule struct {
	attributes map[string]bool
	children   map[string]*recoveryXMLRule
	repeated   bool
}

func recoveryXMLSchema(t reflect.Type) *recoveryXMLRule {
	r := &recoveryXMLRule{attributes: map[string]bool{}, children: map[string]*recoveryXMLRule{}}
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice {
		r.repeated = r.repeated || t.Kind() == reflect.Slice
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return r
	}
	for i := range t.NumField() {
		field := t.Field(i)
		tag := strings.Split(field.Tag.Get("xml"), ",")
		if field.Name == "XMLName" || tag[0] == "" || tag[0] == "-" {
			continue
		}
		if slices.Contains(tag, "attr") {
			r.attributes[tag[0]] = true
			continue
		}
		parent := r
		path := strings.Split(tag[0], ">")
		for _, name := range path[:len(path)-1] {
			if parent.children[name] == nil {
				parent.children[name] = &recoveryXMLRule{attributes: map[string]bool{}, children: map[string]*recoveryXMLRule{}}
			}
			parent = parent.children[name]
		}
		parent.children[path[len(path)-1]] = recoveryXMLSchema(field.Type)
	}
	return r
}

var recoveryDomainSchema = func() *recoveryXMLRule {
	r := recoveryXMLSchema(reflect.TypeFor[managedDomain]())
	add := func(path, attributes string) *recoveryXMLRule {
		at := r
		for _, name := range strings.Split(path, "/") {
			if at.children[name] == nil {
				at.children[name] = &recoveryXMLRule{attributes: map[string]bool{}, children: map[string]*recoveryXMLRule{}}
			}
			at = at.children[name]
		}
		for _, name := range strings.Fields(attributes) {
			at.attributes[name] = true
		}
		return at
	}
	r.attributes["id"] = true
	add("metadata", "")
	add("seclabel", "type model relabel").repeated = true
	add("seclabel/label", "")
	add("seclabel/imagelabel", "")
	add("resource/partition", "")
	add("vcpu", "placement current")
	add("cpu", "migratable")
	add("cpu/vendor", "")
	add("clock/timer", "name tickpolicy present track mode frequency").repeated = true
	add("cpu/cache", "mode level")
	add("cpu/topology", "dies clusters")
	add("os/loader", "readonly secure type")
	add("os/nvram", "template templateFormat")
	add("os/boot", "dev").repeated = true
	add("on_poweroff", "")
	add("on_reboot", "")
	add("on_crash", "")
	add("devices/emulator", "")
	add("devices/disk", "snapshot")
	add("devices/disk/source", "index startupPolicy")
	backing := add("devices/disk/backingStore", "type index")
	backing.children["source"] = recoveryXMLSchema(reflect.TypeFor[sourceXML]())
	backing.children["source"].attributes["index"] = true
	backing.children["format"] = &recoveryXMLRule{attributes: map[string]bool{"type": true}, children: map[string]*recoveryXMLRule{}}
	backing.children["backingStore"] = backing
	add("devices/controller/target", "chassis port")
	add("devices/controller/model", "name")
	add("devices/interface/source", "portid")
	add("devices/interface/target", "dev")
	add("devices/channel/target", "state")
	add("devices/channel/source", "mode path")
	add("devices/video/model", "vram heads primary ram vgamem")
	add("devices/audio", "id type")
	add("devices/watchdog", "model action")
	// Libvirt reports the initialized TPM's profile name; profile sources remain forbidden.
	add("devices/tpm/backend/profile", "name")
	for _, device := range []string{"disk", "controller", "interface", "channel", "input", "video", "tpm", "memballoon", "watchdog", "hostdev"} {
		add("devices/"+device+"/alias", "name")
		add("devices/"+device+"/address", "type domain bus slot function multifunction controller target unit port")
	}
	return r
}()

var recoverySnapshotSchema = func() *recoveryXMLRule {
	r := recoveryXMLSchema(reflect.TypeFor[managedNativeSnapshotXML]())
	r.children["domain"], r.children["inactiveDomain"] = recoveryDomainSchema, recoveryDomainSchema
	r.children["active"] = &recoveryXMLRule{attributes: map[string]bool{}, children: map[string]*recoveryXMLRule{}}
	return r
}()

type recoveryXMLElement struct {
	XMLName  xml.Name
	Attrs    []xml.Attr
	Text     string
	Children []recoveryXMLElement
}

func readRecoveryXMLElement(decoder *xml.Decoder, start xml.StartElement, depth int) (recoveryXMLElement, error) {
	e := recoveryXMLElement{XMLName: start.Name, Attrs: start.Attr}
	if depth > 128 {
		return e, errors.New("recovery manifest saved XML is too deeply nested")
	}
	var text strings.Builder
	for {
		token, err := decoder.Token()
		if err != nil {
			return e, err
		}
		switch token := token.(type) {
		case xml.StartElement:
			child, err := readRecoveryXMLElement(decoder, token, depth+1)
			if err != nil {
				return e, err
			}
			e.Children = append(e.Children, child)
		case xml.EndElement:
			e.Text = text.String()
			return e, nil
		case xml.CharData:
			text.Write(token)
		case xml.Comment:
		default:
			return e, errors.New("recovery manifest saved XML has an unsupported directive")
		}
	}
}

func (e recoveryXMLElement) attr(name string) string {
	for _, attr := range e.Attrs {
		if attr.Name.Space == "" && attr.Name.Local == name {
			return attr.Value
		}
	}
	return ""
}

// validateRecoveryDefinition checks saved XML against the recovery vocabulary. An import (owner
// not nil) also confines every path and storage lease to the owner VM's own repositories.
func validateRecoveryDefinition(raw []byte, owner *sharedLVMImportPaths) error {
	decoder := xml.NewDecoder(bytes.NewReader(raw))
	var root recoveryXMLElement
	for {
		token, err := decoder.Token()
		if err != nil {
			return errors.New("recovery manifest saved XML is invalid")
		}
		switch token := token.(type) {
		case xml.StartElement:
			root, err = readRecoveryXMLElement(decoder, token, 0)
			if err != nil {
				return err
			}
		case xml.CharData:
			if strings.TrimSpace(string(token)) != "" {
				return errors.New("recovery manifest saved XML is invalid")
			}
		case xml.Comment:
		case xml.ProcInst:
			if token.Target != "xml" {
				return errors.New("recovery manifest saved XML has an unsupported directive")
			}
		default:
			return errors.New("recovery manifest saved XML has an unsupported directive")
		}
		if root.XMLName.Local != "" {
			break
		}
	}
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return errors.New("recovery manifest saved XML is invalid")
		}
		if _, ok := token.(xml.Comment); ok {
			continue
		}
		if text, ok := token.(xml.CharData); !ok || strings.TrimSpace(string(text)) != "" {
			return errors.New("recovery manifest saved XML has trailing content")
		}
	}
	schema := recoveryDomainSchema
	if root.XMLName.Local == "domainsnapshot" {
		schema = recoverySnapshotSchema
	} else if root.XMLName.Local != "domain" {
		return errors.New("recovery manifest saved XML has an unsupported root")
	}
	var walk func(recoveryXMLElement, *recoveryXMLRule, string, bool) error
	walk = func(e recoveryXMLElement, rule *recoveryXMLRule, path string, cdrom bool) error {
		invalid := func() error { return fmt.Errorf("recovery manifest saved XML has unsupported effects at %s", path) }
		if e.XMLName.Space != "" {
			return invalid()
		}
		seen := map[xml.Name]bool{}
		for _, attr := range e.Attrs {
			if seen[attr.Name] {
				return invalid()
			}
			seen[attr.Name] = true
			if attr.Name.Space == "xmlns" || attr.Name.Local == "xmlns" && attr.Name.Space == "" {
				continue
			}
			if attr.Name.Local == "error_policy" && (path != "domain/devices/disk/driver" || attr.Value != "stop") {
				return invalid()
			}
			if attr.Name.Space != "" || !rule.attributes[attr.Name.Local] {
				return invalid()
			}
		}
		// libvirt metadata is inert application data, never QEMU configuration.
		if path == "domain/metadata" {
			return nil
		}
		switch path {
		case "domain":
			if e.attr("type") != "kvm" {
				return invalid()
			}
		case "domain/resource/partition":
			if strings.TrimSpace(e.Text) != "/machine" {
				return invalid()
			}
		case "domain/os/loader":
			if text := strings.TrimSpace(e.Text); text != "" && (!recoveryFirmwarePath(text, "CODE") || e.attr("readonly") != "yes") {
				return invalid()
			}
			if e.attr("readonly") != "" && e.attr("readonly") != "yes" || e.attr("type") != "" && e.attr("type") != "pflash" {
				return invalid()
			}
		case "domain/os/nvram":
			if template := e.attr("template"); template != "" && !recoveryFirmwarePath(template, "VARS") {
				return invalid()
			}
			if owner != nil {
				if err := owner.paths(strings.TrimSpace(e.Text)); err != nil {
					return err
				}
			}
		case "domain/devices/emulator":
			if strings.TrimSpace(e.Text) != "/usr/bin/qemu-system-x86_64" {
				return invalid()
			}
		case "domain/devices/lease":
			if owner != nil && !owner.lease(e) {
				return invalid()
			}
		case "domain/devices/disk":
			cdrom = e.attr("device") == "cdrom"
			if !cdrom && e.attr("device") != "disk" || e.attr("type") != "block" && e.attr("type") != "file" {
				return invalid()
			}
		case "domain/devices/hostdev":
			if e.attr("mode") != "subsystem" || (e.attr("type") != "pci" && e.attr("type") != "usb") || e.attr("managed") != "yes" {
				return invalid()
			}
			if e.attr("type") == "usb" && !validRecoveryUSB(e) {
				return invalid()
			}
			if e.attr("type") == "pci" {
				for _, child := range e.Children {
					if child.XMLName.Local != "source" {
						continue
					}
					if child.attr("startupPolicy") != "" {
						return invalid()
					}
					for _, source := range child.Children {
						if source.XMLName.Local != "address" || source.attr("device") != "" {
							return invalid()
						}
					}
				}
			}
		case "domain/devices/hostdev/source/address":
			if e.attr("device") != "" {
				bus, busErr := strconv.Atoi(e.attr("bus"))
				device, deviceErr := strconv.Atoi(e.attr("device"))
				if busErr != nil || deviceErr != nil || bus < 1 || bus > 255 || device < 1 || device > 127 || e.attr("domain") != "" || e.attr("slot") != "" || e.attr("function") != "" {
					return invalid()
				}
				break
			}
			for _, name := range []string{"domain", "bus", "slot", "function"} {
				if _, err := strconv.ParseUint(strings.TrimPrefix(e.attr(name), "0x"), 16, 32); err != nil || !strings.HasPrefix(e.attr(name), "0x") {
					return invalid()
				}
			}
		case "domain/seclabel":
			if e.attr("type") != "dynamic" || e.attr("model") != "dac" && e.attr("model") != "apparmor" || e.attr("relabel") == "no" {
				return invalid()
			}
		case "domain/devices/channel/source":
			if e.attr("mode") != "" && e.attr("mode") != "bind" {
				return invalid()
			}
		case "domain/devices/interface":
			if e.attr("type") != "bridge" && e.attr("type") != "network" {
				return invalid()
			}
		case "domain/devices/channel":
			if e.attr("type") != "unix" && e.attr("type") != "qemu-vdagent" {
				return invalid()
			}
			if e.attr("type") == "qemu-vdagent" {
				for _, child := range e.Children {
					if child.XMLName.Local == "source" && (child.attr("path") != "" || child.attr("mode") != "") {
						return invalid()
					}
				}
			}
		case "domain/devices/graphics":
			if e.attr("type") != "vnc" {
				return invalid()
			}
		case "domain/devices/graphics/listen":
			if e.attr("type") != "socket" {
				return invalid()
			}
		case "domain/devices/tpm/backend":
			if e.attr("type") != "emulator" {
				return invalid()
			}
		case "domain/devices/audio":
			if e.attr("type") != "none" {
				return invalid()
			}
		case "domain/devices/watchdog":
			if e.attr("model") != "itco" || e.attr("action") != "reset" {
				return invalid()
			}
		}
		if strings.HasPrefix(path, "domain/devices/disk/") && e.XMLName.Local == "source" || path == "domain/os/nvram/source" {
			if e.attr("protocol") != "" || e.attr("bridge") != "" || e.attr("mode") != "" {
				return invalid()
			}
			if owner != nil && !cdrom {
				if err := owner.paths(e.attr("file"), e.attr("dev"), e.attr("path")); err != nil {
					return err
				}
			}
		}
		if cdrom && e.XMLName.Local == "backingStore" && len(e.Children) != 0 {
			return invalid()
		}
		children := map[string]int{}
		for _, child := range e.Children {
			name := child.XMLName.Local
			next := rule.children[name]
			children[name]++
			if next == nil || children[name] > 1 && !next.repeated {
				return invalid()
			}
			childPath := path + "/" + name
			if name == "domain" || name == "inactiveDomain" {
				childPath = "domain"
			}
			if err := walk(child, next, childPath, cdrom); err != nil {
				return err
			}
		}
		return nil
	}
	return walk(root, schema, root.XMLName.Local, false)
}

func recoveryFirmwarePath(path, kind string) bool {
	for _, size := range []string{"", "_4M"} {
		for _, variant := range []string{"", ".ms", ".secboot"} {
			if path == "/usr/share/OVMF/OVMF_"+kind+size+variant+".fd" {
				return true
			}
		}
	}
	return false
}
