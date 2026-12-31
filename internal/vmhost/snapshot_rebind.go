// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

// A VM imported from a recovery manifest arrives with snapshot points the old cluster took: each
// capture journal names the old cluster and its network and ISO IDs, and each saved definition the
// old networks' bridges and the ISO paths. RebindSnapshotHistory rewrites the history for the cluster
// the VM is imported into, so its points stay restorable there and the VM can move.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// SnapshotRebind is the cluster a VM's snapshot history is rebound to.
type SnapshotRebind struct {
	ClusterID string
	// NetworkMap maps current or pending-operation network IDs into the new cluster.
	NetworkMap map[string]string
	// Networks are the new cluster's networks by ID, whose kind and source the definitions take.
	Networks map[string]protocol.NetworkRegistration
}

// RebindSnapshotHistory rebinds history, with its items, to r.ClusterID. Each point's capture
// journal is rewritten for the captured VM in the new cluster: mapped NICs use the new
// networks and no ISO is inserted, with matching dependencies and definition digests.
// Unmapped historical NICs and their XML remain provenance, not import requirements.
// Revert journals are kept as they are. Rebinding a rebound history is idempotent.
// It returns the rebound history, its items ordered by digest, and each point's captured VM.
func RebindSnapshotHistory(history protocol.ClusterVMSnapshotHistory, items []protocol.ClusterVMSnapshotHistoryBlob, r SnapshotRebind) (protocol.ClusterVMSnapshotHistory, []protocol.ClusterVMSnapshotHistoryBlob, map[string]protocol.VMCreateSpec, error) {
	var none protocol.ClusterVMSnapshotHistory
	if r.ClusterID == "" || len(r.ClusterID) > 128 || history.Valid() != nil {
		return none, nil, nil, errors.New("snapshot history or its new cluster is invalid")
	}
	blobs := make(map[string][]byte, len(items))
	for _, item := range items {
		if item.Valid() != nil {
			return none, nil, nil, errors.New("VM " + history.VMID + " snapshot history item is invalid")
		}
		blobs[item.SHA256] = item.Data
	}
	item := func(it protocol.ClusterVMSnapshotHistoryItem) ([]byte, error) {
		if b, ok := blobs[it.SHA256]; ok {
			return b, nil
		}
		return nil, errors.New("snapshot history item " + it.ID + " of VM " + history.VMID + " is missing")
	}
	captures := make(map[string]protocol.ClusterVMSnapshotHistoryItem, len(history.Journals))
	for _, it := range history.Journals {
		captures[it.ID] = it
	}
	journals := make(map[string][]byte, len(history.Points))
	specs := make(map[string]protocol.VMCreateSpec, len(history.Points))
	out := protocol.ClusterVMSnapshotHistory{VMID: history.VMID, Current: history.Current,
		Points: make([]protocol.ClusterVMSnapshotHistoryItem, 0, len(history.Points)), Journals: make([]protocol.ClusterVMSnapshotHistoryItem, 0, len(history.Journals))}
	data := map[string][]byte{}
	add := func(list *[]protocol.ClusterVMSnapshotHistoryItem, id string, b []byte) error {
		if len(b) == 0 || len(b) > protocol.ClusterVMSnapshotHistoryItemLimit {
			return fmt.Errorf("rebound snapshot history item %s of VM %s exceeds its size limit", id, history.VMID)
		}
		sum := sha256.Sum256(b)
		digest := hex.EncodeToString(sum[:])
		*list = append(*list, protocol.ClusterVMSnapshotHistoryItem{ID: id, SHA256: digest})
		data[digest] = b
		return nil
	}
	for _, it := range history.Points {
		capture, ok := captures[it.ID]
		if !ok {
			return none, nil, nil, errors.New("snapshot point " + it.ID + " of VM " + history.VMID + " has no capture journal")
		}
		point, err := item(it)
		if err != nil {
			return none, nil, nil, err
		}
		raw, err := item(capture)
		if err != nil {
			return none, nil, nil, err
		}
		journal, rebound, spec, err := rebindSnapshotCapture(history.VMID, it.ID, raw, point, r)
		if err != nil {
			return none, nil, nil, err
		}
		if err = add(&out.Points, it.ID, rebound); err != nil {
			return none, nil, nil, err
		}
		journals[it.ID], specs[it.ID] = journal, spec
	}
	for _, it := range history.Journals {
		b, ok := journals[it.ID]
		if !ok {
			var err error
			if b, err = item(it); err != nil {
				return none, nil, nil, err
			}
		}
		if err := add(&out.Journals, it.ID, b); err != nil {
			return none, nil, nil, err
		}
	}
	out.NativeSHA256 = protocol.ClusterVMSnapshotHistoryNativeSHA256(out.Current, out.Points)
	rebound := make([]protocol.ClusterVMSnapshotHistoryBlob, 0, len(data))
	for _, digest := range slices.Sorted(maps.Keys(data)) {
		rebound = append(rebound, protocol.ClusterVMSnapshotHistoryBlob{SHA256: digest, Data: data[digest]})
	}
	return out, rebound, specs, nil
}

// rebindSnapshotCapture rebinds point pointID's capture journal raw and its metadata point,
// returning both and the captured VM in the new cluster.
func rebindSnapshotCapture(vmID, pointID string, raw, point []byte, r SnapshotRebind) ([]byte, []byte, protocol.VMCreateSpec, error) {
	var j managedJournal
	if err := json.Unmarshal(raw, &j); err != nil || j.Command.Kind != "snapshot-create" || j.Command.OperationID != pointID ||
		j.Command.VM == nil || j.Command.VM.ID != vmID || j.Snapshot == nil || j.RecoveryReservation == nil {
		return nil, nil, protocol.VMCreateSpec{}, errors.New("snapshot point " + pointID + " of VM " + vmID + " has no valid capture journal")
	}
	captured := *j.Command.VM
	artifacts, err := SnapshotMediaArtifactIDs(point, captured)
	if err != nil {
		return nil, nil, protocol.VMCreateSpec{}, err
	}
	if len(artifacts) != 0 {
		return nil, nil, protocol.VMCreateSpec{}, errors.New("snapshot point " + pointID + " retains ISO-backed CD overlays; resolve those artifacts before cross-cluster import")
	}
	vm := captured
	vm.ClusterID, vm.MediaID, vm.DriversMediaID = r.ClusterID, "", ""
	vm.NICs = slices.Clone(captured.NICs)
	nics := make(map[string]protocol.NetworkRegistration, len(vm.NICs))
	for i, nic := range captured.NICs {
		id := nic.NetworkID
		// Only an explicitly mapped attachment changes. Old attachments without a
		// mapping remain valid capture evidence; fresh reverts use the current NICs.
		var network protocol.NetworkRegistration
		if captured.ClusterID != r.ClusterID {
			if mapped, ok := r.NetworkMap[id]; ok {
				var exists bool
				network, exists = r.Networks[mapped]
				if !exists {
					return nil, nil, protocol.VMCreateSpec{}, fmt.Errorf("snapshot point %s of VM %s maps network %s to unavailable network %s", pointID, vmID, id, mapped)
				}
				vm.NICs[i].NetworkID = mapped
			}
		}
		mac := nic.MAC
		if mac == "" {
			mac = protocol.DerivedMAC(captured.ID, i)
		}
		nics[strings.ToLower(mac)] = network
	}
	dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(vm)
	if err != nil {
		return nil, nil, protocol.VMCreateSpec{}, err
	}
	rebind := func(definition []byte) ([]byte, error) {
		b, err := rebindDefinition(string(definition), nics)
		if err != nil {
			return nil, fmt.Errorf("snapshot point %s of VM %s: %w", pointID, vmID, err)
		}
		return []byte(b), nil
	}
	// Each observation hashes a definition the journal holds; it takes that definition's new digest.
	digests := map[string]string{}
	rebindHashed := func(definition []byte) ([]byte, error) {
		rebound, err := rebind(definition)
		if err != nil {
			return nil, err
		}
		before, beforeErr := snapshotDefinitionDigest(definition)
		after, afterErr := snapshotDefinitionDigest(rebound)
		if beforeErr != nil || afterErr != nil {
			return nil, errors.New("snapshot point " + pointID + " of VM " + vmID + " holds a definition that cannot be read")
		}
		digests[before] = after
		return rebound, nil
	}
	record := j.Snapshot
	if record.BeforeDomain, err = rebindHashed(record.BeforeDomain); err != nil {
		return nil, nil, protocol.VMCreateSpec{}, err
	}
	if len(j.Domain) != 0 {
		if j.Domain, err = rebindHashed(j.Domain); err != nil {
			return nil, nil, protocol.VMCreateSpec{}, err
		}
	}
	for _, observation := range []*managedSnapshotObservation{&record.Before, &record.ExpectedAfter, record.ObservedAfter} {
		if observation == nil {
			continue
		}
		digest, ok := digests[observation.DefinitionSHA256]
		if !ok {
			return nil, nil, protocol.VMCreateSpec{}, errors.New("snapshot point " + pointID + " of VM " + vmID + " observes a definition its journal does not hold")
		}
		observation.DefinitionSHA256 = digest
	}
	rebound, err := rebind(point)
	if err != nil {
		return nil, nil, protocol.VMCreateSpec{}, err
	}
	if record.NativeXMLSHA256 != "" {
		sum := sha256.Sum256(rebound)
		record.NativeXMLSHA256 = hex.EncodeToString(sum[:])
	}
	record.Dependencies = &dependencies
	j.Command.VM = &vm
	specJSON, err := json.Marshal(vm)
	if err != nil {
		return nil, nil, protocol.VMCreateSpec{}, err
	}
	specSum := sha256.Sum256(specJSON)
	j.RecoveryReservation.ClusterID, j.RecoveryReservation.SpecSHA256 = vm.ClusterID, hex.EncodeToString(specSum[:])
	if j.RecoveryReservation.IntentSHA256, err = managedSnapshotIntentDigest(j.Command, *record); err != nil {
		return nil, nil, protocol.VMCreateSpec{}, fmt.Errorf("snapshot point %s of VM %s cannot be rebound: %w", pointID, vmID, err)
	}
	journal, err := json.Marshal(j)
	if err != nil {
		return nil, nil, protocol.VMCreateSpec{}, err
	}
	return journal, rebound, vm, nil
}

// rebindDefinition maps interfaces by captured MAC, empties every CD drive and drops storage leases.
// A zero registration preserves an unmapped historical interface's source.
// Everything else keeps its bytes.
func rebindDefinition(doc string, nics map[string]protocol.NetworkRegistration) (string, error) {
	if err := validateRecoveryDefinition([]byte(doc), nil); err != nil {
		return "", err
	}
	var err error
	if doc, err = withoutRecoveryRuntimeXML(doc); err != nil {
		return "", err
	}
	// A storage lease names the old cluster's lockspace, which this cluster cannot join.
	if doc, err = editElements(doc, "lease", func(string) (string, error) { return "", nil }); err != nil {
		return "", err
	}
	doc, err = editElements(doc, "interface", func(element string) (string, error) {
		var nic managedNIC
		if err := xml.Unmarshal([]byte(element), &nic); err != nil || nic.MAC.Address == "" {
			return "", errors.New("a network interface has no MAC address")
		}
		network, ok := nics[strings.ToLower(nic.MAC.Address)]
		if !ok {
			return "", errors.New("interface " + nic.MAC.Address + " is not a NIC of the captured VM")
		}
		if network.ID == "" && network.Source == "" {
			return element, nil
		}
		kind := "bridge"
		if network.Kind == "network" {
			kind = "network"
		}
		var name strings.Builder
		_ = xml.EscapeText(&name, []byte(network.Source))
		found := false
		rebound, err := editElements(element, "source", func(string) (string, error) {
			found = true
			return "<source " + kind + `="` + name.String() + `"/>`, nil
		})
		if !found {
			return "", errors.New("interface " + nic.MAC.Address + " has no source")
		}
		if err != nil {
			return "", err
		}
		return editRecoveryXMLStart(rebound, func(start *xml.StartElement) {
			for i := range start.Attr {
				if start.Attr[i].Name.Space == "" && start.Attr[i].Name.Local == "type" {
					start.Attr[i].Value = kind
				}
			}
		})
	})
	if err != nil {
		return "", err
	}
	return editElements(doc, "disk", func(element string) (string, error) {
		var disk managedDisk
		if err := xml.Unmarshal([]byte(element), &disk); err != nil {
			return "", err
		}
		if disk.Device != "cdrom" {
			return element, nil
		}
		return editElements(element, "source", func(string) (string, error) { return "", nil })
	})
}

// editElements replaces each element named name in doc, from its start tag through its end tag,
// with what edit makes of it. Elements of that name do not nest.
func editElements(doc, name string, edit func(string) (string, error)) (string, error) {
	decoder := xml.NewDecoder(strings.NewReader(doc))
	var out strings.Builder
	start, depth, targetDepth, metadataDepth, copied := 0, 0, 0, 0, 0
	for {
		before := int(decoder.InputOffset())
		token, err := decoder.Token()
		if err == io.EOF {
			out.WriteString(doc[copied:])
			return out.String(), nil
		}
		if err != nil {
			return "", err
		}
		switch token := token.(type) {
		case xml.StartElement:
			depth++
			if metadataDepth == 0 && token.Name.Space == "" && token.Name.Local == "metadata" {
				metadataDepth = depth
			}
			if metadataDepth == 0 && targetDepth == 0 && token.Name.Space == "" && token.Name.Local == name {
				start, targetDepth = before, depth
			}
		case xml.EndElement:
			if targetDepth == depth {
				end := int(decoder.InputOffset())
				edited, err := edit(doc[start:end])
				if err != nil {
					return "", err
				}
				out.WriteString(doc[copied:start])
				out.WriteString(edited)
				copied, targetDepth = end, 0
			}
			if metadataDepth == depth {
				metadataDepth = 0
			}
			depth--
		}
	}
}

// Native socket paths, tap names and dynamic security labels belong to the old libvirt
// process, not the saved guest configuration. Let libvirt allocate them on the next define.
func withoutRecoveryRuntimeXML(doc string) (string, error) {
	var err error
	if doc, err = editElements(doc, "seclabel", func(string) (string, error) { return "", nil }); err != nil {
		return "", err
	}
	if doc, err = editElements(doc, "channel", func(element string) (string, error) {
		var channel channelXML
		if xml.Unmarshal([]byte(element), &channel) != nil {
			return "", errors.New("cannot read saved channel")
		}
		if channel.Type != "unix" {
			return element, nil
		}
		return editElements(element, "source", func(string) (string, error) { return "", nil })
	}); err != nil {
		return "", err
	}
	if doc, err = editElements(doc, "interface", func(element string) (string, error) {
		return editElements(element, "target", func(string) (string, error) { return "", nil })
	}); err != nil {
		return "", err
	}
	return editElements(doc, "graphics", func(element string) (string, error) {
		element, err := withoutRecoveryXMLAttributes(element, "socket")
		if err != nil {
			return "", err
		}
		return editElements(element, "listen", func(listen string) (string, error) {
			return withoutRecoveryXMLAttributes(listen, "socket")
		})
	})
}

func withoutRecoveryXMLAttributes(element string, names ...string) (string, error) {
	return editRecoveryXMLStart(element, func(start *xml.StartElement) {
		start.Attr = slices.DeleteFunc(start.Attr, func(attr xml.Attr) bool { return slices.Contains(names, attr.Name.Local) })
	})
}

func editRecoveryXMLStart(element string, edit func(*xml.StartElement)) (string, error) {
	decoder := xml.NewDecoder(strings.NewReader(element))
	token, err := decoder.Token()
	if err != nil {
		return "", err
	}
	start, ok := token.(xml.StartElement)
	if !ok {
		return "", errors.New("cannot read saved XML element")
	}
	edit(&start)
	var opening strings.Builder
	encoder := xml.NewEncoder(&opening)
	if err := encoder.EncodeToken(start); err != nil {
		return "", err
	}
	if err := encoder.Flush(); err != nil {
		return "", err
	}
	if element[int(decoder.InputOffset())-2] == '/' {
		return opening.String() + "</" + start.Name.Local + ">", nil
	}
	return opening.String() + element[int(decoder.InputOffset()):], nil
}
