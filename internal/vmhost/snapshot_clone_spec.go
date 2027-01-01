// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"errors"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// shapeCloneSpec fits a clone's definition to where it is going. A disk keeps the provisioning of
// its source unless the storage cannot do it (shared LVM volumes are always fully allocated), then
// takes the mode the storage has. The copy joins the networks of the source's adapters, or those
// networkIDs name, with no identity yet: the owner gives each adapter a new ID and MAC address.
// Like restore as new, it leaves out adapters on a private network, which need admission proof
// tied to a running cluster operation, or on a network this host does not have, and refuses such a
// network when networkIDs name it.
func shapeCloneSpec(js []managedJournal, spec *protocol.VMCreateSpec, sourceNICs []protocol.VMNIC, networkIDs []string) error {
	for i, disk := range spec.Disks {
		s, err := managedStorage(js, disk.StorageID)
		if err != nil {
			return err
		}
		target, err := managedStorageTarget(&s, spec.Folder)
		if err != nil {
			return err
		}
		if target.validateProvisioning(disk.Thin) != nil && target.validateProvisioning(!disk.Thin) == nil {
			spec.Disks[i].Thin = !disk.Thin
		}
	}
	if networkIDs != nil && len(networkIDs) != len(sourceNICs) {
		return errors.New("name a network, or none, for each of the source VM's network adapters")
	}
	spec.NICs = nil
	for i, nic := range sourceNICs {
		if networkIDs != nil {
			nic.NetworkID = networkIDs[i]
		}
		if nic.NetworkID == "" {
			continue
		}
		network, err := managedNetwork(js, nic.NetworkID)
		if network.Kind == "shared" && network.Source == "" {
			err = errors.New(network.Name + " isn't set up on this host")
		}
		if err != nil && networkIDs == nil {
			continue // a network of the source's host only, which this host does not have
		} else if err != nil {
			return err
		}
		if network.Kind == "private" {
			if networkIDs != nil {
				return errors.New("a copy cannot join private network " + nic.NetworkID + ": connect it from the VM's network settings once the copy exists")
			}
			continue
		}
		nic.ID, nic.MAC = "", ""
		spec.NICs = append(spec.NICs, nic)
	}
	return protocol.ValidateVMSpec(*spec)
}
