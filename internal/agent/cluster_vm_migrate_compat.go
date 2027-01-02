// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"sync"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/version"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// A move never waits on Core versions: the target either does the work or refuses it with the VM
// intact. The versions are only reported, and a target too old to answer a new check is named.
var (
	clusterVMCoreVersion        = version.Version
	clusterNativeCompareXML     = vmhost.NativeCPUCompareXML
	clusterVMMigrationSourceCPU = clusterVMSourceCPU
)

var clusterVMMigrateVersionMu sync.Mutex

// clusterVMMigrateVersions is each host's last answered Core version, by move operation and
// host: an observation for the inventory only, absent after a restart.
var clusterVMMigrateVersions = map[string]map[string]string{}

const clusterVMMigrateVersionOperations = 64

func recordClusterVMMigrateVersion(operationID, hostID, coreVersion string) {
	if coreVersion == "" {
		return
	}
	clusterVMMigrateVersionMu.Lock()
	defer clusterVMMigrateVersionMu.Unlock()
	if clusterVMMigrateVersions[operationID] == nil {
		if len(clusterVMMigrateVersions) >= clusterVMMigrateVersionOperations {
			clear(clusterVMMigrateVersions)
		}
		clusterVMMigrateVersions[operationID] = map[string]string{}
	}
	clusterVMMigrateVersions[operationID][hostID] = coreVersion
}

func clusterVMMigrateHostVersions(operationID, sourceHostID, targetHostID string) (source, target string) {
	clusterVMMigrateVersionMu.Lock()
	defer clusterVMMigrateVersionMu.Unlock()
	versions := clusterVMMigrateVersions[operationID]
	return versions[sourceHostID], versions[targetHostID]
}

// clusterVMCPUMachine is the machine type a VM's CPU is compared under: the peer CPU route
// answers only the two it names.
func clusterVMCPUMachine(spec protocol.VMCreateSpec) string {
	if clusterCPUMachine(spec.Boot.Machine) {
		return spec.Boot.Machine
	}
	return "q35"
}

// clusterVMSourceCPU is the native CPU of cluster host hostID that a running VM of spec sees when
// it moves live, or "" when its CPU does not follow the host (a named model). A host-model guest
// keeps the CPU the source's libvirt resolved for it and a host-passthrough guest the source's own;
// libvirt never changes a running guest's CPU, so the target must provide it.
func clusterVMSourceCPU(ctx context.Context, s *Store, membership protocol.ClusterMembership, hostID string, spec protocol.VMCreateSpec) (string, error) {
	if spec.CPU.Model != "host-model" && spec.CPU.Model != "host-passthrough" {
		return "", nil
	}
	member, ok := clusterMemberByID(membership, hostID)
	if !ok {
		return "", errors.New("host " + hostID + " is not a cluster member")
	}
	observation, err := clusterMemberCPU(ctx, s, membership, member, clusterVMCPUMachine(spec))
	if err != nil || observation.CPU == "" {
		return "", errors.New("cannot read the processor of host " + hostID + ", which runs this VM; try again")
	}
	return observation.CPU, nil
}

// clusterVMHostCPUCompatible is nil when this host's processor provides everything of the source
// host's CPU definition sourceCPU (as clusterVMSourceCPU returns it), and otherwise the refusal a
// running VM that sees that processor is given here.
func clusterVMHostCPUCompatible(ctx context.Context, s *Store, sourceCPU, machine string) error {
	err := clusterNativeCompareXML(ctx, sourceCPU, machine)
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return errors.New(memberHostName(s, s.State.HostID) + "'s processor " + err.Error() + ", which this running VM uses; stop the VM to move it, or use a cluster CPU baseline")
}

func nestedLiveMoveRefusal(cpu protocol.VMCPU, vendor string) error {
	if cpu.Nested != nil && *cpu.Nested && vendor == "AMD" {
		return errors.New("This VM uses nested virtualization, which can't move live on AMD. Shut it down to move it.")
	}
	return nil
}

// clusterVMAdmitCompat is the target's part of an admit step that precedes any change: the CPU
// check of a live move.
func clusterVMAdmitCompat(ctx context.Context, s *Store, step clusterVMMigrateStep, reply *clusterVMMigrateReply) error {
	if step.Live && step.Spec.CPU.Nested != nil && *step.Spec.CPU.Nested {
		vendor, err := clusterCPUVendor(step.SourceCPU)
		if err != nil {
			return errors.New("Can't read the processor of the host running this VM. Try again.")
		}
		if err := nestedLiveMoveRefusal(step.Spec.CPU, vendor); err != nil {
			return err
		}
	}
	if step.SourceCPU == "" {
		return nil
	}
	if err := clusterVMHostCPUCompatible(ctx, s, step.SourceCPU, clusterVMCPUMachine(*step.Spec)); err != nil {
		return err
	}
	reply.CPUChecked = true
	return nil
}
