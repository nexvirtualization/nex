// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

type cpuFeatureXML struct {
	Name   string `xml:"name,attr"`
	Policy string `xml:"policy,attr"`
}
type baselineCPUXML struct {
	XMLName  xml.Name        `xml:"cpu"`
	Model    string          `xml:"model"`
	Vendor   string          `xml:"vendor,omitempty"`
	Features []cpuFeatureXML `xml:"feature"`
}

const maxCPUFeatures = 512

func normalizeCPUFeatures(features []cpuFeatureXML, limit int) ([]cpuFeatureXML, error) {
	if len(features) > limit {
		return nil, errors.New("CPU feature limit exceeded")
	}
	out := append([]cpuFeatureXML{}, features...)
	seen := map[string]bool{}
	for _, f := range out {
		if !protocol.ValidCPUModel(f.Name) || (f.Policy != "require" && f.Policy != "disable") || seen[f.Name] {
			return nil, errors.New("invalid or duplicate CPU feature policy")
		}
		seen[f.Name] = true
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}
func specCPUFeatures(features []protocol.CPUFeature) []cpuFeatureXML {
	out := make([]cpuFeatureXML, len(features))
	for i, f := range features {
		out[i] = cpuFeatureXML{Name: f.Name, Policy: f.Policy}
	}
	return out
}

// IsNestingCPUFeature reports whether name is a hardware virtualization feature
// disabled on the guest domain when nested virtualization is off.
func IsNestingCPUFeature(name string) bool {
	switch name {
	case "vmx", "svm",
		"npt", "lbrv", "svm-lock", "nrip-save", "tsc-scale", "vmcb-clean", "flushbyasid",
		"decodeassists", "pause-filter", "pfthreshold", "avic", "v-vmsave-vmload", "vgif",
		"gmet", "x2avic", "vnmi", "v-tsc-aux", "svme-addr-chk", "bus-lock-threshold", "idle-hlt-intercept":
		return true
	}
	return strings.HasPrefix(name, "vmx-")
}

// Only the domain hides nesting. Keep the saved baseline intact for CPU comparisons.
func domainCPUFeatures(cpu protocol.VMCPU) []cpuFeatureXML {
	out := specCPUFeatures(cpu.Features)
	if cpu.Nested == nil || *cpu.Nested {
		return out
	}
	// QEMU drops dependent features too. Match the policies libvirt reports on the running VM.
	var vmx, svm bool
	for i, f := range out {
		if !IsNestingCPUFeature(f.Name) {
			continue
		}
		if f.Name == "vmx" {
			vmx = true
		} else if f.Name == "svm" {
			svm = true
		}
		out[i].Policy = "disable"
	}
	if !vmx {
		out = append(out, cpuFeatureXML{Name: "vmx", Policy: "disable"})
	}
	if !svm {
		out = append(out, cpuFeatureXML{Name: "svm", Policy: "disable"})
	}
	return out
}

func sameCPUFeatures(a, b []cpuFeatureXML) bool {
	// A domain may add vmx and svm to a full baseline.
	left, err := normalizeCPUFeatures(a, maxCPUFeatures+2)
	if err != nil {
		return false
	}
	right, err := normalizeCPUFeatures(b, maxCPUFeatures+2)
	return err == nil && reflect.DeepEqual(left, right)
}
func parseBaselineCPU(b []byte) (baselineCPUXML, error) {
	return parseBaselineCPUWithLimit(b, maxCPUFeatures)
}
func parseBaselineCPUWithLimit(b []byte, limit int) (baselineCPUXML, error) {
	var cpu baselineCPUXML
	if len(b) > 1<<20 || xml.Unmarshal(b, &cpu) != nil {
		return cpu, errors.New("invalid native CPU XML")
	}
	cpu.Model = strings.TrimSpace(cpu.Model)
	cpu.Vendor = strings.TrimSpace(cpu.Vendor)
	if !protocol.ValidCPUModel(cpu.Model) || cpu.Model == "host-model" || cpu.Model == "host-passthrough" || cpu.Model == "max" {
		return cpu, errors.New("libvirt did not name a CPU model for this host")
	}
	if cpu.Vendor != "" && !protocol.ValidCPUModel(cpu.Vendor) {
		return cpu, errors.New("invalid CPU vendor")
	}
	var err error
	cpu.Features, err = normalizeCPUFeatures(cpu.Features, limit)
	return cpu, err
}
func cpuMachine(machine string) (string, error) {
	if machine == "" {
		machine = "q35"
	}
	if !protocol.ValidCPUModel(machine) {
		return "", errors.New("invalid CPU machine type")
	}
	return machine, nil
}

// NativeHostCPU reports the host-model baseline and its explicit native feature
// overrides. It does not confuse the host's feature list with a guest CPU model.
func NativeHostCPU(ctx context.Context, machine string) (string, error) {
	return nativeHostCPU(ctx, machine, managedVirsh)
}
func nativeHostCPU(ctx context.Context, machine string, query func(context.Context, ...string) ([]byte, error)) (string, error) {
	machine, err := cpuMachine(machine)
	if err != nil {
		return "", err
	}
	b, err := query(ctx, "domcapabilities", "--virttype", "kvm", "--arch", "x86_64", "--machine", machine)
	if err != nil {
		return "", errors.New("cannot read this host's CPU features")
	}
	var caps struct {
		XMLName xml.Name `xml:"domainCapabilities"`
		Modes   []struct {
			Name      string          `xml:"name,attr"`
			Supported string          `xml:"supported,attr"`
			Model     string          `xml:"model"`
			Vendor    string          `xml:"vendor"`
			Features  []cpuFeatureXML `xml:"feature"`
		} `xml:"cpu>mode"`
	}
	if len(b) > 1<<20 || xml.Unmarshal(b, &caps) != nil {
		return "", errors.New("invalid domain CPU capabilities")
	}
	for _, mode := range caps.Modes {
		if mode.Name != "host-model" || mode.Supported != "yes" {
			continue
		}
		raw, err := xml.Marshal(baselineCPUXML{Model: mode.Model, Vendor: mode.Vendor, Features: mode.Features})
		if err != nil {
			return "", err
		}
		cpu, err := parseBaselineCPU(raw)
		if err != nil {
			return "", err
		}
		raw, err = xml.Marshal(cpu)
		return string(raw), err
	}
	return "", errors.New("cannot read this host's CPU model")
}

// withCPUFile gives virsh a private, bounded native CPU document and removes it
// on every return, including cancellation and command failure.
func withCPUFile(data []byte, call func(string) ([]byte, error)) ([]byte, error) {
	f, err := os.CreateTemp("", "nex-cpu-*.xml")
	if err != nil {
		return nil, err
	}
	path := f.Name()
	defer os.Remove(path)
	if _, err = f.Write(data); err != nil {
		f.Close()
		return nil, err
	}
	if err = f.Close(); err != nil {
		return nil, err
	}
	return call(path)
}

// NativeCPUBaseline delegates feature intersection and inherited feature handling
// to libvirt. The result is a candidate; every intended host must compare it.
func NativeCPUBaseline(ctx context.Context, cpus []string, machine string) (protocol.CPUBaseline, error) {
	return nativeCPUBaseline(ctx, cpus, machine, managedVirsh)
}
func nativeCPUBaseline(ctx context.Context, cpus []string, machine string, query func(context.Context, ...string) ([]byte, error)) (protocol.CPUBaseline, error) {
	out := protocol.CPUBaseline{}
	machine, err := cpuMachine(machine)
	if err != nil {
		return out, err
	}
	if len(cpus) == 0 || len(cpus) > 256 {
		return out, errors.New("CPU baseline requires between 1 and 256 host observations")
	}
	var doc strings.Builder
	for _, raw := range cpus {
		cpu, err := parseBaselineCPU([]byte(raw))
		if err != nil {
			return out, err
		}
		b, err := xml.Marshal(cpu)
		if err != nil {
			return out, err
		}
		if doc.Len()+len(b) > 16<<20 {
			return out, errors.New("CPU baseline observation size limit exceeded")
		}
		doc.Write(b)
		doc.WriteByte('\n')
	}
	b, err := withCPUFile([]byte(doc.String()), func(path string) ([]byte, error) {
		return query(ctx, "hypervisor-cpu-baseline", path, "--features", "--migratable", "--virttype", "kvm", "--arch", "x86_64", "--machine", machine)
	})
	if err != nil {
		return out, errors.New("cannot work out a CPU model every host supports")
	}
	cpu, err := parseBaselineCPU(b)
	if err != nil {
		return out, err
	}
	caps, err := query(ctx, "domcapabilities", "--virttype", "kvm", "--arch", "x86_64", "--machine", machine)
	if err != nil {
		return out, errors.New("cannot name the CPU model every host supports")
	}
	var aliases struct {
		XMLName xml.Name `xml:"domainCapabilities"`
		Models  []struct {
			Name      string `xml:",chardata"`
			Canonical string `xml:"canonical,attr"`
		} `xml:"cpu>mode>model"`
	}
	if xml.Unmarshal(caps, &aliases) != nil {
		return out, errors.New("invalid native CPU model identities")
	}
	for _, m := range aliases.Models {
		if strings.TrimSpace(m.Name) == cpu.Model && m.Canonical != "" {
			if !protocol.ValidCPUModel(m.Canonical) {
				return out, errors.New("invalid canonical CPU model")
			}
			cpu.Model = m.Canonical
			break
		}
	}
	out.Model = cpu.Model
	out.Machine = machine
	out.Features = make([]protocol.CPUFeature, len(cpu.Features))
	for i, f := range cpu.Features {
		out.Features[i] = protocol.CPUFeature{Name: f.Name, Policy: f.Policy}
	}
	return out, nil
}

// NativeCrossVendorCPUBaseline is the common definition of hosts with different CPU vendors,
// which libvirt refuses to intersect directly. Each host CPU is expanded to its full native
// feature list and restated as the vendor-neutral qemu64 model seen as an Intel CPU, the fixed
// vendor every guest using the result is given (protocol.GuestCPUVendorIntel); libvirt then
// intersects those. libvirt counts qemu64's own features (svm among them) as every input's, so
// a feature the result requires that some host's expansion lacks is disabled instead. The
// result is a candidate; every intended host must compare it.
func NativeCrossVendorCPUBaseline(ctx context.Context, cpus []string, machine string) (protocol.CPUBaseline, error) {
	return nativeCrossVendorCPUBaseline(ctx, cpus, machine, managedVirsh)
}
func nativeCrossVendorCPUBaseline(ctx context.Context, cpus []string, machine string, query func(context.Context, ...string) ([]byte, error)) (protocol.CPUBaseline, error) {
	machine, err := cpuMachine(machine)
	if err != nil {
		return protocol.CPUBaseline{}, err
	}
	if len(cpus) == 0 || len(cpus) > 256 {
		return protocol.CPUBaseline{}, errors.New("CPU baseline requires between 1 and 256 host observations")
	}
	restated := make([]string, len(cpus))
	required := make([]map[string]bool, len(cpus))
	for i, raw := range cpus {
		cpu, err := parseBaselineCPU([]byte(raw))
		if err != nil {
			return protocol.CPUBaseline{}, err
		}
		b, err := xml.Marshal(cpu)
		if err != nil {
			return protocol.CPUBaseline{}, err
		}
		b, err = withCPUFile(b, func(path string) ([]byte, error) {
			return query(ctx, "hypervisor-cpu-baseline", path, "--features", "--migratable", "--virttype", "kvm", "--arch", "x86_64", "--machine", machine)
		})
		if err != nil {
			return protocol.CPUBaseline{}, errors.New("cannot list this host's CPU features")
		}
		expanded, err := parseBaselineCPU(b)
		if err != nil {
			return protocol.CPUBaseline{}, err
		}
		generic := baselineCPUXML{Model: "qemu64", Vendor: "Intel"}
		required[i] = map[string]bool{}
		for _, f := range expanded.Features {
			if f.Policy == "require" {
				generic.Features = append(generic.Features, f)
				required[i][f.Name] = true
			}
		}
		if b, err = xml.Marshal(generic); err != nil {
			return protocol.CPUBaseline{}, err
		}
		restated[i] = string(b)
	}
	out, err := nativeCPUBaseline(ctx, restated, machine, query)
	if err != nil {
		return out, err
	}
	for i, f := range out.Features {
		if f.Policy == "require" && slices.ContainsFunc(required, func(host map[string]bool) bool { return !host[f.Name] }) {
			out.Features[i].Policy = "disable"
		}
	}
	out.VendorID = protocol.GuestCPUVendorIntel
	return out, nil
}

// NativeExpandedGuestCPU enriches generic 64-bit CPUs with a verified native
// baseline while retaining the selected model. Other models keep their semantics.
func NativeExpandedGuestCPU(ctx context.Context, model string, baseline protocol.CPUBaseline) (protocol.CPUBaseline, error) {
	return nativeExpandedGuestCPU(ctx, model, baseline, managedVirsh)
}

func nativeExpandedGuestCPU(ctx context.Context, model string, baseline protocol.CPUBaseline, query func(context.Context, ...string) ([]byte, error)) (protocol.CPUBaseline, error) {
	out := protocol.CPUBaseline{Model: model, Machine: baseline.Machine}
	if !protocol.ValidCPUModel(model) {
		return out, errors.New("invalid CPU model")
	}
	base := strings.SplitN(model, "-", 2)[0]
	if base != "qemu64" && base != "kvm64" {
		return out, nil
	}
	machine, err := cpuMachine(baseline.Machine)
	if err != nil {
		return out, err
	}
	if baseline.Error != "" || !protocol.ValidCPUModel(baseline.Model) {
		return out, errors.New("cannot confirm a CPU model every host supports")
	}
	features, err := normalizeCPUFeatures(specCPUFeatures(baseline.Features), maxCPUFeatures)
	if err != nil || len(features) == 0 {
		return out, errors.New("invalid native CPU baseline features")
	}
	raw, err := xml.Marshal(baselineCPUXML{Model: model})
	if err != nil {
		return out, err
	}
	raw, err = withCPUFile(raw, func(path string) ([]byte, error) {
		return query(ctx, "hypervisor-cpu-baseline", path, "--features", "--migratable", "--virttype", "kvm", "--arch", "x86_64", "--machine", machine)
	})
	if err != nil {
		return out, errors.New("cannot list the CPU model's features")
	}
	expanded, err := parseBaselineCPU(raw)
	if err != nil {
		return out, err
	}
	policies := make(map[string]string, len(features)+len(expanded.Features))
	for _, f := range features {
		policies[f.Name] = f.Policy
	}
	for _, f := range expanded.Features {
		if f.Policy == "require" && policies[f.Name] != "require" {
			policies[f.Name] = "disable"
		}
	}
	out.Machine, out.VendorID = machine, baseline.VendorID
	for name, policy := range policies {
		out.Features = append(out.Features, protocol.CPUFeature{Name: name, Policy: policy})
	}
	sort.Slice(out.Features, func(i, j int) bool { return out.Features[i].Name < out.Features[j].Name })
	return out, nil
}

// NativeCPUCompare checks the full persisted guest CPU against this host's actual
// KVM runtime; a matching model name alone is not sufficient.
func NativeCPUCompare(ctx context.Context, model string, features []protocol.CPUFeature, machine string) error {
	return nativeCPUCompare(ctx, model, features, machine, managedVirsh)
}
func nativeCPUCompare(ctx context.Context, model string, features []protocol.CPUFeature, machine string, query func(context.Context, ...string) ([]byte, error)) error {
	return nativeCPUCompareFeatures(ctx, model, specCPUFeatures(features), maxCPUFeatures, machine, query)
}

// NativeVMCPUCompare checks the guest CPU definition a VM will actually run with
// (including disabled nesting features when cpu.Nested is false) against this host's KVM runtime.
func NativeVMCPUCompare(ctx context.Context, cpu protocol.VMCPU, machine string) error {
	return nativeVMCPUCompare(ctx, cpu, machine, managedVirsh)
}
func nativeVMCPUCompare(ctx context.Context, cpu protocol.VMCPU, machine string, query func(context.Context, ...string) ([]byte, error)) error {
	if len(cpu.Features) > maxCPUFeatures {
		return errors.New("CPU feature limit exceeded")
	}
	return nativeCPUCompareFeatures(ctx, cpu.Model, domainCPUFeatures(cpu), maxCPUFeatures+2, machine, query)
}

func nativeCPUCompareFeatures(ctx context.Context, model string, features []cpuFeatureXML, limit int, machine string, query func(context.Context, ...string) ([]byte, error)) error {
	machine, err := cpuMachine(machine)
	if err != nil {
		return err
	}
	raw, err := xml.Marshal(baselineCPUXML{Model: model, Features: features})
	if err != nil {
		return err
	}
	cpu, err := parseBaselineCPUWithLimit(raw, limit)
	if err != nil {
		return err
	}
	raw, err = xml.Marshal(cpu)
	if err != nil {
		return err
	}
	out, err := withCPUFile(raw, func(path string) ([]byte, error) {
		return query(ctx, "hypervisor-cpu-compare", path, "--error", "--virttype", "kvm", "--arch", "x86_64", "--machine", machine)
	})
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("CPU check interrupted: %w", err)
		}
		if missing := missingCPUFeatures(out, err); missing != "" {
			return fmt.Errorf("this host's CPU lacks %s, which the VM's CPU (%s) needs; shut the VM down and start it again, then move it", missing, model)
		}
		return fmt.Errorf("this host cannot run the VM's CPU model %s", model)
	}
	return nil
}

// missingCPUFeatures is the feature list libvirt names when a CPU comparison fails, cut short.
func missingCPUFeatures(out []byte, err error) string {
	const marker = "required features:"
	for _, text := range []string{string(out), err.Error()} {
		if _, rest, ok := strings.Cut(text, marker); ok {
			line, _, _ := strings.Cut(rest, "\n")
			if line = strings.TrimSpace(line); line != "" {
				if len(line) > 100 {
					line = line[:97] + "..."
				}
				return line
			}
		}
	}
	return ""
}

// NativeCPUCompareXML checks a native CPU definition, as NativeHostCPU reports it for another host,
// against this host's KVM runtime. An identical or superset host is compatible; an error names the
// features libvirt says this host lacks, when it says.
func NativeCPUCompareXML(ctx context.Context, cpuXML, machine string) error {
	return nativeCPUCompareXML(ctx, cpuXML, machine, managedVirsh)
}
func nativeCPUCompareXML(ctx context.Context, cpuXML, machine string, query func(context.Context, ...string) ([]byte, error)) error {
	machine, err := cpuMachine(machine)
	if err != nil {
		return err
	}
	cpu, err := parseBaselineCPU([]byte(cpuXML))
	if err != nil {
		return err
	}
	raw, err := xml.Marshal(cpu)
	if err != nil {
		return err
	}
	out, err := withCPUFile(raw, func(path string) ([]byte, error) {
		return query(ctx, "hypervisor-cpu-compare", path, "--error", "--virttype", "kvm", "--arch", "x86_64", "--machine", machine)
	})
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("CPU comparison interrupted: %w", err)
	}
	if missing := missingCPUFeatures(out, err); missing != "" {
		return errors.New("does not provide " + missing)
	}
	return errors.New("is not compatible with the source host's CPU")
}
