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
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestNativeHostCPUKeepsNativeOverrides(t *testing.T) {
	got, err := nativeHostCPU(context.Background(), "q35", func(ctx context.Context, args ...string) ([]byte, error) {
		if slices.Contains(args, "--expand-cpu-features") {
			t.Fatal("unsupported option")
		}
		return []byte(`<domainCapabilities><cpu><mode name="host-model" supported="yes"><model fallback="forbid">FutureCPU-v9</model><vendor>Intel</vendor><feature policy="require" name="aes"/><feature policy="disable" name="avx"/></mode></cpu></domainCapabilities>`), nil
	})
	if err != nil || !strings.Contains(got, `<model>FutureCPU-v9</model>`) || !strings.Contains(got, `name="avx" policy="disable"`) {
		t.Fatalf("lost inherited override: %s %v", got, err)
	}
}

func TestNativeExpandedGuestCPUUsesClusterFeaturesAndDisablesInheritedUnsupported(t *testing.T) {
	baseline := protocol.CPUBaseline{Model: "Common-v1", Machine: "q35", VendorID: protocol.GuestCPUVendorIntel, Features: []protocol.CPUFeature{{Name: "popcnt", Policy: "require"}, {Name: "sse4.2", Policy: "require"}}}
	query := func(_ context.Context, args ...string) ([]byte, error) {
		if args[0] != "hypervisor-cpu-baseline" || !slices.Contains(args, "--migratable") {
			t.Fatalf("unexpected query: %v", args)
		}
		return []byte(`<cpu><model>qemu64</model><feature name="svm" policy="require"/><feature name="sse4.2" policy="require"/></cpu>`), nil
	}
	got, err := nativeExpandedGuestCPU(context.Background(), "qemu64-v1", baseline, query)
	want := []protocol.CPUFeature{{Name: "popcnt", Policy: "require"}, {Name: "sse4.2", Policy: "require"}, {Name: "svm", Policy: "disable"}}
	if err != nil || got.Model != "qemu64-v1" || got.VendorID != baseline.VendorID || !reflect.DeepEqual(got.Features, want) {
		t.Fatalf("expanded CPU = %+v, %v", got, err)
	}
	for _, model := range []string{"qemu32", "CascadeLake-v4", "host-model"} {
		got, err := nativeExpandedGuestCPU(context.Background(), model, baseline, func(context.Context, ...string) ([]byte, error) { t.Fatal("unexpected query"); return nil, nil })
		if err != nil || got.Model != model || len(got.Features) != 0 || got.VendorID != "" {
			t.Fatalf("changed named CPU semantics: %+v, %v", got, err)
		}
	}
}

func TestNativeCPUBaselineUsesPrivateNativeInputAndCanonicalIdentity(t *testing.T) {
	var path string
	cpus := []string{`<cpu><model>FutureCPU-v9</model><vendor>Intel</vendor><feature name="avx" policy="disable"/></cpu>`, `<cpu><model>OtherCPU-v4</model><vendor>Intel</vendor><feature name="aes" policy="require"/></cpu>`}
	got, err := nativeCPUBaseline(context.Background(), cpus, "q35", func(ctx context.Context, args ...string) ([]byte, error) {
		if args[0] == "domcapabilities" {
			return []byte(`<domainCapabilities><cpu><mode name="custom"><model canonical="NativeCommon-v2">NativeCommon</model></mode></cpu></domainCapabilities>`), nil
		}
		if args[0] != "hypervisor-cpu-baseline" || !slices.Contains(args, "--features") || !slices.Contains(args, "--migratable") {
			t.Fatalf("wrong native call %q", args)
		}
		path = args[1]
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("unsafe CPU input permissions: %v %v", info, err)
		}
		data, err := os.ReadFile(path)
		if err != nil || !strings.Contains(string(data), `name="avx" policy="disable"`) || strings.Count(string(data), "<cpu>") != 2 {
			t.Fatalf("lost native baseline input: %s %v", data, err)
		}
		return []byte(`<cpu><model>NativeCommon</model><vendor>Intel</vendor><feature policy="require" name="aes"/><feature policy="disable" name="avx"/></cpu>`), nil
	})
	if err != nil || got.Model != "NativeCommon-v2" || got.Machine != "q35" || !reflect.DeepEqual(got.Features, []protocol.CPUFeature{{Name: "aes", Policy: "require"}, {Name: "avx", Policy: "disable"}}) {
		t.Fatalf("unexpected native result %+v %v", got, err)
	}
	if _, err = os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("CPU input retained: %v", err)
	}
}

// libvirt intersects only CPUs of one vendor, so each host CPU is expanded natively and the
// intersection runs over vendor-neutral restatements of an Intel guest; the result carries
// that fixed guest vendor. libvirt reports the base model's own features (svm for qemu64) as
// common to every input, so one some host lacks is disabled.
func TestNativeCrossVendorCPUBaselineIntersectsExpandedFeatures(t *testing.T) {
	cpus := []string{`<cpu><model>IntelCPU-v1</model><vendor>Intel</vendor></cpu>`, `<cpu><model>AMDCPU-v1</model><vendor>AMD</vendor></cpu>`}
	expanded := map[string]string{
		"IntelCPU-v1": `<cpu><model>IntelCPU-v1</model><vendor>Intel</vendor><feature policy="require" name="avx2"/><feature policy="require" name="vmx"/><feature policy="disable" name="pcid"/></cpu>`,
		"AMDCPU-v1":   `<cpu><model>AMDCPU-v1</model><vendor>AMD</vendor><feature policy="require" name="avx2"/><feature policy="require" name="svm"/></cpu>`,
	}
	var common string
	got, err := nativeCrossVendorCPUBaseline(context.Background(), cpus, "q35", func(ctx context.Context, args ...string) ([]byte, error) {
		if args[0] == "domcapabilities" {
			return []byte(`<domainCapabilities><cpu><mode name="custom"><model canonical="qemu64-v1">qemu64</model></mode></cpu></domainCapabilities>`), nil
		}
		data, err := os.ReadFile(args[1])
		if err != nil || args[0] != "hypervisor-cpu-baseline" || !slices.Contains(args, "--migratable") || !slices.Contains(args, "--features") {
			t.Fatalf("wrong native call %q %v", args, err)
		}
		if strings.Count(string(data), "<cpu>") == 1 {
			cpu, err := parseBaselineCPU(data)
			if err != nil || cpu.Vendor == "" {
				t.Fatalf("expansion lost the host CPU: %s %v", data, err)
			}
			return []byte(expanded[cpu.Model]), nil
		}
		common = string(data)
		return []byte(`<cpu><model>qemu64</model><vendor>Intel</vendor><feature policy="require" name="avx2"/><feature policy="require" name="svm"/></cpu>`), nil
	})
	if err != nil || got.Model != "qemu64-v1" || got.VendorID != protocol.GuestCPUVendorIntel || !reflect.DeepEqual(got.Features, []protocol.CPUFeature{{Name: "avx2", Policy: "require"}, {Name: "svm", Policy: "disable"}}) {
		t.Fatalf("cross-vendor baseline = %+v, %v", got, err)
	}
	if strings.Count(common, "<model>qemu64</model><vendor>Intel</vendor>") != 2 || strings.Contains(common, "AMD") || strings.Contains(common, "pcid") || !strings.Contains(common, `name="svm"`) {
		t.Fatalf("intersection input is not the vendor-neutral required features of each host: %s", common)
	}
}

func TestNativeCPUFailuresDoNotGuess(t *testing.T) {
	for _, raw := range []string{"", `<wrong/>`, `<cpu><model>host-model</model></cpu>`, `<cpu><model>FutureCPU-v1</model><feature name="aes" policy="optional"/></cpu>`, `<cpu><model>FutureCPU-v1</model><feature name="aes" policy="require"/><feature name="aes" policy="disable"/></cpu>`} {
		if _, err := parseBaselineCPU([]byte(raw)); err == nil {
			t.Fatalf("invalid CPU accepted: %s", raw)
		}
	}
	calls := 0
	query := func(context.Context, ...string) ([]byte, error) { calls++; return nil, errors.New("offline") }
	if _, err := nativeHostCPU(context.Background(), "q35", query); err == nil {
		t.Fatal("failed host discovery guessed CPU")
	}
	if _, err := nativeCPUBaseline(context.Background(), []string{`<cpu><model>FutureCPU-v1</model></cpu>`}, "q35", query); err == nil {
		t.Fatal("failed native baseline guessed CPU")
	}
	if err := nativeCPUCompare(context.Background(), "FutureCPU-v1", []protocol.CPUFeature{{Name: "aes", Policy: "require"}}, "q35", query); err == nil {
		t.Fatal("failed native comparison accepted CPU")
	}
	if calls != 3 {
		t.Fatalf("unexpected calls %d", calls)
	}
}

func TestNativeCPUCompareChecksWholePersistedCPU(t *testing.T) {
	features := []protocol.CPUFeature{{Name: "avx", Policy: "disable"}, {Name: "aes", Policy: "require"}}
	err := nativeCPUCompare(context.Background(), "ArbitraryCPU-v7", features, "pc", func(ctx context.Context, args ...string) ([]byte, error) {
		if args[0] != "hypervisor-cpu-compare" || !slices.Contains(args, "--error") || !slices.Contains(args, "pc") {
			t.Fatalf("wrong compare %q", args)
		}
		b, err := os.ReadFile(args[1])
		if err != nil {
			t.Fatal(err)
		}
		cpu, err := parseBaselineCPU(b)
		if err != nil || cpu.Model != "ArbitraryCPU-v7" || !sameCPUFeatures(cpu.Features, specCPUFeatures(features)) {
			t.Fatalf("different compared CPU: %s %v", b, err)
		}
		return []byte("compatible"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestNativeCPUComparePreservesContextDeadline(t *testing.T) {
	err := nativeCPUCompare(context.Background(), "ArbitraryCPU-v7", []protocol.CPUFeature{{Name: "aes", Policy: "require"}}, "q35", func(context.Context, ...string) ([]byte, error) {
		return nil, context.DeadlineExceeded
	})
	if err == nil || !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "interrupted") {
		t.Fatalf("deadline = %v", err)
	}
	if strings.Contains(err.Error(), "cannot run the VM's CPU model") {
		t.Fatalf("deadline reported as CPU incompatibility: %v", err)
	}
}

func TestNativeCPUCompareNamesMissingFeaturesAndTheFix(t *testing.T) {
	err := nativeCPUCompare(context.Background(), "qemu64", []protocol.CPUFeature{{Name: "avx512f", Policy: "require"}}, "q35", func(context.Context, ...string) ([]byte, error) {
		return nil, errors.New("error: the CPU is incompatible with host CPU: Host CPU does not provide required features: mpx, avx512f")
	})
	if err == nil || !strings.Contains(err.Error(), "lacks mpx, avx512f") || !strings.Contains(err.Error(), "start it again, then move it") {
		t.Fatalf("compare = %v", err)
	}
}

func TestNativeCPUCompareXMLNamesMissingFeatures(t *testing.T) {
	const source = `<cpu><model>ArbitraryCPU-v7</model><vendor>Intel</vendor><feature name="aes" policy="require"/></cpu>`
	err := nativeCPUCompareXML(context.Background(), source, "", func(_ context.Context, args ...string) ([]byte, error) {
		if args[0] != "hypervisor-cpu-compare" || !slices.Contains(args, "--error") || !slices.Contains(args, "q35") {
			t.Fatalf("wrong compare %q", args)
		}
		return []byte("The CPU is incompatible with host CPU: Host CPU does not provide required features: avx512f, aes\n"), errors.New("exit status 1")
	})
	if err == nil || !strings.Contains(err.Error(), "avx512f, aes") {
		t.Fatalf("incompatible CPU = %v", err)
	}
	err = nativeCPUCompareXML(context.Background(), source, "q35", func(context.Context, ...string) ([]byte, error) { return nil, errors.New("exit status 1") })
	if err == nil || !strings.Contains(err.Error(), "not compatible") {
		t.Fatalf("unexplained refusal = %v", err)
	}
	if err = nativeCPUCompareXML(context.Background(), source, "q35", func(context.Context, ...string) ([]byte, error) { return []byte("superset"), nil }); err != nil {
		t.Fatalf("compatible CPU refused: %v", err)
	}
	err = nativeCPUCompareXML(context.Background(), source, "q35", func(context.Context, ...string) ([]byte, error) { return nil, context.DeadlineExceeded })
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("deadline = %v", err)
	}
	if err = nativeCPUCompareXML(context.Background(), "<wrong/>", "q35", nil); err == nil {
		t.Fatal("malformed CPU accepted")
	}
}

func TestManagedCPUFeaturesRenderedAndVerified(t *testing.T) {
	v := managedTestVM()
	v.CPU.Model = "ArbitraryCPU-v7"
	v.CPU.Features = []protocol.CPUFeature{{Name: "aes", Policy: "require"}, {Name: "avx", Policy: "disable"}}
	want, err := testDomainXML(v, []protocol.NetworkRegistration{{Kind: "network", Source: "default"}}, []string{"/disk-0"}, "/iso")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(want), `name="avx" policy="disable"`) {
		t.Fatalf("features not rendered: %s", want)
	}
	a := `<feature name="aes" policy="require"></feature>`
	b := `<feature name="avx" policy="disable"></feature>`
	reordered := strings.Replace(string(want), a+b, b+a, 1)
	if err := validateManagedDefinition([]byte(reordered), want); err != nil {
		t.Fatalf("order changed meaning: %v", err)
	}
	for _, changed := range []string{strings.Replace(string(want), a, "", 1), strings.Replace(string(want), `name="avx" policy="disable"`, `name="avx" policy="require"`, 1), strings.Replace(string(want), a, a+a, 1)} {
		if err := validateManagedDefinition([]byte(changed), want); err == nil {
			t.Fatal("changed CPU features accepted")
		}
	}
}

func TestNestedVirtualizationDomainXML(t *testing.T) {
	for _, tc := range []struct {
		model, saved, disabled string
	}{
		{"host-passthrough", "", "vmx svm"},
		{"host-model", "", "vmx svm"},
		{"max", "", "vmx svm"},
		{"Nehalem", "", "vmx svm"},
		{"Skylake-Client", "aes vmx vmx-ept vmx-vpid", "vmx vmx-ept vmx-vpid svm"},
		{"EPYC", "aes svm npt nrip-save gmet x2avic v-tsc-aux bus-lock-threshold idle-hlt-intercept", "svm npt nrip-save gmet x2avic v-tsc-aux bus-lock-threshold idle-hlt-intercept vmx"},
	} {
		t.Run(tc.model, func(t *testing.T) {
			v := managedTestVM()
			v.CPU.Model = tc.model
			for _, name := range strings.Fields(tc.saved) {
				v.CPU.Features = append(v.CPU.Features, protocol.CPUFeature{Name: name, Policy: "require"})
			}
			saved := slices.Clone(v.CPU.Features)
			render := func(nested *bool, want []cpuFeatureXML) []byte {
				t.Helper()
				v.CPU.Nested = nested
				b, err := testDomainXML(v, []protocol.NetworkRegistration{{Kind: "network", Source: "default"}}, []string{"/disk-0"}, "/iso")
				if err != nil {
					t.Fatal(err)
				}
				var d managedDomain
				if err := xml.Unmarshal(b, &d); err != nil || !slices.Equal(d.CPU.Features, want) {
					t.Fatalf("CPU features = %v, %v, want %v", d.CPU.Features, err, want)
				}
				return b
			}
			legacy := render(nil, specCPUFeatures(saved))
			if tc.model == "host-passthrough" && !slices.Equal(render(new(true), nil), legacy) {
				t.Fatal("enabling nesting changed passthrough XML")
			}
			var want []cpuFeatureXML
			if len(saved) > 0 {
				want = append(want, cpuFeatureXML{Name: "aes", Policy: "require"})
			}
			for _, name := range strings.Fields(tc.disabled) {
				want = append(want, cpuFeatureXML{Name: name, Policy: "disable"})
			}
			off := render(new(false), want)
			if !slices.Equal(v.CPU.Features, saved) {
				t.Fatal("rendering changed the saved CPU features")
			}
			if validateEditedDefinition(legacy, off) == nil || validateEditedDefinition(off, legacy) == nil {
				t.Fatal("edit missed a change in nested virtualization")
			}
		})
	}
}

func TestNestedVirtualizationAtCPUFeatureLimit(t *testing.T) {
	cpu := protocol.VMCPU{Model: "EPYC", Nested: new(false)}
	for i := range 512 {
		cpu.Features = append(cpu.Features, protocol.CPUFeature{Name: fmt.Sprintf("f%d", i), Policy: "require"})
	}
	features := domainCPUFeatures(cpu)
	if len(features) != 514 || !sameCPUFeatures(features, features) {
		t.Fatal("a full baseline with nesting disabled cannot match its own definition")
	}
}

func TestIsNestingCPUFeature(t *testing.T) {
	for _, name := range []string{"vmx", "vmx-ept", "vmx-vpid", "svm", "npt", "gmet", "idle-hlt-intercept"} {
		if !IsNestingCPUFeature(name) {
			t.Errorf("IsNestingCPUFeature(%q) = false, want true", name)
		}
	}
	for _, name := range []string{"aes", "avx2", "sse4.2", "vmx2"} {
		if IsNestingCPUFeature(name) {
			t.Errorf("IsNestingCPUFeature(%q) = true, want false", name)
		}
	}
}

func TestNativeVMCPUCompareAppliesNestedVirtualization(t *testing.T) {
	base := protocol.VMCPU{
		Model: "EPYC",
		Features: []protocol.CPUFeature{
			{Name: "aes", Policy: "require"},
			{Name: "svm", Policy: "require"},
			{Name: "gmet", Policy: "require"},
			{Name: "x2avic", Policy: "require"},
			{Name: "v-tsc-aux", Policy: "require"},
			{Name: "bus-lock-threshold", Policy: "require"},
			{Name: "idle-hlt-intercept", Policy: "require"},
			{Name: "vmx-ept", Policy: "require"},
		},
	}
	capture := func(t *testing.T, cpu protocol.VMCPU) baselineCPUXML {
		t.Helper()
		var got baselineCPUXML
		err := nativeVMCPUCompare(context.Background(), cpu, "q35", func(_ context.Context, args ...string) ([]byte, error) {
			if args[0] != "hypervisor-cpu-compare" || !slices.Contains(args, "--error") || !slices.Contains(args, "q35") {
				t.Fatalf("wrong compare %q", args)
			}
			b, err := os.ReadFile(args[1])
			if err != nil {
				t.Fatal(err)
			}
			got, err = parseBaselineCPUWithLimit(b, maxCPUFeatures+2)
			if err != nil {
				t.Fatalf("parse compared CPU: %v (%s)", err, b)
			}
			return []byte("compatible"), nil
		})
		if err != nil {
			t.Fatalf("nativeVMCPUCompare failed: %v", err)
		}
		return got
	}

	off := base
	off.Nested = new(false)
	gotOff := capture(t, off)
	wantOff := []cpuFeatureXML{
		{Name: "aes", Policy: "require"},
		{Name: "bus-lock-threshold", Policy: "disable"},
		{Name: "gmet", Policy: "disable"},
		{Name: "idle-hlt-intercept", Policy: "disable"},
		{Name: "svm", Policy: "disable"},
		{Name: "v-tsc-aux", Policy: "disable"},
		{Name: "vmx", Policy: "disable"},
		{Name: "vmx-ept", Policy: "disable"},
		{Name: "x2avic", Policy: "disable"},
	}
	if gotOff.Model != "EPYC" || !sameCPUFeatures(gotOff.Features, wantOff) {
		t.Fatalf("nested=false compared %+v, want %+v", gotOff.Features, wantOff)
	}

	for _, nested := range []*bool{nil, new(true)} {
		raw := base
		raw.Nested = nested
		gotRaw := capture(t, raw)
		if !sameCPUFeatures(gotRaw.Features, specCPUFeatures(base.Features)) {
			t.Fatalf("nested=%v compared %+v, want raw features", nested, gotRaw.Features)
		}
	}

	full := protocol.VMCPU{Model: "EPYC", Nested: new(false)}
	for i := range maxCPUFeatures {
		full.Features = append(full.Features, protocol.CPUFeature{Name: fmt.Sprintf("f%d", i), Policy: "require"})
	}
	gotFull := capture(t, full)
	if len(gotFull.Features) != maxCPUFeatures+2 {
		t.Fatalf("512-feature baseline with nested=false compared %d features, want %d", len(gotFull.Features), maxCPUFeatures+2)
	}

	tooMany := full
	tooMany.Features = append(slices.Clone(full.Features), protocol.CPUFeature{Name: "overflow", Policy: "require"})
	if err := nativeVMCPUCompare(context.Background(), tooMany, "q35", func(context.Context, ...string) ([]byte, error) {
		t.Fatal("oversized baseline should fail before virsh")
		return nil, nil
	}); err == nil {
		t.Fatal("513-feature baseline was accepted")
	}
}

func TestCPUFeaturesRejectUnsupportedStartAndPreserveFeaturelessStart(t *testing.T) {
	calls := startLibvirt(t)
	lowMemoryHost(t, 16384)
	t.Setenv("VMHOST_STATE", "shut off")
	v := managedTestVM()
	v.CPU.Model = "FutureCPU-v1"
	v.CPU.Features = []protocol.CPUFeature{{Name: "aes", Policy: "require"}}
	if err := powerVM(context.Background(), protocol.VMPowerRequest{VMID: v.ID, Action: "start"}, &v); err == nil || !strings.Contains(err.Error(), "cannot run the VM's CPU model") {
		t.Fatalf("unsupported CPU accepted: %v", err)
	}
	if got := calls(); strings.Contains(got, "\nstart ") {
		t.Fatalf("unsupported baseline reached start: %s", got)
	}
	t.Setenv("VMHOST_STATE", "running")
	if err := powerVM(context.Background(), protocol.VMPowerRequest{VMID: v.ID, Action: "start"}, &v); err != nil {
		t.Fatal(err)
	}
	if got := calls(); strings.Contains(got, "hypervisor-cpu-compare") {
		t.Fatal("running no-op compared or changed CPU")
	}
	t.Setenv("VMHOST_STATE", "shut off")
	v.CPU.Features = nil
	if err := powerVM(context.Background(), protocol.VMPowerRequest{VMID: v.ID, Action: "start"}, &v); err != nil {
		t.Fatalf("featureless start changed: %v", err)
	}
	if got := calls(); !strings.Contains(got, "\nstart ") {
		t.Fatalf("featureless start lost: %s", got)
	}
}

func TestCPUDefinitionWithoutExplicitFeaturesKeepsNativeNormalization(t *testing.T) {
	v := managedTestVM()
	want, err := testDomainXML(v, []protocol.NetworkRegistration{{Kind: "network", Source: "default"}}, []string{"/disk-0"}, "/iso")
	if err != nil {
		t.Fatal(err)
	}
	normalized := strings.Replace(string(want), "</cpu>", `<feature name="native-extra" policy="require"/></cpu>`, 1)
	if err := validateManagedDefinition([]byte(normalized), want); err != nil {
		t.Fatalf("native normalization changed: %v", err)
	}
}

func TestExplicitCPUFeaturesUseNativeComparisonInsteadOfUnmodifiedCatalogue(t *testing.T) {
	lowMemoryHost(t, 16384)
	fakeCommand(t, "virsh", `case "$3" in hypervisor-cpu-compare) exit 0;; domcapabilities) printf '%s\n' '<domainCapabilities><domain>kvm</domain><arch>x86_64</arch><os supported="yes"/><cpu><mode name="custom"><model usable="no">FutureCPU-v1</model></mode></cpu></domainCapabilities>';; *) exit 2;; esac`)
	v := managedTestVM()
	v.CPU.Count = 1
	v.CPU.Model = "FutureCPU-v1"
	v.CPU.Features = []protocol.CPUFeature{{Name: "avx", Policy: "disable"}}
	v.Boot = protocol.VMBoot{Firmware: "bios", Machine: "q35"}
	if err := managedCapacity(context.Background(), v, nil); err != nil {
		t.Fatalf("verified adjusted baseline rejected by bare model list: %v", err)
	}
	v.CPU.Features = nil
	if err := managedCapacity(context.Background(), v, nil); err == nil {
		t.Fatal("unmodified unavailable model accepted")
	}
}

func TestMaximumCPUAdmissionUsesModeSupport(t *testing.T) {
	lowMemoryHost(t, 16384)
	fakeCommand(t, "virsh", `printf '%s\n' "<domainCapabilities><domain>kvm</domain><arch>x86_64</arch><os supported=\"yes\"/><cpu><mode name=\"custom\"><model usable=\"yes\">qemu64</model></mode><mode name=\"maximum\" supported=\"$MAX_SUPPORTED\"/></cpu></domainCapabilities>"`)
	v := managedTestVM()
	v.CPU.Count = 1
	v.CPU.Model = "max"
	v.Boot = protocol.VMBoot{Firmware: "bios", Machine: "q35"}
	t.Setenv("MAX_SUPPORTED", "yes")
	if err := managedCapacity(context.Background(), v, nil); err != nil {
		t.Fatalf("supported maximum rejected: %v", err)
	}
	t.Setenv("MAX_SUPPORTED", "no")
	if err := managedCapacity(context.Background(), v, nil); err == nil || !strings.Contains(err.Error(), "maximum CPU mode") {
		t.Fatalf("unsupported maximum accepted: %v", err)
	}
}

func TestUsableCPUModelsFiltersToYes(t *testing.T) {
	caps := []byte(`<domainCapabilities>
  <cpu>
    <mode name="host-passthrough" supported="yes"/>
    <mode name="host-model" supported="yes"/>
    <mode name="custom" supported="yes">
      <model usable="yes">Nehalem</model>
      <model usable="no">EPYC-Genoa</model>
      <model usable="yes">qemu64</model>
      <model usable="no">EPYC-Genoa</model>
      <model usable="yes">Nehalem</model>
    </mode>
  </cpu>
</domainCapabilities>`)
	got, err := UsableCPUModels(caps)
	if err != nil || !reflect.DeepEqual(got, []string{"Nehalem", "qemu64"}) {
		t.Fatalf("got=%q err=%v", got, err)
	}
	if _, err := UsableCPUModels([]byte(`<domainCapabilities><cpu><mode name="custom"><model usable="yes">bad/model</model></mode></cpu></domainCapabilities>`)); err == nil {
		t.Fatal("unsafe CPU model accepted")
	}
	if _, err := UsableCPUModels([]byte(`not-xml`)); err == nil {
		t.Fatal("invalid XML accepted")
	}
}

func TestSupportsMaximumCPUMode(t *testing.T) {
	for _, tc := range []struct {
		xml  string
		want bool
	}{
		{`<domainCapabilities><cpu><mode name="maximum" supported="yes"/></cpu></domainCapabilities>`, true},
		{`<domainCapabilities><cpu><mode name="maximum" supported="no"/></cpu></domainCapabilities>`, false},
		{`<domainCapabilities><cpu><mode name="custom" supported="yes"/></cpu></domainCapabilities>`, false},
		{`invalid`, false},
	} {
		if got := SupportsCPUMode([]byte(tc.xml), "maximum"); got != tc.want {
			t.Errorf("%s: %v", tc.xml, got)
		}
	}
}
