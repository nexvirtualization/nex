// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// A fixture sysfs root with stubs for the layer and modprobe: these tests prove the order of
// the steps and what Core verifies, not that a real card resets.
type gpuResetFixture struct {
	t        *testing.T
	root     string
	layers   int
	modprobe int
}

func newGPUResetFixture(t *testing.T, addresses ...string) *gpuResetFixture {
	t.Helper()
	f := &gpuResetFixture{t: t, root: t.TempDir()}
	for _, address := range addresses {
		dir := pciDir(f.root, address)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "reset_method"), []byte("flr bus\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	setForTest(t, &EnsureGPUResetLayer, func(context.Context) error { f.layers++; return nil })
	setForTest(t, &nativeRun, func(_ context.Context, name string, args ...string) ([]byte, error) {
		f.modprobe++
		if name != "modprobe" || len(args) != 1 || args[0] != "vendor-reset" {
			t.Errorf("unexpected command %s %v", name, args)
		}
		return nil, os.MkdirAll(filepath.Join(f.root, "sys/module/vendor_reset"), 0o755)
	})
	return f
}

func (f *gpuResetFixture) loaded() {
	f.t.Helper()
	if err := os.MkdirAll(filepath.Join(f.root, "sys/module/vendor_reset"), 0o755); err != nil {
		f.t.Fatal(err)
	}
}

func (f *gpuResetFixture) method(address string) string {
	f.t.Helper()
	text, err := os.ReadFile(filepath.Join(pciDir(f.root, address), "reset_method"))
	if err != nil {
		f.t.Fatal(err)
	}
	return strings.TrimSpace(string(text))
}

func amdCard(address string) protocol.VMDevice {
	return protocol.VMDevice{Address: address, VendorID: "1002", DeviceID: "67df"}
}

func TestAMDResetTableHoldsThePinnedUpstreamIDs(t *testing.T) {
	if len(amdResetIDs) != 68 {
		t.Fatalf("%d IDs, want the 68 of the pinned upstream commit", len(amdResetIDs))
	}
	for id := range amdResetIDs {
		if len(id) != 4 || id != strings.ToLower(id) {
			t.Errorf("ID %q is not four lowercase hex digits", id)
		}
	}
}

func TestPrepareGPUResetLoadsTheHelperThenSelectsTheMethod(t *testing.T) {
	f := newGPUResetFixture(t, "0000:03:00.0", "0000:04:00.0")
	devices := []protocol.VMDevice{amdCard("0000:03:00.0"), amdCard("0000:04:00.0"), {Address: "0000:03:00.1", VendorID: "1002", DeviceID: "aaf0"}}
	if err := prepareGPUReset(context.Background(), f.root, devices); err != nil {
		t.Fatal(err)
	}
	if f.layers != 1 || f.modprobe != 1 {
		t.Errorf("layer %d times, modprobe %d times, want once each for two cards", f.layers, f.modprobe)
	}
	for _, address := range []string{"0000:03:00.0", "0000:04:00.0"} {
		if got := f.method(address); got != "device_specific" {
			t.Errorf("%s reset_method %q", address, got)
		}
	}
}

func TestPrepareGPUResetIsCheapWhenTheHelperIsLoaded(t *testing.T) {
	f := newGPUResetFixture(t, "0000:03:00.0")
	f.loaded()
	if err := prepareGPUReset(context.Background(), f.root, []protocol.VMDevice{amdCard("0000:03:00.0")}); err != nil {
		t.Fatal(err)
	}
	if f.layers != 0 || f.modprobe != 0 || f.method("0000:03:00.0") != "device_specific" {
		t.Errorf("layer %d, modprobe %d, method %q", f.layers, f.modprobe, f.method("0000:03:00.0"))
	}
}

func TestPrepareGPUResetLeavesOtherCardsAlone(t *testing.T) {
	f := newGPUResetFixture(t, "0000:03:00.0")
	for name, d := range map[string]protocol.VMDevice{
		"nvidia":            {Address: "0000:03:00.0", VendorID: "10de", DeviceID: "67df"},
		"amd, not in table": {Address: "0000:03:00.0", VendorID: "1002", DeviceID: "73bf"},
	} {
		if err := prepareGPUReset(context.Background(), f.root, []protocol.VMDevice{d}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if err := prepareGPUReset(context.Background(), f.root, nil); err != nil {
		t.Fatal(err)
	}
	if f.layers != 0 || f.modprobe != 0 || f.method("0000:03:00.0") != "flr bus" {
		t.Errorf("layer %d, modprobe %d, method %q", f.layers, f.modprobe, f.method("0000:03:00.0"))
	}
}

func TestPrepareGPUResetRefusesWhenTheHelperCannotStart(t *testing.T) {
	f := newGPUResetFixture(t, "0000:03:00.0")
	setForTest(t, &nativeRun, func(context.Context, string, ...string) ([]byte, error) {
		return []byte("module not found"), errors.New("exit status 1")
	})
	err := prepareGPUReset(context.Background(), f.root, []protocol.VMDevice{amdCard("0000:03:00.0")})
	want := "this AMD card (0000:03:00.0) needs the GPU reset helper (the nex-gpu-reset layer), which could not be started: modprobe vendor-reset: exit status 1 module not found; the VM was not started"
	if err == nil || err.Error() != want {
		t.Fatalf("error %v, want %q", err, want)
	}
	if f.method("0000:03:00.0") != "flr bus" {
		t.Error("the reset method changed although the helper never started")
	}

	setForTest(t, &EnsureGPUResetLayer, func(context.Context) error { return &LayerError{Layer: "nex-gpu-reset", Reason: LayerMergeFailed} })
	err = prepareGPUReset(context.Background(), f.root, []protocol.VMDevice{amdCard("0000:03:00.0")})
	if err == nil || !strings.Contains(err.Error(), "0000:03:00.0") || !strings.Contains(err.Error(), "layer-unavailable") {
		t.Fatalf("layer failure: %v", err)
	}
}

func TestPrepareGPUResetRefusesWhenTheMethodIsNotSelected(t *testing.T) {
	f := newGPUResetFixture(t, "0000:03:00.0")
	f.loaded()
	devices := []protocol.VMDevice{amdCard("0000:03:00.0"), amdCard("0000:09:00.0")}
	err := prepareGPUReset(context.Background(), f.root, devices[1:]) // no reset_method file to write
	if err == nil || !strings.Contains(err.Error(), "0000:09:00.0") || !strings.Contains(err.Error(), "could not be selected") {
		t.Fatalf("missing device: %v", err)
	}

	// A kernel that ignores the write reads back its own list.
	path := filepath.Join(pciDir(f.root, "0000:03:00.0"), "reset_method")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", path); err != nil {
		t.Skipf("symlinks are not available: %v", err)
	}
	err = prepareGPUReset(context.Background(), f.root, devices[:1])
	if err == nil || !strings.Contains(err.Error(), "0000:03:00.0") || !strings.Contains(err.Error(), "reports reset method") {
		t.Fatalf("method not selected: %v", err)
	}
}

func TestVerifyResetMethodAcceptsBracketedAndPlainForms(t *testing.T) {
	for text, ok := range map[string]bool{
		"device_specific\n": true, "[device_specific]\n": true,
		"flr bus\n": false, "device_specific flr\n": false, "\n": false,
	} {
		path := filepath.Join(t.TempDir(), "reset_method")
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := verifyResetMethod(path); (err == nil) != ok {
			t.Errorf("%q: error %v, want ok=%v", text, err, ok)
		}
	}
}
