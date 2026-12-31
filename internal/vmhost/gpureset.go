// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

// Several AMD GPU families cannot reset after a guest stops, so the next start fails until the
// host reboots. The vendor-reset kernel module (nex-gpu-reset layer) repairs that, but only
// once it is loaded and the card's reset_method selects device_specific. The layer is merged
// when Core enables it, which is after udev ran, so Core does both steps before such a VM starts.
// libvirt resets the card with the selected method when it hands it back, so stop needs nothing.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const gpuResetHelper = "vendor-reset"

// amdResetIDs are the AMD (1002) device IDs vendor-reset supports: the GPU function, not its
// audio function. From udev/99-vendor-reset.rules and src/device-db.h at upstream commit
// cbb4dd50926337e0f9fe1dd1e8a74aa5cb3448a7.
var amdResetIDs = map[string]bool{
	"1681": true, "66a0": true, "66a1": true, "66a2": true, "66a3": true, "66a4": true, "66a7": true, "66af": true,
	"67c0": true, "67c1": true, "67c2": true, "67c4": true, "67c7": true, "67c8": true, "67c9": true, "67ca": true,
	"67cc": true, "67cf": true, "67d0": true, "67df": true, "67e0": true, "67e1": true, "67e3": true, "67e7": true,
	"67e8": true, "67e9": true, "67eb": true, "67ef": true, "67ff": true, "6860": true, "6861": true, "6862": true,
	"6863": true, "6864": true, "6867": true, "6868": true, "6869": true, "686a": true, "686b": true, "686c": true,
	"686d": true, "686e": true, "686f": true, "687f": true, "6980": true, "6981": true, "6985": true, "6986": true,
	"6987": true, "6995": true, "6997": true, "699f": true, "6fdf": true, "7310": true, "7312": true, "7318": true,
	"7319": true, "731a": true, "731b": true, "731e": true, "731f": true, "7340": true, "7341": true, "7347": true,
	"734f": true, "7360": true, "7362": true, "738c": true,
}

func needsGPUReset(d protocol.VMDevice) bool { return d.VendorID == "1002" && amdResetIDs[d.DeviceID] }

// EnsureGPUResetLayer enables and merges the nex-gpu-reset layer. The agent sets it; a process
// without a layer facility leaves this no-op and the modprobe below reports the missing module.
var EnsureGPUResetLayer = func(ctx context.Context) error { return nil }

// prepareGPUReset readies the reset helper for the covered devices among devices. It is cheap
// when already prepared and does nothing for a VM without such a card.
func prepareGPUReset(ctx context.Context, root string, devices []protocol.VMDevice) error {
	if root == "" {
		root = "/"
	}
	module := filepath.Join(root, "sys/module/vendor_reset")
	for _, d := range devices {
		if !needsGPUReset(d) {
			continue
		}
		if _, err := os.Stat(module); err != nil {
			if err = loadGPUResetModule(ctx); err == nil {
				_, err = os.Stat(module)
			}
			if err != nil {
				return gpuResetError(d, "could not be started: "+err.Error())
			}
		}
		method := filepath.Join(pciDir(root, d.Address), "reset_method")
		err := os.WriteFile(method, []byte("device_specific"), 0o644)
		if err == nil {
			err = verifyResetMethod(method)
		}
		if err != nil {
			return gpuResetError(d, "could not be selected for it: "+err.Error())
		}
	}
	return nil
}

func loadGPUResetModule(ctx context.Context) error {
	if err := EnsureGPUResetLayer(ctx); err != nil {
		return err
	}
	if out, err := nativeRun(ctx, "modprobe", gpuResetHelper); err != nil {
		return fmt.Errorf("modprobe %s: %w %s", gpuResetHelper, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// verifyResetMethod reads reset_method back: the file lists the methods in use, and the helper
// only works when device_specific is the one.
func verifyResetMethod(path string) error {
	text, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	methods := strings.Fields(strings.NewReplacer("[", "", "]", "").Replace(string(text)))
	if len(methods) != 1 || methods[0] != "device_specific" {
		return fmt.Errorf("the card reports reset method %q", strings.TrimSpace(string(text)))
	}
	return nil
}

func gpuResetError(d protocol.VMDevice, what string) error {
	return fmt.Errorf("this AMD card (%s) needs the GPU reset helper (the nex-gpu-reset layer), which %s; the VM was not started", d.Address, what)
}
