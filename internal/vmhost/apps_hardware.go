// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// AppCharDevice is an exact native-driver interface, never a PCI BAR or VFIO device.
// Paths are host paths (without a fixture root). SysfsPath binds the interface to PCI.
type AppCharDevice struct {
	Path, Type                                        string
	Major, Minor                                      uint32
	UID, GID                                          uint32
	PCIAddress, VendorID, DeviceID, Driver, SysfsPath string
}

var appRenderName = regexp.MustCompile(`^renderD[0-9]+$`)

func appHardwareRecord(name string) bool {
	switch name {
	case "apps-hardware.json", "apps-runtime.json", "apps-runtime-containers.json", "apps-runtime-releasing.json":
		return true
	}
	return false
}

// AppPCIDevicesFromSysfs reports application admission independently of VM Assignable.
func AppPCIDevicesFromSysfs(root string) []protocol.PCIDevice {
	devices := PCIDevicesFromSysfs(root)
	for i := range devices {
		d := &devices[i]
		_, err := ResolveAppPCIDevice(root, protocol.VMDevice{Address: d.Address, VendorID: d.VendorID, DeviceID: d.DeviceID})
		d.ApplicationAssignable = err == nil
		if err != nil {
			d.ApplicationBlocker = err.Error()
		}
	}
	return devices
}

// ResolveAppPCIDevice retains the host driver and permits only DRM render interfaces.
// No IOMMU bundle is required: the kernel driver mediates access, unlike VM passthrough.
func ResolveAppPCIDevice(root string, selected protocol.VMDevice) ([]AppCharDevice, error) {
	return resolveAppPCIDevice(root, selected, os.Lstat)
}

// appTrustedPath checks every canonical ancestor. Linux sysfs links are resolved by callers;
// device-node paths themselves must contain no links. root is solely a filesystem test root.
func appTrustedPath(root, path string, stat func(string) (os.FileInfo, error)) (os.FileInfo, error) {
	base, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	rel, err := filepath.Rel(base, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return nil, errors.New("hardware path escapes filesystem root")
	}
	current := base
	parts := append([]string{""}, strings.Split(rel, string(os.PathSeparator))...)
	var info os.FileInfo
	for _, part := range parts {
		current = filepath.Join(current, part)
		info, err = stat(current)
		if err != nil {
			return nil, err
		}
		s, ok := info.Sys().(*syscall.Stat_t)
		if !ok || s.Uid != 0 || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0022 != 0 && (current != path || info.IsDir()) {
			return nil, fmt.Errorf("hardware path %s is not protected by root ownership", current)
		}
	}
	return info, nil
}

func resolveAppPCIDevice(root string, selected protocol.VMDevice, stat func(string) (os.FileInfo, error)) ([]AppCharDevice, error) {
	root = appRoot(root)
	if !pciIdentity.MatchString(selected.Address) || !pciHex(selected.VendorID, 4) || !pciHex(selected.DeviceID, 4) {
		return nil, errors.New("invalid PCI identity")
	}
	dir, err := filepath.EvalSymlinks(pciDir(root, selected.Address))
	if err != nil {
		return nil, fmt.Errorf("PCI function is unavailable: %w", err)
	}
	if _, err = appTrustedPath(root, dir, stat); err != nil {
		return nil, err
	}
	// Verify the facts themselves as well as the directory: an identity file must not be a link.
	for _, name := range []string{"vendor", "device", "class"} {
		info, err := appTrustedPath(root, filepath.Join(dir, name), stat)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
			return nil, fmt.Errorf("PCI %s identity is not protected", name)
		}
	}
	d := protocol.PCIDevice{Address: selected.Address, VendorID: strings.TrimPrefix(mdSysfs(dir, "vendor"), "0x"), DeviceID: strings.TrimPrefix(mdSysfs(dir, "device"), "0x")}
	class := strings.TrimPrefix(mdSysfs(dir, "class"), "0x")
	if !pciHex(class, 6) || d.VendorID != selected.VendorID || d.DeviceID != selected.DeviceID {
		return nil, errors.New("PCI identity changed or is unreadable")
	}
	d.ClassID = class[:4]
	// Reuse the VM identity and critical-use guard, but not its VM-only IOMMU prerequisite.
	group := 0
	d.IOMMUGroup = &group
	if reason := pciHostNeeds(root, d, true, mountedDevices(root), swapDevices(root)); reason != "" {
		return nil, errors.New(reason)
	}
	if !strings.HasPrefix(d.ClassID, "03") {
		return nil, errors.New("no supported native character interface for this PCI class; raw PCI access is not supported")
	}
	driver, err := filepath.EvalSymlinks(filepath.Join(dir, "driver"))
	if err != nil {
		return nil, errors.New("a native host driver is required")
	}
	if _, err = appTrustedPath(root, driver, stat); err != nil {
		return nil, err
	}
	d.Driver = filepath.Base(driver)
	if d.Driver == "vfio-pci" || d.Driver == "pci-stub" {
		return nil, errors.New("device is bound for VM passthrough; a native host driver is required")
	}
	entries, err := os.ReadDir(filepath.Join(dir, "drm"))
	if err != nil {
		return nil, errors.New("native driver exposes no DRM render interface")
	}
	var out []AppCharDevice
	for _, entry := range entries {
		name := entry.Name()
		if !appRenderName.MatchString(name) {
			continue
		}
		iface, err := filepath.EvalSymlinks(filepath.Join(root, "sys/class/drm", name))
		if err != nil || filepath.Dir(filepath.Dir(iface)) != dir || filepath.Base(filepath.Dir(iface)) != "drm" {
			return nil, errors.New("DRM render interface has mismatched PCI ancestry")
		}
		local, err := filepath.EvalSymlinks(filepath.Join(dir, "drm", name))
		if err != nil || local != iface {
			return nil, errors.New("DRM render interface does not match PCI function")
		}
		if _, err = appTrustedPath(root, iface, stat); err != nil {
			return nil, err
		}
		devInfo, err := appTrustedPath(root, filepath.Join(iface, "dev"), stat)
		if err != nil || !devInfo.Mode().IsRegular() || devInfo.Mode().Perm()&0022 != 0 {
			return nil, errors.New("DRM device identity is not protected")
		}
		raw := mdSysfs(iface, "dev")
		majorText, minorText, ok := strings.Cut(raw, ":")
		major, e1 := strconv.ParseUint(majorText, 10, 32)
		minor, e2 := strconv.ParseUint(minorText, 10, 32)
		number, e3 := strconv.ParseUint(strings.TrimPrefix(name, "renderD"), 10, 32)
		if !ok || e1 != nil || e2 != nil || e3 != nil || major != 226 || minor < 128 || minor > 255 || minor != number {
			return nil, errors.New("DRM render major/minor identity is invalid")
		}
		charSysfs, err := filepath.EvalSymlinks(filepath.Join(root, "sys/dev/char", raw))
		if err != nil || charSysfs != iface {
			return nil, errors.New("DRM character identity has mismatched sysfs ancestry")
		}
		path := "/dev/dri/" + name
		info, err := appTrustedPath(root, filepath.Join(root, path), stat)
		if err != nil {
			return nil, fmt.Errorf("DRM render node unavailable or untrusted: %w", err)
		}
		s, ok := info.Sys().(*syscall.Stat_t)
		if !ok || info.Mode()&os.ModeCharDevice == 0 || info.Mode()&os.ModeDevice == 0 {
			return nil, errors.New("DRM render node is not a character device")
		}
		if uint64(unix.Major(uint64(s.Rdev))) != major || uint64(unix.Minor(uint64(s.Rdev))) != minor {
			return nil, errors.New("DRM render node major/minor does not match sysfs")
		}
		rel, _ := filepath.Rel(root, iface)
		out = append(out, AppCharDevice{Path: path, Type: "c", Major: uint32(major), Minor: uint32(minor), UID: s.Uid, GID: s.Gid, PCIAddress: d.Address, VendorID: d.VendorID, DeviceID: d.DeviceID, Driver: d.Driver, SysfsPath: "/" + filepath.ToSlash(rel)})
	}
	if len(out) == 0 {
		return nil, errors.New("native driver exposes no supported DRM render interface")
	}
	return out, nil
}

// ResolveAppUSBDevice finds the selected USB device's usbfs node. As for a VM assignment, the
// selector must match exactly one present device that the host does not use.
func ResolveAppUSBDevice(root string, want protocol.VMUSBDevice) (AppCharDevice, error) {
	return resolveAppUSBDevice(root, want, os.Lstat)
}

func resolveAppUSBDevice(root string, want protocol.VMUSBDevice, stat func(string) (os.FileInfo, error)) (AppCharDevice, error) {
	root = appRoot(root)
	devices, err := observeUSB(root)
	if err != nil {
		return AppCharDevice{}, err
	}
	device, _, err := resolveUSB(want, devices)
	if err != nil {
		return AppCharDevice{}, err
	}
	if _, err = appTrustedPath(root, device.dir, stat); err != nil {
		return AppCharDevice{}, err
	}
	devInfo, err := appTrustedPath(root, filepath.Join(device.dir, "dev"), stat)
	if err != nil || !devInfo.Mode().IsRegular() || devInfo.Mode().Perm()&0022 != 0 {
		return AppCharDevice{}, errors.New("USB device identity is not protected")
	}
	raw := mdSysfs(device.dir, "dev")
	majorText, minorText, ok := strings.Cut(raw, ":")
	major, e1 := strconv.ParseUint(majorText, 10, 32)
	minor, e2 := strconv.ParseUint(minorText, 10, 32)
	// usbfs numbers each bus's devices in its own block of 128 minors.
	if !ok || e1 != nil || e2 != nil || major != 189 || minor != uint64((device.Bus-1)*128+device.Address-1) {
		return AppCharDevice{}, errors.New("USB major/minor identity is invalid")
	}
	if charSysfs, err := filepath.EvalSymlinks(filepath.Join(root, "sys/dev/char", raw)); err != nil || charSysfs != device.dir {
		return AppCharDevice{}, errors.New("USB character identity has mismatched sysfs ancestry")
	}
	path := fmt.Sprintf("/dev/bus/usb/%03d/%03d", device.Bus, device.Address)
	info, err := appTrustedPath(root, filepath.Join(root, path), stat)
	if err != nil {
		return AppCharDevice{}, fmt.Errorf("USB device node unavailable or untrusted: %w", err)
	}
	s, ok := info.Sys().(*syscall.Stat_t)
	if !ok || info.Mode()&os.ModeCharDevice == 0 || info.Mode()&os.ModeDevice == 0 {
		return AppCharDevice{}, errors.New("USB device node is not a character device")
	}
	if uint64(unix.Major(uint64(s.Rdev))) != major || uint64(unix.Minor(uint64(s.Rdev))) != minor {
		return AppCharDevice{}, errors.New("USB device node major/minor does not match sysfs")
	}
	rel, _ := filepath.Rel(root, device.dir)
	return AppCharDevice{Path: path, Type: "c", Major: uint32(major), Minor: uint32(minor), UID: s.Uid, GID: s.Gid, VendorID: device.Device.VendorID, DeviceID: device.Device.ProductID, Driver: "usb", SysfsPath: "/" + filepath.ToSlash(rel)}, nil
}

// AppHardwareClaim retains ownership regardless of running/pending/uncertain task state.
// Only an exact confirmed removal permits releasing it. A claim holds one PCI function
// (Device) or one USB selector (USB).
type AppHardwareClaim struct {
	ApplicationID string            `json:"application_id"`
	Service       string            `json:"service"`
	Device        protocol.VMDevice `json:"device,omitzero"`
	USB           AppUSBClaim       `json:"usb,omitzero"`
}

// AppUSBClaim is a VM USB assignment's selector: exactly one of Device and Port is set.
type AppUSBClaim struct {
	Device protocol.USBDeviceSelector `json:"device,omitzero"`
	Port   protocol.USBPortSelector   `json:"port,omitzero"`
}

func NewAppUSBClaim(u protocol.VMUSBDevice) AppUSBClaim {
	var c AppUSBClaim
	if u.Device != nil {
		c.Device = *u.Device
	}
	if u.Port != nil {
		c.Port = *u.Port
	}
	return c
}

// Assignment is the claim in the shape VM USB matching uses.
func (c AppUSBClaim) Assignment() protocol.VMUSBDevice {
	u := protocol.VMUSBDevice{ID: "00000000-0000-4000-8000-000000000000", Name: "Application USB"}
	if c.Device != (protocol.USBDeviceSelector{}) {
		u.Device = &c.Device
	}
	if c.Port != (protocol.USBPortSelector{}) {
		u.Port = &c.Port
	}
	return u
}

// Key identifies the claimed device on this host; runtime grants carry it as their device identity.
func (c AppHardwareClaim) Key() string {
	if c.USB == (AppUSBClaim{}) {
		return c.Device.Address
	}
	b, _ := json.Marshal(c.USB)
	return "usb:" + string(b)
}

type AppHardwareVersion struct {
	Revision uint64 `json:"revision"`
	Digest   string `json:"digest"`
}
type AppHardwareProjection struct {
	Version AppHardwareVersion `json:"version"`
	Claims  []AppHardwareClaim `json:"claims"`
}

func appHardwareDigest(p AppHardwareProjection) string {
	p.Version.Digest = ""
	b, _ := json.Marshal(p)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func readAppHardwareClaims(stateDir string) (AppHardwareProjection, error) {
	var p AppHardwareProjection
	path := filepath.Join(stateDir, "apps-hardware.json")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if _, markerErr := os.Lstat(filepath.Join(stateDir, "apps-hardware.active")); errors.Is(markerErr, os.ErrNotExist) {
			return p, nil
		}
		return p, errors.New("application hardware claims are missing after activation")
	}
	if err != nil {
		return p, err
	}
	s, ok := info.Sys().(*syscall.Stat_t)
	if !ok || s.Uid != uint32(os.Geteuid()) || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return p, errors.New("application hardware claims are not protected")
	}
	f, err := os.Open(path)
	if err != nil {
		return p, err
	}
	defer f.Close()
	dec := json.NewDecoder(io.LimitReader(f, 1<<20))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&p); err != nil {
		return p, fmt.Errorf("invalid application hardware claims: %w", err)
	}
	var extra any
	if dec.Decode(&extra) != io.EOF || p.Version.Revision == 0 || p.Version.Digest != appHardwareDigest(p) {
		return p, errors.New("invalid application hardware claim version/digest")
	}
	if err = validAppClaims(p.Claims); err != nil {
		return p, err
	}
	return p, nil
}

func validAppClaims(claims []AppHardwareClaim) error {
	if len(claims) > protocol.HardwareMaxPCIDevices+protocol.HardwareMaxUSBDevices {
		return errors.New("too many application hardware claims")
	}
	seen := map[string]bool{}
	for _, c := range claims {
		pci := pciIdentity.MatchString(c.Device.Address) && pciHex(c.Device.VendorID, 4) && pciHex(c.Device.DeviceID, 4) && c.USB == AppUSBClaim{}
		usb := c.Device == protocol.VMDevice{} && protocol.ValidateUSBDevices([]protocol.VMUSBDevice{c.USB.Assignment()}) == nil
		if c.ApplicationID == "" || len(c.ApplicationID) > 256 || c.Service == "" || len(c.Service) > 256 || !pci && !usb || seen[c.Key()] {
			return errors.New("invalid or duplicate application hardware claim")
		}
		seen[c.Key()] = true
	}
	return nil
}

func (e *ManagedEngine) AppHardwareClaims(ctx context.Context) (AppHardwareProjection, error) {
	var p AppHardwareProjection
	err := e.withAppHardwareLock(ctx, func() error { var err error; p, err = readAppHardwareClaims(e.stateDir); return err })
	return p, err
}
func (e *ManagedEngine) withAppHardwareLock(ctx context.Context, use func() error) error {
	if managedOperationsLockHeld(ctx, e.stateDir) {
		return use()
	}
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(lock)
	return use()
}

// WithAppHardwareClaims fences runtime creation against VM admission and projection changes.
// The callback must authenticate native task identity and resolve nodes again; it must not
// reacquire operations.lock. It runs without the agent Store lock.
func (e *ManagedEngine) WithAppHardwareClaims(ctx context.Context, expected AppHardwareVersion, use func(AppHardwareProjection) error) error {
	return e.withAppHardwareLock(ctx, func() error {
		p, err := readAppHardwareClaims(e.stateDir)
		if err != nil {
			return err
		}
		if p.Version != expected || p.Version.Revision == 0 {
			return errors.New("the app's hardware assignment changed or is no longer active; refresh and try again")
		}
		return use(p)
	})
}

// CheckAppHardwareClaims checks proposed reservations without publishing or releasing claims.
// VM admission and retained application claims share this operations lock.
func (e *ManagedEngine) CheckAppHardwareClaims(ctx context.Context, root string, desired []AppHardwareClaim) error {
	return e.withAppHardwareLock(ctx, func() error {
		old, err := readAppHardwareClaims(e.stateDir)
		if err != nil {
			return err
		}
		if err = validAppClaims(desired); err != nil {
			return err
		}
		claims := slices.Clone(desired)
		for _, c := range old.Claims {
			if !slices.Contains(claims, c) {
				claims = append(claims, c)
			}
		}
		if err = validAppClaims(claims); err != nil {
			return err
		}
		js, err := e.journals()
		if err != nil {
			return err
		}
		return checkAppClaims(root, desired, claims, js)
	})
}

// checkAppClaims checks desired claims against reserved VM devices and against the other
// application claims retained on this host.
func checkAppClaims(root string, desired, all []AppHardwareClaim, js []managedJournal) error {
	usb, err := appClaimsUSB(root, all)
	if err != nil {
		return err
	}
	for _, c := range desired {
		if err := checkAppClaimVMs(root, c, js, usb); err != nil {
			return err
		}
		if c.USB == (AppUSBClaim{}) {
			continue
		}
		for _, other := range all {
			if other != c && other.USB != (AppUSBClaim{}) && usbOverlap(c.USB.Assignment(), other.USB.Assignment(), usb) {
				return fmt.Errorf("USB device is claimed by application %s service %s", other.ApplicationID, other.Service)
			}
		}
	}
	return nil
}

// appClaimsUSB observes the host's USB devices when any claim selects one.
func appClaimsUSB(root string, claims []AppHardwareClaim) ([]usbObservation, error) {
	if !slices.ContainsFunc(claims, func(c AppHardwareClaim) bool { return c.USB != (AppUSBClaim{}) }) {
		return nil, nil
	}
	return observeUSB(appRoot(root))
}

func appRoot(root string) string {
	if root == "" {
		return "/"
	}
	return root
}

// InstallAppHardwareClaims reserves destinations before deployment. Omitting a claim never
// releases it: confirmedRemoved must name exact prior claims after native removal is proven.
func (e *ManagedEngine) InstallAppHardwareClaims(ctx context.Context, root string, expected AppHardwareVersion, revision uint64, desired, confirmedRemoved []AppHardwareClaim) (AppHardwareProjection, error) {
	return e.installAppHardwareClaims(ctx, root, expected, revision, desired, confirmedRemoved, ResolveAppClaim)
}

// ResolveAppClaim resolves a claim to the native character devices a container receives.
func ResolveAppClaim(root string, c AppHardwareClaim) ([]AppCharDevice, error) {
	if c.USB == (AppUSBClaim{}) {
		return ResolveAppPCIDevice(root, c.Device)
	}
	d, err := ResolveAppUSBDevice(root, c.USB.Assignment())
	return []AppCharDevice{d}, err
}

func (e *ManagedEngine) installAppHardwareClaims(ctx context.Context, root string, expected AppHardwareVersion, revision uint64, desired, confirmedRemoved []AppHardwareClaim, resolve func(string, AppHardwareClaim) ([]AppCharDevice, error)) (AppHardwareProjection, error) {
	var out AppHardwareProjection
	err := e.withAppHardwareLock(ctx, func() error {
		old, err := readAppHardwareClaims(e.stateDir)
		if err != nil {
			return err
		}
		if old.Version != expected || revision <= old.Version.Revision {
			return errors.New("the app's hardware assignment changed; refresh and try again")
		}
		if err = validAppClaims(desired); err != nil {
			return err
		}
		claims := slices.Clone(desired)
		for _, c := range confirmedRemoved {
			if !slices.ContainsFunc(old.Claims, func(old AppHardwareClaim) bool { return old == c }) {
				return errors.New("confirmed removal does not match a retained hardware claim")
			}
		}
		for _, c := range old.Claims {
			contains := func(list []AppHardwareClaim) bool {
				return slices.ContainsFunc(list, func(other AppHardwareClaim) bool { return c == other })
			}
			if !contains(confirmedRemoved) && !contains(claims) {
				claims = append(claims, c)
			}
		}
		if err = validAppClaims(claims); err != nil {
			return err
		}
		js, err := e.journals()
		if err != nil {
			return err
		}
		for _, c := range desired {
			if _, err = resolve(root, c); err != nil {
				return fmt.Errorf("%s: %w", appClaimName(c), err)
			}
		}
		if err = checkAppClaims(root, desired, claims, js); err != nil {
			return err
		}
		out = AppHardwareProjection{Version: AppHardwareVersion{Revision: revision}, Claims: claims}
		out.Version.Digest = appHardwareDigest(out)
		// Marker first: an interrupted first commit leaves admission closed, not unclaimed.
		if err = atomicWrite(filepath.Join(e.stateDir, "apps-hardware.active"), []byte("1\n")); err != nil {
			return err
		}
		b, _ := json.Marshal(out)
		return atomicWrite(filepath.Join(e.stateDir, "apps-hardware.json"), b)
	})
	return out, err
}

func appPCIConflict(root, a, b string) bool {
	root = appRoot(root)
	if a == b {
		return true
	}
	da, ea := filepath.EvalSymlinks(pciDir(root, a))
	db, eb := filepath.EvalSymlinks(pciDir(root, b))
	if ea == nil && eb == nil && (strings.HasPrefix(da, db+string(os.PathSeparator)) || strings.HasPrefix(db, da+string(os.PathSeparator))) {
		return true
	}
	ga := linkName(filepath.Join(pciDir(root, a), "iommu_group"))
	gb := linkName(filepath.Join(pciDir(root, b), "iommu_group"))
	// Missing topology cannot establish safe coexistence with a VM-held function.
	return ga == "" || gb == "" || ga == gb
}

// Include the last settled definition alongside pending edits, as USB admission does.
func appVMReservations(js []managedJournal) []protocol.VMCreateSpec {
	var claims []protocol.VMCreateSpec
	for id, spec := range currentDefinitions(js) {
		claims = append(claims, spec)
		if current, err := managedCurrent(js, id); err == nil {
			claims = append(claims, *current.Command.VM)
		}
	}
	deleted := managedDeletedVMs(js)
	for _, j := range js {
		if j.Command.VM != nil && !deleted[j.Command.VM.ID] && j.Result.Status != "succeeded" && j.Result.Status != "failed" {
			claims = append(claims, *j.Command.VM)
		}
	}
	return claims
}

func appClaimName(c AppHardwareClaim) string {
	if c.USB == (AppUSBClaim{}) {
		return "PCI " + c.Device.Address
	}
	u := c.USB.Assignment()
	if u.Device != nil {
		return "USB " + u.Device.VendorID + ":" + u.Device.ProductID
	}
	return "USB port " + u.Port.Ports
}

// appUSBOnController is true when the claimed USB device sits behind the PCI controller.
func appUSBOnController(c AppUSBClaim, controller string, usb []usbObservation) bool {
	if c.Port.Controller == controller {
		return true
	}
	for _, d := range usb {
		if usbMatches(c.Assignment(), d) && d.Port.Controller == controller {
			return true
		}
	}
	return false
}

// appClaimVMConflict names the VM device a claim cannot coexist with, or is "".
func appClaimVMConflict(root string, c AppHardwareClaim, v protocol.VMCreateSpec, usb []usbObservation) string {
	if c.USB == (AppUSBClaim{}) {
		for _, d := range v.Devices {
			if appPCIConflict(root, c.Device.Address, d.Address) {
				return "device " + d.Address
			}
		}
		return ""
	}
	for _, held := range v.USBDevices {
		if usbOverlap(c.USB.Assignment(), held, usb) {
			return "USB assignment " + held.Name
		}
	}
	for _, d := range v.Devices {
		if appUSBOnController(c.USB, d.Address, usb) {
			return "USB controller " + d.Address
		}
	}
	return ""
}

func checkAppClaimVMs(root string, c AppHardwareClaim, js []managedJournal, usb []usbObservation) error {
	for _, v := range appVMReservations(js) {
		if held := appClaimVMConflict(root, c, v, usb); held != "" {
			return fmt.Errorf("%s conflicts with reserved VM %s %s", appClaimName(c), v.ID, held)
		}
	}
	return nil
}

func checkVMAppClaims(stateDir, root string, v protocol.VMCreateSpec) error {
	if len(v.Devices) == 0 && len(v.USBDevices) == 0 || stateDir == "" {
		return nil
	}
	p, err := readAppHardwareClaims(stateDir)
	if err != nil {
		return err
	}
	usb, err := appClaimsUSB(root, p.Claims)
	if err != nil {
		return err
	}
	for _, c := range p.Claims {
		if held := appClaimVMConflict(root, c, v, usb); held != "" {
			return fmt.Errorf("VM %s conflicts with application %s service %s %s", held, c.ApplicationID, c.Service, appClaimName(c))
		}
	}
	return nil
}
