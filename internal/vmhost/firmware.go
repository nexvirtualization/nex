// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"path/filepath"
	"slices"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// User aliases naming a VM's two CD drives, declared once for the package. libvirt requires the
// "ua-" prefix on an alias the definition supplies, keeps it across dumpxml and never reassigns
// it, so a media request can name a drive without depending on the target letters libvirt
// happened to assign. A cdrom carrying neither alias is the install drive (see observeGuest
// and cdromDrives).
const (
	cdromInstallAlias = "ua-nex-cdrom-install"
	cdromDriversAlias = "ua-nex-cdrom-drivers"
)

// driveAlias is the user alias for a drive name. "" (the drive omitted) is the install drive.
func driveAlias(drive string) (string, error) {
	switch drive {
	case "", protocol.InstallDrive:
		return cdromInstallAlias, nil
	case protocol.DriversDrive:
		return cdromDriversAlias, nil
	}
	return "", errors.New("unknown CD drive " + drive)
}

// aliasXML is a libvirt device alias. Only the user aliases above are written; libvirt assigns
// its own (sata0-0-0 and the like) to every device it echoes back.
type aliasXML struct {
	Name string `xml:"name,attr"`
}

// firmwareFeatureXML states one UEFI firmware feature explicitly instead of letting libvirt
// pick a firmware build for the domain. Enabled is "yes" or "no".
type firmwareFeatureXML struct {
	Enabled string `xml:"enabled,attr"`
	Name    string `xml:"name,attr"`
}
type firmwareXML struct {
	Features []firmwareFeatureXML `xml:"feature"`
}

// nvramXML names the writable UEFI variable store.  It deliberately has no template
// attribute: libvirt's firmware auto-selection supplies the matching template while the
// explicit path keeps the guest state independent of the operator-visible domain name.
// A store on a shared LVM volume is a block source holding qcow2, whose guest-visible size
// stays the template's whatever the volume's extent rounding.
type nvramXML struct {
	Type   string     `xml:"type,attr,omitempty"`
	Format string     `xml:"format,attr,omitempty"`
	Source *sourceXML `xml:"source,omitempty"`
	Path   string     `xml:",chardata"`
}

// loaderXML states only the format of the firmware build; libvirt still selects the build.
type loaderXML struct {
	Format string `xml:"format,attr,omitempty"`
}

// location is the store's file or, for a block store, its device.
func (n *nvramXML) location() string {
	if n == nil {
		return ""
	}
	if n.Type == "block" && n.Source != nil {
		return n.Source.Dev
	}
	return n.Path
}

// setNVRAM places the variable store at path. Without a <loader>, libvirt gives the loader
// the store's format and then selects only firmware builds of that format, and Debian's OVMF
// builds are raw. A qcow2 volume store therefore states the raw loader, so libvirt still
// selects Debian's build (and its raw template) for the requested Secure Boot features.
func (os *managedOS) setNVRAM(path string) {
	if nvramVolume(path) {
		os.Loader = &loaderXML{Format: "raw"}
		os.NVRAM = &nvramXML{Type: "block", Format: "qcow2", Source: &sourceXML{Dev: path}}
		return
	}
	os.Loader = nil
	os.NVRAM = &nvramXML{Path: path}
}

// firmwareVariablesDir is package-scoped so focused tests can exercise the same ownership
// checks against a disposable directory. Production never changes it.
var firmwareVariablesDir = "/var/lib/libvirt/qemu/nvram"

func firmwareVariablesPath(id string) string {
	return filepath.Join(firmwareVariablesDir, id+"_VARS.fd")
}

// smmXML enables System Management Mode. OVMF stores the Secure Boot variables in SMRAM, so a
// Secure Boot domain that does not ask for SMM either fails to start or boots a firmware whose
// variables an unprivileged guest can rewrite.
type smmXML struct {
	State string `xml:"state,attr"`
}

type hypervStateXML struct {
	State string `xml:"state,attr" json:"state"`
}
type hypervSpinlocksXML struct {
	State   string `xml:"state,attr" json:"state"`
	Retries int    `xml:"retries,attr" json:"retries"`
}

// The synthetic timer bundle avoids Windows polling QEMU's emulated HPET counter.
// Admission checks the machine-specific KVM capabilities, including on nested hosts.
type hypervXML struct {
	Mode      string             `xml:"mode,attr,omitempty" json:"mode,omitempty"`
	Relaxed   hypervStateXML     `xml:"relaxed" json:"relaxed"`
	VAPIC     hypervStateXML     `xml:"vapic" json:"vapic"`
	Spinlocks hypervSpinlocksXML `xml:"spinlocks" json:"spinlocks"`
	VPIndex   *hypervStateXML    `xml:"vpindex,omitempty" json:"vpindex,omitempty"`
	SynIC     *hypervStateXML    `xml:"synic,omitempty" json:"synic,omitempty"`
	STimer    *hypervStateXML    `xml:"stimer,omitempty" json:"stimer,omitempty"`
}

// managedFeatures is the domain's <features> block. ACPI and APIC are required by every guest
// Nex defines; SMM and the Windows enlightenments are conditional.
type managedFeatures struct {
	ACPI   struct{}   `xml:"acpi"`
	APIC   struct{}   `xml:"apic"`
	HyperV *hypervXML `xml:"hyperv,omitempty"`
	SMM    *smmXML    `xml:"smm,omitempty"`
}

// clockXML is emitted only for a Windows guest. Windows keeps local time in the RTC, and
// libvirt's default for an omitted <clock> is offset="utc", so a Windows guest without this
// reads the host's UTC as local time until it reaches a time server.
type clockXML struct {
	Offset string          `xml:"offset,attr" json:"offset"`
	Timers []clockTimerXML `xml:"timer,omitempty" json:"timers,omitempty"`
}

type clockTimerXML struct {
	Name       string `xml:"name,attr" json:"name"`
	Present    string `xml:"present,attr,omitempty" json:"present,omitempty"`
	TickPolicy string `xml:"tickpolicy,attr,omitempty" json:"tickpolicy,omitempty"`
	Track      string `xml:"track,attr,omitempty" json:"track,omitempty"`
	Mode       string `xml:"mode,attr,omitempty" json:"mode,omitempty"`
	Frequency  uint64 `xml:"frequency,attr,omitempty" json:"frequency,omitempty"`
}

// GuestTiming carries Core's observed timing ABI. A nil profile is unknown; an
// explicit empty profile records that both enlightenment and clock policy are absent.
type GuestTiming struct {
	HyperV *hypervXML `json:"hyperv,omitempty"`
	Clock  *clockXML  `json:"clock,omitempty"`
}

func guestTimingFromDomain(d managedDomain) *GuestTiming {
	return &GuestTiming{HyperV: d.Features.HyperV, Clock: d.Clock}
}

func (t *GuestTiming) Valid() error {
	if t == nil {
		return errors.New("the source host did not report this VM's Windows clock settings; refresh its inventory, then retry")
	}
	synthetic := false
	complete := t.HyperV != nil
	if h := t.HyperV; h != nil {
		if h.Mode != "" && h.Mode != "custom" {
			return errors.New("unsupported Windows timing mode")
		}
		for _, feature := range []*hypervStateXML{h.VPIndex, h.SynIC, h.STimer} {
			if feature != nil && feature.State != "on" && feature.State != "off" {
				return errors.New("invalid Windows timing feature state")
			}
			on := feature != nil && feature.State == "on"
			synthetic = synthetic || on
			complete = complete && on
		}
	}
	clock := false
	if t.Clock != nil {
		for i, timer := range t.Clock.Timers {
			if timer.Name == "" {
				return errors.New("clock timer name is required")
			}
			for _, previous := range t.Clock.Timers[:i] {
				if previous.Name == timer.Name {
					return errors.New("duplicate clock timer")
				}
			}
			if timer.Name == "hypervclock" && timer.Present == "yes" {
				clock = true
			}
		}
	}
	if (synthetic || clock) && !(complete && clock) {
		return errors.New("Windows synthetic timers require vpindex, synic, stimer and hypervclock together")
	}
	return nil
}

func applyGuestTiming(raw []byte, timing *GuestTiming) ([]byte, error) {
	if err := timing.Valid(); err != nil {
		return nil, err
	}
	var d managedDomain
	if err := xml.Unmarshal(raw, &d); err != nil {
		return nil, err
	}
	d.Features.HyperV, d.Clock = timing.HyperV, timing.Clock
	return xml.MarshalIndent(d, "", "  ")
}

func hostGuestTimingSupport(caps domainCapabilities, timing *GuestTiming) error {
	if err := timing.Valid(); err != nil {
		return err
	}
	if timing.HyperV == nil {
		return nil
	}
	h := timing.HyperV
	for _, feature := range []struct {
		name string
		on   bool
	}{
		{"relaxed", h.Relaxed.State == "on"}, {"vapic", h.VAPIC.State == "on"},
		{"spinlocks", h.Spinlocks.State == "on"},
		{"vpindex", h.VPIndex != nil && h.VPIndex.State == "on"},
		{"synic", h.SynIC != nil && h.SynIC.State == "on"},
		{"stimer", h.STimer != nil && h.STimer.State == "on"},
	} {
		if !feature.on {
			continue
		}
		supported := false
		for _, enum := range caps.Features.HyperV.Enums {
			supported = supported || enum.Name == "features" && slices.Contains(enum.Values, feature.name)
		}
		if caps.Features.HyperV.Supported != "yes" || !supported {
			return fmt.Errorf("this host cannot provide the Windows Hyper-V feature %s for this machine type; turn on the needed KVM features in the parent hypervisor or use another Nex Core host", feature.name)
		}
	}
	return nil
}

func checkGuestTimingCapacity(ctx context.Context, spec protocol.VMCreateSpec, timing *GuestTiming) error {
	if err := timing.Valid(); err != nil {
		return err
	}
	if timing.HyperV == nil {
		return nil
	}
	raw, err := managedVirsh(ctx, "domcapabilities", "--virttype", "kvm", "--arch", "x86_64", "--machine", managedMachine(spec))
	if err != nil {
		return errors.New("cannot check this host's Windows clock support for this machine type")
	}
	var caps domainCapabilities
	if xml.Unmarshal(raw, &caps) != nil || caps.Domain != "kvm" || caps.Arch != "x86_64" {
		return errors.New("this host's KVM does not support the Windows clock settings")
	}
	return hostGuestTimingSupport(caps, timing)
}

// managedTPM is the emulated TPM. tpm-crb is the interface Windows 11 expects on a modern
// machine type; libvirt starts swtpm per domain and stores its state in
// /var/lib/libvirt/swtpm/<uuid>, including after restore.
type managedTPM struct {
	Model   string `xml:"model,attr"`
	Backend struct {
		Type    string            `xml:"type,attr"`
		Version string            `xml:"version,attr"`
		Source  *managedTPMSource `xml:"source,omitempty"`
	} `xml:"backend"`
}

type managedTPMSource struct {
	Type string `xml:"type,attr"`
	Path string `xml:"path,attr"`
}

func emulatedTPM() *managedTPM {
	t := &managedTPM{Model: "tpm-crb"}
	t.Backend.Type, t.Backend.Version = "emulator", "2.0"
	return t
}

func yesNo(on bool) string {
	if on {
		return "yes"
	}
	return "no"
}

// applyFirmware states Secure Boot explicitly rather than leaving libvirt to choose a firmware
// build for the domain. A UEFI definition that never named Secure Boot is Secure Boot on with
// the Microsoft keys enrolled, which is exactly what libvirt selected for it, so an installed
// guest keeps the firmware it was installed with. Turning it off selects the plain OVMF build
// and drops the enrolled keys so unsigned media and drivers boot.
func applyFirmware(d *managedDomain, boot protocol.VMBoot, nvram string) {
	if boot.Firmware != "uefi" {
		return
	}
	d.OS.Firmware = "efi"
	d.OS.setNVRAM(nvram)
	on := yesNo(boot.SecureBootEnabled())
	d.OS.FirmwareFeatures = &firmwareXML{Features: []firmwareFeatureXML{
		{Enabled: on, Name: "enrolled-keys"},
		{Enabled: on, Name: "secure-boot"},
	}}
	if boot.SecureBootEnabled() {
		d.Features.SMM = &smmXML{State: "on"}
	}
}

// applyGuestOSDefaults gives a Windows guest the RTC offset and enlightenments it expects.
// Every other guest OS value leaves the domain exactly as it was.
func applyGuestOSDefaults(d *managedDomain, guestOS string) {
	if guestOS != "windows" {
		return
	}
	d.Clock = &clockXML{Offset: "localtime", Timers: []clockTimerXML{{Name: "hypervclock", Present: "yes"}}}
	d.Features.HyperV = &hypervXML{
		Mode:      "custom",
		Relaxed:   hypervStateXML{State: "on"},
		VAPIC:     hypervStateXML{State: "on"},
		Spinlocks: hypervSpinlocksXML{State: "on", Retries: 8191},
		VPIndex:   &hypervStateXML{State: "on"},
		SynIC:     &hypervStateXML{State: "on"},
		STimer:    &hypervStateXML{State: "on"},
	}
}

// firmwareFeature reports whether a definition states the named firmware feature, and its
// value. A definition that does not mention the feature returns stated=false.
func firmwareFeature(os managedOS, name string) (enabled, stated bool) {
	if os.FirmwareFeatures == nil {
		return false, false
	}
	for _, f := range os.FirmwareFeatures.Features {
		if f.Name == name {
			return f.Enabled == "yes", true
		}
	}
	return false, false
}

// checkFirmwareAndTPM compares the security devices of an observed definition against the
// requested one. The TPM must be present exactly when it was asked for and carry the model that
// was asked for: with a silently missing TPM, Windows 11 Setup refuses the host with no
// indication of why. Secure Boot is enforced only where the observed definition
// states it, following how the balloon and MTU are treated: libvirt omitting a feature it
// resolved internally must not fail every VM, but libvirt stating the opposite of the request is
// a real difference.
func checkFirmwareAndTPM(got, want managedDomain) error {
	gotTPM, wantTPM := got.Devices.TPM, want.Devices.TPM
	if (gotTPM == nil) != (wantTPM == nil) {
		return errors.New("VM TPM differs from the requested configuration")
	}
	if wantTPM != nil && (gotTPM.Model != wantTPM.Model ||
		(wantTPM.Backend.Source != nil && (gotTPM.Backend.Source == nil || *gotTPM.Backend.Source != *wantTPM.Backend.Source))) {
		return errors.New("VM TPM differs from the requested configuration")
	}
	for _, name := range []string{"secure-boot", "enrolled-keys"} {
		wantOn, wantStated := firmwareFeature(want.OS, name)
		gotOn, gotStated := firmwareFeature(got.OS, name)
		if wantStated && gotStated && wantOn != gotOn {
			return errors.New("VM Secure Boot differs from the requested configuration")
		}
	}
	return nil
}

// hostTPMSupport reports whether this host can run an emulated TPM 2.0 on the machine type the
// capabilities describe. libvirt advertises the emulator backend only when swtpm is installed
// and usable, so this is the host's own answer rather than a guess from a package list. Core
// ships swtpm and swtpm-tools; a host where they are missing must refuse the VM instead of
// defining a TPM that cannot start.
func hostTPMSupport(caps domainCapabilities) error {
	tpm := caps.Devices.TPM
	if tpm.Supported != "yes" {
		return errors.New("this host cannot provide a virtual TPM: install swtpm and swtpm-tools on Nex Core, then retry")
	}
	values := func(name string) []string {
		for _, e := range tpm.Enums {
			if e.Name == name {
				return e.Values
			}
		}
		return nil
	}
	if !slices.Contains(values("model"), "tpm-crb") {
		return errors.New("this host's libvirt does not offer the tpm-crb TPM model Windows 11 expects")
	}
	if !slices.Contains(values("backendModel"), "emulator") {
		return errors.New("this host has no emulated TPM backend: install swtpm and swtpm-tools on Nex Core, then retry")
	}
	// backendVersion is reported by the libvirt Core ships. An older libvirt that omits the
	// enum is not evidence that 2.0 is missing, so only a stated list is enforced.
	if v := values("backendVersion"); len(v) > 0 && !slices.Contains(v, "2.0") {
		return errors.New("this host's TPM emulator does not offer version 2.0")
	}
	return nil
}

// hostSecureBootSupport checks the requested Secure Boot and enrolled-key settings
// before define because libvirt's generic firmware error omits the failing setting.
func hostSecureBootSupport(caps domainCapabilities, boot protocol.VMBoot) error {
	if boot.Firmware != "uefi" {
		return nil
	}
	// An older libvirt that reports no firmwareFeatures block is not evidence the firmware is
	// missing, so only a stated list is enforced, as with the TPM backendVersion enum above.
	if caps.OS.FirmwareFeatures.Supported != "yes" {
		return nil
	}
	values := func(name string) []string {
		for _, e := range caps.OS.FirmwareFeatures.Enums {
			if e.Name == name {
				return e.Values
			}
		}
		return nil
	}
	want := yesNo(boot.SecureBootEnabled())
	if v := values("secureBoot"); len(v) > 0 && !slices.Contains(v, want) {
		if boot.SecureBootEnabled() {
			return errors.New("this host has no UEFI firmware that can enforce Secure Boot: install the OVMF Secure Boot build on Nex Core, or turn Secure Boot off for this VM")
		}
		return errors.New("this host has no UEFI firmware build with Secure Boot disabled: leave Secure Boot on for this VM")
	}
	if v := values("enrolledKeys"); len(v) > 0 && boot.SecureBootEnabled() && !slices.Contains(v, "yes") {
		return errors.New("this host's UEFI firmware has no enrolled Secure Boot keys, so a signed installer such as Windows would not boot: install the enrolled-keys OVMF build on Nex Core, or turn Secure Boot off for this VM")
	}
	return nil
}

// domainCapabilities holds the virsh domcapabilities fields managedCapacity
// validates. The XML root name is deliberately unconstrained.
type domainCapabilities struct {
	Domain string `xml:"domain"`
	Arch   string `xml:"arch"`
	OS     struct {
		Supported        string           `xml:"supported,attr"`
		Enums            []capabilityEnum `xml:"enum"`
		FirmwareFeatures struct {
			Supported string           `xml:"supported,attr"`
			Enums     []capabilityEnum `xml:"enum"`
		} `xml:"firmwareFeatures"`
	} `xml:"os"`
	Devices struct {
		TPM struct {
			Supported string           `xml:"supported,attr"`
			Enums     []capabilityEnum `xml:"enum"`
		} `xml:"tpm"`
	} `xml:"devices"`
	Features struct {
		HyperV struct {
			Supported string           `xml:"supported,attr"`
			Enums     []capabilityEnum `xml:"enum"`
		} `xml:"hyperv"`
	} `xml:"features"`
}
type capabilityEnum struct {
	Name   string   `xml:"name,attr"`
	Values []string `xml:"value"`
}

func firmwarePreservesState(current, next protocol.VMCreateSpec) bool {
	return current.Boot.Firmware == "uefi" && next.Boot.Firmware == "uefi" ||
		current.Boot.TPMEnabled() && next.Boot.TPMEnabled()
}

// firmwareMigratesAnchor reports an edit that moves the VM's firmware and TPM state between its
// host and its first disk's storage: a VM losing its last disk or gaining its first.
func firmwareMigratesAnchor(current, next protocol.VMCreateSpec) bool {
	return firmwarePreservesState(current, next) && (len(current.Disks) == 0) != (len(next.Disks) == 0)
}

// Changing the first disk's repository requires relocation. A stopped VM crossing
// the zero-disk boundary can move its firmware and TPM state during the edit.
func validateFirmwareDiskEdit(current, next protocol.VMCreateSpec) error {
	if firmwareMigratesAnchor(current, next) &&
		(current.Boot.Firmware != next.Boot.Firmware || secureBootChanged(current, next)) {
		return errors.New("save the firmware or Secure Boot change separately from the firmware storage move")
	}
	if firmwarePreservesState(current, next) && len(current.Disks) > 0 && len(next.Disks) > 0 &&
		current.Disks[0].StorageID != next.Disks[0].StorageID {
		return errors.New("firmware and TPM storage cannot change through a disk edit; relocate the stopped VM instead")
	}
	return nil
}
