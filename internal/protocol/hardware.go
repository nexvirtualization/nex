// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import "time"

// Bounds the host enforces on its own report and the Controller re-checks, so one
// misbehaving host cannot hand a browser an unbounded document.
const (
	HardwareMaxMemoryModules = 64
	HardwareMaxDisks         = 128
	HardwareMaxPCIDevices    = 256
	HardwareMaxSensors       = 24
	HardwareMaxMDArrays      = 32
	HardwareMaxMDMembers     = 64
)

// HostHardware is what a host reads about itself on request. Nothing here is cached,
// persisted or reported in a heartbeat: every field is observed when it is asked for.
type HostHardware struct {
	HostID     string           `json:"host_id,omitempty"` // set by the Controller relay
	ObservedAt time.Time        `json:"observed_at"`
	System     HardwareSystem   `json:"system"`
	CPU        HardwareCPU      `json:"cpu"`
	Memory     HardwareMemory   `json:"memory"`
	Disks      HardwareDisks    `json:"disks"`
	PCI        HardwarePCI      `json:"pci"`
	USB        HardwareUSB      `json:"usb"`
	Sensors    HardwareSensors  `json:"sensors"`
	MDArrays   HardwareMDArrays `json:"md_arrays"`
	// SystemDisk is the host's record of its system disk: where the running system started from
	// and the latest replacement. Absent from a host that does not keep one.
	SystemDisk *HardwareSystemDisk `json:"system_disk,omitempty"`
}

// HardwareSystem describes the machine, its board, chassis and firmware. Serial numbers are
// returned to authenticated administrators only; they are never logged.
//
// Every section carries the same two fields: a source that is missing or fails leaves its own
// section empty with a reason, and the rest of the report still returns.
type HardwareSystem struct {
	Unavailable   bool   `json:"unavailable,omitempty"`
	Reason        string `json:"reason,omitempty"`
	Vendor        string `json:"vendor,omitempty"`
	Model         string `json:"model,omitempty"`
	Version       string `json:"version,omitempty"`
	Serial        string `json:"serial,omitempty"`
	BoardVendor   string `json:"board_vendor,omitempty"`
	BoardName     string `json:"board_name,omitempty"`
	BoardVersion  string `json:"board_version,omitempty"`
	BoardSerial   string `json:"board_serial,omitempty"`
	ChassisVendor string `json:"chassis_vendor,omitempty"`
	ChassisType   string `json:"chassis_type,omitempty"`
	BIOSVendor    string `json:"bios_vendor,omitempty"`
	BIOSVersion   string `json:"bios_version,omitempty"`
	BIOSDate      string `json:"bios_date,omitempty"`
}

type HardwareCPU struct {
	Unavailable bool   `json:"unavailable,omitempty"`
	Reason      string `json:"reason,omitempty"`
	Model       string `json:"model,omitempty"`
	Sockets     int    `json:"sockets,omitempty"`
	Cores       int    `json:"cores,omitempty"`
	Threads     int    `json:"threads,omitempty"`
	// IOMMU is whether the kernel has an active IOMMU (Intel VT-d or AMD-Vi). Informational:
	// device passthrough needs it, nothing else does. Absent from a Core that does not report it.
	IOMMU *bool `json:"iommu,omitempty"`
}

// HardwareMemory reports the installed total even when the module table is unavailable:
// the total comes from the kernel, the modules from dmidecode.
type HardwareMemory struct {
	Unavailable bool           `json:"unavailable,omitempty"`
	Reason      string         `json:"reason,omitempty"`
	TotalBytes  uint64         `json:"total_bytes,omitempty"`
	Modules     []MemoryModule `json:"modules"`
}

// MemoryModule is one DIMM slot; an empty slot reports its locator and a zero size.
type MemoryModule struct {
	Slot         string `json:"slot"`
	SizeBytes    uint64 `json:"size_bytes"`
	Type         string `json:"type,omitempty"`
	SpeedMTS     int    `json:"speed_mts,omitempty"`
	Manufacturer string `json:"manufacturer,omitempty"`
	Part         string `json:"part,omitempty"`
}

type HardwareDisks struct {
	Unavailable bool           `json:"unavailable,omitempty"`
	Reason      string         `json:"reason,omitempty"`
	Devices     []HardwareDisk `json:"devices"`
}

type HardwareDisk struct {
	Name       string `json:"name"` // "/dev/sda", like Disk.Name
	Model      string `json:"model,omitempty"`
	Serial     string `json:"serial,omitempty"`
	SizeBytes  uint64 `json:"size_bytes"`
	Rotational bool   `json:"rotational"`
	Transport  string `json:"transport,omitempty"` // nvme, sata, sas, usb
}

type HardwarePCI struct {
	Unavailable bool        `json:"unavailable,omitempty"`
	Reason      string      `json:"reason,omitempty"`
	Devices     []PCIDevice `json:"devices"`
}

// PCIDevice keeps the numeric class, vendor and device ids beside their names: they group
// GPUs, NICs and storage controllers without matching on translated text.
type PCIDevice struct {
	Address  string `json:"address"` // 0000:01:00.0
	Class    string `json:"class"`
	ClassID  string `json:"class_id"`
	Vendor   string `json:"vendor"`
	VendorID string `json:"vendor_id"`
	Device   string `json:"device"`
	DeviceID string `json:"device_id"`
	// IOMMUGroup is the kernel's isolation group; devices in one group can only be given away together.
	IOMMUGroup *int `json:"iommu_group,omitempty"`
	// Driver is the host driver bound now ("vfio-pci" while a running VM holds the device).
	Driver string `json:"driver,omitempty"`
	// Bundle lists every address, this one included, that must be assigned together: the device's
	// other functions and any other endpoint in its IOMMU group. Empty when not assignable.
	Bundle []string `json:"bundle,omitempty"`
	// Assignable is Core's decision that this device can be given to a VM; when false, Blocker
	// says why in words an operator can act on. The Controller shows both and decides nothing.
	Assignable bool   `json:"assignable"`
	Blocker    string `json:"blocker,omitempty"`
	// ResetHelper names the reset helper Core readies before a VM holding this card starts
	// ("vendor-reset" for AMD cards that otherwise cannot reset); empty when none is needed.
	ResetHelper string `json:"reset_helper,omitempty"`
	// AssignedVMID is the VM on this host whose definition holds the device.
	AssignedVMID string `json:"assigned_vm_id,omitempty"`
	// Application admission retains the native host driver and is independent of VM eligibility.
	ApplicationAssignable      bool   `json:"application_assignable,omitempty"`
	ApplicationBlocker         string `json:"application_blocker,omitempty"`
	AssignedApplicationID      string `json:"assigned_application_id,omitempty"`
	AssignedApplicationService string `json:"assigned_application_service,omitempty"`
}

// HardwareMaxPCIBundle bounds PCIDevice.Bundle.
const HardwareMaxPCIBundle = 8

type HardwareSensors struct {
	Unavailable  bool                `json:"unavailable,omitempty"`
	Reason       string              `json:"reason,omitempty"`
	Temperatures []TemperatureSensor `json:"temperatures"`
}

// TemperatureSensor carries the chip's own thresholds beside the key of the temperature
// series in the host's usage history, so a gauge takes its scale from the hardware.
type TemperatureSensor struct {
	Key         string   `json:"key"` // identical to StatsSeries.Key
	Chip        string   `json:"chip"`
	Label       string   `json:"label"`
	MaxCelsius  *float64 `json:"max_celsius,omitempty"`
	CritCelsius *float64 `json:"crit_celsius,omitempty"`
}

// HardwareMDArrays reports the Linux md arrays the kernel has assembled on this host, which
// is how a mirrored system disk and its rebuild are seen. Nothing is stored: the arrays and
// their members are read from sysfs when the report is asked for.
type HardwareMDArrays struct {
	Unavailable bool      `json:"unavailable,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	Arrays      []MDArray `json:"arrays"`
}

// MDArray is one /sys/block/md*/md/ directory. SyncPercent is set only while the kernel
// reports a position in a running action, so an idle array has no invented progress.
type MDArray struct {
	Name        string   `json:"name"`   // md0
	Device      string   `json:"device"` // /dev/md0
	Level       string   `json:"level"`  // raid1
	RaidDisks   int      `json:"raid_disks"`
	Degraded    int      `json:"degraded"`
	SyncAction  string   `json:"sync_action,omitempty"` // idle, resync, recover, check
	SyncPercent *float64 `json:"sync_percent,omitempty"`
	// SyncSpeedKBs is the kernel's own current copy rate in KB/s while an action runs, so an
	// operator can see a rebuild moving rather than only how far it has come.
	SyncSpeedKBs int        `json:"sync_speed_kbs,omitempty"`
	Members      []MDMember `json:"members"`
}

// MDMember is one dev-* entry of an array: the partition, the slot it fills and the state
// the kernel reports for it (in_sync, spare, faulty, write_mostly, …).
type MDMember struct {
	Name   string `json:"name"`   // sda2
	Device string `json:"device"` // /dev/sda2
	Slot   string `json:"slot"`   // "0", or "none" for a spare or failed member
	State  string `json:"state"`
}
