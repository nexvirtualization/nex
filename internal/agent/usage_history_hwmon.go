// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"log"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// Temperatures come from the kernel's hwmon class, read by the same 5 s host sampler as
// everything else. hwmon index numbers are assigned in probe order and change across boots, so
// a series key is built from the chip name and the device's sysfs basename instead.
const (
	hwmonMinCelsius = -40
	hwmonMaxCelsius = 150 // some chips report a huge value for an unconnected input
)

var hwmonBudgetWarned sync.Once

// Two intervals cover a missed tick. Older readings leave a gap in the graph
// so a stalled sensor doesn't look like a steady temperature.
const hwmonLastMaxAge = 2 * usageSampleInterval

// hwmonReader caches the last completed read by root and time. The hardware report
// and sampler can use different trees and must never share readings across roots.
type hwmonReader struct {
	mu      sync.Mutex
	reading bool
	root    string
	at      time.Time
	sensors []hwmonSensor
}

var hwmonLast hwmonReader

// hwmonSensorsWithin returns cached values on timeout or immediately if a read is in flight.
// NVMe and drivetemp commands can block for tens of seconds during reset or recovery,
// so only one background read may run across ticks.
func hwmonSensorsWithin(root string, wait time.Duration) []hwmonSensor {
	return hwmonLast.sensorsWithin(root, wait)
}

func (last *hwmonReader) sensorsWithin(root string, wait time.Duration) []hwmonSensor {
	var done chan []hwmonSensor
	last.mu.Lock()
	if !last.reading {
		last.reading = true
		done = make(chan []hwmonSensor, 1)
		go func() {
			sensors := readHwmonSensors(root)
			last.mu.Lock()
			last.reading, last.root, last.at, last.sensors = false, root, time.Now(), sensors
			last.mu.Unlock()
			done <- sensors
		}()
	}
	last.mu.Unlock()

	if done != nil {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case sensors := <-done:
			return sensors
		case <-timer.C:
		}
	}
	last.mu.Lock()
	defer last.mu.Unlock()
	if last.root != root || time.Since(last.at) > hwmonLastMaxAge {
		return nil
	}
	return last.sensors
}

// hwmonSensor is one temperature input. Celsius is NaN when the reading is missing, unreadable
// or implausible, which records a gap rather than a zero. Max and Crit are the chip's own
// thresholds, nil when it publishes none; the hardware report serves them beside the same key.
type hwmonSensor struct {
	Key     string
	Chip    string
	Label   string
	Celsius float64
	Max     *float64
	Crit    *float64
}

// readHwmonSensors walks root (/sys/class/hwmon) and returns at most protocol.HardwareMaxSensors
// sensors, ordered by key. Over budget the lowest-priority chips are dropped first, so the same
// sensors survive from one boot to the next and a storage host's disks cannot crowd out its CPU.
func readHwmonSensors(root string) []hwmonSensor {
	dirs, _ := filepath.Glob(filepath.Join(root, "hwmon*"))
	var sensors []hwmonSensor
	for _, dir := range dirs {
		chip := readSysfs(filepath.Join(dir, "name"))
		if chip == "" {
			continue
		}
		device, devicePath := "", ""
		if target, err := filepath.EvalSymlinks(filepath.Join(dir, "device")); err == nil {
			device, devicePath = filepath.Base(target), target
		}
		inputs, _ := filepath.Glob(filepath.Join(dir, "temp*_input"))
		sort.Slice(inputs, func(i, j int) bool { return hwmonIndex(inputs[i]) < hwmonIndex(inputs[j]) })
		for _, input := range inputs {
			n := strconv.Itoa(hwmonIndex(input))
			prefix := strings.TrimSuffix(input, "_input")
			label, ok := hwmonLabel(dir, chip, device, devicePath, n, readSysfs(prefix+"_label"), len(inputs))
			if !ok {
				continue
			}
			key := "temp." + chip + "." + n
			if device != "" {
				key = "temp." + chip + "-" + device + "." + n
			}
			sensors = append(sensors, hwmonSensor{
				Key:     key,
				Chip:    chip,
				Label:   label,
				Celsius: hwmonCelsius(input),
				Max:     hwmonThreshold(prefix + "_max"),
				Crit:    hwmonThreshold(prefix + "_crit"),
			})
		}
	}
	sort.SliceStable(sensors, func(i, j int) bool { return sensors[i].Key < sensors[j].Key })
	// Chips without device links can share a name, especially acpitz zones.
	// Number duplicates to keep their histories and hardware report rows separate.
	seen := map[string]int{}
	for i := range sensors {
		seen[sensors[i].Key]++
		if n := seen[sensors[i].Key]; n > 1 {
			sensors[i].Key += "-" + strconv.Itoa(n)
		}
	}
	if len(sensors) > protocol.HardwareMaxSensors {
		hwmonBudgetWarned.Do(func() {
			log.Printf("usage history: more than %d temperature sensors; the lowest-priority ones are not kept", protocol.HardwareMaxSensors)
		})
		sort.SliceStable(sensors, func(i, j int) bool { return hwmonRank(sensors[i].Chip) < hwmonRank(sensors[j].Chip) })
		sensors = sensors[:protocol.HardwareMaxSensors]
		sort.SliceStable(sensors, func(i, j int) bool { return sensors[i].Key < sensors[j].Key })
	}
	return sensors
}

// hwmonRank orders the budget cut: CPU packages first, then NVMe, then everything else (PCI
// devices and board zones), then the per-drive disk sensors, of which a storage host can have
// more than the whole budget.
func hwmonRank(chip string) int {
	switch chip {
	case "coretemp", "k10temp":
		return 0
	case "nvme":
		return 1
	case "drivetemp":
		return 3
	}
	return 2
}

// hwmonLabel names the component a sensor belongs to and reports whether it is worth a series.
// Per-core CPU readings are skipped: one series per package is what an operator acts on, and the
// cores would crowd out every other sensor on a large host.
func hwmonLabel(dir, chip, device, devicePath, n, label string, inputs int) (string, bool) {
	switch chip {
	case "coretemp":
		if !strings.HasPrefix(label, "Package id ") {
			return "", false
		}
		return "CPU " + strings.TrimPrefix(label, "Package id ") + " package", true
	case "k10temp":
		if label != "Tctl" && label != "Tdie" {
			return "", false
		}
		return "CPU package", true
	case "drivetemp":
		if disks, _ := filepath.Glob(filepath.Join(dir, "device", "block", "*")); len(disks) > 0 {
			return filepath.Base(disks[0]), true
		}
	case "nvme":
		name := device
		if model := readSysfs(filepath.Join(dir, "device", "model")); model != "" {
			name += " (" + model + ")"
		}
		if label != "" && label != "Composite" {
			name += " " + label
		}
		return name, true
	}
	// A GPU or NIC sensor hangs off a PCI device. The address identifies it without asking
	// lspci; the hardware report resolves the same key to a vendor and model.
	if strings.Contains(devicePath, "/devices/pci") {
		name := chip + " " + device
		if label != "" {
			name += " " + label
		}
		return name, true
	}
	if label != "" {
		return label, true
	}
	if inputs > 1 {
		return chip + " " + n, true
	}
	return chip, true
}

// hwmonIndex is the N in .../tempN_input.
func hwmonIndex(path string) int {
	n, _ := strconv.Atoi(strings.TrimPrefix(strings.TrimSuffix(filepath.Base(path), "_input"), "temp"))
	return n
}

// hwmonCelsius reads a millidegree file, returning NaN for anything unreadable or implausible.
func hwmonCelsius(path string) float64 {
	v, err := strconv.ParseFloat(readSysfs(path), 64)
	if err != nil {
		return math.NaN()
	}
	c := v / 1000
	if c < hwmonMinCelsius || c > hwmonMaxCelsius {
		return math.NaN()
	}
	return c
}

func hwmonThreshold(path string) *float64 {
	// Chips that publish no threshold for an input still expose the file, reading 0.
	c := hwmonCelsius(path)
	if math.IsNaN(c) || c <= 0 {
		return nil
	}
	return &c
}

func readSysfs(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
