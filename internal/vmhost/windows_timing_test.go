// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestWindowsTimingHostCapabilityBoundary(t *testing.T) {
	var d managedDomain
	applyGuestOSDefaults(&d, "windows")
	profile := guestTimingFromDomain(d)
	const available = `<domainCapabilities><domain>kvm</domain><arch>x86_64</arch><features><hyperv supported="yes"><enum name="features"><value>relaxed</value><value>vapic</value><value>spinlocks</value><value>vpindex</value><value>synic</value><value>stimer</value></enum></hyperv></features></domainCapabilities>`
	for _, test := range []struct {
		name, caps, missing string
	}{
		{"supported", available, ""},
		{"nested-no-stimer", strings.ReplaceAll(available, "<value>stimer</value>", ""), "stimer"},
		{"nested-no-synic", strings.ReplaceAll(available, "<value>synic</value>", ""), "synic"},
		{"nested-no-vpindex", strings.ReplaceAll(available, "<value>vpindex</value>", ""), "vpindex"},
		{"unknown", `<domainCapabilities/>`, "Windows Hyper-V feature"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var caps domainCapabilities
			if err := xml.Unmarshal([]byte(test.caps), &caps); err != nil {
				t.Fatal(err)
			}
			err := hostGuestTimingSupport(caps, profile)
			if test.missing == "" && err != nil || test.missing != "" && (err == nil || !strings.Contains(err.Error(), test.missing)) {
				t.Fatalf("capability refusal: %v", err)
			}
		})
	}
	legacy := *d.Features.HyperV
	legacy.VPIndex, legacy.SynIC, legacy.STimer = nil, nil, nil
	legacyProfile := &GuestTiming{HyperV: &legacy, Clock: &clockXML{Offset: "localtime"}}
	var oldCaps domainCapabilities
	if err := xml.Unmarshal([]byte(strings.ReplaceAll(available, "<value>stimer</value>", "")), &oldCaps); err != nil {
		t.Fatal(err)
	}
	if err := hostGuestTimingSupport(oldCaps, legacyProfile); err != nil {
		t.Fatalf("moving an existing legacy profile must not require new timers: %v", err)
	}
	for _, missing := range []string{"vpindex", "synic", "stimer", "hypervclock"} {
		t.Run("incomplete-"+missing, func(t *testing.T) {
			var partial managedDomain
			applyGuestOSDefaults(&partial, "windows")
			switch missing {
			case "vpindex":
				partial.Features.HyperV.VPIndex = nil
			case "synic":
				partial.Features.HyperV.SynIC = nil
			case "stimer":
				partial.Features.HyperV.STimer = nil
			case "hypervclock":
				partial.Clock.Timers = nil
			}
			if err := guestTimingFromDomain(partial).Valid(); err == nil {
				t.Fatal("an incomplete synthetic timer ABI was admitted")
			}
		})
	}
}

func TestWindowsLiveEditRetainsTimingABI(t *testing.T) {
	for _, test := range []struct{ name, timing string }{
		{"absent", ""},
		{"legacy", `<features><acpi/><apic/><hyperv mode="custom"><relaxed state="on"/><vapic state="on"/><spinlocks state="on" retries="8191"/></hyperv></features><clock offset="localtime"/>`},
		{"synthetic", `<features><acpi/><apic/><hyperv mode="custom"><relaxed state="on"/><vapic state="on"/><spinlocks state="on" retries="8191"/><vpindex state="on"/><synic state="on"/><stimer state="on"/></hyperv></features><clock offset="localtime"><timer name="rtc" tickpolicy="catchup" track="guest"/><timer name="hypervclock" present="yes"/></clock>`},
	} {
		t.Run(test.name, func(t *testing.T) {
			current := parseDomain(t, []byte("<domain>"+test.timing+"</domain>"))
			var target managedDomain
			applyGuestOSDefaults(&target, "windows")
			raw, err := xml.Marshal(target)
			if err != nil {
				t.Fatal(err)
			}
			updated, err := preserveLiveTuning(raw, current)
			if err != nil {
				t.Fatal(err)
			}
			got := parseDomain(t, updated)
			if !reflect.DeepEqual(guestTimingFromDomain(got), guestTimingFromDomain(current)) {
				t.Fatalf("live edit changed timing ABI: %s", updated)
			}
		})
	}
}

func TestPlacementPreservesDerivedWindowsTiming(t *testing.T) {
	for _, edit := range []string{"vendor", "media", "settings", "missing-existing-feature"} {
		t.Run(edit, func(t *testing.T) {
			e, current, storage := placementEngine(t)
			placementNative(t, storage, func(uint64) error { return nil })
			current.GuestOS, current.CPU.Model, current.CPU.Count = "windows", "qemu64", 1
			disk := filepath.Join(storage.Path, "disk.qcow2")
			raw, err := managedDomainXML(current, nil, []string{disk}, []string{"vda"}, "sda", "", "sdb", "", "")
			if err != nil {
				t.Fatal(err)
			}
			domain := parseDomain(t, raw)
			domain.Features.HyperV.VPIndex, domain.Features.HyperV.SynIC, domain.Features.HyperV.STimer = nil, nil, nil
			domain.Clock.Timers = nil
			raw, err = xml.Marshal(domain)
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv("OBSERVED_DOMAIN", string(raw))
			caps := `<domainCapabilities><domain>kvm</domain><arch>x86_64</arch><os supported="yes"/><cpu><mode name="custom" supported="yes"><model usable="yes">qemu64</model></mode></cpu><features><hyperv supported="yes"><enum name="features"><value>relaxed</value><value>vapic</value><value>spinlocks</value></enum></hyperv></features></domainCapabilities>`
			if edit == "missing-existing-feature" {
				caps = strings.ReplaceAll(caps, "<value>vapic</value>", "")
			}
			t.Setenv("OBSERVED_CAPABILITIES", caps)
			fakeCommand(t, "virsh", `case "$3" in
domstate) echo 'shut off';;
dumpxml) echo "$OBSERVED_DOMAIN";;
domcapabilities) echo "$OBSERVED_CAPABILITIES";;
*) exit 1;;
esac`)
			cur := managedJournal{Command: protocol.Command{OperationID: "create", Kind: "vm-create", VM: &current}, Result: protocol.Result{OperationID: "create", Status: "succeeded"}, Disks: []string{disk}, Targets: []string{"vda"}, MediaTarget: "sda", DriversTarget: "sdb", Domain: raw}
			if err := e.save(cur); err != nil {
				t.Fatal(err)
			}
			next := current
			next.Revision++
			switch edit {
			case "vendor", "missing-existing-feature":
				next.CPU.VendorID = protocol.GuestCPUVendorIntel
			case "settings":
				next.Description = "operator save"
			case "media":
				writeTestISO(t, filepath.Join(storage.Path, "nex/iso", "iso.iso"), 32774)
				next.MediaID = protocol.MediaIDForFile(storage.ID, "nex/iso/iso.iso")
			}
			_, err = e.CheckVMPlacement(context.Background(), protocol.Command{OperationID: "derived-update", Kind: "vm-update", VM: &next})
			want := ""
			if edit == "settings" {
				want = "vpindex"
			}
			if edit == "missing-existing-feature" {
				want = "vapic"
			}
			if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
				t.Fatalf("placement = %v, want capability refusal %q", err, want)
			}
			if _, exists := e.JournaledCommand("derived-update"); exists {
				t.Fatal("placement changed the journal")
			}
		})
	}
}

func TestStoppedDerivedUpdatePreservesObservedWindowsTiming(t *testing.T) {
	for _, test := range []struct {
		name, edit, missing   string
		modern, wantPreserved bool
	}{
		{name: "vendor-pin", edit: "vendor", wantPreserved: true},
		{name: "iso-insert", edit: "media", wantPreserved: true},
		{name: "vendor-pin-missing-existing-feature", edit: "vendor", missing: "vapic", wantPreserved: true},
		{name: "settings-save-needs-new-features", edit: "settings", missing: "vpindex"},
		{name: "settings-save-adopts-defaults", edit: "settings", modern: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			lowMemoryHost(t, 8192)
			dir := t.TempDir()
			current := managedTestVM()
			current.GuestOS, current.Boot.Firmware, current.NICs, current.MediaID = "windows", "bios", nil, ""
			current.CPU.Count, current.CPU.Model = 1, "qemu64"
			raw, err := managedDomainXML(current, nil, []string{filepath.Join(dir, "disk.qcow2")}, []string{"vda"}, "sda", "", "sdb", "", "")
			if err != nil {
				t.Fatal(err)
			}
			observed := parseDomain(t, raw)
			observed.Features.HyperV.VPIndex, observed.Features.HyperV.SynIC, observed.Features.HyperV.STimer = nil, nil, nil
			observed.Clock.Timers = nil
			raw, err = xml.Marshal(observed)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "current.xml"), raw, 0600); err != nil {
				t.Fatal(err)
			}
			caps := `<domainCapabilities><domain>kvm</domain><arch>x86_64</arch><os supported="yes"/><cpu><mode name="custom" supported="yes"><model usable="yes">qemu64</model></mode></cpu><features><hyperv supported="yes"><enum name="features"><value>relaxed</value><value>vapic</value><value>spinlocks</value>`
			if test.modern {
				caps += `<value>vpindex</value><value>synic</value><value>stimer</value>`
			}
			caps += `</enum></hyperv></features></domainCapabilities>`
			if test.missing == "vapic" {
				caps = strings.ReplaceAll(caps, "<value>vapic</value>", "")
			}
			t.Setenv("TIMING_DIR", dir)
			t.Setenv("TIMING_CAPS", caps)
			fakeCommand(t, "virsh", `echo "$@" >> "$TIMING_DIR/calls"
case "$3" in
 domstate) echo 'shut off';;
 dominfo) echo 'Autostart: disable';;
 dumpxml) cat "$TIMING_DIR/current.xml";;
 domcapabilities) echo "$TIMING_CAPS";;
 define) cp "$4" "$TIMING_DIR/defined.xml";;
esac`)
			cur := managedJournal{Command: protocol.Command{OperationID: "create", Kind: "vm-create", VM: &current}, Result: protocol.Result{Status: "succeeded"}, Disks: []string{filepath.Join(dir, "disk.qcow2")}, Targets: []string{"vda"}, MediaTarget: "sda", DriversTarget: "sdb", Domain: raw}
			js := []managedJournal{cur}
			next := current
			next.Revision++
			switch test.edit {
			case "vendor":
				next.CPU.VendorID = protocol.GuestCPUVendorIntel
			case "media":
				storage := protocol.StorageRegistration{ID: "media-storage", ClusterID: current.ClusterID, HostID: current.HostID, Kind: "local", Path: dir}
				writeTestISO(t, filepath.Join(dir, "nex/iso", "iso.iso"), 32774)
				next.MediaID = protocol.MediaIDForFile(storage.ID, "nex/iso/iso.iso")
				js = append(js, managedJournal{Command: protocol.Command{Kind: "storage-register", Storage: &storage}, Result: protocol.Result{Status: "succeeded"}})
				stubStorageReady(t, storageAccess{Path: dir})
			case "settings":
				next.Description = "operator save"
			}
			e := managedTestEngine(filepath.Join(dir, "state"))
			if err := os.MkdirAll(e.stateDir, 0700); err != nil {
				t.Fatal(err)
			}

			update := managedJournal{Command: protocol.Command{OperationID: "update", Kind: "vm-update", VM: &next}, Result: protocol.Result{OperationID: "update", Status: "pending"}}
			err = e.update(context.Background(), &update, js)
			if test.missing != "" {
				if err == nil || !strings.Contains(err.Error(), test.missing) {
					t.Fatalf("missing capability refusal = %v", err)
				}
				if fileExists(filepath.Join(dir, "defined.xml")) {
					t.Fatal("unsupported timing was defined")
				}
				return
			}
			// Disk ownership observation needs a registered VM repository; the fake still proves define.
			if err == nil || err.Error() != "storage is not registered on this host" {
				t.Fatalf("post-define disk observation = %v", err)
			}
			got := parseDomain(t, update.Domain)
			preserved := reflect.DeepEqual(guestTimingFromDomain(got), guestTimingFromDomain(observed))
			if preserved != test.wantPreserved {
				t.Fatalf("preserved = %t, want %t; XML %s", preserved, test.wantPreserved, update.Domain)
			}
			defined, err := os.ReadFile(filepath.Join(dir, "defined.xml"))
			if err != nil || !reflect.DeepEqual(guestTimingFromDomain(parseDomain(t, defined)), guestTimingFromDomain(got)) {
				t.Fatalf("defined timing differs: %v", err)
			}
		})
	}
}

const (
	snapshotLegacyHyperV    = `<hyperv mode='custom'><relaxed state='on'/><vapic state='on'/><spinlocks state='on' retries='8191'/></hyperv>`
	snapshotSyntheticHyperV = `<hyperv mode='custom'><relaxed state='on'/><vapic state='on'/><spinlocks state='on' retries='8191'/><vpindex state='on'/><synic state='on'/><stimer state='on'/></hyperv>`
	snapshotLegacyClock     = `<clock offset='localtime'><timer name='hpet' present='yes'/></clock>`
	snapshotSyntheticClock  = `<clock offset='localtime'><timer name='hypervclock' present='yes'/></clock>`
	snapshotTimingMetadata  = `<metadata><timing><clock offset='utc'/><hyperv mode='capture-evidence'/></timing></metadata>`
)

func snapshotTimingDomain(name, clock, hyperv string) []byte {
	return []byte("<domain type='kvm'>\n<!-- immutable capture layout -->\n<name>" + name + `</name><uuid>12345678-1234-4234-8234-123456789012</uuid>` +
		`<memory unit='MiB'>2048</memory><vcpu>2</vcpu><os><type arch='x86_64' machine='pc-q35-10.0'>hvm</type></os>` +
		snapshotTimingMetadata + `<features><acpi/><apic/>` + hyperv + `<smm state='on'/></features>` +
		`<cpu mode='host-passthrough'/>` + clock + `<devices><memballoon model='none'/></devices></domain>`)
}

func snapshotTimingElement(t *testing.T, raw []byte, name string) string {
	t.Helper()
	var found strings.Builder
	if _, err := editElements(string(raw), name, func(element string) (string, error) {
		found.WriteString(element)
		return element, nil
	}); err != nil {
		t.Fatal(err)
	}
	return found.String()
}

func TestSnapshotRevertPreservesCurrentGuestTiming(t *testing.T) {
	for _, tc := range []struct {
		name, capturedClock, capturedHyperV, currentClock, currentHyperV, features string
	}{
		{"old-capture-after-timing-cutover", snapshotLegacyClock, snapshotLegacyHyperV, snapshotSyntheticClock, snapshotSyntheticHyperV, ""},
		{"new-capture-with-old-current-ABI", snapshotSyntheticClock, snapshotSyntheticHyperV, snapshotLegacyClock, snapshotLegacyHyperV, ""},
		{"current-clock-absent", snapshotSyntheticClock, snapshotSyntheticHyperV, "", snapshotLegacyHyperV, ""},
		{"current-hyperv-absent", snapshotSyntheticClock, snapshotSyntheticHyperV, `<clock offset='utc'/>`, "", ""},
		{"current-timing-absent", snapshotSyntheticClock, snapshotSyntheticHyperV, "", "", ""},
		{"capture-timing-absent", "", "", snapshotSyntheticClock, snapshotSyntheticHyperV, ""},
		{"capture-features-absent", "", "", snapshotSyntheticClock, snapshotSyntheticHyperV, "absent"},
		{"capture-features-self-closing", "", "", snapshotSyntheticClock, snapshotSyntheticHyperV, "empty"},
		{"all-timing-and-capture-features-absent", "", "", "", "", "absent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			captured := snapshotTimingDomain("captured-windows", tc.capturedClock, tc.capturedHyperV)
			if tc.features != "" {
				changed, err := editElements(string(captured), "features", func(string) (string, error) {
					if tc.features == "empty" {
						return "<features/>", nil
					}
					return "", nil
				})
				if err != nil {
					t.Fatal(err)
				}
				captured = []byte(changed)
			}
			current := snapshotTimingDomain("current-windows", tc.currentClock, tc.currentHyperV)
			current = bytes.Replace(current, []byte(`<smm state='on'/>`), []byte(`<smm state='off'/>`), 1)
			beforeCapture, beforeCurrent := bytes.Clone(captured), bytes.Clone(current)
			captureHash := sha256.Sum256(captured)
			captureDefinition := mustSnapshotDefinitionDigest(t, captured)
			spec := managedTestVM()
			spec.Name, spec.GuestOS = "current-windows", "windows"
			record := managedSnapshotRevertRecord{BeforeDomain: current, TargetDomain: captured, ResultSpec: spec, PreserveGuestTiming: true,
				TargetBefore: managedSnapshotObservation{DefinitionSHA256: captureDefinition}}
			result, err := snapshotRevertResultDomain(record)
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"clock", "hyperv"} {
				if got, want := snapshotTimingElement(t, result, name), snapshotTimingElement(t, current, name); got != want {
					t.Fatalf("revert changed current %s: got %q, want %q", name, got, want)
				}
			}
			if !bytes.Contains(result, []byte("<domain type='kvm'>\n<!-- immutable capture layout -->\n")) ||
				!bytes.Contains(result, []byte(snapshotTimingMetadata)) ||
				tc.features == "" && !bytes.Contains(result, []byte(`<acpi/><apic/>`)) ||
				tc.features == "" && !bytes.Contains(result, []byte(`<smm state='on'/>`)) {
				t.Fatalf("revert remarshaled unrelated capture XML: %s", result)
			}
			if !bytes.Equal(captured, beforeCapture) || !bytes.Equal(current, beforeCurrent) || sha256.Sum256(record.TargetDomain) != captureHash ||
				record.TargetBefore.DefinitionSHA256 != captureDefinition {
				t.Fatal("composing executable timing mutated immutable capture or before-state evidence")
			}
		})
	}
}

func TestSnapshotRevertNewIntentPersistsGuestTimingPolicy(t *testing.T) {
	e, command, _, _, _ := snapshotRevertStageFixture(t, snapshotRevertStage{})
	js, err := e.journals()
	if err != nil {
		t.Fatal(err)
	}
	current, err := managedCurrent(js, command.VM.ID)
	if err != nil {
		t.Fatal(err)
	}
	target, err := e.snapshotRevertSource(js, *command.Snapshot.Target)
	if err != nil {
		t.Fatal(err)
	}
	record, err := e.snapshotRevertIntent(context.Background(), command, js, current, target)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	var replay managedSnapshotRevertRecord
	if err = json.Unmarshal(raw, &replay); err != nil {
		t.Fatal(err)
	}
	if !replay.PreserveGuestTiming || !bytes.Contains(raw, []byte(`"preserve_guest_timing":true`)) {
		t.Fatal("new revert did not persist its timing preservation policy")
	}
	intent, err := managedSnapshotRevertIntentDigest(command, replay)
	if err != nil {
		t.Fatal(err)
	}
	replay.PreserveGuestTiming = false
	legacy, err := managedSnapshotRevertIntentDigest(command, replay)
	if err != nil || intent == legacy {
		t.Fatalf("timing preservation policy is not intent-bound: %v", err)
	}
	replay.PreserveGuestTiming, replay.ResultDomain = true, nil
	if _, err := managedSnapshotRevertIntentDigest(command, replay); err == nil {
		t.Fatal("timing-preserving intent accepted the legacy native-revert path")
	}
}

// Freeze the pre-timing-cutover intent shape, including its field order and omitted fields.
func legacySnapshotRevertTimingDigest(t *testing.T, command protocol.Command, record managedSnapshotRevertRecord) string {
	t.Helper()
	raw, err := json.Marshal(struct {
		Command               protocol.Command                `json:"command"`
		TargetSnapshotSHA256  string                          `json:"target_snapshot_sha256"`
		TargetJournalSHA256   string                          `json:"target_journal_sha256"`
		TargetNativeXMLSHA256 string                          `json:"target_native_xml_sha256"`
		TargetNativeIdentity  *managedSnapshotNativeIdentity  `json:"target_native_identity,omitempty"`
		CurrentSnapshotBefore string                          `json:"current_snapshot_before,omitempty"`
		CreatedAt             time.Time                       `json:"created_at"`
		ResultSpec            protocol.VMCreateSpec           `json:"result_spec"`
		CapturedSpec          protocol.VMCreateSpec           `json:"captured_spec"`
		BeforeDomain          []byte                          `json:"before_domain"`
		TargetDomain          []byte                          `json:"target_domain"`
		Before                managedSnapshotObservation      `json:"before"`
		TargetBefore          managedSnapshotObservation      `json:"target_before"`
		Target                managedSnapshotObservation      `json:"target"`
		Firmware              []managedSnapshotRevertFirmware `json:"firmware,omitempty"`
		ReplacedHeads         []string                        `json:"replaced_heads,omitempty"`
		ResultDomain          []byte                          `json:"result_domain,omitempty"`
	}{command, record.TargetSnapshotSHA256, record.TargetJournalSHA256, record.TargetNativeXMLSHA256, record.TargetNativeIdentity,
		record.CurrentSnapshotBefore, record.CreatedAt, record.ResultSpec, record.CapturedSpec, record.BeforeDomain,
		record.TargetDomain, record.Before, record.TargetBefore, record.Target, record.Firmware, record.ReplacedHeads, record.ResultDomain})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

func TestSnapshotRevertLegacyAdmittedTimingAndIntentDigestReplay(t *testing.T) {
	for _, executablePolicy := range []bool{false, true} {
		t.Run(map[bool]string{false: "native-revert", true: "recorded-result-domain"}[executablePolicy], func(t *testing.T) {
			_, journal, _ := managedSnapshotRevertFixture(t)
			record := journal.SnapshotRevert
			current := strings.Replace(string(record.BeforeDomain), "</features>", snapshotSyntheticHyperV+"</features>", 1)
			record.BeforeDomain = []byte(strings.Replace(current, "</domain>", snapshotSyntheticClock+"</domain>", 1))
			record.Before.DefinitionSHA256 = mustSnapshotDefinitionDigest(t, record.BeforeDomain)
			if executablePolicy {
				var err error
				record.ResultDomain, err = snapshotRevertResultDomain(*record)
				if err != nil {
					t.Fatal(err)
				}
			}
			legacy := legacySnapshotRevertTimingDigest(t, journal.Command, *record)
			journal.RecoveryReservation.IntentSHA256 = legacy
			raw, err := json.Marshal(journal)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(raw, []byte(`"preserve_guest_timing"`)) {
				t.Fatal("legacy journal unexpectedly acquired a timing policy flag")
			}
			var replay managedJournal
			if err = json.Unmarshal(raw, &replay); err != nil {
				t.Fatal(err)
			}
			if replay.SnapshotRevert.PreserveGuestTiming {
				t.Fatal("replay opted an admitted legacy record into current timing policy")
			}
			got, err := managedSnapshotRevertIntentDigest(replay.Command, *replay.SnapshotRevert)
			if err != nil || got != legacy {
				t.Fatalf("admitted legacy intent digest changed: got %q, want %q: %v", got, legacy, err)
			}
			if err = validateManagedSnapshotRevertReservation(replay.Command, *replay.SnapshotRevert, *replay.RecoveryReservation); err != nil {
				t.Fatalf("admitted legacy reservation no longer replays: %v", err)
			}
			result, err := snapshotRevertResultDomain(*replay.SnapshotRevert)
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"clock", "hyperv"} {
				if snapshotTimingElement(t, result, name) != snapshotTimingElement(t, record.TargetDomain, name) {
					t.Fatalf("legacy replay changed its admitted captured %s policy", name)
				}
			}
		})
	}
}

func TestSnapshotDefinitionDigestLegacyWindowsTimingCompatibility(t *testing.T) {
	// Literal pre-cutover XML, not the current generator: optional timer/enlightenment
	// fields must not add bytes to the historical definition digest.
	const legacy = `<domain type="kvm"><name>legacy-windows</name><uuid>12345678-1234-4234-8234-123456789012</uuid>` +
		`<memory unit="MiB">2048</memory><vcpu>2</vcpu><os><type arch="x86_64" machine="pc-q35-10.0">hvm</type></os>` +
		`<features><acpi></acpi><apic></apic><hyperv mode="custom"><relaxed state="on"></relaxed><vapic state="on"></vapic>` +
		`<spinlocks state="on" retries="8191"></spinlocks></hyperv></features><cpu mode="host-passthrough"></cpu>` +
		`<clock offset="localtime"></clock><pm><suspend-to-mem enabled="no"></suspend-to-mem><suspend-to-disk enabled="no"></suspend-to-disk>` +
		`</pm><devices><memballoon model="none"></memballoon></devices></domain>`
	const legacyWithTimers = `<domain type="kvm"><name>legacy-windows</name><uuid>12345678-1234-4234-8234-123456789012</uuid>` +
		`<memory unit="MiB">2048</memory><vcpu>2</vcpu><os><type arch="x86_64" machine="pc-q35-10.0">hvm</type></os>` +
		`<features><acpi></acpi><apic></apic><hyperv mode="custom"><relaxed state="on"></relaxed><vapic state="on"></vapic>` +
		`<spinlocks state="on" retries="8191"></spinlocks></hyperv></features><cpu mode="host-passthrough"></cpu>` +
		`<clock offset="localtime"><timer name="rtc" tickpolicy="catchup"></timer><timer name="pit" tickpolicy="delay"></timer>` +
		`<timer name="hpet" present="yes"></timer><timer name="tsc" present="yes" track="guest" mode="native" frequency="3000000000"></timer></clock>` +
		`<pm><suspend-to-mem enabled="no"></suspend-to-mem><suspend-to-disk enabled="no"></suspend-to-disk>` +
		`</pm><devices><memballoon model="none"></memballoon></devices></domain>`
	const want = "b03fa9c0becfb8bfcaba78b4087fbf8eabe6d482767d97ae3a21d5c0c22bb3ab"
	for _, raw := range []string{legacy, legacyWithTimers} {
		if got := mustSnapshotDefinitionDigest(t, []byte(raw)); got != want {
			t.Fatalf("pre-cutover Windows capture digest changed: got %s, want %s", got, want)
		}
	}
}

func TestSnapshotDefinitionDigestLegacyNonWindowsTimingCompatibility(t *testing.T) {
	// Linux/Other captures have no enlightenment block, but libvirt can still report timers.
	// The expected hash is the original offset-only projection, not the current generator.
	const legacyOffsetOnly = `<domain type="kvm"><name>legacy-other</name><uuid>12345678-1234-4234-8234-123456789012</uuid>` +
		`<memory unit="MiB">2048</memory><vcpu>2</vcpu><os><type arch="x86_64" machine="pc-q35-10.0">hvm</type></os>` +
		`<features><acpi></acpi><apic></apic></features><cpu mode="host-passthrough"></cpu>` +
		`<clock offset="utc"></clock><pm><suspend-to-mem enabled="no"></suspend-to-mem><suspend-to-disk enabled="no"></suspend-to-disk>` +
		`</pm><devices><memballoon model="none"></memballoon></devices></domain>`
	const legacyWithTimers = `<domain type="kvm"><name>legacy-other</name><uuid>12345678-1234-4234-8234-123456789012</uuid>` +
		`<memory unit="MiB">2048</memory><vcpu>2</vcpu><os><type arch="x86_64" machine="pc-q35-10.0">hvm</type></os>` +
		`<features><acpi></acpi><apic></apic></features><cpu mode="host-passthrough"></cpu>` +
		`<clock offset="utc"><timer name="rtc" tickpolicy="catchup"/><timer name="pit" tickpolicy="delay"/><timer name="hpet" present="no"/></clock>` +
		`<pm><suspend-to-mem enabled="no"></suspend-to-mem><suspend-to-disk enabled="no"></suspend-to-disk>` +
		`</pm><devices><memballoon model="none"></memballoon></devices></domain>`
	const want = "8d7476d3ec01bf3fba12d0f81c3b8c5d9738eea70ecd93c68a813a37992a1b8a"
	for _, raw := range []string{legacyOffsetOnly, legacyWithTimers} {
		if got := mustSnapshotDefinitionDigest(t, []byte(raw)); got != want {
			t.Fatalf("pre-cutover non-Windows capture digest changed: got %s, want %s", got, want)
		}
	}
}

func snapshotTimingCaptureFixture(t *testing.T, clock, hyperv string) ([]byte, managedSnapshotObservation) {
	t.Helper()
	raw := strings.Replace(string(snapshotBeforeDomainFixture()), "</features>", hyperv+"</features>", 1)
	raw = strings.Replace(raw, "</domain>", clock+"</domain>", 1)
	before := snapshotObservationFixture()
	before.DefinitionSHA256 = mustSnapshotDefinitionDigest(t, []byte(raw))
	if err := validateSnapshotBeforeDomain([]byte(raw), before); err != nil {
		t.Fatalf("invalid timing capture fixture: %v", err)
	}
	return []byte(raw), before
}

func TestSnapshotDefinitionDigestLegacyTimingConsumerValidation(t *testing.T) {
	for _, tc := range []struct {
		name, clock, hyperv string
	}{
		{"windows", `<clock offset="localtime"></clock>`, snapshotLegacyHyperV},
		{"linux", `<clock offset="utc"></clock>`, ""},
		{"other", `<clock offset="utc"></clock>`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, before := snapshotTimingCaptureFixture(t, tc.clock, tc.hyperv)
			// Keep the admitted offset-only hash and valid disk evidence unchanged.
			withTimers := strings.Replace(string(raw), "</clock>",
				`<timer name="rtc" tickpolicy="catchup"/><timer name="pit" tickpolicy="delay"/><timer name="hpet" present="yes"/></clock>`, 1)
			if err := validateSnapshotBeforeDomain([]byte(withTimers), before); err != nil {
				t.Fatalf("legacy timer-bearing capture no longer validates against its original observation: %v", err)
			}
		})
	}
}

func TestSnapshotDefinitionDigestSyntheticTimerIntegrity(t *testing.T) {
	const clock = `<clock offset="localtime"><timer name="hypervclock" present="yes"/><timer name="tsc" frequency="3000000000"/></clock>`
	raw, before := snapshotTimingCaptureFixture(t, clock, snapshotSyntheticHyperV)
	for _, changed := range []string{
		strings.Replace(string(raw), `<timer name="hypervclock" present="yes"/>`, "", 1),
		strings.Replace(string(raw), `<timer name="hypervclock" present="yes"/>`, `<timer name="hypervclock" present="no"/>`, 1),
		strings.Replace(string(raw), `frequency="3000000000"`, `frequency="2000000000"`, 1),
	} {
		if err := validateSnapshotBeforeDomain([]byte(changed), before); err == nil {
			t.Fatal("synthetic snapshot capture accepted timer drift")
		}
	}
}
