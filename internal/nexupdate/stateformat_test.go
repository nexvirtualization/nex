// SPDX-License-Identifier: AGPL-3.0-only
package nexupdate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/hostimage"
)

func TestRequiredStateFormatIs15WithState(t *testing.T) {
	agent := func(root string) string { return filepath.Join(root, "var/lib/nex/agent") }
	for _, c := range []struct {
		name string
		do   func(root string)
		want int
	}{
		{"no agent directory", func(string) {}, 0},
		{"empty agent directory", func(r string) { os.MkdirAll(agent(r), 0o700) }, 0},
		{"any agent record", func(r string) {
			os.MkdirAll(agent(r), 0o700)
			os.WriteFile(filepath.Join(agent(r), "state.json"), []byte("{}"), 0o600)
		}, 15},
		{"an empty folder", func(r string) { os.MkdirAll(filepath.Join(agent(r), "journal"), 0o700) }, 15},
		{"a dangling symlink", func(r string) {
			os.MkdirAll(agent(r), 0o700)
			os.Symlink("missing", filepath.Join(agent(r), "state.json"))
		}, 15},
		{"the agent directory is a dangling symlink", func(r string) {
			os.MkdirAll(filepath.Dir(agent(r)), 0o755)
			os.Symlink("missing", agent(r))
		}, 15},
		{"unreadable: a file in place of the directory", func(r string) {
			os.MkdirAll(filepath.Dir(agent(r)), 0o755)
			os.WriteFile(agent(r), nil, 0o600)
		}, 15},
	} {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			c.do(root)
			if got := RequiredStateFormat(root); got != c.want {
				t.Fatalf("got %d, want %d", got, c.want)
			}
			e := &Engine{cfg: Config{Root: root}}
			older := e.guardTarget(ReleaseRecord{StateFormat: 14}, nil)
			if c.want == 0 && older != nil {
				t.Fatalf("an image before the rewrite was refused over no state: %v", older)
			}
			if c.want != 0 {
				wantCode(t, older, "state_format_downgrade")
			}
			if err := e.guardTarget(ReleaseRecord{StateFormat: 15}, nil); err != nil {
				t.Fatalf("compatible image refused: %v", err)
			}
		})
	}
}

func TestPrepareBuiltInZFS(t *testing.T) {
	ctx := context.Background()
	marker := func(r *rig) bool {
		_, err := os.Lstat(filepath.Join(r.root, "var/lib/nex/agent", BuiltInZFSStateMarker))
		return err == nil
	}
	zfsRig := func(t *testing.T) *rig {
		r := hardwareCompatRig(t)
		r.plat.booted.StateFormat = BuiltInZFSStateFormat
		if err := r.eng.load(); err != nil {
			t.Fatal(err)
		}
		return r
	}

	r := zfsRig(t)
	if err := r.eng.CheckBuiltInZFS(ctx); err != nil || marker(r) {
		t.Fatalf("check = %v, marker written %v", err, marker(r))
	}
	if err := r.eng.PrepareBuiltInZFS(ctx); err != nil || !marker(r) {
		t.Fatalf("prepare = %v, marker written %v", err, marker(r))
	}
	if got := RequiredStateFormat(r.root); got != BackupRewriteStateFormat {
		t.Fatalf("floor %d", got)
	}
	wantCode(t, r.eng.guardTarget(ReleaseRecord{StateFormat: BuiltInZFSStateFormat - 1}, nil), "state_format_downgrade")

	// A fallback slot without built-in OpenZFS is a lasting refusal.
	r = zfsRig(t)
	old := ReleaseRecord{Label: "old", Sequence: 2, RootHash: strings.Repeat("2", 64), StateFormat: BuiltInZFSStateFormat - 1}
	r.eng.st.Previous = &old
	r.plat.entries = append(r.plat.entries, hostimage.UKIEntry{Node: "esp", Label: old.Label, Sequence: old.Sequence, RootHash: old.RootHash})
	if err := r.eng.save(); err != nil {
		t.Fatal(err)
	}
	wantCode(t, r.eng.PrepareBuiltInZFS(ctx), "builtin_zfs_image_incompatible")
	if marker(r) {
		t.Fatal("refused prepare wrote the marker")
	}

	// An update in progress or an unblessed trial boot is retryable.
	for name, set := range map[string]func(*rig){
		"armed": func(r *rig) { r.eng.st.Armed, r.eng.st.Phase = &old, PhaseArmed },
		"trial": func(r *rig) { r.plat.entries[0].Counted, r.plat.entries[0].Tries = true, 2 },
	} {
		r = zfsRig(t)
		set(r)
		if err := r.eng.save(); err != nil {
			t.Fatal(err)
		}
		wantCode(t, r.eng.CheckBuiltInZFS(ctx), "update_busy")
		wantCode(t, r.eng.PrepareBuiltInZFS(ctx), "update_busy")
		if marker(r) {
			t.Fatalf("%s: busy prepare wrote the marker", name)
		}
	}
	r = zfsRig(t)
	other := NewEngine(r.cfg)
	defer other.Close()
	if err := other.enter(0); err != nil {
		t.Fatal(err)
	}
	defer other.leave()
	wantCode(t, r.eng.PrepareBuiltInZFS(ctx), "update_busy")
}

func TestPrepareAppNetworkPolicy(t *testing.T) {
	ctx := context.Background()
	r := hardwareCompatRig(t)
	r.plat.booted.StateFormat = AppNetworkPolicyStateFormat
	if err := r.eng.CheckAppNetworkPolicy(ctx); err != nil || RequiredStateFormat(r.root) != 0 {
		t.Fatalf("check = %v, floor %d", err, RequiredStateFormat(r.root))
	}
	if err := r.eng.PrepareAppNetworkPolicy(ctx); err != nil || RequiredStateFormat(r.root) != BackupRewriteStateFormat {
		t.Fatalf("prepare = %v, floor %d", err, RequiredStateFormat(r.root))
	}
	r = hardwareCompatRig(t)
	wantCode(t, r.eng.PrepareAppNetworkPolicy(ctx), "app_network_policy_image_incompatible")
}

func TestPrepareAppSwarmNetworks(t *testing.T) {
	ctx := context.Background()
	r := hardwareCompatRig(t)
	r.plat.booted.StateFormat = AppSwarmNetworksStateFormat
	if err := r.eng.PrepareAppSwarmNetworks(ctx); err != nil || RequiredStateFormat(r.root) != BackupRewriteStateFormat {
		t.Fatalf("prepare = %v, floor %d", err, RequiredStateFormat(r.root))
	}
	wantCode(t, r.eng.guardTarget(ReleaseRecord{StateFormat: BuiltInZFSStateFormat}, nil), "state_format_downgrade")

	// Once the marker is durably written, repeated PrepareAppSwarmNetworks calls (e.g. replica
	// acceptance while an update or check holds the lock) succeed immediately without blocking.
	other := NewEngine(r.cfg)
	defer other.Close()
	if err := other.enter(0); err != nil {
		t.Fatal(err)
	}
	defer other.leave()
	if err := r.eng.PrepareAppSwarmNetworks(ctx); err != nil {
		t.Fatalf("repeated prepare after marker written failed while update lock held: %v", err)
	}

	// A host on state format 12 (or with a format-12 fallback slot) is refused.
	r = hardwareCompatRig(t)
	r.plat.booted.StateFormat = BuiltInZFSStateFormat
	wantCode(t, r.eng.PrepareAppSwarmNetworks(ctx), "app_swarm_networks_image_incompatible")

	r = hardwareCompatRig(t)
	r.plat.booted.StateFormat = AppSwarmNetworksStateFormat
	if err := r.eng.load(); err != nil {
		t.Fatal(err)
	}
	old := ReleaseRecord{Label: "old", Sequence: 2, RootHash: strings.Repeat("2", 64), StateFormat: BuiltInZFSStateFormat}
	r.eng.st.Previous = &old
	r.plat.entries = append(r.plat.entries, hostimage.UKIEntry{Node: "esp", Label: old.Label, Sequence: old.Sequence, RootHash: old.RootHash})
	if err := r.eng.save(); err != nil {
		t.Fatal(err)
	}
	wantCode(t, r.eng.PrepareAppSwarmNetworks(ctx), "app_swarm_networks_image_incompatible")
}

type hardwareCompatPlatform struct {
	*fakePlatform
	inspect func()
	err     error
}

func (p hardwareCompatPlatform) WithBootEntries(ctx context.Context, f func([]hostimage.UKIEntry) error) error {
	if p.inspect != nil {
		p.inspect()
	}
	if p.err != nil {
		return p.err
	}
	entries, err := p.Entries(ctx)
	if err != nil {
		return err
	}
	return f(entries)
}
func hardwareCompatRig(t *testing.T) *rig {
	r := newRig(t)
	r.plat.booted.StateFormat = ApplicationHardwareStateFormat
	r.plat.entries = []hostimage.UKIEntry{{Node: "esp", Label: "base", Sequence: 1, RootHash: r.plat.booted.RootHash}}
	r.eng.cfg.Platform = hardwareCompatPlatform{fakePlatform: r.plat}
	return r
}
func TestPrepareApplicationHardwareCompatibility(t *testing.T) {
	for _, name := range []string{"current5", "current newer min", "fallback newer min", "fallback5", "unknown fallback", "no entries", "no native proof", "trial", "updating", "staged5", "unreadable native", "fresh", "fallback current"} {
		t.Run(name, func(t *testing.T) {
			r := hardwareCompatRig(t)
			if err := r.eng.load(); err != nil {
				t.Fatal(err)
			}
			previous := ReleaseRecord{Label: "old", Sequence: 2, RootHash: strings.Repeat("2", 64), StateFormat: ApplicationHardwareStateFormat}
			switch name {
			case "current5":
				r.plat.booted.StateFormat = 5
			case "current newer min":
				r.plat.booted.StateFormat = ApplicationHardwareStateFormat + 1
				r.plat.booted.MinStateFormat = ApplicationHardwareStateFormat + 1
			case "fallback newer min":
				previous.StateFormat = ApplicationHardwareStateFormat + 1
				previous.MinStateFormat = ApplicationHardwareStateFormat + 1
				r.eng.st.Previous = &previous
			case "fallback5", "fallback current", "unknown fallback":
				r.plat.entries = append(r.plat.entries, hostimage.UKIEntry{Node: "esp", Label: previous.Label, Sequence: previous.Sequence, RootHash: previous.RootHash})
				if name == "fallback5" {
					previous.StateFormat = 5
				}
				if name != "unknown fallback" {
					r.eng.st.Previous = &previous
				}
			case "no entries":
				r.plat.entries = nil
			case "no native proof":
				r.eng.cfg.Platform = r.plat
			case "trial":
				r.plat.entries[0].Counted = true
				r.plat.entries[0].Tries = 3
			case "updating":
				r.eng.st.Phase = PhaseWriting
			case "staged5":
				previous.StateFormat = 5
				r.eng.st.Staged = &previous
				r.eng.st.Phase = PhaseStaged
			case "unreadable native":
				r.eng.cfg.Platform = hardwareCompatPlatform{fakePlatform: r.plat, err: errors.New("missing mirror")}
			}
			if err := r.eng.save(); err != nil {
				t.Fatal(err)
			}
			err := r.eng.PrepareApplicationHardware(context.Background())
			success := name == "fresh" || name == "fallback current"
			if success != (err == nil) {
				t.Fatalf("prepare = %v", err)
			}
			want := 0
			if success {
				want = BackupRewriteStateFormat
			}
			if got := RequiredStateFormat(r.root); got != want {
				t.Fatalf("floor %d want %d", got, want)
			}
			if !success {
				return
			}
			// A failed/delayed policy save leaves no mapping or journal, yet reopening
			// the engine must still reject an old image.
			e := NewEngine(r.cfg)
			defer e.Close()
			wantCode(t, e.guardTarget(ReleaseRecord{StateFormat: 5}, nil), "state_format_downgrade")
			if _, err := os.Stat(filepath.Join(r.root, "var/lib/nex/agent/journal/apps-hardware.active")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("intent created a claims activation marker")
			}
		})
	}
}

func TestPrepareApplicationHardwareSerializesOldStage(t *testing.T) {
	r := hardwareCompatRig(t)
	entered, release := make(chan struct{}), make(chan struct{})
	r.eng.cfg.Platform = hardwareCompatPlatform{fakePlatform: r.plat, inspect: func() { close(entered); <-release }}
	prepared := make(chan error, 1)
	go func() { prepared <- r.eng.PrepareApplicationHardware(context.Background()) }()
	<-entered
	// Another engine (CLI/service process) cannot stage while readiness is being
	// proved, and cannot stage format 5 once that lock is released.
	other := NewEngine(r.cfg)
	defer other.Close()
	wantCode(t, other.enter(0), "update_in_progress")
	close(release)
	if err := <-prepared; err != nil {
		t.Fatal(err)
	}
	if err := other.enter(0); err != nil {
		t.Fatal(err)
	}
	defer other.leave()
	wantCode(t, other.guardTarget(ReleaseRecord{StateFormat: 5}, nil), "state_format_downgrade")
}

func TestApplicationHardwareReadinessDoesNotReserveOrdinaryHost(t *testing.T) {
	r := hardwareCompatRig(t)
	if err := r.eng.CheckApplicationHardware(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := RequiredStateFormat(r.root); got != 0 {
		t.Fatal(got)
	}
	if err := r.eng.guardTarget(ReleaseRecord{StateFormat: 5}, nil); err != nil {
		t.Fatal(err)
	}
}

func TestApplicationHardwareIntentAloneBlocksOldImageStage(t *testing.T) {
	r := hardwareCompatRig(t)
	if err := r.eng.PrepareApplicationHardware(context.Background()); err != nil {
		t.Fatal(err)
	}
	r.pub.manifest = func(m *Manifest) { m.Compat.StateFormat = 5 }
	r.pub.release(2, "v2", true)
	if _, _, err := r.apply("hardware-old-stage", nil); err != nil {
		t.Fatal(err)
	}
	op := r.wait()
	if op.Error == nil || op.Error.Code != "state_format_downgrade" || len(r.plat.staged) != 0 {
		t.Fatalf("old stage passed intent: %+v staged=%v", op, r.plat.staged)
	}
}

func installCompatRelease(t *testing.T, r *rig, sequence int, label string, format int) {
	t.Helper()
	r.pub.serial = sequence
	r.pub.manifest = func(m *Manifest) { m.Compat.StateFormat = format }
	b := r.pub.release(sequence, label, true)
	old := r.plat.booted
	r.mustApply("stage-compat-"+label, nil)
	if _, _, err := r.eng.Activate(context.Background(), ActionRequest{RequestID: "activate-" + label}); err != nil {
		t.Fatal(err)
	}
	r.plat.boot(Booted{RootHash: b.rootHash, Label: label, Sequence: sequence, StateFormat: format}, true)
	r.plat.mu.Lock()
	r.plat.entries = []hostimage.UKIEntry{
		{Node: "esp", RootHash: old.RootHash, Label: old.Label, Sequence: old.Sequence},
		{Node: "esp", RootHash: b.rootHash, Label: label, Sequence: sequence},
	}
	r.plat.mu.Unlock()
	if st := r.status(); st.Phase != PhaseCommitted {
		t.Fatalf("release %s did not commit: %+v", label, st)
	}
}

func TestHostPowerAdmissionWithSignedFallback(t *testing.T) {
	for _, tc := range []struct {
		name   string
		format int
	}{
		{"format 8 fallback", AppNetworkPolicyStateFormat},
		{"format 9 fallback", HostPowerStateFormat},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			r := hardwareCompatRig(t)
			r.cfg.Platform = r.eng.cfg.Platform
			marker := filepath.Join(r.root, "var/lib/nex/agent", HostPowerStateMarker)
			installCompatRelease(t, r, 2, "v2", tc.format)
			installCompatRelease(t, r, 3, "v3", HostPowerStateFormat)
			checkErr := r.eng.CheckHostPower(ctx)
			if _, err := os.Lstat(marker); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("check should leave the marker absent: %v", err)
			}
			if tc.format < HostPowerStateFormat {
				wantCode(t, checkErr, "host_power_image_incompatible")
				wantCode(t, r.eng.PrepareHostPower(ctx), "host_power_image_incompatible")
				if _, err := os.Lstat(marker); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("refusal should leave the marker absent: %v", err)
				}
				return
			}
			if checkErr != nil {
				t.Fatal(checkErr)
			}
			for range 2 {
				if err := r.eng.PrepareHostPower(ctx); err != nil {
					t.Fatal(err)
				}
			}
			if st, err := os.Lstat(marker); err != nil || !st.Mode().IsRegular() {
				t.Fatalf("expected a regular compatibility marker: %v", err)
			}
			r.restart()
			if got := r.status().StateFormat; got != BackupRewriteStateFormat {
				t.Fatalf("retained state format after restart = %d", got)
			}
			r.pub.serial = 4
			r.pub.manifest = func(m *Manifest) { m.Compat.StateFormat = AppNetworkPolicyStateFormat }
			r.pub.release(4, "v4", true)
			if _, _, err := r.apply("stage-host-power-v4", nil); err != nil {
				t.Fatal(err)
			}
			if op := r.wait(); op.Error == nil || op.Error.Code != "state_format_downgrade" || len(r.plat.staged) != 2 {
				t.Fatalf("older signed image was not refused before staging: %+v, staged=%v", op, r.plat.staged)
			}
		})
	}
}

func TestHostPowerAdmissionRequiresBootProof(t *testing.T) {
	for _, name := range []string{"booted format 8", "unknown fallback", "trial entry", "unreadable boot partition"} {
		t.Run(name, func(t *testing.T) {
			r := hardwareCompatRig(t)
			r.plat.booted.StateFormat = HostPowerStateFormat
			switch name {
			case "booted format 8":
				r.plat.booted.StateFormat = AppNetworkPolicyStateFormat
			case "unknown fallback":
				r.plat.entries = append(r.plat.entries, hostimage.UKIEntry{Node: "esp", Label: "unknown", Sequence: 2})
			case "trial entry":
				r.plat.entries[0].Counted = true
			case "unreadable boot partition":
				r.eng.cfg.Platform = hardwareCompatPlatform{fakePlatform: r.plat, err: errors.New("unreadable partition")}
			}
			ctx := context.Background()
			wantCode(t, r.eng.CheckHostPower(ctx), "host_power_image_incompatible")
			wantCode(t, r.eng.PrepareHostPower(ctx), "host_power_image_incompatible")
			if got := RequiredStateFormat(r.root); got != 0 {
				t.Fatalf("refused admission raised the state format to %d", got)
			}
		})
	}
}
