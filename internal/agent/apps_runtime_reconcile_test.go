// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/appruntime"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func runtimeOrphanFixture(t *testing.T) (string, string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("native evidence requires root ownership")
	}
	base, err := os.MkdirTemp("/run", "nex-runtime-orphan-")
	if err != nil {
		t.Fatal(err)
	}
	old := appRuntimeEvidence
	t.Cleanup(func() { appRuntimeEvidence = old; os.RemoveAll(base) })
	appRuntimeEvidence = runtimeEvidencePaths{
		containers: filepath.Join(base, "var/lib/docker/containers"),
		tasks:      []string{filepath.Join(base, "run/docker/runtime-runc/moby"), filepath.Join(base, "run/docker/containerd/daemon/io.containerd.runtime.v2.task/moby")},
		cgroup:     filepath.Join(base, "sys/fs/cgroup"), proc: filepath.Join(base, "proc"),
	}
	for _, p := range []string{appRuntimeEvidence.containers, appRuntimeEvidence.cgroup, appRuntimeEvidence.proc, filepath.Join(base, vmhost.JournalDir)} {
		if err := os.MkdirAll(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(appRuntimeEvidence.cgroup, "cgroup.controllers"), []byte("cpu memory\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(appRuntimeEvidence.proc, "1"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appRuntimeEvidence.proc, "1/cgroup"), []byte("0::/init.scope\n"), 0600); err != nil {
		t.Fatal(err)
	}
	id := strings.Repeat("a", 64)
	if err := os.WriteFile(filepath.Join(base, "journal/apps-hardware.active"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := appHardwareWrite(filepath.Join(base, "journal/apps-runtime-containers.json"), map[string]appruntime.Grant{id: runtimeOrphanGrant("app", "web")}); err != nil {
		t.Fatal(err)
	}
	return base, id
}

func TestAppRuntimeReconcileCrashConsumer(t *testing.T) {
	base, id := runtimeOrphanFixture(t)
	// Crash intent survived, but Docker metadata, OCI tasks and the scope were GC'd.
	if err := reconcileAppRuntimeConsumers(context.Background(), base); err != nil {
		t.Fatal(err)
	}
	var consumers map[string]appruntime.Grant
	if err := runtimeRead(filepath.Join(base, "journal/apps-runtime-containers.json"), &consumers); err != nil {
		t.Fatal(err)
	}
	if len(consumers) != 0 {
		t.Fatal("native deletion without callback retained crash consumer")
	}
	if err := reserveAppRuntimeContainer(consumers, strings.Repeat("b", 64), appruntime.Grant{AppID: "app", Service: "web"}); err != nil {
		t.Fatal("replacement refused", err)
	}
	if _, ok := consumers[id]; ok {
		t.Fatal("old consumer remains")
	}
}

func TestAppRuntimeReconcileBeforeFirstHardwareActivation(t *testing.T) {
	base, _ := runtimeOrphanFixture(t)
	path := filepath.Join(base, "journal/apps-runtime-containers.json")
	for _, name := range []string{path, filepath.Join(base, "journal/apps-hardware.active")} {
		if err := os.Remove(name); err != nil {
			t.Fatal(err)
		}
	}
	if err := reconcileAppRuntimeConsumers(context.Background(), base); err != nil {
		t.Fatal("ordinary VM-only host reported missing hardware state", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("reconstructed consumer journal", err)
	}
}

func TestAppRuntimeReconcileRetainsIncompleteAndLiveEvidence(t *testing.T) {
	for _, kind := range []string{"docker-metadata", "runc", "containerd", "scope", "old-scope", "orphan-process", "missing-docker-root", "missing-cgroup-root", "missing-proc", "missing-init", "unknown-process", "unreadable-process", "symlink-metadata", "writable-native-parent", "corrupt-journal", "null-journal", "invalid-id", "invalid-grant", "missing-journal"} {
		t.Run(kind, func(t *testing.T) {
			base, id := runtimeOrphanFixture(t)
			path := filepath.Join(base, "journal/apps-runtime-containers.json")
			mkdir := func(p string) {
				t.Helper()
				if err := os.MkdirAll(p, 0700); err != nil {
					t.Fatal(err)
				}
			}
			write := func(p, s string) {
				t.Helper()
				if err := os.WriteFile(p, []byte(s), 0600); err != nil {
					t.Fatal(err)
				}
			}
			switch kind {
			case "docker-metadata":
				mkdir(filepath.Join(appRuntimeEvidence.containers, id)) // no config.v2.json
			case "runc":
				mkdir(filepath.Join(appRuntimeEvidence.tasks[0], id))
			case "containerd":
				mkdir(filepath.Join(appRuntimeEvidence.tasks[1], id))
			case "scope":
				mkdir(filepath.Join(appRuntimeEvidence.cgroup, "nex-apps.slice", "docker-"+id+".scope"))
			case "old-scope":
				mkdir(filepath.Join(appRuntimeEvidence.cgroup, "system.slice", "docker-"+id+".scope"))
			case "orphan-process":
				mkdir(filepath.Join(appRuntimeEvidence.proc, "42"))
				write(filepath.Join(appRuntimeEvidence.proc, "42/cgroup"), "0::/nex-apps.slice/docker-"+id+".scope\n")
			case "missing-docker-root":
				os.RemoveAll(appRuntimeEvidence.containers)
			case "missing-cgroup-root":
				os.RemoveAll(appRuntimeEvidence.cgroup)
			case "missing-proc":
				os.RemoveAll(appRuntimeEvidence.proc)
			case "missing-init":
				os.RemoveAll(filepath.Join(appRuntimeEvidence.proc, "1"))
			case "unknown-process":
				write(filepath.Join(appRuntimeEvidence.proc, "1/cgroup"), "unknown\n")
			case "unreadable-process":
				os.Remove(filepath.Join(appRuntimeEvidence.proc, "1/cgroup"))
			case "symlink-metadata":
				if err := os.Symlink(filepath.Join(base, "gone"), filepath.Join(appRuntimeEvidence.containers, id)); err != nil {
					t.Fatal(err)
				}
			case "writable-native-parent":
				mkdir(appRuntimeEvidence.tasks[0])
				if err := os.Chmod(appRuntimeEvidence.tasks[0], 0777); err != nil {
					t.Fatal(err)
				}
			case "corrupt-journal":
				write(path, "{")
			case "null-journal":
				write(path, "null")
			case "invalid-id":
				write(path, `{"uncertain":{"app_id":"app","service":"web"}}`)
			case "invalid-grant":
				write(path, `{"`+id+`":{}}`)
			case "missing-journal":
				write(filepath.Join(base, "journal/apps-hardware.active"), "active")
				os.Remove(path)
			}
			before, _ := os.ReadFile(path)
			_ = reconcileAppRuntimeConsumers(context.Background(), base)
			after, err := os.ReadFile(path)
			if string(before) != string(after) {
				t.Fatal("unconfirmed native absence changed durable intent")
			}
			if kind == "missing-journal" && !os.IsNotExist(err) {
				t.Fatal("missing activated journal recreated", err)
			}
			if kind == "docker-metadata" {
				// Native GC completes later: retry can now make positive proof.
				os.RemoveAll(filepath.Join(appRuntimeEvidence.containers, id))
				if err := reconcileAppRuntimeConsumers(context.Background(), base); err != nil {
					t.Fatal(err)
				}
				var consumers map[string]appruntime.Grant
				if err := runtimeRead(path, &consumers); err != nil || len(consumers) != 0 {
					t.Fatal("safe retry retained stale consumer", err)
				}
			}
		})
	}
}

func TestAppRuntimeReconcileSharesAdmissionLock(t *testing.T) {
	base, id := runtimeOrphanFixture(t)
	lock, err := runtimeLock(context.Background(), filepath.Join(base, vmhost.JournalDir))
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := reconcileAppRuntimeConsumers(ctx, base); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("reconciler bypassed VM admission lock", err)
	}
	// A runtime create publishes intent and its native evidence before releasing
	// the lock. Reconciliation must reread the snapshot after that publication.
	newID := strings.Repeat("b", 64)
	path := filepath.Join(base, "journal/apps-runtime-containers.json")
	if err := appHardwareWrite(path, map[string]appruntime.Grant{newID: runtimeOrphanGrant("app", "web")}); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(appRuntimeEvidence.containers, newID), 0700); err != nil {
		t.Fatal(err)
	}
	lock.Close()
	if err := reconcileAppRuntimeConsumers(context.Background(), base); err != nil {
		t.Fatal(err)
	}
	var consumers map[string]appruntime.Grant
	if err := runtimeRead(path, &consumers); err != nil {
		t.Fatal(err)
	}
	if len(consumers) != 1 || consumers[newID].AppID != "app" || consumers[id].AppID != "" {
		t.Fatal("stale snapshot overwrote newer consumer")
	}
}

func TestAppRuntimeReconcileKeepsLogicalMappingsAndUncertainTasks(t *testing.T) {
	base, id := runtimeOrphanFixture(t)
	managed := filepath.Join(base, vmhost.JournalDir)
	for _, name := range []string{"apps-hardware.json", "apps-runtime.json", "apps-runtime-releasing.json"} {
		if err := os.WriteFile(filepath.Join(managed, name), []byte("retained mapping and CAS intent"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	other := strings.Repeat("c", 64)
	consumers := map[string]appruntime.Grant{id: runtimeOrphanGrant("app", "web"), other: runtimeOrphanGrant("other", "worker")}
	if err := appHardwareWrite(filepath.Join(managed, "apps-runtime-containers.json"), consumers); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(appRuntimeEvidence.tasks[0], other), 0700); err != nil {
		t.Fatal(err)
	}
	if err := reconcileAppRuntimeConsumers(context.Background(), base); err != nil {
		t.Fatal(err)
	}
	consumers = nil
	if err := runtimeRead(filepath.Join(managed, "apps-runtime-containers.json"), &consumers); err != nil {
		t.Fatal(err)
	}
	if len(consumers) != 1 || consumers[other].AppID != "other" {
		t.Fatal("uncertain live task lost")
	}
	if err := reserveAppRuntimeContainer(consumers, strings.Repeat("d", 64), appruntime.Grant{AppID: "other", Service: "worker"}); err == nil {
		t.Fatal("uncertain task allowed replacement")
	}
	for _, name := range []string{"apps-hardware.json", "apps-runtime.json", "apps-runtime-releasing.json"} {
		data, err := os.ReadFile(filepath.Join(managed, name))
		if err != nil || string(data) != "retained mapping and CAS intent" {
			t.Fatal("logical reservation changed", name, err)
		}
	}
}

func TestAppRuntimeForcedDeleteRequiresNativeAbsence(t *testing.T) {
	for _, kind := range []string{"absent", "orphan-process", "docker-metadata", "scope", "missing-proc"} {
		t.Run(kind, func(t *testing.T) {
			base, id := runtimeOrphanFixture(t)
			path := filepath.Join(base, "journal/apps-runtime-containers.json")
			process := filepath.Join(appRuntimeEvidence.proc, "42")
			switch kind {
			case "orphan-process":
				if err := os.MkdirAll(process, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(process, "cgroup"), []byte("0::/nex-apps.slice/docker-"+id+".scope\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "docker-metadata":
				if err := os.MkdirAll(filepath.Join(appRuntimeEvidence.containers, id), 0700); err != nil {
					t.Fatal(err)
				}
			case "scope":
				if err := os.MkdirAll(filepath.Join(appRuntimeEvidence.cgroup, "docker-"+id+".scope"), 0700); err != nil {
					t.Fatal(err)
				}
			case "missing-proc":
				if err := os.RemoveAll(appRuntimeEvidence.proc); err != nil {
					t.Fatal(err)
				}
			}
			old := appRuntimeCommand
			t.Cleanup(func() { appRuntimeCommand = old })
			called := false
			appRuntimeCommand = func(context.Context, []string, io.Reader, io.Writer, io.Writer) error {
				called = true
				// runc --force succeeds even when its state is already gone.
				return nil
			}
			if err := RunAppRuntime(context.Background(), base, []string{"delete", "--force", id}, nil, io.Discard, io.Discard); err != nil {
				t.Fatal("native success must still be reported", err)
			}
			if !called {
				t.Fatal("delete did not reach native runtime")
			}
			var consumers map[string]appruntime.Grant
			if err := runtimeRead(path, &consumers); err != nil {
				t.Fatal(err)
			}
			_, retained := consumers[id]
			if retained != (kind != "absent") {
				t.Fatalf("consumer retained=%v after %s", retained, kind)
			}
			replacement := strings.Repeat("b", 64)
			grant := runtimeOrphanGrant("app", "web")
			if err := reserveAppRuntimeContainer(consumers, replacement, grant); (err != nil) != retained {
				t.Fatalf("replacement ignored native consumer: %v", err)
			}
			if kind == "orphan-process" {
				if err := os.RemoveAll(process); err != nil {
					t.Fatal(err)
				}
				if err := reconcileAppRuntimeConsumers(context.Background(), base); err != nil {
					t.Fatal(err)
				}
				consumers = nil
				if err := runtimeRead(path, &consumers); err != nil {
					t.Fatal(err)
				}
				if len(consumers) != 0 {
					t.Fatal("exited orphan retained its consumer")
				}
				if err := reserveAppRuntimeContainer(consumers, replacement, grant); err != nil {
					t.Fatal("confirmed orphan exit blocked replacement", err)
				}
			}
		})
	}
}

func TestAppRuntimeReconcileSerializesDeleteCallback(t *testing.T) {
	base, id := runtimeOrphanFixture(t)
	old := appRuntimeCommand
	t.Cleanup(func() { appRuntimeCommand = old })
	entered, finish := make(chan struct{}), make(chan struct{})
	appRuntimeCommand = func(context.Context, []string, io.Reader, io.Writer, io.Writer) error {
		close(entered)
		<-finish
		return nil
	}
	deleted := make(chan error, 1)
	go func() {
		deleted <- RunAppRuntime(context.Background(), base, []string{"delete", id}, nil, io.Discard, io.Discard)
	}()
	<-entered
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	err := reconcileAppRuntimeConsumers(ctx, base)
	cancel()
	close(finish)
	if callbackErr := <-deleted; callbackErr != nil {
		t.Fatal(callbackErr)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("reconciler raced native delete callback", err)
	}
	if err := reconcileAppRuntimeConsumers(context.Background(), base); err != nil {
		t.Fatal(err)
	}
	var consumers map[string]appruntime.Grant
	if err := runtimeRead(filepath.Join(base, "journal/apps-runtime-containers.json"), &consumers); err != nil || len(consumers) != 0 {
		t.Fatal("callback release was lost", err)
	}
}

func TestAppRuntimeReconcileBeforeMasterAndApplicationGuards(t *testing.T) {
	base, _ := runtimeOrphanFixture(t)
	// No membership, no applications and no engine: the local pass must still run.
	appsPass(context.Background(), &Store{dir: base}, nil)
	var consumers map[string]appruntime.Grant
	if err := runtimeRead(filepath.Join(base, "journal/apps-runtime-containers.json"), &consumers); err != nil || len(consumers) != 0 {
		t.Fatal("local cleanup skipped by master guard", err)
	}
}

func runtimeOrphanGrant(app, service string) appruntime.Grant {
	return appruntime.Grant{AppID: app, Service: service, Revision: "1", Digest: "digest", Token: "grant", SwarmServiceName: "nex-example_web", SwarmServiceID: strings.Repeat("s", 25)}
}
