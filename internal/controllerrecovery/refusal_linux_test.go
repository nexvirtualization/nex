// SPDX-License-Identifier: AGPL-3.0-only
package controllerrecovery

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestBackupRefusesActiveControllerAndUpdater(t *testing.T) {
	for _, name := range []string{"controller-lock", "missing-controller-lock", "updater-lock", "request", "processing", "recovery", "status", "corrupt-status", "unknown-status"} {
		t.Run(name, func(t *testing.T) {
			fixture := newFixture(t)
			var lock *os.File
			var err error
			switch name {
			case "controller-lock":
				lock, err = lockFile(filepath.Join(fixture.backup.DataDir, "controller.lock"), false)
			case "missing-controller-lock":
				err = os.Remove(filepath.Join(fixture.backup.DataDir, "controller.lock"))
			case "updater-lock":
				lock, err = lockFile(filepath.Join(fixture.backup.UpdateDir, "lock"), true)
			case "request":
				mustWrite(t, filepath.Join(fixture.backup.DataDir, "update-request.json"), []byte("{}"))
			case "processing", "recovery":
				mustWrite(t, filepath.Join(fixture.backup.UpdateDir, name+".json"), []byte("{}"))
			case "status":
				mustWrite(t, filepath.Join(fixture.backup.UpdateDir, "status.json"), []byte(`{"operation":{"state":"running"}}`))
			case "corrupt-status":
				mustWrite(t, filepath.Join(fixture.backup.UpdateDir, "status.json"), []byte("invalid"))
			case "unknown-status":
				mustWrite(t, filepath.Join(fixture.backup.UpdateDir, "status.json"), []byte(`{"operation":{"state":"unknown"}}`))
			}
			if err != nil {
				t.Fatal(err)
			}
			if lock != nil {
				defer lock.Close()
			}
			if err := Backup(context.Background(), fixture.backup); err == nil {
				t.Fatal("accepted active/incomplete offline state")
			}
			if err := absent(fixture.backup.Destination); err != nil {
				t.Fatal("published incomplete backup")
			}
		})
	}
}

func rewriteManifest(t *testing.T, directory string, change func(*Manifest)) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(directory, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest Manifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	change(&manifest)
	data, err = json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(directory, "manifest.json"), data)
}

func TestRestoreRejectsTamperingPathsBuildKeysAndSchemas(t *testing.T) {
	for _, name := range []string{"hash", "path", "duplicate", "extra", "missing", "wrong-build", "wrong-schema", "database-corrupt", "mixed-ca-key", "mixed-listener-key", "no-confirmation", "newline-password", "active-updater"} {
		t.Run(name, func(t *testing.T) {
			fixture := newFixture(t)
			if err := Backup(context.Background(), fixture.backup); err != nil {
				t.Fatal(err)
			}
			switch name {
			case "hash":
				mustWrite(t, filepath.Join(fixture.restore.Backup, "configuration"), []byte("tampered"))
			case "path", "duplicate":
				rewriteManifest(t, fixture.restore.Backup, func(manifest *Manifest) {
					manifest.Files[0].Name = "../controller.db"
					if name == "duplicate" {
						manifest.Files[1].Name = manifest.Files[0].Name
					}
				})
			case "extra":
				mustWrite(t, filepath.Join(fixture.restore.Backup, "unexpected"), nil)
			case "missing":
				if err := os.Remove(filepath.Join(fixture.restore.Backup, "host-ca.pem")); err != nil {
					t.Fatal(err)
				}
			case "wrong-build":
				fixture.restore.Build.SHA256 = strings.Repeat("b", 64)
			case "wrong-schema":
				rewriteManifest(t, fixture.restore.Backup, func(manifest *Manifest) { manifest.Schema = 99 })
			case "no-confirmation":
				fixture.restore.OldControllerExcluded = false
			case "newline-password":
				mustWrite(t, fixture.restore.PasswordFile, []byte("not-trimmed\n"))
			case "active-updater":
				mustWrite(t, filepath.Join(fixture.restore.UpdateDir, "recovery.json"), []byte("{}"))
			default:
				changed := "controller.db"
				if name == "database-corrupt" {
					mustWrite(t, filepath.Join(fixture.restore.Backup, changed), []byte("not sqlite"))
				} else {
					changed = "host-ca-key.pem"
					source := fixture.backup.TLSKey
					if name == "mixed-listener-key" {
						changed = "tls.key"
						source = filepath.Join(fixture.backup.DataDir, "host-ca-key.pem")
					}
					data, err := os.ReadFile(source)
					if err != nil {
						t.Fatal(err)
					}
					mustWrite(t, filepath.Join(fixture.restore.Backup, changed), data)
				}
				rewriteManifest(t, fixture.restore.Backup, func(manifest *Manifest) {
					for index := range manifest.Files {
						if manifest.Files[index].Name == changed {
							record, err := fileRecord(filepath.Join(fixture.restore.Backup, changed), maxDatabaseBytes)
							if err != nil {
								t.Fatal(err)
							}
							manifest.Files[index] = record
						}
					}
				})
			}
			if err := Restore(context.Background(), fixture.restore); err == nil {
				t.Fatal("unsafe restore accepted")
			}
			if err := absent(fixture.restore.Target); err != nil {
				t.Fatal("unsafe target published")
			}
			leftovers, err := filepath.Glob(filepath.Join(fixture.root, ".controller-recovery-*"))
			if err != nil || len(leftovers) != 0 {
				t.Fatal("failed restore left staging behind")
			}
		})
	}
}

func TestPrivateFileAndDirectoryBounds(t *testing.T) {
	for _, name := range []string{"mode", "symlink", "hardlink", "fifo", "size", "owner", "parent-symlink", "parent-mode", "traversal"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "selected")
			mustWrite(t, path, []byte("private"))
			switch name {
			case "mode":
				if err := os.Chmod(path, 0644); err != nil {
					t.Fatal(err)
				}
			case "symlink", "hardlink", "fifo":
				other := filepath.Join(root, "other")
				if name == "symlink" {
					if err := os.Symlink(path, other); err != nil {
						t.Fatal(err)
					}
				} else if name == "hardlink" {
					if err := os.Link(path, other); err != nil {
						t.Fatal(err)
					}
				} else {
					if err := unix.Mkfifo(other, 0600); err != nil {
						t.Fatal(err)
					}
				}
				path = other
			case "size":
				if err := os.Truncate(path, maxPrivateBytes+1); err != nil {
					t.Fatal(err)
				}
			case "owner":
				if os.Geteuid() != 0 {
					t.Skip("ownership refusal requires root in disposable test environment")
				}
				if err := os.Chown(path, 65534, -1); err != nil {
					t.Fatal(err)
				}
			case "parent-symlink":
				link := filepath.Join(root, "link")
				if err := os.Symlink(root, link); err != nil {
					t.Fatal(err)
				}
				path = filepath.Join(link, "selected")
			case "parent-mode":
				if err := os.Chmod(root, 0777); err != nil {
					t.Fatal(err)
				}
			case "traversal":
				path = root + "/../" + filepath.Base(root) + "/selected"
			}
			file, err := openPrivate(path, maxPrivateBytes)
			if err == nil {
				file.Close()
				t.Fatal("unsafe private file accepted")
			}
		})
	}
}

func TestAtomicPublicationRefusesExistingTargetAndInterruption(t *testing.T) {
	for _, name := range []string{"cancelled", "existing", "success"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.Chmod(root, 0700); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(root, "target")
			stage, parent, err := stageTarget(target)
			if err != nil {
				t.Fatal(err)
			}
			defer parent.Close()
			defer os.RemoveAll(stage)
			mustWrite(t, filepath.Join(stage, "complete"), []byte("complete generation"))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if name == "cancelled" {
				cancel()
			} else if name == "existing" {
				if err := os.Mkdir(target, 0700); err != nil {
					t.Fatal(err)
				}
				mustWrite(t, filepath.Join(target, "original"), []byte("unchanged"))
			}
			err = publish(ctx, stage, target, parent)
			if name == "success" {
				if err != nil {
					t.Fatal(err)
				}
				if _, err := os.Stat(filepath.Join(target, "complete")); err != nil {
					t.Fatal(err)
				}
			} else {
				if err == nil {
					t.Fatal("unsafe publication accepted")
				}
				if name == "cancelled" && !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
				if name == "existing" {
					data, err := os.ReadFile(filepath.Join(target, "original"))
					if err != nil || string(data) != "unchanged" {
						t.Fatal("original target changed")
					}
				} else if err := absent(target); err != nil {
					t.Fatal("cancelled publication created target")
				}
			}
		})
	}
}

func TestRestoreCancellationAndExistingTargetPreserveInputs(t *testing.T) {
	fixture := newFixture(t)
	if err := Backup(context.Background(), fixture.backup); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Restore(ctx, fixture.restore); err == nil {
		t.Fatal("cancelled restore succeeded")
	}
	if err := absent(fixture.restore.Target); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(fixture.restore.Target, 0700); err != nil {
		t.Fatal(err)
	}
	if err := Restore(context.Background(), fixture.restore); err == nil {
		t.Fatal("restore replaced existing target")
	}
	if _, err := validateArchive(context.Background(), fixture.restore.Backup, fixture.backup.Build); err != nil {
		t.Fatal(err)
	}
}

func TestBackupRefusesUnsupportedOrIncompleteSchemaAndIdentity(t *testing.T) {
	for _, name := range []string{"schema", "partial-role-migration", "missing-role-table", "missing-ca", "empty-configuration"} {
		t.Run(name, func(t *testing.T) {
			fixture := newFixture(t)
			switch name {
			case "schema", "partial-role-migration", "missing-role-table":
				database := databaseFor(t, fixture.backup.DataDir)
				statement := "UPDATE schema_version SET version=99"
				if name == "partial-role-migration" {
					statement = "UPDATE schema_version SET version=1"
				}
				if name == "missing-role-table" {
					statement = "DROP TABLE account_grants"
				}
				execSQL(t, database, statement)
				database.Close()
			case "missing-ca":
				if err := os.Remove(filepath.Join(fixture.backup.DataDir, "host-ca.pem")); err != nil {
					t.Fatal(err)
				}
			case "empty-configuration":
				mustWrite(t, fixture.backup.Configuration, nil)
			}
			if err := Backup(context.Background(), fixture.backup); err == nil {
				t.Fatal("unsafe capture accepted")
			}
			if err := absent(fixture.backup.Destination); err != nil {
				t.Fatal("invalid capture published")
			}
			if name == "missing-ca" {
				if err := absent(filepath.Join(fixture.backup.DataDir, "host-ca.pem")); err != nil {
					t.Fatal("missing CA was regenerated")
				}
			}
		})
	}
}

func TestPublicReadOnlyTerminalUpdaterStatusIsAccepted(t *testing.T) {
	fixture := newFixture(t)
	path := filepath.Join(fixture.backup.UpdateDir, "status.json")
	mustWrite(t, path, []byte(`{"operation":{"state":"succeeded"}}`))
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if err := Backup(context.Background(), fixture.backup); err != nil {
		t.Fatal(err)
	}
}

func TestDestinationParentMustBeOwnedByInvokingAccount(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("ownership refusal requires root in disposable test environment")
	}
	root := t.TempDir()
	if err := os.Chown(root, 65534, -1); err != nil {
		t.Fatal(err)
	}
	stage, parent, err := stageTarget(filepath.Join(root, "target"))
	if err == nil {
		parent.Close()
		os.RemoveAll(stage)
		t.Fatal("foreign-owned destination parent accepted")
	}
}

func TestOutputAncestryOwnership(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("output ancestry ownership requires root in disposable test environment")
	}
	for _, test := range []struct {
		name    string
		mode    os.FileMode
		foreign string
		allow   bool
	}{
		{name: "foreign-ancestor", mode: 0700, foreign: "ancestor"},
		{name: "foreign-read-only-ancestor", mode: 0555, foreign: "ancestor"},
		{name: "foreign-sticky-ancestor", mode: 0777 | os.ModeSticky, foreign: "ancestor"},
		{name: "foreign-child-under-root-sticky", mode: 0777 | os.ModeSticky, foreign: "child"},
		{name: "root-writable-ancestor", mode: 0777},
		{name: "root-sticky-ancestor", mode: 0777 | os.ModeSticky, allow: true},
		{name: "root-private-ancestor", mode: 0700, allow: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			ancestor := filepath.Join(t.TempDir(), "ancestor")
			child := filepath.Join(ancestor, "child")
			output := filepath.Join(child, "output")
			if err := os.MkdirAll(output, 0700); err != nil {
				t.Fatal(err)
			}
			if test.foreign != "" {
				foreign := ancestor
				if test.foreign == "child" {
					foreign = child
				}
				if err := os.Chown(foreign, 65534, 65534); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Chmod(ancestor, test.mode); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(output, "target")
			stage, parent, err := stageTarget(target)
			if err == nil {
				defer parent.Close()
				defer os.RemoveAll(stage)
			}
			if test.allow {
				if err != nil {
					t.Fatal(err)
				}
				mustWrite(t, filepath.Join(stage, "complete"), []byte("private output"))
				if err := publish(context.Background(), stage, target, parent); err != nil {
					t.Fatal(err)
				}
				return
			}
			entries, readErr := os.ReadDir(output)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if err == nil || len(entries) != 0 {
				t.Fatal("unsafe output ancestry must be rejected before staging or sensitive writes")
			}
		})
	}
}
