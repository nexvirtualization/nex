// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
)

// A VM's folder is its own name while that is absent or empty on every storage it uses, and
// otherwise the first numbered name free on all of them.
func TestFreeVMFolder(t *testing.T) {
	const folder = "testvm-3f9c2a1e-6b1d-4c3e-9a7f-2d8e1b0c4a55"
	a, b := t.TempDir(), t.TempDir()
	busy := func(root, name string) {
		if err := os.MkdirAll(filepath.Join(root, name), 0711); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name, "disk-0.qcow2"), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(a, folder), 0711); err != nil {
		t.Fatal(err)
	}
	if got, err := FreeVMFolder([]string{a, b}, folder); err != nil || got != folder {
		t.Fatalf("an empty folder = %q, %v; it is reused", got, err)
	}
	busy(a, folder)
	busy(b, "testvm-1-3f9c2a1e-6b1d-4c3e-9a7f-2d8e1b0c4a55")
	if got, err := FreeVMFolder([]string{a, b}, folder); err != nil || got != "testvm-2-3f9c2a1e-6b1d-4c3e-9a7f-2d8e1b0c4a55" {
		t.Fatalf("folder with the first two names held = %q, %v", got, err)
	}
	if err := os.WriteFile(filepath.Join(b, "testvm-2-3f9c2a1e-6b1d-4c3e-9a7f-2d8e1b0c4a55"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if got, _ := FreeVMFolder([]string{a, b}, folder); got != "testvm-3-3f9c2a1e-6b1d-4c3e-9a7f-2d8e1b0c4a55" {
		t.Fatalf("a file of the folder's name is not a free folder: %q", got)
	}
	var all []string
	for n := 0; n <= 99; n++ {
		name := folder
		if n > 0 {
			name = "testvm-" + strconv.Itoa(n) + "-3f9c2a1e-6b1d-4c3e-9a7f-2d8e1b0c4a55"
		}
		all = append(all, name)
	}
	if _, err := FirstFreeFolder(folder, all); err == nil {
		t.Fatal("a folder with every numbered name held was given a name")
	}
	// All 100 names are taken across the repositories, including the original name.
	for i, name := range all {
		busy([]string{a, b}[i%2], name)
	}
	if got, err := FreeVMFolder([]string{a, b}, folder); err == nil {
		t.Fatalf("a folder with every name held on its storages was given %q", got)
	}
}

// RemoveOwned syncs the parent directory after removing a file or an empty directory, and does not
// sync when nothing is removed (non-empty directory or changed identity).
func TestRemoveOwnedSyncsParentDirectory(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	dir := filepath.Join(root, "vm-folder")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "disk-0.qcow2")
	other := filepath.Join(dir, "other.qcow2")
	for _, p := range []string{file, other} {
		if err := os.WriteFile(p, []byte("data"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	dirOwned, err := ArtifactIdentity(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	fileOwned, err := ArtifactIdentity(ctx, file)
	if err != nil {
		t.Fatal(err)
	}
	otherOwned, err := ArtifactIdentity(ctx, other)
	if err != nil {
		t.Fatal(err)
	}

	var synced []string
	var expectGone string
	oldSync := syncOwnedDir
	t.Cleanup(func() { syncOwnedDir = oldSync })
	syncOwnedDir = func(p string) error {
		if expectGone != "" {
			if _, statErr := os.Lstat(expectGone); !errors.Is(statErr, os.ErrNotExist) {
				t.Errorf("%s still existed when %s was synced: %v", expectGone, p, statErr)
			}
		}
		synced = append(synced, p)
		return oldSync(p)
	}

	// Removing a file syncs its parent directory after the unlink.
	expectGone = file
	if err := RemoveOwned(ctx, fileOwned); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(synced, []string{dir}) {
		t.Fatalf("synced after file removal = %q, want [%q]", synced, dir)
	}

	// Removing a non-empty directory leaves it and syncs nothing.
	synced, expectGone = nil, ""
	if err := RemoveOwned(ctx, dirOwned); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(dir); err != nil {
		t.Fatalf("non-empty directory was removed: %v", err)
	}
	if len(synced) != 0 {
		t.Fatalf("synced for non-empty directory = %q, want none", synced)
	}

	// Replacing a file with a different inode leaves it and syncs nothing.
	replacement := other + ".new"
	if err := os.WriteFile(replacement, []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, other); err != nil {
		t.Fatal(err)
	}
	if err := RemoveOwned(ctx, otherOwned); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(other); err != nil {
		t.Fatalf("replaced file was removed: %v", err)
	}
	if len(synced) != 0 {
		t.Fatalf("synced for replaced file = %q, want none", synced)
	}

	// Once empty, removing the directory syncs its parent after rmdir.
	if err := os.Remove(other); err != nil {
		t.Fatal(err)
	}
	expectGone = dir
	if err := RemoveOwned(ctx, dirOwned); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(synced, []string{root}) {
		t.Fatalf("synced after directory removal = %q, want [%q]", synced, root)
	}
}
