// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/xml"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestSanlockLeasePathsAreStablePerVMAndRepository(t *testing.T) {
	root := t.TempDir()
	lockspace, err := SanlockLockspacePath(root)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(root, ".nex-sanlock", "lockspace"); lockspace != want {
		t.Fatalf("lockspace path = %q, want %q", lockspace, want)
	}
	vm1 := "12345678-1234-4234-8234-123456789012"
	first, err := SanlockVMResourcePath(root, vm1, "repo-a")
	if err != nil {
		t.Fatal(err)
	}
	second, err := SanlockVMResourcePath(root, vm1, "repo-a")
	if err != nil || first != second {
		t.Fatalf("resource path is not stable: %q, %q, %v", first, second, err)
	}
	otherRepo, err := SanlockVMResourcePath(root, vm1, "repo-b")
	if err != nil || first == otherRepo {
		t.Fatalf("different repository reused resource path: %q, %q, %v", first, otherRepo, err)
	}
	otherVM, err := SanlockVMResourcePath(root, "12345678-1234-4234-8234-123456789013", "repo-a")
	if err != nil || first == otherVM {
		t.Fatalf("different VM reused resource path: %q, %q, %v", first, otherVM, err)
	}
	if filepath.Dir(first) != filepath.Dir(lockspace) || first == lockspace {
		t.Fatalf("VM resource is not separate beside lockspace: %q, %q", first, lockspace)
	}
}

func TestManagedDomainXMLIncludesExplicitLeasesInOrder(t *testing.T) {
	vmID := "12345678-1234-4234-8234-123456789012"
	root := t.TempDir()
	repoA, err := SanlockVMResourcePath(root, vmID, "repo-a")
	if err != nil {
		t.Fatal(err)
	}
	repoB, err := SanlockVMResourcePath(root, vmID, "repo-b")
	if err != nil {
		t.Fatal(err)
	}
	v := protocol.VMCreateSpec{ID: vmID, Name: "lease-test", CPU: protocol.VMCPU{Count: 1, Model: "host-passthrough"}, Memory: protocol.VMMemory{Mode: "maximum", SizeMiB: 512}, Boot: protocol.VMBoot{Firmware: "bios"}}
	leases := []managedLease{
		{Lockspace: "repository-a", Key: "vm-a", Target: sanlockLeaseTarget{Path: repoA}},
		{Lockspace: "repository-b", Key: "vm-b", Target: sanlockLeaseTarget{Path: repoB}},
	}
	body, err := managedDomainXML(v, nil, nil, nil, "sda", "", "sdb", "", firmwareVariablesPath(v.ID), leases)
	if err != nil {
		t.Fatal(err)
	}
	var domain managedDomain
	if err := xml.Unmarshal(body, &domain); err != nil {
		t.Fatal(err)
	}
	if len(domain.Devices.Leases) != 2 || domain.Devices.Leases[0] != leases[0] || domain.Devices.Leases[1] != leases[1] {
		t.Fatalf("domain leases = %#v, want %#v", domain.Devices.Leases, leases)
	}
	if strings.Index(string(body), "<lockspace>repository-a</lockspace>") > strings.Index(string(body), "<lockspace>repository-b</lockspace>") {
		t.Fatalf("lease acquisition order changed: %s", body)
	}
	// libvirt reads <lease> only inside <devices> and silently drops it anywhere else, so a
	// definition that round-trips through managedDomain proves nothing: check libvirt's own path.
	var placed struct {
		Top     []struct{} `xml:"lease"`
		Devices struct {
			Leases []struct {
				Lockspace string `xml:"lockspace"`
			} `xml:"lease"`
		} `xml:"devices"`
	}
	if err := xml.Unmarshal(body, &placed); err != nil {
		t.Fatal(err)
	}
	if len(placed.Top) != 0 || len(placed.Devices.Leases) != 2 || placed.Devices.Leases[0].Lockspace != "repository-a" {
		t.Fatalf("leases must be <devices> children for libvirt to keep them: %s", body)
	}
}

func TestSanlockLeasePathsRejectUntrustedComponents(t *testing.T) {
	for _, path := range []string{"", ".", "/", "relative", "/tmp/../repo"} {
		if _, err := SanlockLockspacePath(path); err == nil {
			t.Errorf("accepted repository path %q", path)
		}
	}
	for _, tc := range []struct{ vm, repo string }{
		{"not-a-uuid", "repo-a"},
		{"12345678-1234-4234-8234-123456789012", "../repo"},
	} {
		if _, err := SanlockVMResourcePath("/srv/repo", tc.vm, tc.repo); err == nil {
			t.Errorf("accepted VM/repository identity %q / %q", tc.vm, tc.repo)
		}
	}
}

func TestResolveSanlockLockspacePathHandlesForeignLegacyWithoutOverwrite(t *testing.T) {
	ctx := context.Background()
	current := protocol.ClusterStorageLeaseLockspaceName("cluster-new", "repo-1")
	foreign := protocol.ClusterStorageLeaseLockspaceName("cluster-old", "repo-1")
	root := t.TempDir()
	legacy := filepath.Join(root, ".nex-sanlock", "lockspace")
	scoped := filepath.Join(root, ".nex-sanlock", "lockspace-"+current)

	// Fresh export uses the legacy canonical path for rolling-upgrade compatibility.
	got, err := ResolveSanlockLockspacePath(ctx, root, current)
	if err != nil || got != legacy {
		t.Fatalf("fresh export path = %q, %v; want %q", got, err, legacy)
	}

	if err := os.MkdirAll(filepath.Dir(legacy), 0770); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacy, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}

	prevRead := readSanlockLockspaceName
	t.Cleanup(func() { readSanlockLockspaceName = prevRead })

	// Matching legacy lockspace stays on the legacy path.
	readSanlockLockspaceName = func(context.Context, string) (string, error) { return current, nil }
	got, err = ResolveSanlockLockspacePath(ctx, root, current)
	if err != nil || got != legacy {
		t.Fatalf("matching legacy path = %q, %v; want %q", got, err, legacy)
	}

	// Foreign legacy lockspace falls back to a lockspace-scoped file without touching legacy.
	readSanlockLockspaceName = func(context.Context, string) (string, error) { return foreign, nil }
	got, err = ResolveSanlockLockspacePath(ctx, root, current)
	if err != nil || got != scoped {
		t.Fatalf("foreign legacy path = %q, %v; want %q", got, err, scoped)
	}
	if !validSanlockLockspacePath(scoped, current) || validSanlockLockspacePath(scoped, foreign) {
		t.Fatalf("validSanlockLockspacePath mismatch for %q", scoped)
	}

	// Unreadable/corrupt legacy fails closed rather than silently creating a parallel file.
	readSanlockLockspaceName = func(context.Context, string) (string, error) { return "", errors.New("corrupt header") }
	if _, err := ResolveSanlockLockspacePath(ctx, root, current); err == nil {
		t.Fatal("unreadable legacy lockspace must fail closed")
	}

	// Once the scoped file exists, resolution stays pinned to it even if legacy is later removed.
	if err := os.WriteFile(scoped, []byte("scoped"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(legacy); err != nil {
		t.Fatal(err)
	}
	got, err = ResolveSanlockLockspacePath(ctx, root, current)
	if err != nil || got != scoped {
		t.Fatalf("pinned scoped path = %q, %v; want %q", got, err, scoped)
	}
}
