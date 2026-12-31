// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"net"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

const crossSiteSHA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func crossSiteTestSource() CrossSiteSourceAnswer {
	spec := validSpec()
	return CrossSiteSourceAnswer{
		ClusterID: "cluster-a", HostID: "host-a", VM: spec,
		Disks:      []CrossSiteSourceDisk{{Name: "disk0", SizeGiB: 10, StorageID: "s", Bytes: 100}},
		NICs:       []CrossSiteSourceNIC{{NetworkID: "n", MAC: "52:54:00:00:00:01", Model: "virtio"}},
		Files:      []CrossSiteFile{{Index: 0, Kind: "disk", Format: "qcow2", Bytes: 100}},
		TotalBytes: 100, SpecSHA256: crossSiteSHA,
	}
}

func crossSiteTestAccept() CrossSiteAccept {
	endpoint := CrossSiteEndpoint{Origin: "https://192.0.2.10:9444", PinSHA256: crossSiteSHA, Token: strings.Repeat("t", 43)}
	return CrossSiteAccept{TransferID: "xs-0123456789ab", DestinationClusterID: "cluster-b", DestinationHostID: "host-b",
		Control: endpoint, Members: []CrossSiteMember{{HostID: "host-b", Origin: endpoint.Origin, PinSHA256: crossSiteSHA}}, Receiver: endpoint, Files: []CrossSiteFileTarget{{Index: 0, Target: "/srv/nex/vms/x/disk-0.qcow2", Format: "qcow2", Size: 100}},
		SpecSHA256: crossSiteSHA, ExpiresAt: time.Now().Add(time.Hour)}
}

func TestCrossSiteRequestValidity(t *testing.T) {
	source := crossSiteTestSource()
	for name, tc := range map[string]struct {
		action  string
		request CrossSiteRequest
		ok      bool
	}{
		"source preflight":               {CrossSiteActionSourcePreflight, CrossSiteRequest{VMID: "vm-1"}, true},
		"source preflight without a VM":  {CrossSiteActionSourcePreflight, CrossSiteRequest{}, false},
		"source preflight with a source": {CrossSiteActionSourcePreflight, CrossSiteRequest{VMID: "vm-1", Source: &source}, false},
		"destination preflight":          {CrossSiteActionDestinationPreflight, CrossSiteRequest{DestinationHostID: "host-b", Source: &source}, true},
		"accept with maps":               {CrossSiteActionAccept, CrossSiteRequest{DestinationHostID: "host-b", Source: &source, StorageMap: map[string]string{"s": "t"}, NetworkMap: map[string]string{"n": "m"}}, true},
		"destination without a source":   {CrossSiteActionAccept, CrossSiteRequest{DestinationHostID: "host-b"}, false},
		"destination without a host":     {CrossSiteActionAccept, CrossSiteRequest{Source: &source}, false},
		"destination with a VM":          {CrossSiteActionAccept, CrossSiteRequest{VMID: "vm-1", DestinationHostID: "host-b", Source: &source}, false},
		"map with an empty target":       {CrossSiteActionAccept, CrossSiteRequest{DestinationHostID: "host-b", Source: &source, StorageMap: map[string]string{"s": ""}}, false},
		"unknown action":                 {"cross-site-other", CrossSiteRequest{VMID: "vm-1"}, false},
		"source of another definition":   {CrossSiteActionAccept, CrossSiteRequest{DestinationHostID: "host-b", Source: func() *CrossSiteSourceAnswer { s := source; s.SpecSHA256 = "x"; return &s }()}, false},
		"source with a file out of order": {CrossSiteActionAccept, CrossSiteRequest{DestinationHostID: "host-b", Source: func() *CrossSiteSourceAnswer {
			s := source
			s.Files = []CrossSiteFile{{Index: 1, Kind: "disk", Format: "qcow2"}}
			return &s
		}()}, false},
		"source with snapshot files": {CrossSiteActionAccept, CrossSiteRequest{DestinationHostID: "host-b", Source: func() *CrossSiteSourceAnswer {
			s := source
			s.Files = []CrossSiteFile{{Index: 0, Kind: "disk", Format: "qcow2", Bytes: 100}, {Index: 1, Kind: "snapshot-nvram", Point: "snap-a", Format: "raw", Bytes: 5}, {Index: 2, Kind: "snapshot-tpm", Point: "snap-a", Format: "raw", Bytes: 5}}
			return &s
		}()}, true},
		"snapshot file without a point": {CrossSiteActionAccept, CrossSiteRequest{DestinationHostID: "host-b", Source: func() *CrossSiteSourceAnswer {
			s := source
			s.Files = []CrossSiteFile{{Index: 0, Kind: "snapshot-nvram", Format: "raw"}}
			return &s
		}()}, false},
		"snapshot file with a path for a point": {CrossSiteActionAccept, CrossSiteRequest{DestinationHostID: "host-b", Source: func() *CrossSiteSourceAnswer {
			s := source
			s.Files = []CrossSiteFile{{Index: 0, Kind: "snapshot-tpm", Point: "../escape", Format: "raw"}}
			return &s
		}()}, false},
		"snapshot file beside no disk": {CrossSiteActionAccept, CrossSiteRequest{DestinationHostID: "host-b", Source: func() *CrossSiteSourceAnswer {
			s := source
			s.Files = []CrossSiteFile{{Index: 0, Kind: "snapshot-nvram", Point: "snap-a", Disk: 4, Format: "raw"}}
			return &s
		}()}, false},
		"the old extra kind": {CrossSiteActionAccept, CrossSiteRequest{DestinationHostID: "host-b", Source: func() *CrossSiteSourceAnswer {
			s := source
			s.Files = []CrossSiteFile{{Index: 0, Kind: "extra", Point: "snap-a", Format: "raw"}}
			return &s
		}()}, false},
	} {
		if err := tc.request.Valid(tc.action); (err == nil) != tc.ok {
			t.Errorf("%s: Valid = %v, want ok=%t", name, err, tc.ok)
		}
	}
}

func TestCrossSiteAcceptValidity(t *testing.T) {
	good := crossSiteTestAccept()
	if err := good.Valid(); err != nil {
		t.Fatal(err)
	}
	good.Members[0].PinSHA256, good.Members[0].Origin = strings.ToUpper(good.Members[0].PinSHA256), "https://[2001:db8::1]:9444"
	if err := good.Valid(); err != nil {
		t.Fatalf("an upper-case pin or an IPv6 origin was refused: %v", err)
	}
	// A scoped IPv6 origin, as a host's peer origin URL writes it, is a bare origin too.
	good.Control.Origin = (&url.URL{Scheme: "https", Host: net.JoinHostPort("fe80::1%eth0", "9444")}).String()
	if err := good.Valid(); err != nil {
		t.Fatalf("the scoped IPv6 origin %s was refused: %v", good.Control.Origin, err)
	}
	for name, edit := range map[string]func(*CrossSiteAccept){
		"no transfer":         func(a *CrossSiteAccept) { a.TransferID = "" },
		"http origin":         func(a *CrossSiteAccept) { a.Control.Origin = "http://192.0.2.10:9444" },
		"origin with path":    func(a *CrossSiteAccept) { a.Receiver.Origin = "https://192.0.2.10:9444/x" },
		"short pin":           func(a *CrossSiteAccept) { a.Control.PinSHA256 = "abc" },
		"short token":         func(a *CrossSiteAccept) { a.Receiver.Token = "short" },
		"no expiry":           func(a *CrossSiteAccept) { a.ExpiresAt = time.Time{} },
		"misnumbered file":    func(a *CrossSiteAccept) { a.Files[0].Index = 3 },
		"file without path":   func(a *CrossSiteAccept) { a.Files = []CrossSiteFileTarget{{Index: 0, Format: "qcow2"}} },
		"http member":         func(a *CrossSiteAccept) { a.Members[0].Origin = "http://192.0.2.11:9444" },
		"member without pin":  func(a *CrossSiteAccept) { a.Members[0].PinSHA256 = "" },
		"member without host": func(a *CrossSiteAccept) { a.Members[0].HostID = "" },
		// Each of these passed the old prefix check.
		"member without host name": func(a *CrossSiteAccept) { a.Members[0].Origin = "https://:443" },
		"port out of range":        func(a *CrossSiteAccept) { a.Members[0].Origin = "https://192.0.2.11:70000" },
		"port zero":                func(a *CrossSiteAccept) { a.Control.Origin = "https://192.0.2.10:0" },
		"port not a number":        func(a *CrossSiteAccept) { a.Control.Origin = "https://192.0.2.10:x" },
		"bad authority":            func(a *CrossSiteAccept) { a.Receiver.Origin = "https://[192.0.2.10" },
		"empty port":               func(a *CrossSiteAccept) { a.Control.Origin = "https://192.0.2.10:" },
		"empty fragment":           func(a *CrossSiteAccept) { a.Control.Origin = "https://192.0.2.10:9444#" },
		"empty query":              func(a *CrossSiteAccept) { a.Control.Origin = "https://192.0.2.10:9444?" },
		"user":                     func(a *CrossSiteAccept) { a.Control.Origin = "https://u@192.0.2.10:9444" },
		"too many members": func(a *CrossSiteAccept) {
			a.Members = slices.Repeat(a.Members, CrossSiteMaxMembers+1)
		},
	} {
		a := crossSiteTestAccept()
		edit(&a)
		if err := a.Valid(); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestCrossSiteAnswerCarriesExactlyTheRequestedMember(t *testing.T) {
	source, accept := crossSiteTestSource(), crossSiteTestAccept()
	plan := CrossSitePlan{ClusterID: "cluster-b", HostID: "host-b"}
	if (CrossSiteAnswer{Source: &source}).Valid(CrossSiteActionSourcePreflight) != nil ||
		(CrossSiteAnswer{Destination: &plan}).Valid(CrossSiteActionDestinationPreflight) != nil ||
		(CrossSiteAnswer{Accept: &accept}).Valid(CrossSiteActionAccept) != nil {
		t.Fatal("a well formed answer was refused")
	}
	if (CrossSiteAnswer{Source: &source, Accept: &accept}).Valid(CrossSiteActionSourcePreflight) == nil ||
		(CrossSiteAnswer{Source: &source}).Valid(CrossSiteActionAccept) == nil || (CrossSiteAnswer{}).Valid(CrossSiteActionDestinationPreflight) == nil {
		t.Fatal("an answer carrying the wrong members was accepted")
	}
}

func TestClusterCrossSiteCommandAndRequestValidity(t *testing.T) {
	accept := crossSiteTestAccept()
	migrate := ClusterCommand{RequestID: "r1", Action: CrossSiteActionMigrate, Membership: ClusterMembership{MasterHostID: "host-a"}, CrossSite: &CrossSiteCommand{VMID: "vm-1", Accept: &accept}}
	cancel := ClusterCommand{RequestID: "r2", Action: CrossSiteActionCancel, Membership: ClusterMembership{MasterHostID: "host-a"}, CrossSite: &CrossSiteCommand{VMID: "vm-1", OperationID: "move-1"}}
	cleanup := cancel
	cleanup.Action = CrossSiteActionCleanup
	for name, c := range map[string]ClusterCommand{"migrate": migrate, "cancel": cancel, "cleanup": cleanup} {
		if err := c.Valid(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	noAccept, cancelWithAccept, noMaster, noBody := migrate, cancel, migrate, migrate
	noAccept.CrossSite = &CrossSiteCommand{VMID: "vm-1"}
	cancelWithAccept.CrossSite = &CrossSiteCommand{VMID: "vm-1", Accept: &accept}
	noMaster.Membership = ClusterMembership{}
	noBody.CrossSite = nil
	for name, c := range map[string]ClusterCommand{"migrate without acceptance": noAccept, "cancel with acceptance": cancelWithAccept, "no master": noMaster, "no body": noBody, "cancel without selected move": {RequestID: "r3", Action: CrossSiteActionCancel, Membership: cancel.Membership, CrossSite: &CrossSiteCommand{VMID: "vm-1"}}} {
		if c.Valid() == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	source := crossSiteTestSource()
	request := ClusterRequest{RequestID: "q1", ClusterID: "cluster-a", HostID: "host-a", Action: CrossSiteActionSourcePreflight, CrossSite: &CrossSiteRequest{VMID: "vm-1"}}
	if err := request.Valid(); err != nil {
		t.Fatal(err)
	}
	withMember := request
	withMember.MemberHostID = "host-b"
	noBodyRequest := request
	noBodyRequest.CrossSite = nil
	other := request
	other.Action = "invite"
	if withMember.Valid() == nil || noBodyRequest.Valid() == nil || other.Valid() == nil {
		t.Fatal("a malformed cross-site request was accepted")
	}
	destination := ClusterRequest{RequestID: "q2", ClusterID: "cluster-b", HostID: "host-b", Action: CrossSiteActionAccept, CrossSite: &CrossSiteRequest{DestinationHostID: "host-b", Source: &source}}
	if err := destination.Valid(); err != nil {
		t.Fatal(err)
	}
}
