// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"fmt"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func tagColourCommand(id, cluster, tag, colour string) protocol.Command {
	return protocol.Command{OperationID: id, Kind: "cluster-tag-colour", ClusterTagColour: &protocol.ClusterTagColourRequest{ClusterID: cluster, Tag: tag, Colour: colour}}
}

func tagColours(t *testing.T, s *Store) map[string]string {
	t.Helper()
	membership, err := Membership(s)
	if err != nil {
		t.Fatal(err)
	}
	return membership.TagColours
}

func TestClusterTagColourSetAndClear(t *testing.T) {
	master, _ := appsLab(t)
	ctx := context.Background()
	if r := ExecuteClusterTagColour(ctx, master, tagColourCommand("colour-1", "cluster-1", "arr", "#8e4ec6")); r.Status != "succeeded" {
		t.Fatal(r)
	}
	if got := tagColours(t, master)["arr"]; got != "#8e4ec6" {
		t.Fatalf("colour = %q", got)
	}
	before := peerState(t, master).Membership.Generation
	if r := ExecuteClusterTagColour(ctx, master, tagColourCommand("colour-2", "cluster-1", "arr", "#8e4ec6")); r.Status != "succeeded" {
		t.Fatal(r)
	}
	if colours := tagColours(t, master); len(colours) != 1 || colours["arr"] != "#8e4ec6" || peerState(t, master).Membership.Generation != before {
		t.Fatalf("repeat changed the record: %v", colours)
	}
	if r := ExecuteClusterTagColour(ctx, master, tagColourCommand("colour-3", "cluster-1", "arr", "")); r.Status != "succeeded" {
		t.Fatal(r)
	}
	if _, ok := tagColours(t, master)["arr"]; ok {
		t.Fatal("clear left the colour")
	}
	if r := ExecuteClusterTagColour(ctx, master, tagColourCommand("colour-4", "cluster-1", "media", "")); r.Status != "succeeded" {
		t.Fatal(r)
	}
	for _, bad := range []protocol.Command{
		tagColourCommand("colour-5", "cluster-2", "arr", "#8e4ec6"),
		tagColourCommand("colour-6", "cluster-1", "Arr", "#8e4ec6"),
		tagColourCommand("colour-7", "cluster-1", "arr", "#8E4EC6"),
	} {
		if r := ExecuteClusterTagColour(ctx, master, bad); r.Status != "failed" {
			t.Fatalf("%+v: %+v", bad.ClusterTagColour, r)
		}
	}
	command := tagColourCommand("colour-8", "cluster-1", "arr", "#8e4ec6")
	if !managedCommand(command.Kind) || !clusterAddressedCommand(command.Kind) {
		t.Fatal("tag colour missing from managed dispatch")
	}
	if target, action := journalCommandSummary(master.State.HostID, &command); target != "arr" || action != "colour" {
		t.Fatalf("journal summary = %q %q", target, action)
	}
	editPeerState(t, master, func(state *clusterPeerState) { state.Transfer = &clusterTransferRecord{Frozen: true} })
	if r := ExecuteClusterTagColour(ctx, master, command); r.Status != "failed" || len(tagColours(t, master)) != 0 {
		t.Fatal("tag colour bypassed the authority freeze", r)
	}
}

func TestClusterTagColourRefusesNonMaster(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	if r := ExecuteClusterTagColour(context.Background(), member, tagColourCommand("colour-1", "cluster-1", "arr", "#8e4ec6")); r.Status != "failed" {
		t.Fatal(r)
	}
}

func TestClusterTagColourLimit(t *testing.T) {
	master, _ := appsLab(t)
	editPeerState(t, master, func(state *clusterPeerState) {
		state.Membership.TagColours = map[string]string{}
		for i := range protocol.ClusterTagColoursMax {
			state.Membership.TagColours[fmt.Sprintf("tag-%d", i)] = "#8e4ec6"
		}
	})
	ctx := context.Background()
	r := ExecuteClusterTagColour(ctx, master, tagColourCommand("colour-1", "cluster-1", "arr", "#8e4ec6"))
	if r.Status != "failed" || r.Error != "this cluster has 256 tag colours; clear one first" {
		t.Fatalf("257th colour: %+v", r)
	}
	if r := ExecuteClusterTagColour(ctx, master, tagColourCommand("colour-2", "cluster-1", "tag-0", "#30a46c")); r.Status != "succeeded" || tagColours(t, master)["tag-0"] != "#30a46c" {
		t.Fatalf("recolour: %+v", r)
	}
}
