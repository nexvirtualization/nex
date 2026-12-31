// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import "testing"

func TestRestorePreviewRequest(t *testing.T) {
	body := RestorePreviewRequest{RequestID: "preview-1", RepositoryID: "repo-1", HostID: "host-1", RecoveryPointID: "point-1"}
	r := ClusterRequest{RequestID: "relay-1", ClusterID: "cluster-1", HostID: body.HostID, Action: RestorePreviewAction, RestorePreview: &RestorePreviewQuery{Request: body}}
	if err := r.Valid(); err != nil {
		t.Fatal(err)
	}
	r.Apps = &AppsQuery{}
	if r.Valid() == nil {
		t.Error("mixed request accepted")
	}
	r.Apps = nil
	for _, change := range []func(*RestorePreviewRequest){
		func(b *RestorePreviewRequest) { b.RequestID = b.RecoveryPointID },
		func(b *RestorePreviewRequest) { b.HostID = "host-2" },
		func(b *RestorePreviewRequest) { b.NewVMID = "../../outside" },
		func(b *RestorePreviewRequest) { b.OriginalVMID = "vm-1"; b.NewVMName = "Copy" },
		func(b *RestorePreviewRequest) {
			b.NetworkMap = RestoreNetworkMap{"lan": {NetworkID: "net-1", Skip: true}}
		},
	} {
		r.RestorePreview.Request = body
		change(&r.RestorePreview.Request)
		if r.Valid() == nil {
			t.Errorf("accepted %+v", r.RestorePreview.Request)
		}
	}
}
