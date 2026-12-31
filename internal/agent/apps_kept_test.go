// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// appsInstalled installs the test application on the lab master and returns its record.
func appsInstalled(t *testing.T, master *Store, op string) protocol.Application {
	t.Helper()
	if r := ExecuteApps(context.Background(), master, appsCommand(op, protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: appsSettings("Notes")})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	return appsRecord(t, master).Applications[0]
}

// appsRemovalFinished stands in for the reconciler clearing every removal.
func appsRemovalFinished(t *testing.T, master *Store) {
	t.Helper()
	if err := changeClusterApps(context.Background(), master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.Removals = nil
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestClearKeptRefusesHeldRecreate(t *testing.T) {
	app := protocol.Application{ID: "6a0e8b6d-1f7c-4e5d-8b6a-7c8d9e0f1a2b"}
	removed := time.Now().UTC()
	a := protocol.ClusterApps{Applications: []protocol.Application{app}, Kept: []protocol.AppKept{{Application: app, RemovedAt: removed}}}
	a.Applications[0].BackupHold = &protocol.AppBackupHold{OperationID: "restore", Since: removed}
	if err := appsForget(&a, protocol.AppsCommand{AppID: app.ID, ExpectedRemovedAt: removed, DeleteData: true}); err == nil || len(a.Kept) != 1 || len(a.Removals) != 0 {
		t.Fatalf("cleared an installed and kept application: %v, %+v", err, a)
	}
}

// Every applications operation names its application in the record, and a removal that keeps the
// data keeps the application, which can be installed again onto its folders or forgotten.
func TestAppsKeptApplicationsAndOperationTargets(t *testing.T) {
	ctx := context.Background()
	master, _ := appsLab(t)
	app := appsInstalled(t, master, "install")
	if got := appsRecord(t, master).OperationApps["install"]; got != app.ID {
		t.Fatalf("install names %q, want %q", got, app.ID)
	}
	taken := appsCommand("install-taken", protocol.AppInstallKind, protocol.AppsCommand{AppID: app.ID, Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: appsSettings("Other")})
	if r := ExecuteApps(ctx, master, taken); r.Status != "failed" || !strings.Contains(r.Error, "already has this ID") {
		t.Fatalf("installed under an ID in use: %+v", r)
	}

	if r := ExecuteApps(ctx, master, appsCommand("remove", protocol.AppRemoveKind, protocol.AppsCommand{AppID: app.ID})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	a := appsRecord(t, master)
	if len(a.Kept) != 1 || a.Kept[0].Application.ID != app.ID || a.Kept[0].RemovedAt.IsZero() || a.OperationApps["remove"] != app.ID {
		t.Fatalf("removal kept %+v, operations %v", a.Kept, a.OperationApps)
	}
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	if r := appsForController(appsReportFor(master, membership)); len(r.Kept) != 1 || r.Kept[0].Application.ID != app.ID || r.OperationApps["remove"] != app.ID {
		t.Fatalf("the report carries kept %+v, operations %v", r.Kept, r.OperationApps)
	}
	firstRemoval := a.Kept[0].RemovedAt
	taken.OperationID = "install-kept"
	if r := ExecuteApps(ctx, master, taken); r.Status != "failed" || !strings.Contains(r.Error, "already has this ID") {
		t.Fatalf("installed under a kept application's ID: %+v", r)
	}
	// While its removal clears the stack, a second removal is the same request, and nothing is reinstalled.
	if r := ExecuteApps(ctx, master, appsCommand("remove-again", protocol.AppRemoveKind, protocol.AppsCommand{AppID: app.ID})); r.Status != "succeeded" || len(appsRecord(t, master).Kept) != 1 {
		t.Fatalf("a repeated removal forgot the kept application: %+v", r)
	}
	if r := ExecuteApps(ctx, master, appsCommand("reinstall-early", protocol.AppReinstallKind, protocol.AppsCommand{AppID: app.ID})); r.Status != "failed" || !strings.Contains(r.Error, "still being removed") {
		t.Fatalf("reinstalled during its removal: %+v", r)
	}
	appsRemovalFinished(t, master)

	// New settings cannot move it off its kept folders or their host.
	moved := &protocol.AppSettings{Name: "Notes", Copies: 1}
	reinstall := appsCommand("reinstall", protocol.AppReinstallKind, protocol.AppsCommand{AppID: app.ID, Settings: moved})
	for range 2 {
		if r := ExecuteApps(ctx, master, reinstall); r.Status != "succeeded" {
			t.Fatal(r)
		}
	}
	a = appsRecord(t, master)
	if len(a.Applications) != 1 || len(a.Kept) != 0 || a.OperationApps["reinstall"] != app.ID {
		t.Fatalf("reinstall left %+v", a)
	}
	back := a.Applications[0]
	if !slices.Equal(back.Settings.Storage, app.Settings.Storage) || !slices.Equal(back.Settings.HostIDs, app.Settings.HostIDs) {
		t.Fatalf("reinstalled onto %+v on %v, kept %+v on %v", back.Settings.Storage, back.Settings.HostIDs, app.Settings.Storage, app.Settings.HostIDs)
	}
	if back.ID != app.ID || back.Settings.Name != "Notes" || back.Compose != app.Compose || back.Revision != app.Revision+1 || back.DeployedRevision != 0 || back.Desired != protocol.AppRunning {
		t.Fatalf("reinstalled %+v", back)
	}
	if r := ExecuteApps(ctx, master, appsCommand("reinstall-installed", protocol.AppReinstallKind, protocol.AppsCommand{AppID: app.ID})); r.Status != "failed" {
		t.Fatalf("reinstalled an installed application: %+v", r)
	}

	for _, purge := range []bool{false, true} {
		stale := appsCommand(fmt.Sprintf("clear-stale-%t", purge), protocol.AppClearKeptKind, protocol.AppsCommand{AppID: app.ID, ExpectedRemovedAt: firstRemoval, DeleteData: purge})
		if r := ExecuteApps(ctx, master, stale); r.Status != "failed" {
			t.Fatalf("cleared a reinstalled app: %+v", r)
		}
	}
	if current := appsRecord(t, master); len(current.Applications) != 1 || len(current.Removals) != 0 || len(current.Kept) != 0 {
		t.Fatalf("stale clear changed the reinstalled app: %+v", current)
	}
	// Forgetting a kept application without deleting data drops the kept record and leaves its folders alone.
	_ = ExecuteApps(ctx, master, appsCommand("remove-forget-keep", protocol.AppRemoveKind, protocol.AppsCommand{AppID: app.ID}))
	appsRemovalFinished(t, master)
	removed := appsRecord(t, master).Kept[0].RemovedAt
	stale := protocol.AppsCommand{AppID: app.ID, ExpectedRemovedAt: removed.Add(-time.Nanosecond), DeleteData: true}
	if r := ExecuteApps(ctx, master, appsCommand("clear-newer", protocol.AppClearKeptKind, stale)); r.Status != "failed" {
		t.Fatalf("cleared a different removal: %+v", r)
	}
	clear := appsCommand("forget-keep", protocol.AppClearKeptKind, protocol.AppsCommand{AppID: app.ID, ExpectedRemovedAt: removed})
	for range 2 {
		if r := ExecuteApps(ctx, master, clear); r.Status != "succeeded" {
			t.Fatal(r)
		}
	}
	a = appsRecord(t, master)
	if len(a.Kept) != 0 || len(a.Removals) != 0 || a.OperationApps["forget-keep"] != app.ID {
		t.Fatalf("forget without deleting data left %+v", a)
	}

	// Forgetting a kept application with its data hands it to a removal that deletes the folders.
	app = appsInstalled(t, master, "install-2")
	_ = ExecuteApps(ctx, master, appsCommand("remove-2", protocol.AppRemoveKind, protocol.AppsCommand{AppID: app.ID}))
	appsRemovalFinished(t, master)
	if r := ExecuteApps(ctx, master, appsCommand("forget", protocol.AppClearKeptKind, protocol.AppsCommand{AppID: app.ID, DeleteData: true, ExpectedRemovedAt: appsRecord(t, master).Kept[0].RemovedAt})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	a = appsRecord(t, master)
	if len(a.Kept) != 0 || len(a.Removals) != 1 || !a.Removals[0].DeleteData || a.Removals[0].Application.ID != app.ID {
		t.Fatalf("forget left %+v", a)
	}
	if r := ExecuteApps(ctx, master, appsCommand("forget-unknown", protocol.AppRemoveKind, protocol.AppsCommand{AppID: "4e8c6f4b-9d5a-4c3b-8f4e-5a6b7c8d9e0f"})); r.Status != "failed" {
		t.Fatalf("forgot an application never installed: %+v", r)
	}

	// A catalogue application comes back at the catalogue's current version, so without the
	// catalogue it stays kept.
	if err := changeClusterApps(ctx, master, "cluster-1", func(a *protocol.ClusterApps) error {
		gone := app
		gone.ID, gone.Settings.Name = "7b1f9c7e-2a8d-4f6e-9c7b-8d9e0f1a2b3c", "Reader"
		gone.Source = protocol.AppSource{Kind: protocol.AppSourceCatalogue, CatalogueID: protocol.OfficialCatalogueID, AppID: "miniflux"}
		a.Kept = append(a.Kept, protocol.AppKept{Application: gone})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if r := ExecuteApps(ctx, master, appsCommand("reinstall-catalogue", protocol.AppReinstallKind, protocol.AppsCommand{AppID: "7b1f9c7e-2a8d-4f6e-9c7b-8d9e0f1a2b3c"})); r.Status != "failed" || len(appsRecord(t, master).Kept) != 1 {
		t.Fatalf("reinstalled a catalogue application without its catalogue: %+v", r)
	}

	// The operation targets stay bounded with Operations.
	if err := changeClusterApps(ctx, master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.OperationApps["long-gone"] = app.ID
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if a = appsRecord(t, master); a.OperationApps["long-gone"] != "" || a.OperationApps["forget"] != app.ID {
		t.Fatalf("operation targets %v", a.OperationApps)
	}
}

// Rebalance forces a rolling replacement of only the services whose copies can move without an
// outage, once per operation, and only when the observation found them uneven.
func TestAppsRebalanceMovesOnlyStartFirstCopies(t *testing.T) {
	ctx := context.Background()
	master, _ := appsLab(t)
	app := appsInstalled(t, master, "install")
	if err := changeClusterApps(ctx, master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.Applications[0].DeployedRevision = a.Applications[0].Revision
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	stack := app.StackName()
	webOrder, webStatus := "start-first", "null"
	var updates []string
	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		switch {
		case args[0] == "stack" && args[1] == "services":
			return []byte(stack + "_web\n" + stack + "_db\n"), nil
		case args[0] == "service" && args[1] == "inspect":
			return []byte(`{"Spec":{"Name":"` + stack + `_web","Mode":{"Replicated":{"Replicas":3}},"UpdateConfig":{"Parallelism":1,"Order":"` + webOrder + `"}},"UpdateStatus":` + webStatus + `}` + "\n" +
				`{"Spec":{"Name":"` + stack + `_db","Mode":{"Replicated":{"Replicas":1}},"UpdateConfig":{"Order":"start-first"}}}` + "\n"), nil
		case args[0] == "service" && args[1] == "update":
			updates = append(updates, strings.Join(args, " "))
			return nil, nil
		}
		return nil, errors.New("unexpected docker " + strings.Join(args, " "))
	}
	rebalance := appsCommand("rebalance", protocol.AppRebalanceKind, protocol.AppsCommand{AppID: app.ID})
	if r := ExecuteApps(ctx, master, rebalance); r.Status != "failed" || !strings.Contains(r.Error, "applications control") {
		t.Fatalf("rebalanced without the applications control: %+v", r)
	}
	appsSeen = appsObservation{ClusterID: "cluster-1", Orchestration: true}
	if r := ExecuteApps(ctx, master, rebalance); r.Status != "failed" || !strings.Contains(r.Error, "already spread") || len(updates) != 0 {
		t.Fatalf("rebalanced copies the observation found even: %+v %q", r, updates)
	}
	// An update Swarm rolled back is not forced again, which would clear the mark of it.
	appsSeen.Apps = map[string]appsSeenApp{app.ID: {Rebalance: true, Error: "Swarm rolled back the last update of web"}}
	if r := ExecuteApps(ctx, master, appsCommand("rebalance-rolled-back", protocol.AppRebalanceKind, protocol.AppsCommand{AppID: app.ID})); r.Status != "failed" || !strings.Contains(r.Error, "reports a problem") || len(updates) != 0 {
		t.Fatalf("rebalanced an application that reports a problem: %+v %q", r, updates)
	}
	appsSeen.Apps = map[string]appsSeenApp{app.ID: {Rebalance: true}}
	// Nor one Swarm rolled back since the observation.
	for _, state := range []string{"rollback_started", "rollback_completed", "paused"} {
		webStatus = `{"State":"` + state + `"}`
		if r := ExecuteApps(ctx, master, appsCommand("rebalance-"+state, protocol.AppRebalanceKind, protocol.AppsCommand{AppID: app.ID})); r.Status != "failed" || !strings.Contains(r.Error, "rolled back or paused") || len(updates) != 0 {
			t.Fatalf("rebalanced a service Swarm is rolling back or paused (%s): %+v %q", state, r, updates)
		}
	}
	webStatus = "null"
	for range 2 {
		if r := ExecuteApps(ctx, master, rebalance); r.Status != "succeeded" {
			t.Fatal(r)
		}
	}
	if want := []string{"service update --force --detach " + stack + "_web"}; !slices.Equal(updates, want) {
		t.Fatalf("updates %q, want %q", updates, want)
	}
	if got := appsRecord(t, master).OperationApps["rebalance"]; got != app.ID {
		t.Fatalf("rebalance names %q", got)
	}
	webOrder = "stop-first"
	if r := ExecuteApps(ctx, master, appsCommand("rebalance-2", protocol.AppRebalanceKind, protocol.AppsCommand{AppID: app.ID})); r.Status != "failed" || !strings.Contains(r.Error, "without an outage") || len(updates) != 1 {
		t.Fatalf("rebalanced copies that stop first: %+v %q", r, updates)
	}
	_ = ExecuteApps(ctx, master, appsCommand("stop", protocol.AppPowerKind, protocol.AppsCommand{AppID: app.ID, Action: protocol.AppPowerStop}))
	if r := ExecuteApps(ctx, master, appsCommand("rebalance-3", protocol.AppRebalanceKind, protocol.AppsCommand{AppID: app.ID})); r.Status != "failed" || !strings.Contains(r.Error, "start the application") {
		t.Fatalf("rebalanced a stopped application: %+v", r)
	}
}

// The host inventory's copy of the applications setting goes to the Controller, so it carries no
// password answer, for an installed, a removing or a kept application, and the record keeps them.
func TestAppsSettingForControllerRedactsPasswords(t *testing.T) {
	compose := strings.Replace(appsCompose, "    PORT: Web port\n", "    PORT: Web port\n    SECRET: {label: Secret, type: password}\n", 1) + "    environment:\n      SECRET: ${SECRET}\n"
	app := protocol.Application{ID: "app-1", Compose: compose, Settings: *appsSettings("Notes")}
	app.Settings.Answers = map[string]string{"SECRET": "kept-secret", "PORT": "8080"}
	wire := appsSettingForController(&protocol.ClusterApps{Applications: []protocol.Application{app}, Removals: []protocol.AppRemoval{{Application: app}}, Kept: []protocol.AppKept{{Application: app}}})
	for _, sent := range []protocol.Application{wire.Applications[0], wire.Removals[0].Application, wire.Kept[0].Application} {
		if sent.Settings.Answers["SECRET"] != "" || sent.Settings.Answers["PORT"] != "8080" {
			t.Fatalf("inventory answers %v", sent.Settings.Answers)
		}
	}
	if app.Settings.Answers["SECRET"] != "kept-secret" {
		t.Fatal("redacting the inventory changed the record")
	}
}

// Install again is checked as reinstall installs it: a blank password keeps the saved one.
func TestAppsDescribeKeptKeepsItsPasswords(t *testing.T) {
	ctx := context.Background()
	master, _ := appsLab(t)
	compose := strings.Replace(appsCompose, "    PORT: Web port\n", "    PORT: Web port\n    SECRET: {label: Secret, type: password}\n", 1) + "    environment:\n      SECRET: ${SECRET}\n"
	settings := appsSettings("Notes")
	settings.Answers = map[string]string{"SECRET": "pw"}
	if r := ExecuteApps(ctx, master, appsCommand("install", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: compose, Settings: settings})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	id := appsRecord(t, master).Applications[0].ID
	if r := ExecuteApps(ctx, master, appsCommand("remove", protocol.AppRemoveKind, protocol.AppsCommand{AppID: id})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	appsRemovalFinished(t, master)
	kept := appsRedacted(appsRecord(t, master).Kept[0].Application).Settings
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	required := func(form *protocol.AppForm) bool {
		return slices.ContainsFunc(form.Problems, func(p string) bool { return strings.Contains(p, "Secret") })
	}
	if form, err := appsDescribe(context.Background(), master, membership, appsRecord(t, master), protocol.AppsQuery{Compose: compose, Settings: &kept}); err != nil || !required(form) || form.Rendered != "" {
		t.Fatalf("a fresh install without the password: %+v %v", form, err)
	}
	r := ExecuteAppsRequest(ctx, master, protocol.ClusterRequest{RequestID: "kept-preview", ClusterID: "cluster-1", HostID: master.State.HostID, Action: protocol.AppsRequestDescribe, Apps: &protocol.AppsQuery{ApplicationID: id, Settings: &kept}})
	if r.Status != "succeeded" || r.Apps == nil || r.Apps.Form == nil {
		t.Fatal("Describe failed for the kept application")
	}
	form := r.Apps.Form
	if len(form.Problems) != 0 || form.Current == nil || form.Current.Answers["SECRET"] != "" || appsRenderedEnv(t, form.Rendered)["SECRET"] != "********" {
		t.Fatal("reinstall preview did not mask the saved password")
	}
}

// Install again keeps the kept folders and takes a choice only for a folder its package added since.
func TestAppsReinstallChoosesOnlyAddedFolders(t *testing.T) {
	ctx := context.Background()
	master, _ := appsLab(t)
	app := appsInstalled(t, master, "install")
	if r := ExecuteApps(ctx, master, appsCommand("remove", protocol.AppRemoveKind, protocol.AppsCommand{AppID: app.ID})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	appsRemovalFinished(t, master)
	added := strings.Replace(appsCompose, "    PORT: Web port\n", "    PORT: Web port\n    DATA: Data storage\n", 1)
	added = strings.Replace(added, `volumes: ["${CONFIG}:/config"]`, `volumes: ["${CONFIG}:/config", "${DATA}:/data"]`, 1)
	if err := changeClusterApps(ctx, master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.Kept[0].Application.Compose = added
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	settings := appsSettings("Notes")
	settings.Storage = []protocol.AppStorage{{Variable: "CONFIG", Target: "share-1"}, {Variable: "DATA", Target: protocol.AppStorageHost}}
	if r := ExecuteApps(ctx, master, appsCommand("reinstall", protocol.AppReinstallKind, protocol.AppsCommand{AppID: app.ID, Settings: settings})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	want := []protocol.AppStorage{{Variable: "CONFIG", Target: protocol.AppStorageHost}, {Variable: "DATA", Target: protocol.AppStorageHost}}
	if got := appsRecord(t, master).Applications[0].Settings.Storage; !slices.Equal(got, want) {
		t.Fatalf("storage %+v, want %+v", got, want)
	}
}

// Room in the replicated record is never made by forgetting the kept record of an application a
// recreate holds, which its rollback leaves to install again.
func TestAppsRoomSparesTheKeptRecordOfAHeldRecreate(t *testing.T) {
	ctx := context.Background()
	master, _ := appsLab(t)
	_, a, err := clusterApps(master)
	if err != nil {
		t.Fatal(err)
	}
	held := backupTestApplication("33333333-3333-4333-8333-333333333333", "Held")
	other := backupTestApplication("44444444-4444-4444-8444-444444444444", "Other")
	other.Compose += "# " + strings.Repeat("b", 20000) + "\n"
	a.Kept = []protocol.AppKept{{Application: held}, {Application: other}}
	held.BackupHold = &protocol.AppBackupHold{OperationID: "recreate-1", Since: time.Now().UTC()}
	a.Applications = append(a.Applications, held)
	fillAppsRecord(t, &a, 100, func(a protocol.ClusterApps) bool { return appsReplicaFits(master, a) == nil })
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(master)
	if err == nil {
		state.Membership.Apps = &a
		err = saveClusterPeer(master, state)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := changeClusterApps(ctx, master, "cluster-1", func(n *protocol.ClusterApps) error {
		n.Applications[len(n.Applications)-1].Compose += "# " + strings.Repeat("c", 5000) + "\n"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if kept := appsRecord(t, master).Kept; len(kept) != 1 || kept[0].Application.ID != held.ID {
		t.Fatalf("kept %+v, want only the held recreate's", kept)
	}
}

// The cap on kept records forgets the oldest one, but not the kept record of a held recreate.
func TestAppsKeptCapSparesTheKeptRecordOfAHeldRecreate(t *testing.T) {
	ctx := context.Background()
	master, _ := appsLab(t)
	app := appsInstalled(t, master, "install")
	held := backupTestApplication("33333333-3333-4333-8333-333333333333", "Held")
	if err := changeClusterApps(ctx, master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.Kept = []protocol.AppKept{{Application: held}}
		for i := 1; i < protocol.AppMaxKept; i++ {
			a.Kept = append(a.Kept, protocol.AppKept{Application: backupTestApplication(fmt.Sprintf("44444444-4444-4444-8444-%012d", i), fmt.Sprintf("Old %d", i))})
		}
		held.BackupHold = &protocol.AppBackupHold{OperationID: "recreate-1", Since: time.Now().UTC()}
		a.Applications = append(a.Applications, held)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if r := ExecuteApps(ctx, master, appsCommand("remove", protocol.AppRemoveKind, protocol.AppsCommand{AppID: app.ID})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	kept := appsRecord(t, master).Kept
	if len(kept) != protocol.AppMaxKept || kept[0].Application.ID != held.ID || kept[1].Application.ID == "44444444-4444-4444-8444-000000000001" || kept[len(kept)-1].Application.ID != app.ID {
		t.Fatalf("kept %d, first %s, second %s", len(kept), kept[0].Application.ID, kept[1].Application.ID)
	}
}
