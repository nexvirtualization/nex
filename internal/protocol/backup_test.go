// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestBackupRepositoryPreservesNFSAndRejectsLocal(t *testing.T) {
	repo := BackupRepository{
		ID: "repo-1", ClusterID: "cluster-1", Name: "Primary NFS", Kind: BackupRepoKindNFS,
		Source: NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"},
	}
	if err := repo.Valid(); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(repo)
	if err != nil || !strings.Contains(string(raw), `"source":`) {
		t.Fatalf("NFS source omitted: %s, %v", raw, err)
	}
	var decoded BackupRepository
	if err := json.Unmarshal(raw, &decoded); err != nil || decoded.Valid() != nil {
		t.Fatalf("NFS round trip: %v, %v", err, decoded.Valid())
	}
	repo.Kind = "local"
	if err := repo.Valid(); err == nil {
		t.Fatal("local destination must be refused")
	}
}

func TestBackupRepositoryTypedSources(t *testing.T) {
	base := BackupRepository{ID: "repo-1", ClusterID: "cluster-1", Name: "Offsite"}
	cases := []struct {
		kind string
		set  func(*BackupRepository)
	}{
		{BackupRepoKindSMB3, func(r *BackupRepository) {
			r.SMBSource = &SMBStorageSource{Server: "smb.example.test", Share: "backups"}
		}},
		{BackupRepoKindS3, func(r *BackupRepository) {
			r.S3Source = &BackupS3Source{Endpoint: "https://s3.example.test", Bucket: "backups", Prefix: "cluster-1"}
		}},
		{BackupRepoKindSFTP, func(r *BackupRepository) {
			r.SFTPSource = &BackupSFTPSource{Host: "sftp.example.test", Root: "/backups", HostKeySHA256: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.kind, func(t *testing.T) {
			repo := base
			repo.Kind = tc.kind
			tc.set(&repo)
			if err := repo.Valid(); err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(repo)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), `"source":`) {
				t.Fatalf("NFS source emitted for %s: %s", tc.kind, raw)
			}
			var decoded BackupRepository
			if err := json.Unmarshal(raw, &decoded); err != nil || decoded.Valid() != nil {
				t.Fatalf("round trip: %v, %v", err, decoded.Valid())
			}
			repo.Source = NFSStorageSource{Server: "nfs.example.test", Export: "/backup"}
			if repo.Valid() == nil {
				t.Fatal("mixed source kinds must be refused")
			}
		})
	}
}

func TestBackupRepositoryRejectsUnsafeRemoteSources(t *testing.T) {
	base := BackupRepository{ID: "repo-1", ClusterID: "cluster-1", Name: "Offsite"}
	s3 := base
	s3.Kind = BackupRepoKindS3
	s3.S3Source = &BackupS3Source{Endpoint: "http://s3.example.test", Bucket: "backups"}
	if s3.Valid() == nil {
		t.Fatal("S3 endpoint must use TLS")
	}
	s3.S3Source.Endpoint = "https://s3.example.test"
	s3.S3Source.Prefix = "../escape"
	if s3.Valid() == nil {
		t.Fatal("S3 prefix traversal must be refused")
	}
	sftp := base
	sftp.Kind = BackupRepoKindSFTP
	sftp.SFTPSource = &BackupSFTPSource{Host: "sftp.example.test", Root: "/backups", HostKeySHA256: ""}
	if sftp.Valid() == nil {
		t.Fatal("SFTP host key pin is required")
	}
	for name, mutate := range map[string]func(*BackupRepository){
		"S3 port out of range":         func(r *BackupRepository) { r.S3Source.Endpoint = "https://s3.example.test:99999" },
		"S3 control character":         func(r *BackupRepository) { r.S3Source.Bucket = "backups\r\nx" },
		"S3 dot prefix":                func(r *BackupRepository) { r.S3Source.Prefix = "." },
		"S3 oversized prefix":          func(r *BackupRepository) { r.S3Source.Prefix = strings.Repeat("p", 1025) },
		"S3 bad fingerprint":           func(r *BackupRepository) { r.RemoteIdentity = &BackupRemoteIdentity{Fingerprint: "NOT-HEX"} },
		"S3 oversized health":          func(r *BackupRepository) { r.Health.Error = strings.Repeat("e", 4097) },
		"S3 short certificate pin":     func(r *BackupRepository) { r.S3Source.CertificateSHA256 = strings.Repeat("a", 63) },
		"S3 uppercase certificate pin": func(r *BackupRepository) { r.S3Source.CertificateSHA256 = strings.Repeat("A", 64) },
		"S3 non-hex certificate pin":   func(r *BackupRepository) { r.S3Source.CertificateSHA256 = strings.Repeat("g", 64) },
		"SMB shell metachar in server": func(r *BackupRepository) {
			r.Kind, r.S3Source, r.SMBSource = BackupRepoKindSMB3, nil, &SMBStorageSource{Server: "evil;rm", Share: "backups"}
		},
		"SMB backtick in server": func(r *BackupRepository) {
			r.Kind, r.S3Source, r.SMBSource = BackupRepoKindSMB3, nil, &SMBStorageSource{Server: "host`id`", Share: "backups"}
		},
		"SMB pipe in server": func(r *BackupRepository) {
			r.Kind, r.S3Source, r.SMBSource = BackupRepoKindSMB3, nil, &SMBStorageSource{Server: "a|b", Share: "backups"}
		},
		"SMB dollar paren in server": func(r *BackupRepository) {
			r.Kind, r.S3Source, r.SMBSource = BackupRepoKindSMB3, nil, &SMBStorageSource{Server: "x$(y)", Share: "backups"}
		},
		"SMB control in share": func(r *BackupRepository) {
			r.Kind, r.S3Source, r.SMBSource = BackupRepoKindSMB3, nil, &SMBStorageSource{Server: "smb.example.test", Share: "b\x1b"}
		},
		"SMB slash in share": func(r *BackupRepository) {
			r.Kind, r.S3Source, r.SMBSource = BackupRepoKindSMB3, nil, &SMBStorageSource{Server: "smb.example.test", Share: "vms/share"}
		},
		"SMB quote in share": func(r *BackupRepository) {
			r.Kind, r.S3Source, r.SMBSource = BackupRepoKindSMB3, nil, &SMBStorageSource{Server: "smb.example.test", Share: `VM "Files$"`}
		},
		"SMB leading space share": func(r *BackupRepository) {
			r.Kind, r.S3Source, r.SMBSource = BackupRepoKindSMB3, nil, &SMBStorageSource{Server: "smb.example.test", Share: " backups"}
		},
		"NFS with credential": func(r *BackupRepository) {
			r.Kind, r.S3Source, r.Source = BackupRepoKindNFS, nil, NFSStorageSource{Server: "nfs.example.test", Export: "/b"}
		},
		"SFTP root control char": func(r *BackupRepository) {
			r.Kind, r.S3Source, r.SFTPSource = BackupRepoKindSFTP, nil, &BackupSFTPSource{Host: "sftp.example.test", Root: "/b\n", HostKeySHA256: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
		},
	} {
		repo := base
		repo.Kind, repo.CredentialRef = BackupRepoKindS3, "credential-1"
		repo.S3Source = &BackupS3Source{Endpoint: "https://s3.example.test", Bucket: "backups"}
		if repo.Valid() != nil {
			t.Fatalf("%s: base repository is invalid: %v", name, repo.Valid())
		}
		mutate(&repo)
		if repo.Valid() == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	smb := base
	smb.Kind, smb.SMBSource = BackupRepoKindSMB3, &SMBStorageSource{Server: "smb.example.test", Share: "VM Files$"}
	if err := smb.Valid(); err != nil {
		t.Fatalf("safe SMB share with space and $ refused: %v", err)
	}
	pinned := base
	pinned.Kind, pinned.CredentialRef = BackupRepoKindS3, "credential-1"
	pinned.S3Source = &BackupS3Source{Endpoint: "https://192.0.2.10:9000", Bucket: "backups", CertificateSHA256: strings.Repeat("0a", 32)}
	if err := pinned.Valid(); err != nil {
		t.Fatalf("pinned S3 certificate refused: %v", err)
	}
	ipv6 := base
	ipv6.Kind, ipv6.SFTPSource = BackupRepoKindSFTP, &BackupSFTPSource{Host: "fd00::1", Root: "/b", HostKeySHA256: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
	if err := ipv6.Valid(); err != nil {
		t.Fatalf("IPv6 host refused: %v", err)
	}
}

func TestValidClusterHostnameRefusesSpoofingCharacters(t *testing.T) {
	for _, name := range []string{"", " host", "host ", "host\tname", "host\x1bname", "host\u202ename", "host\u0085name", strings.Repeat("h", 201)} {
		if ValidClusterHostname(name) {
			t.Errorf("hostname %q was accepted", name)
		}
	}
	for _, name := range []string{"host-a.example.test", "rack 2 host", "hôte"} {
		if !ValidClusterHostname(name) {
			t.Errorf("hostname %q was refused", name)
		}
	}
}

func TestBackupRunManifestDigestValidation(t *testing.T) {
	run := BackupRun{OperationID: "restore-1", Kind: BackupKindRestoreNew, ClusterID: "cluster-1",
		RepositoryID: "repo-1", RecoveryPointID: "point-1", Stage: "reserved", Status: "pending",
		CreatedAt: time.Now().UTC(), ManifestSHA256: strings.Repeat("a", 64)}
	if err := run.Valid(); err != nil {
		t.Fatal(err)
	}
	run.ManifestSHA256 = "not-a-digest"
	if err := run.Valid(); err == nil {
		t.Fatal("invalid retained manifest digest was accepted")
	}
	run.ManifestSHA256 = ""
	if err := run.Valid(); err != nil {
		t.Fatalf("run without a manifest digest must remain readable for fail-closed reconciliation: %v", err)
	}
}

func TestBackupManifestRefusesIncompleteAndCorrupt(t *testing.T) {
	manifest := backupTestVMManifest(t)
	if err := manifest.Valid(); err != nil {
		t.Fatal(err)
	}
	incomplete := manifest
	incomplete.Complete = false
	if err := incomplete.Valid(); err == nil {
		t.Fatal("incomplete manifest must be refused")
	}
	failed := manifest
	failed.Success = 0
	if err := failed.Valid(); err == nil {
		t.Fatal("success=0 must be refused even when files look present")
	}
	corrupt := manifest
	corrupt.Disks[0].Filename = "../escape.qcow2"
	if err := corrupt.Valid(); err == nil {
		t.Fatal("path traversal must be refused")
	}
}

func TestBackupNowAndRestoreRequestsAreBounded(t *testing.T) {
	if err := (BackupNowRequest{RepositoryID: "repo-1"}).Valid(); err != nil {
		t.Fatal(err)
	}
	if err := (BackupNowRequest{RepositoryID: "repo-1", Consistency: BackupCaptureOnline}).Valid(); err != nil {
		t.Fatal(err)
	}
	if err := (BackupNowRequest{RepositoryID: "repo-1", Consistency: "online"}).Valid(); err == nil {
		t.Fatal("literal online must use crash/quiesced values")
	}
	restore := RestoreAsNewRequest{
		RepositoryID: "repo-1", RecoveryPointID: "point-1",
		NewVMID: "22222222-2222-4222-8222-222222222222", NewVMName: "restored", StorageID: "storage-1",
	}
	if err := restore.Valid(); err != nil {
		t.Fatal(err)
	}
	restore.NewVMName = ""
	if err := restore.Valid(); err != nil {
		t.Fatal("omitting the name uses the recorded name", err)
	}
}

func TestBackupManifestAcceptsOnlineConsistency(t *testing.T) {
	manifest := backupTestVMManifest(t)
	manifest.Consistency = BackupCaptureOnline
	if err := manifest.Valid(); err != nil {
		t.Fatal(err)
	}
}

func TestS3RegionIsValidated(t *testing.T) {
	for region, want := range map[string]bool{"": true, "eu-west-2": true, "US East": false, "eu_west": false, strings.Repeat("a", 33): false} {
		if got := validBackupS3(BackupS3Source{Endpoint: "https://s3.example.test", Bucket: "backups", Region: region}); got != want {
			t.Errorf("region %q valid=%v, want %v", region, got, want)
		}
	}
}

// A stored VM manifest encodes back to its exact bytes: the application fields never appear in it.
func TestBackupManifestVMEncodingIsUnchanged(t *testing.T) {
	stored := backupTestManifestBytes(BackupManifestVersion, `{"id":"vm-1"}`)
	var manifest BackupManifest
	if err := json.Unmarshal(stored, &manifest); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != string(stored) {
		t.Fatalf("encoding changed:\n got %s\nwant %s", raw, stored)
	}
	for _, mutate := range []func(*BackupManifest){
		func(m *BackupManifest) { m.Kind = BackupSourceApp },
		func(m *BackupManifest) { m.SourceAppID = backupTestAppID },
		func(m *BackupManifest) { m.Volumes = []BackupAppVolume{{Variable: "CONFIG"}} },
	} {
		bad := manifest
		mutate(&bad)
		if bad.Valid() == nil {
			t.Errorf("v1 manifest with application fields accepted: %+v", bad)
		}
	}
}

const backupTestAppID = "0f8fad5b-d9cb-469f-a165-70867728950e"

func backupTestApp() Application {
	return Application{
		ID:      backupTestAppID,
		Source:  AppSource{Kind: AppSourceCatalogue, CatalogueID: OfficialCatalogueID, AppID: "lidarr", Digest: strings.Repeat("d", 64), Version: "2.0"},
		Compose: "services:\n  lidarr:\n    image: example/lidarr\n",
		Settings: AppSettings{Name: "lidarr", Copies: 1, Answers: map[string]string{"PASSWORD": "secret"},
			Storage: []AppStorage{{Variable: "CONFIG", Target: AppStorageHost}, {Variable: "DATA", Target: "share-1", Path: "media"}}},
		Desired: AppRunning, Digests: map[string]string{"example/lidarr": "sha256:" + strings.Repeat("e", 64)},
		CreatedAt: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC),
	}
}

func backupTestAppManifest() BackupManifest {
	record, sum := BackupAppRecord(backupTestApp())
	return BackupManifest{
		Version: BackupManifestAppVersion, Kind: BackupSourceApp, RecoveryPointID: "point-1", RepositoryID: "repo-1",
		ClusterID: "cluster-1", PolicyID: "policy-1", CapturedAt: time.Date(2026, 11, 15, 2, 0, 0, 0, time.UTC), Consistency: BackupCaptureStopped,
		SourceAppID: backupTestAppID, SourceAppName: "lidarr", App: record, AppSHA256: sum,
		Volumes: []BackupAppVolume{{Variable: "CONFIG", Label: "Settings storage", ContainerPath: "/config", Storage: AppStorageHost,
			Filename: "volumes/config.tar", Size: 48213504, SHA256: strings.Repeat("a", 64), Files: 1832}},
		Skipped: []BackupAppSkipped{{Variable: "DATA", Label: "Music and downloads", ContainerPath: "/data", Storage: BackupAppStorageShare,
			Reason: BackupAppSkipNotSelected}},
		Complete: true, Success: 1,
	}
}

func TestBackupAppManifestValidation(t *testing.T) {
	share := BackupAppVolume{Variable: "DATA", Label: "Music", ContainerPath: "/data", Storage: BackupAppStorageShare, StorageID: "share-1",
		StorageName: "NAS", Path: "media", OperatorPath: true, Filename: "volumes/data.tar", Size: 0, SHA256: strings.Repeat("b", 64)}
	for name, tc := range map[string]struct {
		mutate func(*BackupManifest)
		ok     bool
	}{
		"valid":             {func(*BackupManifest) {}, true},
		"zero volumes":      {func(m *BackupManifest) { m.Volumes = nil }, true},
		"no skipped":        {func(m *BackupManifest) { m.Skipped = nil }, true},
		"share volume":      {func(m *BackupManifest) { m.Skipped, m.Volumes = nil, append(m.Volumes, share) }, true},
		"live with changes": {func(m *BackupManifest) { m.Consistency, m.Volumes[0].ChangedFiles = BackupCaptureOnline, 2 }, true},
		"undecided skip":    {func(m *BackupManifest) { m.Skipped[0].Reason = BackupAppSkipUndecided }, true},
		"no kind":           {func(m *BackupManifest) { m.Kind = "" }, false},
		"vm kind":           {func(m *BackupManifest) { m.Kind = "vm" }, false},
		"version 2":         {func(m *BackupManifest) { m.Version = 2 }, true},
		"VM version":        {func(m *BackupManifest) { m.Version = BackupManifestVersion }, false},
		"unknown version":   {func(m *BackupManifest) { m.Version = 5 }, false},
		"no app record":     {func(m *BackupManifest) { m.App = nil }, false},
		"app id differs":    {func(m *BackupManifest) { m.SourceAppID = "1f8fad5b-d9cb-469f-a165-70867728950e" }, false},
		"bad source app id": {func(m *BackupManifest) {
			app := backupTestApp()
			app.ID = "app-1"
			m.SourceAppID = app.ID
			m.App, m.AppSHA256 = BackupAppRecord(app)
		}, false},
		"record not an object": {func(m *BackupManifest) { m.App = json.RawMessage(`[]`); m.AppSHA256 = backupRecordSHA256(m.App) }, false},
		"record not json":      {func(m *BackupManifest) { m.App = json.RawMessage(`{`) }, false},
		"sha mismatch": {func(m *BackupManifest) {
			m.App = json.RawMessage(strings.Replace(string(m.App), `"secret"`, `"other"`, 1))
		}, false},
		"uppercase app sha":      {func(m *BackupManifest) { m.AppSHA256 = strings.ToUpper(m.AppSHA256) }, false},
		"source vm id":           {func(m *BackupManifest) { m.SourceVMID = "vm-1" }, false},
		"vm disks":               {func(m *BackupManifest) { m.Disks = []BackupDiskArtifact{{Target: "vda"}} }, false},
		"vm spec digest":         {func(m *BackupManifest) { m.SpecSHA256 = strings.Repeat("a", 64) }, false},
		"quiesced":               {func(m *BackupManifest) { m.Consistency = BackupCaptureQuiesced }, false},
		"incomplete":             {func(m *BackupManifest) { m.Complete = false }, false},
		"no capture time":        {func(m *BackupManifest) { m.CapturedAt = time.Time{} }, false},
		"bad policy id":          {func(m *BackupManifest) { m.PolicyID = "../p" }, false},
		"duplicate volume":       {func(m *BackupManifest) { m.Volumes = append(m.Volumes, m.Volumes[0]) }, false},
		"volume also skipped":    {func(m *BackupManifest) { m.Skipped[0].Variable = "CONFIG" }, false},
		"case-folded duplicate":  {func(m *BackupManifest) { m.Skipped[0].Variable = "config" }, false},
		"traversal filename":     {func(m *BackupManifest) { m.Volumes[0].Filename = "volumes/../config.tar" }, false},
		"filename outside":       {func(m *BackupManifest) { m.Volumes[0].Filename = "config.tar" }, false},
		"filename of other":      {func(m *BackupManifest) { m.Volumes[0].Filename = "volumes/data.tar" }, false},
		"absolute filename":      {func(m *BackupManifest) { m.Volumes[0].Filename = "/volumes/config.tar" }, false},
		"bad variable":           {func(m *BackupManifest) { m.Volumes[0].Variable, m.Volumes[0].Filename = "a/b", "volumes/a/b.tar" }, false},
		"uppercase volume sha":   {func(m *BackupManifest) { m.Volumes[0].SHA256 = strings.Repeat("A", 64) }, false},
		"negative size":          {func(m *BackupManifest) { m.Volumes[0].Size = -1 }, false},
		"negative files":         {func(m *BackupManifest) { m.Volumes[0].Files = -1 }, false},
		"stopped with changes":   {func(m *BackupManifest) { m.Volumes[0].ChangedFiles = 1 }, false},
		"unknown storage":        {func(m *BackupManifest) { m.Volumes[0].Storage = "nfs" }, false},
		"host with share fields": {func(m *BackupManifest) { m.Volumes[0].StorageID = "share-1" }, false},
		"share without id": {func(m *BackupManifest) {
			s := share
			s.StorageID = ""
			m.Skipped, m.Volumes = nil, append(m.Volumes, s)
		}, false},
		"bad skip reason":    {func(m *BackupManifest) { m.Skipped[0].Reason = "too-big" }, false},
		"bad container path": {func(m *BackupManifest) { m.Volumes[0].ContainerPath = "config\x00" }, false},
	} {
		t.Run(name, func(t *testing.T) {
			m := backupTestAppManifest()
			tc.mutate(&m)
			if err := m.Valid(); (err == nil) != tc.ok {
				t.Fatalf("Valid() = %v, want ok=%v", err, tc.ok)
			}
		})
	}
}

func TestBackupAppManifestRoundTripsAndSizes(t *testing.T) {
	m := backupTestAppManifest()
	m.Volumes = append(m.Volumes, BackupAppVolume{Variable: "DATA", Storage: BackupAppStorageShare, StorageID: "share-1", Path: "nex/apps/lidarr-" + backupTestAppID + "/DATA",
		Filename: "volumes/data.tar", Size: 100, SHA256: strings.Repeat("b", 64)})
	m.Skipped = nil
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var decoded BackupManifest
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if err := decoded.Valid(); err != nil {
		t.Fatalf("decoded manifest refused: %v\n%s", err, raw)
	}
	if got := decoded.SizeBytes(); got != 48213504+100 {
		t.Fatalf("SizeBytes = %d", got)
	}
}

func TestBackupAppRecordDropsTransientFields(t *testing.T) {
	app := backupTestApp()
	app.Revision, app.DeployedRevision, app.RestartRevision = 4, 3, 2
	app.PreviousDNSName = "old-name"
	app.Move = &AppMove{To: "host-b", Phase: "copying", Since: time.Now()}
	app.Leases = []AppLease{{}}
	app.Logo, app.LogoType = []byte("<svg/>"), "image/svg+xml"
	raw, sum := BackupAppRecord(app)
	var record Application
	if err := json.Unmarshal(raw, &record); err != nil {
		t.Fatal(err)
	}
	if record.Revision != 0 || record.DeployedRevision != 0 || record.RestartRevision != 0 || record.PreviousDNSName != "" ||
		record.Move != nil || record.Leases != nil {
		t.Fatalf("transient fields kept: %+v", record)
	}
	if record.Settings.Answers["PASSWORD"] != "secret" || len(record.Digests) != 1 || string(record.Logo) != "<svg/>" {
		t.Fatalf("record lost what a restore needs: %+v", record)
	}
	if digest := sha256.Sum256(raw); sum != hex.EncodeToString(digest[:]) {
		t.Fatalf("sha %s does not match the record", sum)
	}
	if app.Move == nil || app.Revision != 4 {
		t.Fatal("BackupAppRecord changed its argument")
	}
	// Answers of escaped characters can fill the manifest; the logo goes first.
	big := app
	big.Settings.Answers = map[string]string{}
	for i := range 64 {
		big.Settings.Answers["A"+strconv.Itoa(i)] = strings.Repeat("<", AppAnswerLimit)
	}
	if raw, _ := BackupAppRecord(big); strings.Contains(string(raw), `"logo`) {
		t.Fatal("logo kept in an oversized record")
	}
}

func TestBackupRecoveryPointSourceKinds(t *testing.T) {
	vm := BackupRecoveryPoint{ID: "point-1", RepositoryID: "repo-1", ClusterID: "cluster-1", SourceVMID: "vm-1", Path: "site/cluster/vms/web/point-1",
		CapturedAt: time.Now().UTC(), Consistency: BackupCaptureStopped, ManifestSHA256: strings.Repeat("a", 64)}
	app := vm
	app.SourceVMID, app.SourceKind, app.SourceAppID, app.SourceAppName = "", BackupSourceApp, backupTestAppID, "lidarr"
	app.Path = "site/cluster/apps/lidarr/point-1"
	for name, tc := range map[string]struct {
		point BackupRecoveryPoint
		ok    bool
	}{
		"vm":                 {vm, true},
		"app":                {app, true},
		"vm with app id":     {func() BackupRecoveryPoint { p := vm; p.SourceAppID = backupTestAppID; return p }(), false},
		"vm with app name":   {func() BackupRecoveryPoint { p := vm; p.SourceAppName = "lidarr"; return p }(), false},
		"unknown kind":       {func() BackupRecoveryPoint { p := vm; p.SourceKind = "vm"; return p }(), false},
		"app with vm id":     {func() BackupRecoveryPoint { p := app; p.SourceVMID = "vm-1"; return p }(), false},
		"app without app id": {func() BackupRecoveryPoint { p := app; p.SourceAppID = ""; return p }(), false},
		"app quiesced":       {func() BackupRecoveryPoint { p := app; p.Consistency = BackupCaptureQuiesced; return p }(), false},
		"app without path":   {func() BackupRecoveryPoint { p := app; p.Path = ""; return p }(), false},
		"app in old layout":  {func() BackupRecoveryPoint { p := app; p.Path = "site/cluster/lidarr/point-1"; return p }(), false},
		"app under vms":      {func() BackupRecoveryPoint { p := app; p.Path = "site/cluster/vms/lidarr/point-1"; return p }(), false},
		"vm under apps":      {func() BackupRecoveryPoint { p := vm; p.Path = "site/cluster/apps/web/point-1"; return p }(), false},
		"vm without path":    {func() BackupRecoveryPoint { p := vm; p.Path = ""; return p }(), false},
		"vm in old layout":   {func() BackupRecoveryPoint { p := vm; p.Path = "site/cluster/web/point-1"; return p }(), false},
		"vm flat":            {func() BackupRecoveryPoint { p := vm; p.Path = "point-1"; return p }(), false},
	} {
		if err := tc.point.Valid(); (err == nil) != tc.ok {
			t.Errorf("%s: Valid() = %v, want ok=%v", name, err, tc.ok)
		}
	}
	if vm.SourceKey() != "vm-1" || app.SourceKey() == backupTestAppID || app.SourceKey() != BackupAppSourceKey(backupTestAppID) {
		t.Fatalf("source keys: vm %q app %q", vm.SourceKey(), app.SourceKey())
	}
}

func TestAppBackupRequestsAndRuns(t *testing.T) {
	now := AppBackupNowRequest{AppID: backupTestAppID, RepositoryID: "repo-1", Folders: map[string]bool{"CONFIG": true, "DATA": false}}
	if err := now.Valid(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*AppBackupNowRequest){
		"bad app":    func(r *AppBackupNowRequest) { r.AppID = "app-1" },
		"no repo":    func(r *AppBackupNowRequest) { r.RepositoryID = "" },
		"quiesced":   func(r *AppBackupNowRequest) { r.Consistency = BackupCaptureQuiesced },
		"bad folder": func(r *AppBackupNowRequest) { r.Folders = map[string]bool{"a/b": true} },
		"129 folders": func(r *AppBackupNowRequest) {
			r.Folders = map[string]bool{}
			for i := range 129 {
				r.Folders["F"+strconv.Itoa(i)] = true
			}
		},
		"bad policy":   func(r *AppBackupNowRequest) { r.PolicyID = "../p" },
		"unknown mode": func(r *AppBackupNowRequest) { r.Consistency = "online" },
	} {
		bad := now
		mutate(&bad)
		if bad.Valid() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	replace := AppRestoreReplaceRequest{AppID: backupTestAppID, RepositoryID: "repo-1", RecoveryPointID: "point-1", ConfirmReplace: true}
	if err := replace.Valid(); err != nil {
		t.Fatal(err)
	}
	if unconfirmed := (AppRestoreReplaceRequest{AppID: backupTestAppID, RepositoryID: "repo-1", RecoveryPointID: "point-1"}); unconfirmed.Valid() == nil {
		t.Error("replace without confirmation accepted")
	}
	recreate := AppRestoreRecreateRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1", HostID: "host-1", Name: "lidarr 2",
		Storage: []AppStorage{{Variable: "DATA", Target: "share-1", Path: "media"}}, KeepData: []string{"CONFIG"}}
	if err := recreate.Valid(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*AppRestoreRecreateRequest){
		"no point": func(r *AppRestoreRecreateRequest) { r.RecoveryPointID = "" },
		"bad name": func(r *AppRestoreRecreateRequest) { r.Name = "a/b" },
		"bad host": func(r *AppRestoreRecreateRequest) { r.HostID = strings.Repeat("h", 129) },
		"bad storage": func(r *AppRestoreRecreateRequest) {
			r.Storage = []AppStorage{{Variable: "DATA", Target: "share-1", Path: "../x"}}
		},
		"repeated storage": func(r *AppRestoreRecreateRequest) { r.Storage = append(r.Storage, r.Storage[0]) },
		"bad keep":         func(r *AppRestoreRecreateRequest) { r.KeepData = []string{"a/b"} },
		"repeated keep":    func(r *AppRestoreRecreateRequest) { r.KeepData = []string{"CONFIG", "CONFIG"} },
	} {
		bad := recreate
		mutate(&bad)
		if bad.Valid() == nil {
			t.Errorf("%s accepted", name)
		}
	}

	run := BackupRun{OperationID: "run-1", Kind: BackupKindAppBackupNow, ClusterID: "cluster-1", AppID: backupTestAppID,
		RepositoryID: "repo-1", RecoveryPointID: "point-1", PointPath: "site/cluster/apps/lidarr/point-1", CaptureMode: BackupCaptureAuto,
		AppFolders: map[string]bool{"CONFIG": true}, Stage: "reserved", Status: "pending", CreatedAt: time.Now().UTC()}
	if err := run.Valid(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*BackupRun){
		"bad app id":       func(r *BackupRun) { r.AppID = "app-1" },
		"vm and app":       func(r *BackupRun) { r.VMID = "vm-1" },
		"quiesced app":     func(r *BackupRun) { r.CaptureMode = BackupCaptureQuiesced },
		"folders without":  func(r *BackupRun) { r.AppID = "" },
		"bad folder":       func(r *BackupRun) { r.AppFolders = map[string]bool{"a b": true} },
		"bad typed path":   func(r *BackupRun) { r.PointPath = "site/cluster/things/lidarr/point-1" },
		"path under vms":   func(r *BackupRun) { r.PointPath = "site/cluster/vms/lidarr/point-1" },
		"path of another":  func(r *BackupRun) { r.PointPath = "site/cluster/apps/lidarr/run-1" },
		"app kind, no app": func(r *BackupRun) { r.AppID, r.AppFolders = "", nil },
		"recreate request": func(r *BackupRun) { r.AppRecreate = &recreate },
		"kept data in plan": func(r *BackupRun) {
			r.AppRestore = []AppRestoreFolder{{Variable: "CONFIG", Action: AppRestoreOverwrite, Storage: AppStorageHost, HostID: "host-1", KeptData: true}}
		},
	} {
		bad := run
		mutate(&bad)
		if bad.Valid() == nil {
			t.Errorf("run %s accepted", name)
		}
	}
	// A recreate's run keeps its request, and its plan may make the application's own share folder.
	made := run
	made.Kind, made.AppFolders, made.AppRecreate = BackupKindAppRestoreRecreate, nil, &recreate
	made.AppRestore = []AppRestoreFolder{{Variable: "DATA", Action: AppRestoreNew, Storage: BackupAppStorageShare, StorageID: "share-1", Path: "nex/apps/lidarr-" + backupTestAppID + "/DATA"}}
	if err := made.Valid(); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"nex/apps/" + backupTestAppID + "/DATA", "nex/apps/lidarr-1f8fad5b-d9cb-469f-a165-70867728950e/DATA", "nex/apps/lidarr-0f8fad5b-d9cb-469f-a165-70867728950f/DATA", "nex/apps/lidarr-0f8fad5b/DATA", "nex/apps/lidarr-" + backupTestAppID + "/CONFIG", "nex/apps/../lidarr-" + backupTestAppID + "/DATA"} {
		other := made
		other.AppRestore = []AppRestoreFolder{{Variable: "DATA", Action: AppRestoreNew, Storage: BackupAppStorageShare, StorageID: "share-1", Path: path}}
		if other.Valid() == nil {
			t.Errorf("run making share folder %s accepted", path)
		}
	}
	elsewhere := made
	elsewhere.AppRestore = []AppRestoreFolder{{Variable: "DATA", Action: AppRestoreNew, Storage: BackupAppStorageShare, StorageID: "share-1", Path: "library"}}
	if elsewhere.Valid() == nil {
		t.Error("run making a share folder outside the application's own accepted")
	}
	if made.AppRecreate = (&AppRestoreRecreateRequest{}); made.Valid() == nil {
		t.Error("run with an invalid recreate request accepted")
	}
}

// The digest covers the record as stored, so a point written by an older or newer Core, whose
// record has fields this Core does not know or lacks fields it has, stays valid and keeps its
// bytes through decoding and re-encoding.
func TestBackupAppManifestDigestCoversStoredRecord(t *testing.T) {
	m := backupTestAppManifest()
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(m.App, &fields); err != nil {
		t.Fatal(err)
	}
	fields["future_field"] = json.RawMessage(`{"x":1}`)
	delete(fields, "desired")
	delete(fields, "created_at")
	m.App, _ = json.Marshal(fields)
	m.AppSHA256 = backupRecordSHA256(m.App)
	if err := m.Valid(); err != nil {
		t.Fatalf("point with a different record schema refused: %v", err)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var decoded BackupManifest
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if err := decoded.Valid(); err != nil || !strings.Contains(string(decoded.App), "future_field") {
		t.Fatalf("decoded: %v %s", err, decoded.App)
	}
	again, _ := json.Marshal(decoded)
	if string(again) != string(raw) {
		t.Fatalf("re-encoding changed the manifest:\n%s\n%s", raw, again)
	}
	app, err := decoded.Application()
	if err != nil || app.ID != backupTestAppID || app.Settings.Answers["PASSWORD"] != "secret" {
		t.Fatalf("Application() = %+v, %v", app, err)
	}
	// A stored record with whitespace hashes as encoding/json writes it.
	spaced := backupTestAppManifest()
	spaced.App = json.RawMessage(strings.Replace(string(spaced.App), `{"id":`, "{ \"id\" :", 1))
	if err := spaced.Valid(); err != nil {
		t.Fatalf("whitespace changed the digest: %v", err)
	}
}

// A backup point read may carry a recreate's choices for the same point, never with an application.
func TestAppsQueryBackupPointTakesRecreateChoices(t *testing.T) {
	choices := &AppRestoreRecreateRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1", HostID: "host-1"}
	if err := (AppsQuery{RepositoryID: "repo-1", RecoveryPointID: "point-1", Recreate: choices}).Valid(AppsRequestBackupPoint); err != nil {
		t.Fatal(err)
	}
	for name, q := range map[string]AppsQuery{
		"another point":    {RepositoryID: "repo-1", RecoveryPointID: "point-2", Recreate: choices},
		"with application": {RepositoryID: "repo-1", RecoveryPointID: "point-1", ApplicationID: backupTestAppID, Recreate: choices},
		"invalid choices":  {RepositoryID: "repo-1", RecoveryPointID: "point-1", Recreate: &AppRestoreRecreateRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1", Name: "a/b"}},
	} {
		if q.Valid(AppsRequestBackupPoint) == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestBackupManifestCBT(t *testing.T) {
	m := backupTestVMManifest(t)
	m.RecoveryPointID, m.Consistency = "root", BackupCaptureOnline
	m.CBT = &BackupCBT{Checkpoint: "cp-root", RootID: "root"}
	if err := m.Valid(); err != nil {
		t.Fatal(err)
	}
	m.RecoveryPointID = "leaf"
	*m.CBT = BackupCBT{Checkpoint: "cp-leaf", RootID: "root", ParentID: "root", ParentSHA256: strings.Repeat("d", 64), Depth: 1}
	if err := m.Valid(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*BackupManifest){
		"unsafe checkpoint": func(m *BackupManifest) { m.CBT.Checkpoint = "../checkpoint" },
		"invalid digest":    func(m *BackupManifest) { m.CBT.ParentSHA256 = "bad" },
		"negative depth":    func(m *BackupManifest) { m.CBT.Depth = -1 },
		"wrong root":        func(m *BackupManifest) { m.CBT.RootID = "another-point" },
	} {
		t.Run(name, func(t *testing.T) {
			invalid, link := m, *m.CBT
			invalid.CBT = &link
			change(&invalid)
			if err := invalid.Valid(); err == nil {
				t.Fatal("accepted invalid CBT manifest")
			}
		})
	}
	m.CBT.Depth, m.CBT.ParentID = 5, "fourth"
	if err := m.Valid(); err != nil {
		t.Fatalf("fifth increment: %v", err)
	}
	app := backupTestAppManifest()
	app.CBT = m.CBT
	if err := app.Valid(); err == nil {
		t.Fatal("accepted CBT on an application manifest")
	}
}

func backupTestVMManifest(t *testing.T) BackupManifest {
	t.Helper()
	var m BackupManifest
	if err := json.Unmarshal(backupTestManifestBytes(BackupManifestVersion, `{"id":"vm-1"}`), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// backupTestManifestBytes is a VM manifest as a repository stores it, with spec as the exact
// captured_spec bytes and spec_sha256 over them.
func backupTestManifestBytes(version int, spec string) []byte {
	sum := sha256.Sum256([]byte(spec))
	return []byte(`{"version":` + strconv.Itoa(version) + `,"recovery_point_id":"point-1","repository_id":"repo-1","cluster_id":"cluster-1",` +
		`"source_vm_id":"vm-1","captured_at":"2026-11-15T02:00:00Z","consistency":"stopped","spec_sha256":"` + hex.EncodeToString(sum[:]) +
		`","disk_identity_sha256":"` + strings.Repeat("b", 64) + `","captured_spec":` + spec +
		`,"disks":[{"target":"vda","filename":"vda.qcow2","format":"qcow2","size":1,"sha256":"` + strings.Repeat("c", 64) + `"}],"complete":true,"success":1}`)
}

// A captured spec a later struct or validation change no longer accepts keeps its point listed;
// only the restore refuses it.
func TestManifestReadSurvivesSpecStructChange(t *testing.T) {
	spec := `{"id":"vm-1","cluster_id":"cluster-1","name":"","nex_field_from_another_build":{"x":[1,2]},"cpu":{"count":0}}`
	var m BackupManifest
	if err := json.Unmarshal(backupTestManifestBytes(1, spec), &m); err != nil {
		t.Fatal(err)
	}
	if err := m.Valid(); err != nil {
		t.Fatalf("manifest refused: %v", err)
	}
	sum := sha256.Sum256([]byte(spec))
	if string(m.CapturedSpec) != spec || m.SpecSHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("captured spec not kept as stored: %s", m.CapturedSpec)
	}
	decoded, err := m.Spec()
	if err != nil || decoded.ID != "vm-1" {
		t.Fatalf("spec: %+v, %v", decoded, err)
	}
	if err := ValidateRestoreSpec(decoded); err == nil {
		t.Fatal("restore admitted a spec today's rules reject")
	}
	m.CapturedSpec = json.RawMessage(strings.Replace(spec, `"cluster-1"`, `"cluster-2"`, 1))
	if err := m.Valid(); err == nil {
		t.Fatal("changed captured spec accepted")
	}
}

// The digest covers the record compacted the way encoding/json writes it, so whitespace a
// hand-edited or differently formatted manifest adds does not change it.
func TestManifestSpecDigestIgnoresWhitespace(t *testing.T) {
	compact := `{"id":"vm-1","cluster_id":"cluster-1"}`
	raw := backupTestManifestBytes(3, compact)
	raw = []byte(strings.Replace(string(raw), compact, "{\n  \"id\": \"vm-1\",\n  \"cluster_id\": \"cluster-1\"\n}", 1))
	var m BackupManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if err := m.Valid(); err != nil {
		t.Fatalf("indented captured spec refused: %v", err)
	}
}

func TestManifestRequiresCapturedSpec(t *testing.T) {
	var m BackupManifest
	if err := json.Unmarshal(backupTestManifestBytes(3, `{"id":"vm-1"}`), &m); err != nil || m.Valid() != nil {
		t.Fatalf("plain version 3 full refused: %v, %v", err, m.Valid())
	}
	for name, spec := range map[string]json.RawMessage{"missing": nil, "null": json.RawMessage(`null`), "other VM": json.RawMessage(`{"id":"vm-2"}`)} {
		missing := m
		missing.CapturedSpec = spec
		if spec != nil {
			sum := sha256.Sum256(spec)
			missing.SpecSHA256 = hex.EncodeToString(sum[:])
		}
		if missing.Valid() == nil {
			t.Errorf("%s captured spec accepted", name)
		}
	}
}

func TestManifestRejectsUnknownVersion(t *testing.T) {
	var m BackupManifest
	if err := json.Unmarshal(backupTestManifestBytes(99, `{"id":"vm-1"}`), &m); err != nil {
		t.Fatal(err)
	}
	if m.Valid() == nil {
		t.Fatal("version 99 accepted")
	}
}

func TestPreflightRestoreReplaceRefusesUnsafeInPlace(t *testing.T) {
	req := RestoreReplaceRequest{
		RepositoryID: "repo-1", RecoveryPointID: "point-1",
		OriginalVMID: "vm-1", StorageID: "storage-1", ConfirmReplace: true,
	}
	if reason := PreflightRestoreReplaceReason("running", true); reason != "Shut down the original VM before replacing it." { // as the restore dialog says it
		t.Fatal("running original must be refused")
	}
	noConfirm := req
	noConfirm.ConfirmReplace = false
	if err := noConfirm.Valid(); err == nil {
		t.Fatal("missing confirm_replace must be refused")
	}
	if reason := PreflightRestoreReplaceReason("shut off", false); reason == "" {
		t.Fatal("missing original must be refused")
	}
	if reason := PreflightRestoreReplaceReason("shut off", true); reason != "" || req.Valid() != nil {
		t.Fatalf("safe replace refused: %s", reason)
	}
	// A VM holds at most 32 snapshots, as many as one bulk delete takes.
	for i := range 33 {
		req.SnapshotIDs = append(req.SnapshotIDs, fmt.Sprintf("snap-%d", i))
		if err := req.Valid(); (err == nil) != (i < 32) {
			t.Fatalf("%d confirmed snapshots: %v", i+1, err)
		}
	}
}

func TestProtectAndRefreshRequestsAreBounded(t *testing.T) {
	if err := (ProtectRecoveryPointRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1", Protected: true}).Valid(); err != nil {
		t.Fatal(err)
	}
	if err := (BackupRefreshRequest{RepositoryID: "repo-1"}).Valid(); err != nil {
		t.Fatal(err)
	}
}

func TestBackupDeletionConfirmation(t *testing.T) {
	if got := OrphanCleanupConfirmation(3, 1, false); got != "delete 3 backups" {
		t.Fatalf("ordinary deletion confirmation: %q", got)
	}
	if got := OrphanCleanupConfirmation(3, 1, true); got != "delete 3 backups including 1 protected" {
		t.Fatalf("protected deletion confirmation: %q", got)
	}
	if got := OrphanCleanupConfirmation(1, 1, true); got != "delete 1 backup including 1 protected" {
		t.Fatalf("single backup confirmation: %q", got)
	}
}

// The name rule makes a folder name valid on every repository kind, and a path written with
// it passes the read validation, so a tree written through one kind reads through any other.
func TestBackupNameRuleAndPointPathRoundTrip(t *testing.T) {
	for name, want := range map[string]string{
		"Rack 1":                       "Rack 1",
		`a<b>c:d"e/f\g|h?i*j`:          "a_b_c_d_e_f_g_h_i_j",
		"café":                         "caf_",
		"tab\there":                    "tab_here",
		"CON":                          "id-1",
		"con.txt":                      "id-1",
		"COM1":                         "id-1",
		"lpt9.log":                     "id-1",
		"CONSOLE":                      "CONSOLE",
		"":                             "id-1",
		"...":                          "id-1",
		" . name . ":                   "name",
		strings.Repeat("a", 70):        strings.Repeat("a", 64),
		strings.Repeat("a", 63) + " b": strings.Repeat("a", 63),
		"db[2":                         "db[2",
	} {
		got := BackupNameSegment(name, "id-1")
		if got != want {
			t.Errorf("BackupNameSegment(%q) = %q, want %q", name, got, want)
			continue
		}
		if !ValidBackupNameSegment(got) {
			t.Errorf("segment %q of %q fails the read validation", got, name)
		}
		path := BackupPointPath(name, name, "cluster-1", BackupLayoutVMs, name, "vm-1", "point-1")
		if !ValidBackupPointPath(path, "point-1") {
			t.Errorf("path %q written for %q fails the read validation", path, name)
		}
	}
	if got := BackupPointPath("", "", "cluster-1", BackupLayoutVMs, "", "vm-1", "point-1"); got != "site/cluster-1/vms/vm-1/point-1" {
		t.Errorf("empty names: %q", got)
	}
}

func TestBackupPointPathLayout(t *testing.T) {
	for _, tc := range []struct{ kind, name, want string }{
		{BackupLayoutVMs, "web", "Lab/Rack 1/vms/web/point-1"},
		{BackupLayoutApps, "lidarr", "Lab/Rack 1/apps/lidarr/point-1"},
		{BackupLayoutVMs, "apps", "Lab/Rack 1/vms/apps/point-1"},
		{BackupLayoutApps, "vms", "Lab/Rack 1/apps/vms/point-1"},
		{BackupLayoutApps, "", "Lab/Rack 1/apps/id-1/point-1"},
	} {
		got := BackupPointPath("Lab", "Rack 1", "cluster-1", tc.kind, tc.name, "id-1", "point-1")
		if got != tc.want {
			t.Errorf("%s %q: %q, want %q", tc.kind, tc.name, got, tc.want)
		}
		if !ValidBackupPointPath(got, "point-1") {
			t.Errorf("%q fails the read validation", got)
		}
	}
	// Only <site>/<cluster>/vms|apps/<name>/<point> is read: the flat and four-segment layouts
	// of earlier builds are refused.
	for _, path := range []string{"", "point-1", "s/p/v/point-1", "s/p/apps/point-1", "s/p/things/a/point-1", "s/p/Apps/a/point-1",
		"s/p/VMS/v/point-1", "s/p/apps/a/point-2", "s/p/apps/a/b/point-1", "s/p/apps/CON/point-1", "s/apps/a/point-1/x",
		"s/CON/vms/v/point-1", "s/a:b/vms/v/point-1", "s/ p/vms/v/point-1", "s/p./vms/v/point-1", "/p/vms/v/point-1",
		"s/../vms/v/point-1", "s/p/vms/v/point-1/", "s/" + strings.Repeat("a", 65) + "/vms/v/point-1"} {
		if ValidBackupPointPath(path, "point-1") {
			t.Errorf("%q accepted", path)
		}
	}
}

// A point's ID is its folder name: the UTC time, then a digest of the creating operation, so the
// same operation and time always name the same folder and the name is a valid point ID.
func TestBackupPointID(t *testing.T) {
	at := time.Date(2026, 11, 30, 21, 4, 5, 999, time.FixedZone("AEST", 10*3600))
	id := BackupPointID(at, "bso-0123456789abcdef0123456789ab")
	if !strings.HasPrefix(id, "20261130T110405Z-") || len(id) != len("20261130T110405Z-")+12 || !ValidSnapshotOperationID(id) {
		t.Fatalf("point ID %q", id)
	}
	if again := BackupPointID(at.UTC(), "bso-0123456789abcdef0123456789ab"); again != id {
		t.Fatalf("same slot named %q then %q", id, again)
	}
	if other := BackupPointID(at, "backup-AbC_-9"); other == id || !ValidSnapshotOperationID(other) {
		t.Fatalf("another operation named %q", other)
	}
	if path := BackupPointPath("Lab", "Rack 1", "cluster-1", BackupLayoutVMs, "web", "vm-1", id); !ValidBackupPointPath(path, id) {
		t.Fatalf("%q fails the read validation", path)
	}
	// A peer capture must carry the dated ID of its own operation, never an undated or foreign one.
	if !BackupPointIDOf(id, "bso-0123456789abcdef0123456789ab") || BackupPointIDOf(id, "backup-AbC_-9") ||
		BackupPointIDOf("bso-0123456789abcdef0123456789ab", "bso-0123456789abcdef0123456789ab") || BackupPointIDOf("", "") {
		t.Fatal("BackupPointIDOf accepted a point ID that is not its operation's")
	}
}
