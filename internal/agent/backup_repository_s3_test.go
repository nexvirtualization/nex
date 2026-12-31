// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// This fake exercises the Core client contract; it is not evidence for a real S3 service's durability or fencing.
type fakeS3 struct {
	mu                         sync.Mutex
	objects                    map[string][]byte
	ignoreConditional          bool
	uploads                    map[string]map[int][]byte
	aborts                     int
	failPart                   bool
	ignoreMultipartConditional bool
	multipartStarts            int
	denyManifestPut            bool
	rejectArtifactPut          bool
	ignoreConditionalDelete    bool
	listPage                   int
	blockArtifactPutOnce       atomic.Bool
	blockArtifactCompleteOnce  atomic.Bool
	artifactPutEntered         chan struct{}
	releaseArtifactPut         chan struct{}
	onRequest                  func(*http.Request)
	denyGet                    string
	denyDelete                 string
	client                     *http.Client
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	key := strings.TrimPrefix(r.URL.Path, "/backups/")
	if f.onRequest != nil {
		f.onRequest(r)
	}
	if strings.HasSuffix(key, "/disk.qcow2") &&
		(r.Method == http.MethodPut && !r.URL.Query().Has("uploadId") && f.blockArtifactPutOnce.CompareAndSwap(true, false) ||
			r.Method == http.MethodPost && r.URL.Query().Has("uploadId") && f.blockArtifactCompleteOnce.CompareAndSwap(true, false)) {
		close(f.artifactPutEntered)
		<-f.releaseArtifactPut
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.URL.Query().Has("uploads") && r.Method == http.MethodGet {
		w.Header().Set("Content-Type", "application/xml")
		_, _ = io.WriteString(w, "<ListMultipartUploadsResult><IsTruncated>false</IsTruncated>")
		for k := range f.uploads {
			if strings.HasPrefix(k, r.URL.Query().Get("prefix")) {
				_, _ = io.WriteString(w, "<Upload><Key>"+fakeS3XMLText(k)+"</Key><UploadId>test-upload</UploadId></Upload>")
			}
		}
		_, _ = io.WriteString(w, "</ListMultipartUploadsResult>")
		return
	}
	if r.URL.Query().Has("uploads") && r.Method == http.MethodPost {
		f.multipartStarts++
		if f.uploads == nil {
			f.uploads = map[string]map[int][]byte{}
		}
		f.uploads[key] = map[int][]byte{}
		w.Header().Set("Content-Type", "application/xml")
		_, _ = io.WriteString(w, "<InitiateMultipartUploadResult><Bucket>backups</Bucket><Key>"+fakeS3XMLText(key)+"</Key><UploadId>test-upload</UploadId></InitiateMultipartUploadResult>")
		return
	}
	if r.URL.Query().Has("uploadId") {
		switch r.Method {
		case http.MethodPut:
			if f.failPart {
				s3TestError(w, http.StatusBadRequest, "InvalidPart")
				return
			}
			part, _ := strconv.Atoi(r.URL.Query().Get("partNumber"))
			body, _ := fakeS3Body(r)
			f.uploads[key][part] = body
			w.Header().Set("ETag", "\"part\"")
		case http.MethodPost:
			if _, exists := f.objects[key]; exists && r.Header.Get("If-None-Match") == "*" && !f.ignoreMultipartConditional {
				s3TestError(w, http.StatusPreconditionFailed, "PreconditionFailed")
				return
			}
			parts := f.uploads[key]
			var numbers []int
			for n := range parts {
				numbers = append(numbers, n)
			}
			sort.Ints(numbers)
			var body []byte
			for _, n := range numbers {
				body = append(body, parts[n]...)
			}
			f.objects[key] = body
			delete(f.uploads, key)
			w.Header().Set("Content-Type", "application/xml")
			_, _ = io.WriteString(w, "<CompleteMultipartUploadResult><Bucket>backups</Bucket><Key>"+fakeS3XMLText(key)+"</Key><ETag>\"complete\"</ETag></CompleteMultipartUploadResult>")
		case http.MethodDelete:
			delete(f.uploads, key)
			f.aborts++
			w.WriteHeader(http.StatusNoContent)
		}
		return
	}
	if r.URL.Query().Has("list-type") {
		f.serveList(w, r.URL.Query())
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if key == f.denyGet {
			s3TestError(w, http.StatusForbidden, "AccessDenied")
			return
		}
		if body, ok := f.objects[key]; ok {
			w.Header().Set("ETag", fakeS3ETag(body))
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			_, _ = w.Write(body)
		} else {
			s3TestError(w, http.StatusNotFound, "NoSuchKey")
		}
	case http.MethodPut:
		if strings.HasSuffix(key, "/manifest.json") && f.denyManifestPut {
			s3TestError(w, http.StatusForbidden, "AccessDenied")
			return
		}
		if f.rejectArtifactPut && strings.HasSuffix(key, "/disk.qcow2") {
			s3TestError(w, http.StatusRequestEntityTooLarge, "EntityTooLarge")
			return
		}
		if old, ok := f.objects[key]; ok && r.Header.Get("If-Match") != "" && r.Header.Get("If-Match") != fakeS3ETag(old) {
			s3TestError(w, http.StatusPreconditionFailed, "PreconditionFailed")
			return
		}
		if _, ok := f.objects[key]; ok && r.Header.Get("If-None-Match") == "*" && !f.ignoreConditional {
			s3TestError(w, http.StatusPreconditionFailed, "PreconditionFailed")
			return
		}
		body, _ := io.ReadAll(r.Body)
		f.objects[key] = body
	case http.MethodDelete:
		if key == f.denyDelete {
			s3TestError(w, http.StatusForbidden, "AccessDenied")
			return
		}
		if body, ok := f.objects[key]; ok && r.Header.Get("If-Match") != "" &&
			r.Header.Get("If-Match") != fakeS3ETag(body) && !f.ignoreConditionalDelete {
			s3TestError(w, http.StatusPreconditionFailed, "PreconditionFailed")
			return
		}
		delete(f.objects, key)
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func TestS3ForeignPointDeleteResumesAfterManifestIsRemoved(t *testing.T) {
	s, fake, repo := testS3Registration(t, "shared")
	repo.SiteName = "site-a"
	repo.CredentialRef = readableRemoteCredential(t, s, protocol.BackupRepoKindS3)
	repo.RemoteIdentity = &protocol.BackupRemoteIdentity{Fingerprint: sha256Hex([]byte(repo.S3Source.Endpoint + "\nbackups\nshared"))}
	b := saveSharedKindRepository(t, s, repo).(*s3BackupStorage)
	payload := []byte("foreign disk")
	manifest := testS3Manifest(payload)
	manifest.ClusterID = "cluster-other"
	point := testBackupPointPath(manifest.ClusterID, manifest.RecoveryPointID)
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	disk := b.pointKey(point, "disk.qcow2")
	fake.mu.Lock()
	fake.objects[b.pointKey(point, "manifest.json")] = raw
	fake.objects[disk] = payload
	fake.denyDelete = disk
	fake.mu.Unlock()

	cmd := orphanCommand("delete-foreign", pointDeleteRequest([]string{manifest.RecoveryPointID}, 0, false))
	req := BackupRequest{Command: &cmd}
	if response := acceptBackupRequest(t.Context(), s, req); response.Err == nil {
		t.Fatalf("cleanup should report an interrupted delete: %+v", response)
	}
	record, err := loadOrphanCleanup(s, cmd.OperationID)
	if err != nil || record.Status != "running" || len(record.Points) != 1 || record.Points[0].Status != "pending" {
		t.Fatalf("delete was not kept for retry: %+v, %v", record, err)
	}
	if _, _, err = b.StatPoint(t.Context(), point); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the manifest still appears in the repository: %v", err)
	}
	if raw, err := b.Read(t.Context(), point+"/disk.qcow2", 128); err != nil || !bytes.Equal(raw, payload) {
		t.Fatalf("the interrupted delete should have left the payload: %q, %v", raw, err)
	}
	fake.mu.Lock()
	fake.denyDelete = ""
	fake.objects[b.pointKey(point, "manifest.json")] = raw
	fake.mu.Unlock()
	selected := protocol.BackupRecoveryPoint{RepositoryID: repo.ID, Path: point, ManifestSHA256: record.Points[0].ManifestSHA256}
	bound := context.WithValue(t.Context(), selectedBackupPoint{}, selected)
	var refused backupRefusal
	if err := b.Sweep(bound, path.Dir(point)); !errors.As(err, &refused) {
		t.Fatalf("sweeping a published point with a stale delete marker: %v", err)
	}
	if _, _, err := b.StatPoint(t.Context(), point); err != nil {
		t.Fatalf("the published point was damaged by the sweep: %v", err)
	}
	fake.mu.Lock()
	delete(fake.objects, b.pointKey(point, "manifest.json"))
	fake.mu.Unlock()

	cleanups, err := pendingForeignBackupCleanups(s)
	if err != nil || len(cleanups) != 1 || cleanups[0].OperationID != cmd.OperationID {
		t.Fatalf("the Core pass could not find the saved command: %+v, %v", cleanups, err)
	}
	// A crash after the worker finishes, before the owner settles the receipt, is also resumed.
	if response := acceptBackupRequestUnrecorded(t.Context(), s, BackupRequest{Command: &cleanups[0]}); response.Err != nil || response.Result == nil || response.Result.Status != "succeeded" {
		t.Fatalf("retry did not finish the original delete: %+v", response)
	}
	if _, err := b.Read(t.Context(), point+"/disk.qcow2", 128); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("payload survived the retry: %v", err)
	}
	cleanups, err = pendingForeignBackupCleanups(s)
	if err != nil || len(cleanups) != 1 || cleanups[0].OperationID != cmd.OperationID {
		t.Fatalf("the completed cleanup no longer has a recoverable receipt: %+v, %v", cleanups, err)
	}
	if response := acceptBackupRequest(t.Context(), s, BackupRequest{Command: &cleanups[0]}); response.Err != nil || response.Result == nil || response.Result.Status != "succeeded" {
		t.Fatalf("Core did not settle the original request: %+v", response)
	}
	if cleanups, err := pendingForeignBackupCleanups(s); err != nil || len(cleanups) != 0 {
		t.Fatalf("the completed request is still queued: %+v, %v", cleanups, err)
	}
}

// serveList answers ListObjectsV2 with delimiter folding and continuation pages of listPage items.
func (f *fakeS3) serveList(w http.ResponseWriter, query url.Values) {
	prefix, delimiter, after := query.Get("prefix"), query.Get("delimiter"), query.Get("continuation-token")
	var keys []string
	for k := range f.objects {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	type item struct {
		name   string
		folder bool
	}
	var items []item
	for _, k := range keys {
		if i := strings.Index(k[len(prefix):], delimiter); delimiter != "" && i >= 0 {
			if folder := k[:len(prefix)+i+len(delimiter)]; len(items) == 0 || items[len(items)-1].name != folder {
				items = append(items, item{folder, true})
			}
			continue
		}
		items = append(items, item{k, false})
	}
	start := 0
	for start < len(items) && after != "" && items[start].name <= after {
		start++
	}
	items = items[start:]
	limit := f.listPage
	if limit == 0 {
		limit = 1000
	}
	truncated := len(items) > limit
	if truncated {
		items = items[:limit]
	}
	w.Header().Set("Content-Type", "application/xml")
	_, _ = io.WriteString(w, "<ListBucketResult><IsTruncated>"+strconv.FormatBool(truncated)+"</IsTruncated>")
	if truncated {
		_, _ = io.WriteString(w, "<NextContinuationToken>"+fakeS3XMLText(items[len(items)-1].name)+"</NextContinuationToken>")
	}
	for _, it := range items {
		if it.folder {
			_, _ = io.WriteString(w, "<CommonPrefixes><Prefix>"+fakeS3XMLText(it.name)+"</Prefix></CommonPrefixes>")
			continue
		}
		_, _ = io.WriteString(w, "<Contents><Key>"+fakeS3XMLText(it.name)+"</Key><Size>"+strconv.Itoa(len(f.objects[it.name]))+
			"</Size><LastModified>2026-01-02T03:04:05.000Z</LastModified></Contents>")
	}
	_, _ = io.WriteString(w, "</ListBucketResult>")
}

func fakeS3XMLText(text string) string {
	var escaped bytes.Buffer
	_ = xml.EscapeText(&escaped, []byte(text))
	return escaped.String()
}

func fakeS3ETag(body []byte) string {
	sum := sha256.Sum256(body)
	return "\"" + hex.EncodeToString(sum[:]) + "\""
}

func fakeS3Body(r *http.Request) ([]byte, error) {
	if !strings.Contains(r.Header.Get("Content-Encoding"), "aws-chunked") {
		return io.ReadAll(r.Body)
	}
	reader := bufio.NewReader(r.Body)
	var body bytes.Buffer
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return nil, err
		}
		sizeHex := strings.SplitN(strings.TrimSpace(line), ";", 2)[0]
		size, err := strconv.ParseInt(sizeHex, 16, 64)
		if err != nil {
			return nil, err
		}
		if size == 0 {
			return body.Bytes(), nil
		}
		if _, err := io.CopyN(&body, reader, size); err != nil {
			return nil, err
		}
		if _, err := reader.ReadString('\n'); err != nil {
			return nil, err
		}
	}
}

func s3TestError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, "<Error><Code>"+code+"</Code></Error>")
}

func testS3Storage(t *testing.T) (*s3BackupStorage, *fakeS3) {
	t.Helper()
	fake := &fakeS3{objects: map[string][]byte{}}
	server := httptest.NewTLSServer(fake)
	fake.client = server.Client()
	t.Cleanup(server.Close)
	repo := protocol.BackupRepository{ID: "repo-1", ClusterID: "cluster-1", Name: "Test", Kind: protocol.BackupRepoKindS3,
		S3Source: &protocol.BackupS3Source{Endpoint: server.URL, Bucket: "backups", Prefix: "cluster-1"}, CredentialRef: "key-1"}
	storage := &s3BackupStorage{s: seedBackupMaster(t), repo: repo, root: "cluster-1/",
		client: s3.New(s3.Options{Region: "us-east-1", BaseEndpoint: aws.String(server.URL), UsePathStyle: true,
			HTTPClient: server.Client(), Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
				return aws.Credentials{AccessKeyID: "test-key", SecretAccessKey: "test-secret"}, nil
			})})}
	if err := saveClusterBackupRepositories(storage.s, clusterBackupRepositoriesState{Repositories: map[string]protocol.BackupRepository{repo.ID: repo}}); err != nil {
		t.Fatal(err)
	}
	// Listener addresses can be reused within a suite, but a new fake endpoint has
	// never proven its multipart profile, regardless of an earlier fixture's cache.
	proofKey := storage.multipartProofKey()
	s3MultipartProof.Delete(proofKey)
	t.Cleanup(func() { s3MultipartProof.Delete(proofKey) })
	return storage, fake
}

func TestS3CoreRegistrationAndTestUsePrivateReceipt(t *testing.T) {
	s := seedBackupMaster(t)
	fake := &fakeS3{objects: map[string][]byte{}}
	server := httptest.NewTLSServer(fake)
	t.Cleanup(server.Close)
	previous := newBackupS3Client
	newBackupS3Client = func(options s3.Options) *s3.Client {
		options.HTTPClient = server.Client()
		return s3.New(options)
	}
	t.Cleanup(func() { newBackupS3Client = previous })
	handoff := protocol.StorageCredentialHandoff{Offer: protocol.StorageCredentialOffer{
		RequestID: "credential-1", RegistrationRequestID: "backup-credential:s3:register-1",
		ClusterID: s.State.ClusterID, HostID: s.State.HostID, RepositoryID: "repo-1", ExpiresAt: time.Now().Add(time.Minute),
	}, Credentials: protocol.StorageCredentials{Username: "test-key", Secret: "test-secret"}}
	receipt, err := saveCredentialHandoff(s, handoff)
	if err != nil {
		t.Fatal(err)
	}
	repo := protocol.BackupRepository{ID: "repo-1", ClusterID: s.State.ClusterID, Name: "Test", SiteName: "Site", Kind: protocol.BackupRepoKindS3,
		S3Source: &protocol.BackupS3Source{Endpoint: server.URL, Bucket: "backups", Prefix: "cluster-1"}, CredentialRef: receipt.Receipt}
	if _, err := prepareBackupRepositoryForRegistration(context.Background(), s, repo, "wrong-operation", "", nil); err == nil {
		t.Fatal("wrong registration operation resolved private credential")
	}
	prepared, err := prepareBackupRepositoryForRegistration(context.Background(), s, repo, "register-1", "", nil)
	if err != nil || prepared.RemoteIdentity == nil {
		t.Fatalf("prepare: %#v %v", prepared.RemoteIdentity, err)
	}
	if !preparedBackupRepositoryMatches(repo, prepared) {
		t.Fatal("prepared S3 identity rejected")
	}
	saved, err := upsertClusterBackupRepositoryPrepared(s, repo, prepared, false, nil)
	if err != nil || saved.RemoteIdentity == nil || saved.MountPath != "" {
		t.Fatalf("save: %#v %v", saved, err)
	}
	if listed, err := ListClusterBackupRepositories(s); err != nil || len(listed) != 1 ||
		listed[0].Health.Status != "online" || listed[0].Access.Status != "ok" ||
		!listed[0].Access.Readable || !listed[0].Access.Writable {
		t.Fatalf("health and access right after registration: %#v %v", listed, err)
	}
	backend, err := openBackupRepositoryStorage(s, saved)
	if err != nil || backend.Verify(context.Background()) != nil {
		t.Fatalf("open: %v", err)
	}
	if _, _, err := backend.StatPoint(context.Background(), testBackupPointPath("cluster-1", "point-absent")); !os.IsNotExist(err) {
		t.Fatalf("missing point: %v", err)
	}
	if checked, err := TestClusterBackupRepositoryAccess(s, saved.ID); err != nil || checked.Access.Status != "ok" {
		t.Fatalf("test access: %#v %v", checked.Access, err)
	}
	replayed, err := prepareBackupRepositoryForRegistration(context.Background(), s, repo, "register-1", "", nil)
	if err != nil || *replayed.RemoteIdentity != *saved.RemoteIdentity {
		t.Fatalf("exact replay: %#v %v", replayed.RemoteIdentity, err)
	}
	adopted, err := prepareBackupRepositoryForAdoption(context.Background(), s, saved, nil)
	if err != nil || !preparedBackupRepositoryMatches(saved, adopted) {
		t.Fatalf("adoption: %#v %v", adopted, err)
	}
	wrong := saved
	wrong.RemoteIdentity = &protocol.BackupRemoteIdentity{Fingerprint: strings.Repeat("0", 64)}
	if _, err := prepareS3BackupRepository(context.Background(), s, wrong, handoff.Credentials); err == nil {
		t.Fatal("wrong durable identity accepted")
	}
}

func writeS3Stage(t *testing.T, payload []byte) string {
	t.Helper()
	stage := filepath.Join(t.TempDir(), "disk.qcow2")
	if err := os.WriteFile(stage, payload, 0600); err != nil {
		t.Fatal(err)
	}
	return stage
}

// publishDeniedS3Point uploads a point's artifacts and intent while the final
// manifest PUT is denied, then allows it again.
func publishDeniedS3Point(t *testing.T, b *s3BackupStorage, fake *fakeS3, payload []byte) protocol.BackupManifest {
	t.Helper()
	manifest := testS3Manifest(payload)
	fake.denyManifestPut = true
	if _, err := b.Publish(context.Background(), testBackupPointPath("cluster-1", manifest.RecoveryPointID), manifest, map[string]string{"disk.qcow2": writeS3Stage(t, payload)}); err == nil {
		t.Fatal("initial final denial missing")
	}
	fake.denyManifestPut = false
	return manifest
}

func testS3Manifest(payload []byte) protocol.BackupManifest {
	digest := sha256.Sum256(payload)
	return protocol.BackupManifest{Version: protocol.BackupManifestVersion, RecoveryPointID: "point-1", RepositoryID: "repo-1",
		ClusterID: "cluster-1", SourceVMID: "vm-1", CapturedAt: time.Now().UTC(), Consistency: protocol.BackupCaptureStopped,
		SpecSHA256: sha256Hex(testVM1Spec), CapturedSpec: testVM1Spec, DiskIdentitySHA256: strings.Repeat("b", 64), Complete: true, Success: 1,
		Disks: []protocol.BackupDiskArtifact{{Target: "vda", Filename: "disk.qcow2", Format: "qcow2", Size: int64(len(payload)), SHA256: hex.EncodeToString(digest[:])}}}
}

func catalogS3Point(t *testing.T, b *s3BackupStorage, manifest protocol.BackupManifest) {
	t.Helper()
	catalogS3PointAt(t, b, testBackupPointPath("cluster-1", manifest.RecoveryPointID), manifest)
}

func catalogS3PointAt(t *testing.T, b *s3BackupStorage, pointPath string, manifest protocol.BackupManifest) {
	t.Helper()
	if err := writeClusterBackupRepositories(b.s, clusterBackupRepositoriesState{Repositories: map[string]protocol.BackupRepository{b.repo.ID: b.repo}}); err != nil {
		t.Fatal(err)
	}
	_, digest, err := b.StatPoint(context.Background(), pointPath)
	if err != nil {
		t.Fatal(err)
	}
	point := protocol.BackupRecoveryPoint{ID: manifest.RecoveryPointID, Path: testBackupPointPath(manifest.ClusterID, manifest.RecoveryPointID), RepositoryID: b.repo.ID,
		ClusterID: manifest.ClusterID, SourceVMID: manifest.SourceVMID, CapturedAt: manifest.CapturedAt,
		Consistency: manifest.Consistency, ManifestSHA256: digest}
	if pointPath != manifest.RecoveryPointID {
		point.Path = pointPath
	}
}

func TestS3BackupPublicationAndCorruption(t *testing.T) {
	b, fake := testS3Storage(t)
	ctx := context.Background()
	if err := b.Probe(ctx); err != nil {
		t.Fatal(err)
	}
	identity := b.remoteIdentity()
	b.repo.RemoteIdentity = &identity
	payload := []byte("standalone disk bytes")
	manifest := testS3Manifest(payload)
	stage := writeS3Stage(t, payload)
	if _, err := b.Publish(ctx, testBackupPointPath("cluster-1", manifest.RecoveryPointID), manifest, map[string]string{"disk.qcow2": stage}); err != nil {
		t.Fatal(err)
	}
	catalogS3Point(t, b, manifest)
	if _, err := b.Publish(ctx, testBackupPointPath("cluster-1", manifest.RecoveryPointID), manifest, map[string]string{"disk.qcow2": stage}); err != nil {
		t.Fatalf("exact retry: %v", err)
	}
	if _, digest, err := b.StatPoint(ctx, testBackupPointPath("cluster-1", manifest.RecoveryPointID)); err != nil || digest == "" {
		t.Fatalf("stat: %v", err)
	}
	if err := b.CopyPoint(ctx, testBackupPointPath("cluster-1", manifest.RecoveryPointID), t.TempDir(), manifest); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	fake.objects[b.pointKey(testBackupPointPath("cluster-1", manifest.RecoveryPointID), "disk.qcow2")] = []byte("corrupt")
	fake.mu.Unlock()
	if _, _, err := b.StatPoint(ctx, testBackupPointPath("cluster-1", manifest.RecoveryPointID)); err == nil {
		t.Fatal("corrupt artifact accepted")
	}
	if _, err := b.Publish(ctx, testBackupPointPath("cluster-1", manifest.RecoveryPointID), manifest, map[string]string{"disk.qcow2": stage}); err == nil {
		t.Fatal("corrupt existing point accepted")
	}
}

func TestS3CopyArtifactsCreatesRestoreDirectory(t *testing.T) {
	b, _ := testS3Storage(t)
	ctx := context.Background()
	payload := []byte("restorable disk")
	manifest := testS3Manifest(payload)
	stage := writeS3Stage(t, payload)
	if _, err := b.Publish(ctx, testBackupPointPath("cluster-1", manifest.RecoveryPointID), manifest, map[string]string{"disk.qcow2": stage}); err != nil {
		t.Fatal(err)
	}
	localDir := filepath.Join(t.TempDir(), "backup-restore", "restore-operation")
	if err := b.CopyPoint(ctx, testBackupPointPath("cluster-1", manifest.RecoveryPointID), localDir, manifest); err != nil {
		t.Fatalf("copy into fresh restore directory: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(localDir, "disk.qcow2"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("restored artifact: %v", err)
	}
	if err := b.CopyPoint(ctx, testBackupPointPath("cluster-1", manifest.RecoveryPointID), localDir, manifest); err != nil {
		t.Fatalf("exact restore copy retry: %v", err)
	}
	if err := os.WriteFile(filepath.Join(localDir, "disk.qcow2"), []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := b.CopyPoint(ctx, testBackupPointPath("cluster-1", manifest.RecoveryPointID), localDir, manifest); err != nil {
		t.Fatalf("corrupt local copy recovery: %v", err)
	}
	got, err = os.ReadFile(filepath.Join(localDir, "disk.qcow2"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("recovered artifact: %v", err)
	}
}

func TestS3BackupIncompleteCollisionAndIdentity(t *testing.T) {
	b, fake := testS3Storage(t)
	ctx := context.Background()
	if err := b.Verify(ctx); err != nil {
		t.Fatal(err)
	}
	manifest := testS3Manifest([]byte("disk"))
	raw, _ := json.Marshal(manifest)
	fake.mu.Lock()
	fake.objects[b.pointKey(testBackupPointPath("cluster-1", manifest.RecoveryPointID), "manifest.json")] = raw
	fake.mu.Unlock()
	if _, _, err := b.StatPoint(ctx, testBackupPointPath("cluster-1", manifest.RecoveryPointID)); err == nil {
		t.Fatal("incomplete point accepted")
	}
	if _, err := b.Publish(ctx, testBackupPointPath("cluster-1", manifest.RecoveryPointID), manifest, nil); err == nil {
		t.Fatal("incomplete collision accepted")
	}
	wrong := protocol.BackupRemoteIdentity{Fingerprint: strings.Repeat("0", 64)}
	b.repo.RemoteIdentity = &wrong
	if err := b.Verify(ctx); err == nil {
		t.Fatal("wrong repository identity accepted")
	}
	if err := b.Probe(ctx); err == nil {
		t.Fatal("wrong identity probed")
	}
}

func TestS3ProbeRejectsMissingConditionalCreate(t *testing.T) {
	b, fake := testS3Storage(t)
	fake.ignoreConditional = true
	if err := b.Probe(context.Background()); err == nil {
		t.Fatal("unconditional overwrite accepted")
	}
}

func TestS3ProbeRejectsMissingConditionalDelete(t *testing.T) {
	b, fake := testS3Storage(t)
	fake.ignoreConditionalDelete = true
	if err := b.Probe(context.Background()); err == nil {
		t.Fatal("unconditional delete accepted")
	}
}

func TestS3ProbeRejectsMissingMultipartConditionalCreate(t *testing.T) {
	b, fake := testS3Storage(t)
	fake.ignoreMultipartConditional = true
	if err := b.Probe(context.Background()); err == nil {
		t.Fatal("unconditional multipart overwrite accepted")
	}
}

func TestS3ProbeCachesMultipartProofUntilExpiry(t *testing.T) {
	b, fake := testS3Storage(t)
	ctx := context.Background()
	if err := b.Probe(ctx); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	first := fake.multipartStarts
	fake.mu.Unlock()
	if first != 2 {
		t.Fatalf("first probe started %d multipart uploads", first)
	}
	reopened := *b
	if err := reopened.Probe(ctx); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	second := fake.multipartStarts
	fake.mu.Unlock()
	if second != first {
		t.Fatalf("routine probe repeated multipart transfer: %d -> %d", first, second)
	}
	s3MultipartProof.Store(b.multipartProofKey(), time.Now().Add(-s3MultipartProofMaxAge-time.Second))
	if err := reopened.ensureMultipartProfile(ctx); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	third := fake.multipartStarts
	fake.mu.Unlock()
	if third != first+2 {
		t.Fatalf("expired proof was not revalidated: %d -> %d", first, third)
	}
	fake.mu.Lock()
	fake.ignoreConditional = true
	fake.mu.Unlock()
	if err := reopened.Probe(ctx); err == nil {
		t.Fatal("degraded routine probe passed")
	}
	if _, ok := s3MultipartProof.Load(b.multipartProofKey()); ok {
		t.Fatal("failed routine probe retained profile proof")
	}
	fake.mu.Lock()
	fake.ignoreConditional = false
	fake.mu.Unlock()
	if err := reopened.ensureMultipartProfile(ctx); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	fourth := fake.multipartStarts
	fake.mu.Unlock()
	if fourth != third+2 {
		t.Fatalf("failed health probe did not force revalidation: %d -> %d", third, fourth)
	}
}

func TestS3BackupRefusesRestrictedAuthority(t *testing.T) {
	b, fake := testS3Storage(t)
	if err := b.Verify(context.Background()); err != nil {
		t.Fatal(err)
	}
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(b.s)
	if err == nil {
		state.Restricted = &clusterRestrictedRecord{Kind: clusterRestrictedSuperseded, Reason: clusterSupersededReason, Since: time.Now().UTC()}
		err = saveClusterPeer(b.s, state)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	stage := writeS3Stage(t, []byte("disk"))
	if _, err := b.Publish(context.Background(), testBackupPointPath("cluster-1", "point-1"), testS3Manifest([]byte("disk")), map[string]string{"disk.qcow2": stage}); err == nil {
		t.Fatal("restricted writer published")
	}
	fake.mu.Lock()
	_, published := fake.objects[b.pointKey(testBackupPointPath("cluster-1", "point-1"), "manifest.json")]
	fake.mu.Unlock()
	if published {
		t.Fatal("restricted writer left a published manifest")
	}
}

func TestS3MultipartFailureAbortsAndRetryPublishes(t *testing.T) {
	b, fake := testS3Storage(t)
	ctx := context.Background()
	payload := make([]byte, 5<<20+1)
	for i := range payload {
		payload[i] = byte(i)
	}
	manifest := testS3Manifest(payload)
	stage := writeS3Stage(t, payload)
	fake.mu.Lock()
	fake.failPart = true
	fake.mu.Unlock()
	if _, err := b.Publish(ctx, testBackupPointPath("cluster-1", manifest.RecoveryPointID), manifest, map[string]string{"disk.qcow2": stage}); err == nil {
		t.Fatal("failed multipart published")
	}
	fake.mu.Lock()
	aborted, pending := fake.aborts, len(fake.uploads)
	_, published := fake.objects[b.pointKey(testBackupPointPath("cluster-1", manifest.RecoveryPointID), "manifest.json")]
	fake.failPart = false
	fake.mu.Unlock()
	if aborted == 0 || pending != 0 || published {
		t.Fatalf("multipart failure not cleaned: aborts=%d pending=%d published=%t", aborted, pending, published)
	}
	if _, err := b.Publish(ctx, testBackupPointPath("cluster-1", manifest.RecoveryPointID), manifest, map[string]string{"disk.qcow2": stage}); err != nil {
		fake.mu.Lock()
		size := len(fake.objects[b.pointKey(testBackupPointPath("cluster-1", manifest.RecoveryPointID), "disk.qcow2")])
		pending := len(fake.uploads)
		fake.mu.Unlock()
		t.Fatalf("multipart retry: %v size=%d pending=%d", err, size, pending)
	}
	if _, _, err := b.StatPoint(ctx, testBackupPointPath("cluster-1", manifest.RecoveryPointID)); err != nil {
		t.Fatal(err)
	}
}

func TestS3ArtifactUploadReportsProgressAtSDKBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name string
		size int
	}{
		{"multipart", 5<<20 + 1},
		{"single PUT", 1024},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, fake := testS3Storage(t)
			payload := make([]byte, tc.size)
			local := writeS3Stage(t, payload)
			const runID = "s3-run"
			progress := vmhost.NewTransferProgress(runID)
			t.Cleanup(func() {
				relayPeerBackupProgress(runID, &clusterBackupPeerResponse{Result: protocol.Result{Status: "succeeded"}})
			})
			ctx, cancel := context.WithTimeout(vmhost.WithTransferProgress(context.Background(), progress), 5*time.Second)
			defer cancel()
			requests, advance := make(chan string), make(chan struct{}, 1)
			fake.onRequest = func(r *http.Request) {
				if !strings.HasSuffix(r.URL.Path, "/disk.qcow2") {
					return
				}
				var operation string
				switch {
				case r.Method == http.MethodPut && (!r.URL.Query().Has("uploadId") || r.URL.Query().Get("partNumber") == "1"):
					operation = "upload"
				case r.Method == http.MethodPost && r.URL.Query().Has("uploadId"):
					operation = "complete"
				case r.Method == http.MethodGet:
					operation = "readback"
				default:
					return
				}
				select {
				case requests <- operation:
				case <-ctx.Done():
					return
				}
				select {
				case <-advance:
				case <-ctx.Done():
				}
			}
			done := make(chan error, 1)
			go func() { done <- b.putArtifact(ctx, "point-1", "disk.qcow2", local, int64(tc.size), sha256Hex(payload)) }()
			check := func(operation, phase, stage string, total int64) {
				t.Helper()
				select {
				case got := <-requests:
					if got != operation {
						t.Fatalf("S3 operation = %s, want %s", got, operation)
					}
				case err := <-done:
					t.Fatalf("upload finished before %s: %v", operation, err)
				case <-ctx.Done():
					t.Fatalf("did not reach S3 %s: %v", operation, ctx.Err())
				}
				got, ok := progress.Snapshot()
				if !ok || got.Valid() != nil || got.Phase != phase || got.Stage != stage || got.TotalBytes != total {
					t.Fatalf("progress during S3 %s = %+v", operation, got)
				}
				if stage != "" && (got.DoneBytes != 0 || got.BytesPerSecond != 0) {
					t.Fatalf("S3 %s claims byte progress while waiting for the service: %+v", operation, got)
				}
				relayPeerBackupProgress(runID, &clusterBackupPeerResponse{
					Result: protocol.Result{OperationID: runID, Status: "pending"}, Progress: &got,
				})
				if page := backupRunPageProgress([]protocol.BackupRun{{OperationID: runID}}); len(page) != 1 || page[0] != got {
					t.Fatalf("cluster run page progress = %+v, want %+v", page, got)
				}
				advance <- struct{}{}
			}
			check("upload", protocol.BackupProgressUpload, "", int64(tc.size))
			if tc.size > 5<<20 {
				check("complete", protocol.BackupProgressUpload, protocol.BackupProgressS3Finalize, 0)
			}
			check("readback", protocol.BackupProgressVerify, protocol.BackupProgressS3Readback, int64(tc.size))
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if got, _ := progress.Snapshot(); got.Stage != protocol.BackupProgressS3Readback || got.DoneBytes != int64(tc.size) {
				t.Fatalf("completed readback = %+v", got)
			}
		})
	}
}

func TestS3MultipartFinalizationCanBeCancelled(t *testing.T) {
	b, fake := testS3Storage(t)
	const name = "disk.qcow2"
	payload := make([]byte, 5<<20+1)
	local := writeS3Stage(t, payload)
	entered, release := stallS3(fake, func(r *http.Request) bool {
		return r.Method == http.MethodPost && r.URL.Query().Has("uploadId")
	})
	defer close(release)
	progress := vmhost.NewTransferProgress("s3-run")
	ctx, cancel := context.WithCancel(vmhost.WithTransferProgress(context.Background(), progress))
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- b.putArtifact(ctx, "point-1", name, local, int64(len(payload)), sha256Hex(payload)) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("multipart completion did not begin")
	}
	if got, _ := progress.Snapshot(); got.Stage != protocol.BackupProgressS3Finalize {
		t.Fatalf("blocked completion = %+v", got)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled completion returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancellation left multipart completion waiting for S3")
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.aborts == 0 || len(fake.uploads) != 0 {
		t.Fatalf("cancelled multipart cleanup: aborts=%d pending=%d", fake.aborts, len(fake.uploads))
	}
}

// Pruning, protection, rebuild and publication can reuse the artifact verification
// performed before commit without downloading the artifacts again.
func TestS3MetadataOperationsSkipArtifactDownloads(t *testing.T) {
	b, fake := testS3Storage(t)
	var downloads atomic.Int32
	fake.onRequest = func(r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/disk.qcow2") {
			downloads.Add(1)
		}
	}
	ctx := context.Background()
	payload := []byte("disk bytes")
	manifest := testS3Manifest(payload)
	stage := writeS3Stage(t, payload)
	digest, err := b.Publish(ctx, testBackupPointPath("cluster-1", manifest.RecoveryPointID), manifest, map[string]string{"disk.qcow2": stage})
	if err != nil {
		t.Fatal(err)
	}
	if got := downloads.Load(); got != 1 {
		t.Fatalf("publication downloaded the artifact %d times", got)
	}
	if _, got, err := b.StatPoint(ctx, testBackupPointPath("cluster-1", manifest.RecoveryPointID)); err != nil || got != digest {
		t.Fatalf("stat: %s %v", got, err)
	}
	if err := b.SetProtected(ctx, testBackupPointPath("cluster-1", manifest.RecoveryPointID), false); err != nil {
		t.Fatal(err)
	}
	if err := b.Delete(ctx, testBackupPointPath("cluster-1", manifest.RecoveryPointID)); err != nil {
		t.Fatal(err)
	}
	if got := downloads.Load(); got != 1 {
		t.Fatalf("metadata operations downloaded the artifact %d more times", got-1)
	}
}

func TestS3ClientTimesOutStalledResponse(t *testing.T) {
	stalled := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-stalled }))
	t.Cleanup(server.Close)
	t.Cleanup(func() { close(stalled) })
	oldTimeout, oldClient := s3BackupReadTimeout, newBackupS3Client
	s3BackupReadTimeout = 200 * time.Millisecond
	newBackupS3Client = func(options s3.Options) *s3.Client {
		trusted := server.Client().Transport.(*http.Transport).TLSClientConfig
		options.HTTPClient = options.HTTPClient.(*awshttp.BuildableClient).WithTransportOptions(func(t *http.Transport) { t.TLSClientConfig = trusted })
		options.RetryMaxAttempts = 1
		return s3.New(options)
	}
	t.Cleanup(func() { s3BackupReadTimeout, newBackupS3Client = oldTimeout, oldClient })
	repo := protocol.BackupRepository{ID: "repo-1", ClusterID: "cluster-1", Name: "Test", Kind: protocol.BackupRepoKindS3,
		S3Source: &protocol.BackupS3Source{Endpoint: server.URL, Bucket: "backups", Prefix: "cluster-1"}, CredentialRef: "key-1"}
	b, err := newS3BackupStorageWithCredential(seedBackupMaster(t), repo, protocol.StorageCredentials{Username: "k", Secret: "s"})
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	if _, err := b.List(context.Background(), ""); err == nil || time.Since(started) > 5*time.Second {
		t.Fatalf("stalled S3 response was not bounded: %v after %s", err, time.Since(started))
	}
}

// A response can wait behind a slow upload. Only a lack of progress should time out the connection.
func TestS3ConnectionFailsOnlyWithoutProgress(t *testing.T) {
	oldTimeout := s3BackupReadTimeout
	s3BackupReadTimeout = 60 * time.Millisecond
	t.Cleanup(func() { s3BackupReadTimeout = oldTimeout })
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	conn := progressConn{local, s3BackupReadTimeout}
	response := make(chan error, 1)
	go func() {
		_, err := conn.Read(make([]byte, 1))
		response <- err
	}()
	go io.Copy(io.Discard, remote)
	for until := time.Now().Add(200 * time.Millisecond); time.Now().Before(until); time.Sleep(20 * time.Millisecond) {
		if _, err := conn.Write([]byte("part")); err != nil {
			t.Fatal("progressing upload failed:", err)
		}
		select {
		case err := <-response:
			t.Fatal("response read timed out during a progressing upload:", err)
		default:
		}
	}
	select {
	case err := <-response:
		if err == nil {
			t.Fatal("silent connection returned data")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("silent connection was not bounded")
	}
}

func publishS3TestPoint(t *testing.T, b *s3BackupStorage, payload []byte) protocol.BackupManifest {
	t.Helper()
	manifest := testS3Manifest(payload)
	stage := writeS3Stage(t, payload)
	if _, err := b.Publish(context.Background(), testBackupPointPath("cluster-1", manifest.RecoveryPointID), manifest, map[string]string{"disk.qcow2": stage}); err != nil {
		t.Fatal(err)
	}
	return manifest
}

func testS3Registration(t *testing.T, prefix string) (*Store, *fakeS3, protocol.BackupRepository) {
	t.Helper()
	fake, endpoint := testS3Endpoint(t)
	s := seedBackupMaster(t)
	return s, fake, protocol.BackupRepository{ID: "repo-1", ClusterID: s.State.ClusterID, Name: "Test", Kind: protocol.BackupRepoKindS3,
		S3Source: &protocol.BackupS3Source{Endpoint: endpoint, Bucket: "backups", Prefix: prefix}, CredentialRef: "key-1"}
}

// testS3Endpoint serves a fake bucket "backups" that every new S3 client reaches.
func testS3Endpoint(t *testing.T) (*fakeS3, string) {
	t.Helper()
	fake := &fakeS3{objects: map[string][]byte{}}
	server := httptest.NewTLSServer(fake)
	t.Cleanup(server.Close)
	previous := newBackupS3Client
	newBackupS3Client = func(options s3.Options) *s3.Client {
		options.HTTPClient = server.Client()
		return s3.New(options)
	}
	t.Cleanup(func() { newBackupS3Client = previous })
	return fake, server.URL
}

var testS3Credential = protocol.StorageCredentials{Username: "test-key", Secret: "test-secret"}

// Registering a prefix that already holds another cluster's points, a stray owner
// marker or another repository succeeds and leaves the data in place. "." may not
// alias the bucket root, and a prefix over 512 bytes could overflow the S3 key limit.
func TestS3RegistrationAcceptsPopulatedPrefix(t *testing.T) {
	s, fake, repo := testS3Registration(t, "cluster-1")
	ctx := context.Background()
	foreign := testS3Manifest([]byte("disk"))
	foreign.ClusterID = "cluster-other"
	raw, _ := json.Marshal(foreign)
	existing := map[string][]byte{
		"cluster-1/.nex-owner.json":                         []byte(`{"repository":"repo-old","cluster":"cluster-other"}`),
		"cluster-1/site/other/vms/vm/point-1/manifest.json": raw,
		"cluster-1/site/other/vms/vm/point-1/disk.qcow2":    []byte("disk"),
	}
	for key, body := range existing {
		fake.objects[key] = body
	}
	prepared, err := prepareS3BackupRepository(ctx, s, repo, testS3Credential)
	if err != nil {
		t.Fatalf("populated prefix refused: %v", err)
	}
	endpoint := repo.S3Source.Endpoint
	if want := sha256Hex([]byte(endpoint + "\nbackups\ncluster-1")); prepared.RemoteIdentity == nil || prepared.RemoteIdentity.Fingerprint != want {
		t.Fatalf("identity is not the endpoint, bucket and prefix: %+v", prepared.RemoteIdentity)
	}
	nested := repo
	nested.ID, nested.S3Source = "repo-2", &protocol.BackupS3Source{Endpoint: endpoint, Bucket: "backups", Prefix: "cluster-1/site/other"}
	if _, err := prepareS3BackupRepository(ctx, s, nested, testS3Credential); err != nil {
		t.Fatalf("nested prefix refused: %v", err)
	}
	fake.mu.Lock()
	for key, body := range existing {
		if !bytes.Equal(fake.objects[key], body) {
			t.Errorf("registration changed %s", key)
		}
	}
	fake.mu.Unlock()
	dot := repo
	dot.ID, dot.S3Source = "repo-3", &protocol.BackupS3Source{Endpoint: endpoint, Bucket: "backups", Prefix: "."}
	if _, err := prepareS3BackupRepository(ctx, s, dot, testS3Credential); !errors.Is(err, ErrBackupInvalid) {
		t.Fatalf("dot prefix registered: %v", err)
	}
	long := repo
	long.ID, long.S3Source = "repo-4", &protocol.BackupS3Source{Endpoint: endpoint, Bucket: "backups", Prefix: strings.Repeat("a", protocol.BackupS3PrefixMaxBytes+1)}
	if _, err := prepareS3BackupRepository(ctx, s, long, testS3Credential); !errors.Is(err, ErrBackupInvalid) {
		t.Fatalf("over-long prefix registered: %v", err)
	}
	long.S3Source.Prefix = strings.Repeat("a", protocol.BackupS3PrefixMaxBytes)
	if _, err := prepareS3BackupRepository(ctx, s, long, testS3Credential); err != nil {
		t.Fatalf("maximum-length prefix refused: %v", err)
	}
}

// Member dispatch prepares an adopted repository on every request.
// Reuse the multipart proof to avoid repeating the upload.
func TestS3AdoptionReusesMultipartProof(t *testing.T) {
	s, fake, repo := testS3Registration(t, "cluster-1")
	ctx := context.Background()
	prepared, err := prepareS3BackupRepository(ctx, s, repo, testS3Credential)
	if err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	registered := fake.multipartStarts
	fake.mu.Unlock()
	for range 2 {
		if _, err := prepareS3BackupRepository(ctx, s, prepared, testS3Credential); err != nil {
			t.Fatal(err)
		}
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.multipartStarts != registered {
		t.Fatalf("adoption repeated the multipart probe: %d -> %d", registered, fake.multipartStarts)
	}
}

// After the caller's deadline, abort the probe upload with a fresh context
// so S3 doesn't keep billing for leftover parts.
func TestS3ProbeAbortsInterruptedMultipart(t *testing.T) {
	b, fake := testS3Storage(t)
	s3MultipartProof.Store(b.multipartProofKey(), time.Now().Add(-s3MultipartProofMaxAge-time.Second))
	var interrupted atomic.Bool
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fake.onRequest = func(r *http.Request) {
		if r.Method == http.MethodPut && r.URL.Query().Has("partNumber") {
			interrupted.Store(true)
			cancel()
		}
	}
	if err := b.Probe(ctx); err == nil {
		t.Fatal("interrupted probe passed")
	}
	if !interrupted.Load() {
		t.Fatal("probe did not exercise interrupted multipart revalidation")
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.uploads) != 0 {
		t.Fatalf("interrupted probe leaked multipart uploads: %d", len(fake.uploads))
	}
}

// Reconciliation aborts multipart uploads left by a crashed publisher
// but treats a foreign artifact under the point as a conflict.
func TestS3AbortIncompleteAbortsOrphanMultipart(t *testing.T) {
	b, fake := testS3Storage(t)
	ctx := context.Background()
	payload := []byte("disk")
	manifest := testS3Manifest(payload)
	stage := writeS3Stage(t, payload)
	fake.denyManifestPut = true
	if _, err := b.Publish(ctx, testBackupPointPath("cluster-1", manifest.RecoveryPointID), manifest, map[string]string{"disk.qcow2": stage}); err == nil {
		t.Fatal("denied publication succeeded")
	}
	fake.mu.Lock()
	fake.denyManifestPut = false
	fake.uploads = map[string]map[int][]byte{b.pointKey(testBackupPointPath("cluster-1", manifest.RecoveryPointID), "firmware.bin"): {1: []byte("part")}}
	fake.mu.Unlock()
	if err := b.Abort(ctx, testBackupPointPath("cluster-1", manifest.RecoveryPointID)); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.uploads) != 0 {
		t.Fatal("orphan multipart upload survived reconciliation")
	}
}

// Check for conflicting objects before uploading. A failed manifest read
// cannot establish that the manifest is absent.
func TestS3PublishReportsConflictsAndMarkerReadErrors(t *testing.T) {
	b, fake := testS3Storage(t)
	ctx := context.Background()
	payload := []byte("disk")
	manifest := testS3Manifest(payload)
	stage := writeS3Stage(t, payload)
	artifact := b.pointKey(testBackupPointPath("cluster-1", manifest.RecoveryPointID), "disk.qcow2")
	var uploads atomic.Int32
	fake.onRequest = func(r *http.Request) {
		if r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/disk.qcow2") {
			uploads.Add(1)
		}
	}
	if err := b.Verify(ctx); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	fake.objects[artifact] = []byte("othr")
	fake.mu.Unlock()
	if _, err := b.Publish(ctx, testBackupPointPath("cluster-1", manifest.RecoveryPointID), manifest, map[string]string{"disk.qcow2": stage}); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("conflicting artifact: %v", err)
	}
	if uploads.Load() != 0 {
		t.Fatal("conflicting artifact was re-uploaded")
	}
	fake.mu.Lock()
	fake.denyGet = b.pointKey(testBackupPointPath("cluster-1", manifest.RecoveryPointID), "manifest.json")
	fake.mu.Unlock()
	if _, _, err := b.StatPoint(ctx, testBackupPointPath("cluster-1", manifest.RecoveryPointID)); err == nil || errors.Is(err, ErrBackupConflict) || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("an unreadable manifest was treated as absent: %v", err)
	}
}

func TestS3PublishReportsProviderRefusal(t *testing.T) {
	b, fake := testS3Storage(t)
	payload := []byte("disk the provider refuses")
	stage := writeS3Stage(t, payload)
	fake.rejectArtifactPut = true
	_, err := b.Publish(context.Background(), testBackupPointPath("cluster-1", "point-1"), testS3Manifest(payload), map[string]string{"disk.qcow2": stage})
	if err == nil || !strings.Contains(err.Error(), "upload disk.qcow2 to S3") || !strings.Contains(err.Error(), "EntityTooLarge") {
		t.Fatalf("provider refusal is not in the error: %v", err)
	}
}

func TestS3ClientSignsWithConfiguredRegion(t *testing.T) {
	previous := newBackupS3Client
	t.Cleanup(func() { newBackupS3Client = previous })
	var regions []string
	newBackupS3Client = func(options s3.Options) *s3.Client {
		regions = append(regions, options.Region)
		return s3.New(options)
	}
	for _, region := range []string{"", "eu-west-2"} {
		repo := protocol.BackupRepository{ID: "repo-1", ClusterID: "cluster-1", Name: "Test", Kind: protocol.BackupRepoKindS3, CredentialRef: "key-1",
			S3Source: &protocol.BackupS3Source{Endpoint: "https://s3.example.test", Bucket: "backups", Region: region}}
		credential := protocol.StorageCredentials{Username: "key", Secret: "secret"}
		if _, err := newS3BackupStorageWithCredential(seedBackupMaster(t), repo, credential); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(regions, []string{"us-east-1", "eu-west-2"}) {
		t.Fatalf("signing regions %v", regions)
	}
}

func TestS3ProtectsMaximumLengthPointID(t *testing.T) {
	b, _ := testS3Storage(t)
	ctx := context.Background()
	if err := b.Probe(ctx); err != nil {
		t.Fatal(err)
	}
	identity := b.remoteIdentity()
	b.repo.RemoteIdentity = &identity
	payload := []byte("disk")
	manifest := testS3Manifest(payload)
	manifest.RecoveryPointID = strings.Repeat("a", 64)
	stage := writeS3Stage(t, payload)
	if _, err := b.Publish(ctx, testBackupPointPath("cluster-1", manifest.RecoveryPointID), manifest, map[string]string{"disk.qcow2": stage}); err != nil {
		t.Fatal(err)
	}
	if err := b.SetProtected(ctx, testBackupPointPath("cluster-1", manifest.RecoveryPointID), true); err != nil {
		t.Fatal(err)
	}
	if protected, err := backupPointProtected(ctx, b, testBackupPointPath("cluster-1", manifest.RecoveryPointID)); err != nil || !protected {
		t.Fatalf("maximum-length marker unreadable: %t %v", protected, err)
	}
}

// A repository whose credential cannot be read (the sealing key was lost) is reported on its
// own, the others keep being probed, and registering the same repository again recovers it.
func TestUnreadableBackupCredentialAffectsOnlyThatRepositoryAndCanBeReplaced(t *testing.T) {
	s := seedBackupMaster(t)
	server := httptest.NewTLSServer(&fakeS3{objects: map[string][]byte{}})
	t.Cleanup(server.Close)
	previous := newBackupS3Client
	newBackupS3Client = func(options s3.Options) *s3.Client {
		options.HTTPClient = server.Client()
		return s3.New(options)
	}
	t.Cleanup(func() { newBackupS3Client = previous })
	t.Cleanup(func() { waitBackupUpkeep(s) })
	register := func(id, prefix, request string) protocol.BackupRepository {
		t.Helper()
		receipt, err := saveCredentialHandoff(s, protocol.StorageCredentialHandoff{Offer: protocol.StorageCredentialOffer{
			RequestID: "cred-" + request, RegistrationRequestID: "backup-credential:s3:" + request,
			ClusterID: s.State.ClusterID, HostID: s.State.HostID, RepositoryID: id, ExpiresAt: time.Now().Add(time.Minute),
		}, Credentials: protocol.StorageCredentials{Username: "key", Secret: "secret"}})
		if err != nil {
			t.Fatal(err)
		}
		repo := protocol.BackupRepository{ID: id, ClusterID: s.State.ClusterID, Name: id, SiteName: "Site", Kind: protocol.BackupRepoKindS3,
			S3Source: &protocol.BackupS3Source{Endpoint: server.URL, Bucket: "backups", Prefix: prefix}, CredentialRef: receipt.Receipt}
		prepared, err := prepareBackupRepositoryForRegistration(context.Background(), s, repo, request, "", nil)
		if err != nil {
			t.Fatalf("prepare %s: %v", id, err)
		}
		saved, err := upsertClusterBackupRepositoryPrepared(s, repo, prepared, false, nil)
		if err != nil {
			t.Fatalf("register %s: %v", id, err)
		}
		return saved
	}
	broken := register("a-broken", "one", "register-1")
	// Replacing the key makes the sealed receipt unreadable; the next receipt uses the new key.
	if err := os.WriteFile(filepath.Join(s.dir, "backup-credential-key", "key.cred"), append([]byte("sealed:"), make([]byte, 32)...), 0600); err != nil {
		t.Fatal(err)
	}
	good := register("b-good", "two", "register-2")
	health := func(id string) protocol.BackupRepositoryHealth {
		t.Helper()
		repo, err := GetClusterBackupRepository(s, id)
		if err != nil {
			t.Fatal(err)
		}
		return repo.Health
	}
	if err := probeClusterBackupRepositories(context.Background(), s, time.Second); err != nil {
		t.Fatalf("one unreadable credential aborted the probe pass: %v", err)
	}
	if h := health("a-broken"); h.Status != "offline" || !strings.Contains(h.Error, "register the repository again") {
		t.Fatalf("unreadable repository health = %+v", h)
	}
	if h := health("b-good"); h.Status != "online" || !h.ObservedAt.After(good.Health.ObservedAt) {
		t.Fatalf("other repository was not probed: %+v", h)
	}
	// Replacing a credential this host can still read stays refused.
	swapped := good
	swapped.CredentialRef = "someone-elses-receipt"
	if _, err := prepareBackupRepositoryForRegistration(context.Background(), s, swapped, "register-3", "", nil); !errors.Is(err, ErrBackupCredentialInUse) {
		t.Fatalf("readable credential was replaced: %v", err)
	}
	recovered := register("a-broken", "one", "register-4")
	if recovered.CredentialRef == broken.CredentialRef || *recovered.RemoteIdentity != *broken.RemoteIdentity || !recovered.CreatedAt.Equal(broken.CreatedAt) {
		t.Fatalf("recovery changed identity: %+v", recovered)
	}
	if recovered.LastHealthTransition == nil || recovered.LastHealthTransition.Status != "recovered" ||
		!recovered.LastHealthTransition.At.Equal(recovered.Health.ObservedAt) {
		t.Fatalf("credential recovery did not retain the authenticated health transition: %+v", recovered.LastHealthTransition)
	}
	if err := probeClusterBackupRepositories(context.Background(), s, time.Second); err != nil {
		t.Fatal(err)
	}
	if h := health("a-broken"); h.Status != "online" {
		t.Fatalf("recovered repository health = %+v", h)
	}
}

// requireMembershipFree fails when Membership cannot take clusterPeerMu while a
// request to the service is stalled, which is how a hung bucket would hold the cluster.
func requireMembershipFree(t *testing.T, s *Store, release chan struct{}) {
	t.Helper()
	member := make(chan struct{})
	go func() { Membership(s); close(member) }()
	select {
	case <-member:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("Membership blocked on clusterPeerMu during S3 I/O")
	}
}

// stallS3 blocks the first request that matches until release is closed.
func stallS3(fake *fakeS3, match func(*http.Request) bool) (entered, release chan struct{}) {
	entered, release = make(chan struct{}), make(chan struct{})
	var once atomic.Bool
	fake.onRequest = func(r *http.Request) {
		if match(r) && once.CompareAndSwap(false, true) {
			close(entered)
			<-release
		}
	}
	return entered, release
}

func TestS3DeleteRemovesObjectsWithoutClusterPeerLock(t *testing.T) {
	b, fake := testS3Storage(t)
	manifest := publishS3TestPoint(t, b, []byte("disk bytes"))
	catalogS3Point(t, b, manifest)
	entered, release := stallS3(fake, func(r *http.Request) bool {
		return r.Method == http.MethodDelete && strings.HasSuffix(r.URL.Path, "/disk.qcow2")
	})
	done := make(chan error, 1)
	go func() {
		done <- b.Delete(context.Background(), testBackupPointPath("cluster-1", manifest.RecoveryPointID))
	}()
	<-entered
	requireMembershipFree(t, b.s, release)
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestS3SetProtectedReadsMarkerWithoutClusterPeerLock(t *testing.T) {
	b, fake := testS3Storage(t)
	manifest := publishS3TestPoint(t, b, []byte("disk bytes"))
	entered, release := stallS3(fake, func(r *http.Request) bool {
		return r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/manifest.json")
	})
	done := make(chan error, 1)
	go func() {
		done <- b.SetProtected(context.Background(), testBackupPointPath("cluster-1", manifest.RecoveryPointID), true)
	}()
	<-entered
	requireMembershipFree(t, b.s, release)
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if protected, err := backupPointProtected(context.Background(), b, testBackupPointPath("cluster-1", manifest.RecoveryPointID)); err != nil || !protected {
		t.Fatalf("point not protected: %v %v", protected, err)
	}
}

func TestS3AbortRemovesUploadsWithoutClusterPeerLock(t *testing.T) {
	b, fake := testS3Storage(t)
	manifest := publishDeniedS3Point(t, b, fake, []byte("unpublished disk bytes"))
	entered, release := stallS3(fake, func(r *http.Request) bool {
		return r.Method == http.MethodDelete && strings.HasSuffix(r.URL.Path, "/disk.qcow2")
	})
	done := make(chan error, 1)
	go func() {
		done <- b.Abort(context.Background(), testBackupPointPath("cluster-1", manifest.RecoveryPointID))
	}()
	<-entered
	requireMembershipFree(t, b.s, release)
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestS3PublishVerifiesCommittedPointWithoutClusterPeerLock(t *testing.T) {
	b, fake := testS3Storage(t)
	var committed atomic.Bool
	entered, release := stallS3(fake, func(r *http.Request) bool {
		if r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/manifest.json") {
			committed.Store(true)
		}
		return r.Method == http.MethodHead && strings.HasSuffix(r.URL.Path, "/disk.qcow2") && committed.Load()
	})
	payload := []byte("disk bytes")
	done := make(chan error, 1)
	go func() {
		_, err := b.Publish(context.Background(), testBackupPointPath("cluster-1", "point-1"), testS3Manifest(payload), map[string]string{"disk.qcow2": writeS3Stage(t, payload)})
		done <- err
	}()
	<-entered
	requireMembershipFree(t, b.s, release)
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestS3StatPointReportsDamagedPointAndDeleteClearsIt(t *testing.T) {
	b, fake := testS3Storage(t)
	ctx := context.Background()
	payload := []byte("disk bytes")
	good := publishS3TestPoint(t, b, payload)
	damaged := testS3Manifest(payload)
	damaged.RecoveryPointID = "point-2"
	if _, err := b.Publish(ctx, testBackupPointPath("cluster-1", damaged.RecoveryPointID), damaged, map[string]string{"disk.qcow2": writeS3Stage(t, payload)}); err != nil {
		t.Fatal(err)
	}
	catalogS3Point(t, b, good)
	catalogS3Point(t, b, damaged)
	fake.mu.Lock()
	delete(fake.objects, b.pointKey(testBackupPointPath("cluster-1", damaged.RecoveryPointID), "disk.qcow2"))
	fake.mu.Unlock()
	var report backupPointDamaged
	if _, _, err := b.StatPoint(ctx, testBackupPointPath("cluster-1", damaged.RecoveryPointID)); !errors.As(err, &report) {
		t.Fatalf("damaged point was not reported: %v", err)
	}
	if _, _, err := b.StatPoint(ctx, testBackupPointPath("cluster-1", good.RecoveryPointID)); err != nil {
		t.Fatalf("damaged point affected another: %v", err)
	}
	if err := b.Delete(ctx, testBackupPointPath("cluster-1", damaged.RecoveryPointID)); err != nil {
		t.Fatalf("damaged point could not be cleared: %v", err)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	for key := range fake.objects {
		if strings.Contains(key, "/"+damaged.RecoveryPointID+"/") {
			t.Fatalf("damaged point left %s", key)
		}
	}
}

func TestS3CopyArtifactsRefusesRelativeDirWithoutCreatingIt(t *testing.T) {
	b, _ := testS3Storage(t)
	manifest := publishS3TestPoint(t, b, []byte("disk bytes"))
	relative := "relative-s3-restore-" + t.Name()
	t.Cleanup(func() { _ = os.RemoveAll(relative) })
	if err := b.CopyPoint(context.Background(), testBackupPointPath("cluster-1", manifest.RecoveryPointID), relative, manifest); !errors.Is(err, ErrBackupInvalid) {
		t.Fatalf("relative directory accepted: %v", err)
	}
	if _, err := os.Stat(relative); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("relative directory was created: %v", err)
	}
}

func TestS3ListShowsFoldersFilesAndPages(t *testing.T) {
	b, fake := testS3Storage(t)
	ctx := context.Background()
	fake.listPage = 2
	var continued atomic.Int32
	fake.onRequest = func(r *http.Request) {
		if r.URL.Query().Has("continuation-token") {
			continued.Add(1)
		}
	}
	for key, body := range map[string]string{
		"cluster-1/":                                          "", // console-created folder placeholders
		"cluster-1/site/empty/":                               "",
		"cluster-1/.nex-intent-point-old":                     "i",
		"cluster-1/point-old/manifest.json":                   "{}",
		"cluster-1/site/cluster/vms/vm/.nex-abort-point-2":    "abort",
		"cluster-1/site/cluster/vms/vm/point-1/manifest.json": "manifest",
		"cluster-1/site/cluster/vms/vm/point-1/disk.qcow2":    "disk",
		"cluster-1-other/outside":                             "x",
	} {
		fake.objects[key] = []byte(body)
	}
	for dir, want := range map[string]string{
		"":                            ".nex-intent-point-old:file:1 point-old:dir:0 site:dir:0",
		"point-old":                   "manifest.json:file:2",
		"site":                        "cluster:dir:0 empty:dir:0",
		"site/empty":                  "",
		"site/cluster/vms/vm":         ".nex-abort-point-2:file:5 point-1:dir:0",
		"site/cluster/vms/vm/point-1": "disk.qcow2:file:4 manifest.json:file:8",
	} {
		entries, err := b.List(ctx, dir)
		if err != nil {
			t.Fatalf("list %q: %v", dir, err)
		}
		var got []string
		for _, entry := range entries {
			if (entry.Type == protocol.BackupFileDir) != entry.Modified.IsZero() {
				t.Errorf("list %q: modified time of %+v", dir, entry)
			}
			got = append(got, fmt.Sprintf("%s:%s:%d", entry.Name, entry.Type, entry.Size))
		}
		if strings.Join(got, " ") != want {
			t.Errorf("list %q = %q, want %q", dir, strings.Join(got, " "), want)
		}
	}
	if continued.Load() == 0 {
		t.Fatal("listing never continued past a page")
	}
}

// S3 can hold an object and objects under its name as a folder; the explorer reads the object
// and shows both entries, even where a page ends between them.
func TestS3ExplorerShowsObjectAndFolderOfOneName(t *testing.T) {
	b, fake := testS3Storage(t)
	ctx := context.Background()
	for i := range protocol.BackupExplorerPageSize - 1 {
		fake.objects[fmt.Sprintf("cluster-1/many/a%03d", i)] = []byte("a")
	}
	fake.objects["cluster-1/many/manifest.json"] = []byte(`{"object":true}`)
	fake.objects["cluster-1/many/manifest.json/stray"] = []byte("s")
	fake.objects["cluster-1/many/z"] = []byte("z")

	read, err := readBackupFile(ctx, b, protocol.BackupFilesPage{Path: "many/manifest.json", Entries: []protocol.BackupFileEntry{}})
	if err != nil || read.Content == nil || *read.Content != `{"object":true}` {
		t.Fatalf("object beside a folder of its name read %+v, %v", read, err)
	}

	var shown []string
	after := ""
	for {
		page, err := listBackupFiles(ctx, b, protocol.BackupFilesPage{Path: "many", Entries: []protocol.BackupFileEntry{}}, after)
		if err != nil || len(page.Entries) > protocol.BackupExplorerPageSize {
			t.Fatalf("page after %q: %d entries, %v", after, len(page.Entries), err)
		}
		for _, entry := range page.Entries {
			shown = append(shown, entry.Name+":"+entry.Type)
		}
		if page.Next == "" {
			break
		}
		if page.Next <= after {
			t.Fatalf("page after %q continues at %q", after, page.Next)
		}
		after = page.Next
	}
	want := []string{"manifest.json:dir", "manifest.json:file", "z:file"}
	if len(shown) != protocol.BackupExplorerPageSize+2 || !slices.Equal(shown[len(shown)-len(want):], want) {
		t.Fatalf("pages showed %d entries ending %q, want %d ending %q", len(shown), shown[max(0, len(shown)-len(want)):], protocol.BackupExplorerPageSize+2, want)
	}
}

// An unbound path cannot change a point from another cluster.
func TestS3ForeignPointChangesRequireSelection(t *testing.T) {
	b, fake := testS3Storage(t)
	ctx := context.Background()
	payload := []byte("foreign disk")
	published := testS3Manifest(payload)
	published.ClusterID, published.RepositoryID = "cluster-other", "repo-other"
	publishedRaw, _ := json.Marshal(published)
	for key, body := range map[string][]byte{
		"site/other/vms/vm/point-1/manifest.json":    publishedRaw,
		"site/other/vms/vm/point-1/disk.qcow2":       payload,
		"site/other/vms/vm/point-1/.nex-delete.json": publishedRaw,
		"site/other/vms/vm/.nex-intent-point-2":      publishedRaw,
		"site/other/vms/vm/point-2/disk.qcow2":       payload,
	} {
		fake.objects[b.key(key)] = body
	}
	before := maps.Clone(fake.objects)
	if manifest, _, err := b.StatPoint(ctx, "site/other/vms/vm/point-1"); err != nil || manifest.ClusterID != "cluster-other" {
		t.Fatalf("foreign point unreadable: %+v %v", manifest, err)
	}
	if err := b.CopyPoint(ctx, "site/other/vms/vm/point-1", t.TempDir(), published); err != nil {
		t.Fatalf("foreign point not restorable: %v", err)
	}
	if _, _, err := b.StatPoint(ctx, "site/other/vms/vm/point-2"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("uploads without a manifest read as a point: %v", err)
	}
	for name, err := range map[string]error{
		"protect": b.SetProtected(ctx, "site/other/vms/vm/point-1", true),
		"delete":  b.Delete(ctx, "site/other/vms/vm/point-1"),
		"abort":   b.Abort(ctx, "site/other/vms/vm/point-2"),
	} {
		if !errors.Is(err, errBackupNotOwn) {
			t.Errorf("%s of a foreign point: %v", name, err)
		}
	}
	// A sweep finishes only this cluster's interrupted deletes; the check below finds it changed nothing.
	if err := b.Sweep(ctx, "site/other/vms/vm"); err != nil {
		t.Errorf("sweep of a foreign folder: %v", err)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	for key, body := range before {
		if !bytes.Equal(fake.objects[key], body) {
			t.Errorf("foreign object %s changed", key)
		}
	}
	for key := range fake.objects {
		if _, ok := before[key]; !ok && strings.HasPrefix(key, b.key("site/")) {
			t.Errorf("object %s written into another cluster's folder", key)
		}
	}
}

// selfSignedS3Certificate returns a self-signed leaf certificate and its pin.
func selfSignedS3Certificate(t *testing.T) (*tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "objects.home.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, sha256Hex(der)
}

// selfSignedS3Endpoint serves a fake bucket over TLS with whatever certificate presented holds,
// counting TLS handshakes. The endpoint is named by host, so the client sends SNI and the
// server picks that certificate.
func selfSignedS3Endpoint(t *testing.T, presented *atomic.Pointer[tls.Certificate]) (string, *atomic.Int64) {
	t.Helper()
	var handshakes atomic.Int64
	server := httptest.NewUnstartedServer(&fakeS3{objects: map[string][]byte{}})
	server.TLS = &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		handshakes.Add(1)
		return presented.Load(), nil
	}}
	server.StartTLS()
	t.Cleanup(server.Close)
	return strings.Replace(server.URL, "127.0.0.1", "localhost", 1), &handshakes
}

// A self-signed S3 endpoint is refused by the system roots, registers with its certificate
// pinned, refuses a wrong pin naming the certificate it saw, and after a certificate change is
// re-pinned by a confirmed replacement that may change nothing else.
func TestS3PinnedCertificateRegistersAndRePinsByReplacement(t *testing.T) {
	s := seedBackupMaster(t)
	first, firstPin := selfSignedS3Certificate(t)
	second, secondPin := selfSignedS3Certificate(t)
	var presented atomic.Pointer[tls.Certificate]
	presented.Store(first)
	endpoint, handshakes := selfSignedS3Endpoint(t, &presented)
	credential := func(operation string) string {
		t.Helper()
		receipt, err := saveCredentialHandoff(s, protocol.StorageCredentialHandoff{Offer: protocol.StorageCredentialOffer{
			RequestID: "credential-" + operation, RegistrationRequestID: "backup-credential:s3:" + operation,
			ClusterID: s.State.ClusterID, HostID: s.State.HostID, RepositoryID: "repo-1", ExpiresAt: time.Now().Add(time.Minute),
		}, Credentials: testS3Credential})
		if err != nil {
			t.Fatal(err)
		}
		return receipt.Receipt
	}
	repo := protocol.BackupRepository{ID: "repo-1", ClusterID: s.State.ClusterID, Name: "Home lab", SiteName: "Site", Kind: protocol.BackupRepoKindS3,
		S3Source: &protocol.BackupS3Source{Endpoint: endpoint, Bucket: "backups", Prefix: "cluster-1"}, CredentialRef: credential("register-1")}
	ctx := context.Background()

	if _, err := prepareBackupRepositoryForRegistration(ctx, s, repo, "register-1", "", nil); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("self-signed endpoint accepted without a pin: %v", err)
	}
	wrong := repo
	wrong.S3Source = &protocol.BackupS3Source{Endpoint: endpoint, Bucket: "backups", Prefix: "cluster-1", CertificateSHA256: secondPin}
	if _, err := prepareBackupRepositoryForRegistration(ctx, s, wrong, "register-1", "", nil); err == nil ||
		!strings.Contains(err.Error(), "does not match the pinned SHA-256") || !strings.Contains(err.Error(), firstPin) {
		t.Fatalf("wrong pin: %v", err)
	}
	repo.S3Source = &protocol.BackupS3Source{Endpoint: endpoint, Bucket: "backups", Prefix: "cluster-1", CertificateSHA256: firstPin}
	prepared, err := prepareBackupRepositoryForRegistration(ctx, s, repo, "register-1", "", nil)
	if err != nil {
		t.Fatalf("pinned registration: %v", err)
	}
	saved, err := upsertClusterBackupRepositoryPrepared(s, repo, prepared, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := sha256Hex([]byte(endpoint + "\nbackups\ncluster-1")); saved.RemoteIdentity == nil || saved.RemoteIdentity.Fingerprint != want {
		t.Fatalf("the pin changed the destination identity: %+v", saved.RemoteIdentity)
	}
	if checked, err := TestClusterBackupRepositoryAccess(s, saved.ID); err != nil || checked.Access.Status != "ok" {
		t.Fatalf("pinned health check: %+v, %v", checked.Access, err)
	}

	// The endpoint's certificate changes: the stored pin refuses it on the first attempt, without
	// retrying the same certificate, and names the new one.
	presented.Store(second)
	backend, err := openBackupRepositoryStorage(s, saved)
	if err != nil {
		t.Fatal(err)
	}
	before := handshakes.Load()
	if _, err := backend.List(ctx, ""); err == nil || !strings.Contains(err.Error(), secondPin) {
		t.Fatalf("changed certificate accepted under the old pin: %v", err)
	}
	if attempts := handshakes.Load() - before; attempts != 1 {
		t.Fatalf("a pin mismatch was retried: %d handshakes", attempts)
	}
	// Every background health pass, within the production probe deadline, keeps the observed
	// fingerprint and says how to re-pin.
	for range 3 {
		if err := probeClusterBackupRepositories(ctx, s, 3*time.Second); err != nil {
			t.Fatal(err)
		}
		if offline, err := GetClusterBackupRepository(s, repo.ID); err != nil || offline.Health.Status != "offline" ||
			!strings.Contains(offline.Health.Error, "it presents "+secondPin) || !strings.Contains(offline.Health.Error, "typed ID confirmation") {
			t.Fatalf("health after a certificate change: %+v, %v", offline.Health, err)
		}
	}
	repin := repo
	repin.S3Source = &protocol.BackupS3Source{Endpoint: endpoint, Bucket: "backups", Prefix: "cluster-1", CertificateSHA256: secondPin}
	if _, err := prepareBackupRepositoryForRegistration(ctx, s, repin, "register-1", "", nil); !errors.Is(err, ErrBackupUnavailable) {
		t.Fatalf("re-pin without a confirmed replacement: %v", err)
	}
	repin.CredentialRef = credential("register-2")
	moved := repin
	moved.S3Source = &protocol.BackupS3Source{Endpoint: endpoint, Bucket: "other", Prefix: "cluster-1", CertificateSHA256: secondPin}
	if _, err := prepareBackupRepositoryForRegistration(ctx, s, moved, "register-2", repo.ID, nil); !errors.Is(err, ErrBackupUnavailable) {
		t.Fatalf("replacement changed the bucket with the pin: %v", err)
	}
	prepared, err = prepareBackupRepositoryForRegistration(ctx, s, repin, "register-2", repo.ID, nil)
	if err != nil {
		t.Fatalf("re-pin by replacement: %v", err)
	}
	saved, err = upsertClusterBackupRepositoryPrepared(s, repin, prepared, true, nil)
	if err != nil || saved.S3Source.CertificateSHA256 != secondPin {
		t.Fatalf("re-pin save: %+v, %v", saved.S3Source, err)
	}
	if checked, err := TestClusterBackupRepositoryAccess(s, saved.ID); err != nil || checked.Access.Status != "ok" {
		t.Fatalf("re-pinned health check: %+v, %v", checked.Access, err)
	}
}

// A proof of the multipart profile made through one certificate pin never stands for another.
func TestS3MultipartProofIsBoundToTheCertificatePin(t *testing.T) {
	b, _ := testS3Storage(t)
	unpinned := b.multipartProofKey()
	pinned := *b
	source := *b.repo.S3Source
	source.CertificateSHA256 = strings.Repeat("ab", 32)
	pinned.repo.S3Source = &source
	if pinned.multipartProofKey() == unpinned {
		t.Fatal("pinned and unpinned clients share a multipart proof")
	}
}
