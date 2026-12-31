// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/feature/s3/manager"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const s3MultipartProofMaxAge = time.Hour

// Process-local proof expires; restart or a credential change rechecks it.
var s3MultipartProof sync.Map

type s3BackupStorage struct {
	s      *Store
	repo   protocol.BackupRepository
	client *s3.Client
	root   string
}

var newBackupS3Client = func(options s3.Options) *s3.Client { return s3.New(options) }

// s3BackupReadTimeout is how long a connection may go without sending or
// receiving anything before it fails, so a stalled service cannot hold an
// operation forever while a slow upload keeps going.
var s3BackupReadTimeout = 2 * time.Minute

func newS3BackupRepositoryStorage(s *Store, repo protocol.BackupRepository) (backupRepositoryStorage, error) {
	credential, err := ResolveBackupCredential(s, repo)
	if err != nil {
		return nil, err
	}
	return newS3BackupStorageWithCredential(s, repo, credential)
}

func newS3BackupStorageWithCredential(s *Store, repo protocol.BackupRepository, credential protocol.StorageCredentials) (*s3BackupStorage, error) {
	if s == nil || repo.Kind != protocol.BackupRepoKindS3 || repo.S3Source == nil || repo.Valid() != nil || repo.CredentialRef == "" {
		return nil, ErrBackupInvalid
	}
	if credential.Username == "" || credential.Secret == "" {
		return nil, ErrBackupInvalid
	}
	region := repo.S3Source.Region
	if region == "" {
		region = "us-east-1"
	}
	client := newBackupS3Client(s3.Options{
		Region: region, BaseEndpoint: aws.String(repo.S3Source.Endpoint), UsePathStyle: true,
		HTTPClient: awshttp.NewBuildableClient().WithTransportOptions(func(t *http.Transport) {
			dial := t.DialContext
			t.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				conn, err := dial(ctx, network, address)
				if err != nil {
					return nil, err
				}
				return progressConn{conn, s3BackupReadTimeout}, nil
			}
			if pin := repo.S3Source.CertificateSHA256; pin != "" {
				// Each client gets its own TLS config, so a pinned one never leaks to an unpinned one.
				t.TLSClientConfig = t.TLSClientConfig.Clone()
				if t.TLSClientConfig == nil {
					t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
				}
				// The pin replaces CA and hostname verification: only the presented leaf counts.
				t.TLSClientConfig.InsecureSkipVerify = true
				t.TLSClientConfig.VerifyConnection = func(state tls.ConnectionState) error {
					return verifyS3CertificatePin(state, pin)
				}
			}
		}),
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: credential.Username, SecretAccessKey: credential.Secret}, nil
		}),
	})
	root := repo.S3Source.Prefix
	if root != "" {
		root += "/"
	}
	return &s3BackupStorage{s: s, repo: repo, client: client, root: root}, nil
}

// s3CertificatePinError is a pinned certificate that differs. Observed is public, and an
// operator needs it to re-pin, so health keeps it.
type s3CertificatePinError struct{ Observed string }

func (e s3CertificatePinError) Error() string {
	return "S3 endpoint certificate does not match the pinned SHA-256; it presents " + e.Observed
}

// RetryableError tells the S3 SDK not to retry: the same certificate answers every attempt, and
// the retries' backoff outlasts the health probe's deadline, which then hides the fingerprint.
func (s3CertificatePinError) RetryableError() bool { return false }

// verifyS3CertificatePin accepts the connection only when the endpoint's leaf certificate has
// the pinned SHA-256.
func verifyS3CertificatePin(state tls.ConnectionState, pin string) error {
	if len(state.PeerCertificates) == 0 {
		return errors.New("S3 endpoint presented no certificate to check against the pinned SHA-256")
	}
	sum := sha256.Sum256(state.PeerCertificates[0].Raw)
	observed := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(observed), []byte(pin)) != 1 {
		return s3CertificatePinError{Observed: observed}
	}
	return nil
}

func prepareS3BackupRepository(ctx context.Context, s *Store, repo protocol.BackupRepository, credential protocol.StorageCredentials) (protocol.BackupRepository, error) {
	registering := repo.RemoteIdentity == nil
	if registering && repo.S3Source != nil && len(repo.S3Source.Prefix) > protocol.BackupS3PrefixMaxBytes {
		return protocol.BackupRepository{}, fmt.Errorf("%w: the S3 prefix is longer than %d bytes, so backup keys could exceed the S3 key limit",
			ErrBackupInvalid, protocol.BackupS3PrefixMaxBytes)
	}
	b, err := newS3BackupStorageWithCredential(s, repo, credential)
	if err != nil {
		return protocol.BackupRepository{}, err
	}
	if registering {
		identity := b.remoteIdentity()
		repo.RemoteIdentity = &identity
		b.repo = repo
		// Registration must prove the current service profile before the repository
		// enters Core's durable inventory. Adoption reuses a fresh proof: member
		// dispatch prepares on every request and cannot repeat the multipart transfer.
		s3MultipartProof.Delete(b.multipartProofKey())
	}
	if err := b.Probe(ctx); err != nil {
		return protocol.BackupRepository{}, err
	}
	return repo, nil
}

func (b *s3BackupStorage) key(name string) string { return b.root + name }

// pointKey names an object inside the point folder at pointPath.
func (b *s3BackupStorage) pointKey(pointPath, name string) string {
	return b.key(pointPath + "/" + name)
}

// s3PointID returns the point ID of a valid repo-relative point path.
func s3PointID(pointPath string) (string, error) {
	id := path.Base(pointPath)
	if !protocol.ValidBackupPointPath(pointPath, id) {
		return "", ErrBackupInvalid
	}
	return id, nil
}

// remoteIdentity binds the Core record to this exact TLS endpoint, bucket and prefix.
func (b *s3BackupStorage) remoteIdentity() protocol.BackupRemoteIdentity {
	source := b.repo.S3Source
	return protocol.BackupRemoteIdentity{Fingerprint: sha256Hex([]byte(source.Endpoint + "\n" + source.Bucket + "\n" + source.Prefix))}
}

func (b *s3BackupStorage) Verify(context.Context) error {
	if stored := b.repo.RemoteIdentity; stored != nil && *stored != b.remoteIdentity() {
		return ErrBackupConflict
	}
	return nil
}

func (b *s3BackupStorage) Probe(ctx context.Context) (probeErr error) {
	defer func() {
		if probeErr != nil {
			s3MultipartProof.Delete(b.multipartProofKey())
		}
	}()
	if err := b.Verify(ctx); err != nil {
		return err
	}
	if err := requireClusterAuthorityWritable(b.s); err != nil {
		return err
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	key := b.key(".nex-probe-" + hex.EncodeToString(nonce))
	payload := []byte("nex backup probe")
	defer func() {
		if err := b.removeProbe(key); err != nil && probeErr == nil {
			probeErr = err
		}
	}()
	// Probe writes carry the same checksum header as publication writes.
	if _, err := b.client.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(b.repo.S3Source.Bucket), Key: aws.String(key),
		Body: bytes.NewReader(payload), IfNoneMatch: aws.String("*"), ChecksumSHA256: aws.String(sha256Base64(payload))}); err != nil {
		return err
	}
	if _, err := b.client.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(b.repo.S3Source.Bucket), Key: aws.String(key),
		Body: bytes.NewReader(payload), IfNoneMatch: aws.String("*"), ChecksumSHA256: aws.String(sha256Base64(payload))}); !isS3Precondition(err) {
		return errors.New("S3 conditional create is not proven")
	}
	raw, err := b.read(ctx, key, 128)
	if err != nil || !bytes.Equal(raw, payload) {
		return errors.New("S3 read after write is not proven")
	}
	// Cleanup relies on conditional deletion to avoid removing an object that
	// changed after its contents were verified.
	if _, err := b.client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(b.repo.S3Source.Bucket),
		Key: aws.String(key), IfMatch: aws.String("\"nex-wrong-etag\"")}); !isS3Precondition(err) {
		return errors.New("S3 conditional delete is not proven")
	}
	if got, err := b.read(ctx, key, 128); err != nil || !bytes.Equal(got, payload) {
		return errors.New("S3 conditional delete preserved no object")
	}
	keys, err := b.list(ctx, key)
	if err != nil {
		return err
	}
	if !slices.Contains(keys, key) {
		return errors.New("S3 listing after write is not proven")
	}
	return b.ensureMultipartProfile(ctx)
}

// removeProbe deletes a probe object on a fresh context, so a cancelled probe
// still cleans up, and checks the deletion is visible.
func (b *s3BackupStorage) removeProbe(key string) error {
	cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := b.client.DeleteObject(cleanup, &s3.DeleteObjectInput{Bucket: aws.String(b.repo.S3Source.Bucket), Key: aws.String(key)}); err != nil {
		return err
	}
	keys, err := b.list(cleanup, key)
	if err != nil {
		return err
	}
	if slices.Contains(keys, key) {
		return errors.New("S3 probe deletion is not visible")
	}
	return nil
}

// multipartProofKey binds a proof to the destination, credential, host and certificate pin, so
// a proof made through one trust setting never stands for another.
func (b *s3BackupStorage) multipartProofKey() string {
	material := b.remoteIdentity().Fingerprint + "\x00" + b.repo.CredentialRef + "\x00" + b.s.State.HostID + "\x00" + b.repo.S3Source.CertificateSHA256
	return sha256Hex([]byte(material))
}

func (b *s3BackupStorage) ensureMultipartProfile(ctx context.Context) error {
	key := b.multipartProofKey()
	if proved, ok := s3MultipartProof.Load(key); ok && time.Since(proved.(time.Time)) < s3MultipartProofMaxAge {
		return nil
	}
	if err := requireClusterAuthorityWritable(b.s); err != nil {
		return err
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	if err := b.probeMultipart(ctx, b.key(".nex-probe-multipart-"+hex.EncodeToString(nonce))); err != nil {
		s3MultipartProof.Delete(key)
		return err
	}
	s3MultipartProof.Store(key, time.Now())
	return nil
}

func (b *s3BackupStorage) probeMultipart(ctx context.Context, key string) (probeErr error) {
	// The conditional single PUT above does not prove conditional multipart completion.
	payload := make([]byte, 5<<20+1)
	uploader := manager.NewUploader(b.client)
	defer func() {
		if err := b.removeProbe(key); err != nil && probeErr == nil {
			probeErr = err
		}
	}()
	input := &s3.PutObjectInput{Bucket: aws.String(b.repo.S3Source.Bucket), Key: aws.String(key),
		Body: bytes.NewReader(payload), IfNoneMatch: aws.String("*")}
	if _, err := uploader.Upload(ctx, input); err != nil {
		return errors.Join(err, b.abortFailedMultipart(err, key))
	}
	payload[0] = 1
	input.Body = bytes.NewReader(payload)
	_, err := uploader.Upload(ctx, input)
	if abortErr := b.abortFailedMultipart(err, key); abortErr != nil {
		return abortErr
	}
	if !isS3Precondition(err) {
		return errors.New("S3 conditional multipart completion is not proven")
	}
	payload[0] = 0
	raw, err := b.read(ctx, key, int64(len(payload)))
	if err != nil || !bytes.Equal(raw, payload) {
		return errors.New("S3 multipart read after write is not proven")
	}
	return nil
}

func (b *s3BackupStorage) read(ctx context.Context, key string, limit int64) ([]byte, error) {
	out, err := b.client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(b.repo.S3Source.Bucket), Key: aws.String(key)})
	if err != nil {
		return nil, err
	}
	defer out.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(out.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, ErrBackupConflict
	}
	return raw, nil
}

// List returns dir's entries sorted by name, a folder before an object of the same name. Common
// prefixes are folders without a modified time; a console-created placeholder object for dir
// itself is skipped.
func (b *s3BackupStorage) List(ctx context.Context, dir string) ([]protocol.BackupFileEntry, error) {
	if !protocol.ValidBackupExplorerPath(dir) {
		return nil, ErrBackupInvalid
	}
	if err := b.Verify(ctx); err != nil {
		return nil, err
	}
	prefix := b.root
	if dir != "" {
		prefix += dir + "/"
	}
	entries := []protocol.BackupFileEntry{}
	found := false
	paginator := s3.NewListObjectsV2Paginator(b.client, &s3.ListObjectsV2Input{Bucket: aws.String(b.repo.S3Source.Bucket),
		Prefix: aws.String(prefix), Delimiter: aws.String("/")})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, common := range page.CommonPrefixes {
			found = true
			if name := strings.TrimSuffix(strings.TrimPrefix(aws.ToString(common.Prefix), prefix), "/"); name != "" {
				entries = append(entries, protocol.BackupFileEntry{Name: name, Type: protocol.BackupFileDir})
			}
		}
		for _, obj := range page.Contents {
			found = true
			if name := strings.TrimPrefix(aws.ToString(obj.Key), prefix); name != "" {
				entries = append(entries, protocol.BackupFileEntry{Name: name, Type: protocol.BackupFileFile,
					Size: aws.ToInt64(obj.Size), Modified: aws.ToTime(obj.LastModified)})
			}
		}
	}
	if !found && dir != "" {
		// An object at the folder's own key is a file, not a folder.
		_, err := b.client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(b.repo.S3Source.Bucket), Key: aws.String(b.key(dir))})
		if err == nil {
			return nil, ErrBackupConflict
		}
		if !isS3Missing(err) {
			return nil, err
		}
		return nil, os.ErrNotExist
	}
	slices.SortFunc(entries, func(x, y protocol.BackupFileEntry) int {
		return cmp.Or(strings.Compare(x.Name, y.Name), strings.Compare(x.Type, y.Type))
	})
	return entries, nil
}

// Read returns an object's bytes, refusing one longer than limit.
func (b *s3BackupStorage) Read(ctx context.Context, file string, limit int64) ([]byte, error) {
	if file == "" || !protocol.ValidBackupExplorerPath(file) || limit < 0 {
		return nil, ErrBackupInvalid
	}
	if err := b.Verify(ctx); err != nil {
		return nil, err
	}
	raw, err := b.read(ctx, b.key(file), limit)
	if isS3Missing(err) {
		return nil, os.ErrNotExist
	}
	return raw, err
}

// StatPoint reads the published manifest of a point and checks every artifact's size. A point
// with no manifest yet, or with the abort marker at its manifest key, is os.ErrNotExist.
func (b *s3BackupStorage) StatPoint(ctx context.Context, pointPath string) (protocol.BackupManifest, string, error) {
	pointID := path.Base(pointPath)
	if !protocol.ValidBackupStoragePath(pointPath, pointID) {
		return protocol.BackupManifest{}, "", ErrBackupInvalid
	}
	if err := b.Verify(ctx); err != nil {
		return protocol.BackupManifest{}, "", err
	}
	raw, err := b.read(ctx, b.pointKey(pointPath, "manifest.json"), protocol.BackupManifestMaxBytes)
	if isS3Missing(err) || err == nil && string(raw) == backupAbortMarker(pointID) {
		return protocol.BackupManifest{}, "", os.ErrNotExist
	}
	if err != nil {
		return protocol.BackupManifest{}, "", err
	}
	var manifest protocol.BackupManifest
	if json.Unmarshal(raw, &manifest) != nil || manifest.Valid() != nil || manifest.RecoveryPointID != pointID {
		return protocol.BackupManifest{}, "", backupPointDamaged("the manifest of backup " + pointID + " is invalid")
	}
	for _, artifact := range vmhost.BackupArtifacts(manifest) {
		if err := b.statArtifact(ctx, pointPath, artifact.Filename, artifact.Size); isS3Missing(err) {
			return protocol.BackupManifest{}, "", backupPointDamaged(fmt.Sprintf("backup %s is missing its artifact %s on the destination", pointID, artifact.Filename))
		} else if errors.Is(err, ErrBackupConflict) {
			return protocol.BackupManifest{}, "", backupPointDamaged(fmt.Sprintf("backup %s has an artifact %s of the wrong size on the destination", pointID, artifact.Filename))
		} else if err != nil {
			return protocol.BackupManifest{}, "", err
		}
	}
	return manifest, sha256Hex(raw), nil
}

func (b *s3BackupStorage) verifyArtifact(ctx context.Context, pointPath, name string, size int64, digest string) error {
	progress := vmhost.TransferProgressFrom(ctx)
	progress.BeginStage(protocol.BackupProgressVerify, protocol.BackupProgressS3Readback, size)
	out, err := b.client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(b.repo.S3Source.Bucket), Key: aws.String(b.pointKey(pointPath, name))})
	if err != nil {
		return err
	}
	defer out.Body.Close()
	n, sum, err := hashLimited(progress.Reader(out.Body), size)
	if err != nil {
		return err
	}
	if n != size || sum != digest {
		return ErrBackupConflict
	}
	return nil
}

// backupPointDamaged says which recovery point the destination cannot fully serve and why.
// Callers still see ErrBackupConflict.
type backupPointDamaged string

func (e backupPointDamaged) Error() string      { return string(e) }
func (backupPointDamaged) Is(target error) bool { return target == ErrBackupConflict }

func (b *s3BackupStorage) statArtifact(ctx context.Context, pointPath, name string, size int64) error {
	out, err := b.client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(b.repo.S3Source.Bucket), Key: aws.String(b.pointKey(pointPath, name))})
	if err != nil {
		return err
	}
	if out.ContentLength == nil || *out.ContentLength != size {
		return ErrBackupConflict
	}
	return nil
}

// Publish uploads staged artifacts and streams any disk captures, verifies every artifact by
// read-back, then commits the point with a conditional PUT of manifest.json. For non-streamed
// publishes, a retry settles on the exact published manifest; streamed disks fill manifest sizes
// and digests after read-back, so a colliding manifest or object fails with ErrBackupConflict.
// An abort marker at the manifest key refuses publication.
func (b *s3BackupStorage) Publish(ctx context.Context, pointPath string, manifest protocol.BackupManifest, stageFiles map[string]string, streams ...vmhost.BackupStream) (string, error) {
	if !protocol.ValidBackupStoragePath(pointPath, manifest.RecoveryPointID) || vmhost.ValidateBackupStreams(manifest, streams) != nil {
		return "", ErrBackupInvalid
	}
	if err := requireOwnBackupPath(b.s, b.repo, pointPath); err != nil {
		return "", err
	}
	if err := b.Verify(ctx); err != nil {
		return "", err
	}
	if err := b.ensureMultipartProfile(ctx); err != nil {
		return "", err
	}
	stagedArtifacts, err := vmhost.StagedBackupArtifacts(manifest, stageFiles, streams)
	if err != nil {
		return "", ErrBackupInvalid
	}
	var raw []byte
	if len(streams) == 0 {
		if raw, err = vmhost.MarshalBackupManifest(manifest); err != nil {
			return "", ErrBackupInvalid
		}
	}
	manifestKey := b.pointKey(pointPath, "manifest.json")
	committed := func() (bool, error) {
		stored, err := b.read(ctx, manifestKey, protocol.BackupManifestMaxBytes)
		if isS3Missing(err) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if raw == nil || !bytes.Equal(stored, raw) {
			return false, ErrBackupConflict
		}
		return true, nil
	}
	done, err := committed()
	if err != nil {
		return "", err
	}
	if !done {
		for _, artifact := range stagedArtifacts {
			if err := b.putArtifact(ctx, pointPath, artifact.Filename, stageFiles[artifact.Filename], artifact.Size, artifact.SHA256); err != nil {
				return "", err
			}
		}
		for i, stream := range streams {
			disk := &manifest.Disks[i]
			size, digest, err := b.putStream(ctx, b.pointKey(pointPath, disk.Filename), stream)
			if err != nil {
				return "", fmt.Errorf("save %s to S3: %w", disk.Filename, err)
			}
			disk.Size, disk.SHA256 = size, digest
		}
		if len(streams) > 0 {
			if raw, err = vmhost.MarshalBackupManifest(manifest); err != nil {
				return "", ErrBackupInvalid
			}
		}
		_, putErr := b.client.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(b.repo.S3Source.Bucket), Key: aws.String(manifestKey),
			Body: bytes.NewReader(raw), IfNoneMatch: aws.String("*"), ChecksumSHA256: aws.String(sha256Base64(raw))})
		if putErr != nil {
			// A lost reply is settled only by the exact published bytes.
			if done, err := committed(); err != nil || !done {
				return "", errors.Join(putErr, err)
			}
		}
	}
	// Every artifact was verified before the manifest could commit.
	_, digest, err := b.StatPoint(ctx, pointPath)
	if err == nil && digest != sha256Hex(raw) {
		return "", ErrBackupConflict
	}
	return digest, err
}

// Abort commits the abort marker at the point's manifest key with a conditional PUT, so a late
// manifest PUT fails, then removes what the abandoned publish uploaded.
func (b *s3BackupStorage) Abort(ctx context.Context, pointPath string) error {
	id, err := s3PointID(pointPath)
	if err != nil {
		return err
	}
	if err := admitOwnBackupWrite(b.s, b.repo, pointPath); err != nil {
		return err
	}
	if err := b.Verify(ctx); err != nil {
		return err
	}
	marker := []byte(backupAbortMarker(id))
	manifestKey := b.pointKey(pointPath, "manifest.json")
	if _, err := b.client.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(b.repo.S3Source.Bucket), Key: aws.String(manifestKey),
		Body: bytes.NewReader(marker), IfNoneMatch: aws.String("*"), ChecksumSHA256: aws.String(sha256Base64(marker))}); err != nil {
		stored, readErr := b.read(ctx, manifestKey, protocol.BackupManifestMaxBytes)
		if readErr != nil {
			return errors.Join(err, readErr)
		}
		if !bytes.Equal(stored, marker) {
			return ErrBackupConflict
		}
	}
	// A publisher that crashed mid-transfer leaves billed parts no other path lists.
	uploads := s3.NewListMultipartUploadsPaginator(b.client, &s3.ListMultipartUploadsInput{
		Bucket: aws.String(b.repo.S3Source.Bucket), Prefix: aws.String(b.pointKey(pointPath, ""))})
	for uploads.HasMorePages() {
		page, err := uploads.NextPage(ctx)
		if err != nil {
			return err
		}
		for _, upload := range page.Uploads {
			_, err := b.client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
				Bucket: aws.String(b.repo.S3Source.Bucket), Key: upload.Key, UploadId: upload.UploadId})
			if err != nil && !isS3Code(err, "NoSuchUpload") {
				return err
			}
		}
	}
	return b.removeKeys(ctx, b.pointKey(pointPath, ""), manifestKey)
}

// ReleaseAbort keeps the marker: a manifest PUT sent before the publisher ended can still arrive,
// and only an object at its key refuses it. Listings leave the marker out.
func (b *s3BackupStorage) ReleaseAbort(context.Context, string) error { return nil }

// removeKeys deletes every object under prefix except keep.
func (b *s3BackupStorage) removeKeys(ctx context.Context, prefix, keep string) error {
	keys, err := b.list(ctx, prefix)
	if err != nil {
		return err
	}
	for _, key := range keys {
		if key == keep {
			continue
		}
		if _, err := b.client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(b.repo.S3Source.Bucket), Key: aws.String(key)}); err != nil {
			return err
		}
	}
	return nil
}

func sha256Base64(raw []byte) string {
	sum := sha256.Sum256(raw)
	return base64.StdEncoding.EncodeToString(sum[:])
}

func (b *s3BackupStorage) putArtifact(ctx context.Context, pointPath, name, path string, size int64, digest string) error {
	f, err := openNoFollow(path, syscall.O_RDONLY)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != size {
		return ErrBackupInvalid
	}
	// A retry settles on an exact earlier upload, and any other object at the
	// key conflicts, before transferring the artifact again.
	if err := b.statArtifact(ctx, pointPath, name, size); err == nil {
		return b.verifyArtifact(ctx, pointPath, name, size, digest)
	} else if !isS3Missing(err) {
		return err
	}
	key := b.pointKey(pointPath, name)
	uploader := manager.NewUploader(s3ArtifactUploader{b.client})
	_, err = uploader.Upload(ctx, &s3.PutObjectInput{Bucket: aws.String(b.repo.S3Source.Bucket), Key: aws.String(key),
		Body: vmhost.TransferProgressFrom(ctx).File(protocol.BackupProgressUpload, f), ContentLength: aws.Int64(size), IfNoneMatch: aws.String("*")})
	if err != nil {
		// The provider's refusal (for example an object over its size limit) is the run's failure reason.
		err = fmt.Errorf("upload %s to S3: %w", name, err)
		if abortErr := b.abortFailedMultipart(err, key); abortErr != nil {
			return errors.Join(err, abortErr)
		}
		if verifyErr := b.verifyArtifact(ctx, pointPath, name, size, digest); verifyErr != nil {
			if errors.Is(verifyErr, ErrBackupConflict) {
				return ErrBackupConflict
			}
			return err
		}
		return nil
	}
	if err := b.verifyArtifact(ctx, pointPath, name, size, digest); errors.Is(err, ErrBackupConflict) {
		// Upload succeeded with IfNoneMatch: "*", so this object is ours, not a pre-existing
		// collision. Return a non-conflict error so Abort cleans up the corrupt upload.
		return fmt.Errorf("uploaded %s to S3 failed read-back verification", name)
	} else {
		return err
	}
}

const s3StreamConcurrency = 4

func recordS3Part(parts []types.CompletedPart, part types.CompletedPart) []types.CompletedPart {
	number := int(*part.PartNumber)
	for len(parts) < number {
		parts = append(parts, types.CompletedPart{})
	}
	parts[number-1] = part
	return parts
}

// The first part contains the header and arrives last. S3 completion lists
// parts in file order and is conditional, even if another writer raced us.
func (b *s3BackupStorage) putStream(ctx context.Context, key string, stream vmhost.BackupStream) (size int64, digest string, err error) {
	bucket, object := aws.String(b.repo.S3Source.Bucket), aws.String(key)
	if _, err := b.client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: bucket, Key: object}); err == nil {
		return 0, "", ErrBackupConflict
	} else if !isS3Missing(err) {
		return 0, "", err
	}
	upload, err := b.client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket: bucket, Key: object, ChecksumAlgorithm: types.ChecksumAlgorithmCrc32,
	})
	if err != nil {
		return 0, "", err
	}
	if aws.ToString(upload.UploadId) == "" {
		return 0, "", errors.New("S3 returned no multipart upload ID")
	}
	complete := false
	defer func() {
		if !complete {
			err = errors.Join(err, b.abortMultipart(key, upload.UploadId))
		}
	}()
	var partsMu sync.Mutex
	parts := make([]types.CompletedPart, 1)
	put := func(number int32, _ int64, data []byte) error {
		partNum := number
		out, err := b.client.UploadPart(ctx, &s3.UploadPartInput{Bucket: bucket, Key: object, UploadId: upload.UploadId, PartNumber: &partNum,
			Body: bytes.NewReader(data), ContentLength: aws.Int64(int64(len(data))), ChecksumAlgorithm: types.ChecksumAlgorithmCrc32})
		if err != nil {
			return err
		}
		if aws.ToString(out.ETag) == "" {
			return errors.New("S3 returned no upload part tag")
		}
		part := types.CompletedPart{PartNumber: &partNum, ETag: out.ETag, ChecksumCRC32: out.ChecksumCRC32}
		partsMu.Lock()
		parts = recordS3Part(parts, part)
		partsMu.Unlock()
		return nil
	}
	return stream.Send(ctx, put, func(size int64) (io.ReadCloser, error) {
		_, err := (s3ArtifactUploader{b.client}).CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
			Bucket: bucket, Key: object, UploadId: upload.UploadId, IfNoneMatch: aws.String("*"),
			MultipartUpload: &types.CompletedMultipartUpload{Parts: parts},
		})
		if isS3Precondition(err) {
			return nil, ErrBackupConflict
		}
		if err != nil {
			return nil, err
		}
		complete = true
		vmhost.TransferProgressFrom(ctx).BeginStage(protocol.BackupProgressVerify, protocol.BackupProgressS3Readback, size)
		out, err := b.client.GetObject(ctx, &s3.GetObjectInput{Bucket: bucket, Key: object})
		if err != nil {
			return nil, err
		}
		return out.Body, nil
	}, vmhost.BackupStreamOptions{Multipart: true, Concurrency: s3StreamConcurrency, VerifyStage: protocol.BackupProgressS3Readback})
}

type s3ArtifactUploader struct{ *s3.Client }

// The SDK calls this only for a multipart artifact after all its part uploads have returned.
func (c s3ArtifactUploader) CompleteMultipartUpload(ctx context.Context, in *s3.CompleteMultipartUploadInput, opts ...func(*s3.Options)) (*s3.CompleteMultipartUploadOutput, error) {
	vmhost.TransferProgressFrom(ctx).BeginStage(protocol.BackupProgressUpload, protocol.BackupProgressS3Finalize, 0)
	return c.Client.CompleteMultipartUpload(ctx, in, opts...)
}

func (b *s3BackupStorage) abortFailedMultipart(uploadErr error, key string) error {
	var multipart manager.MultiUploadFailure
	if !errors.As(uploadErr, &multipart) {
		return nil
	}
	return b.abortMultipart(key, aws.String(multipart.UploadID()))
}

func (b *s3BackupStorage) abortMultipart(key string, id *string) error {
	cleanup, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err := b.client.AbortMultipartUpload(cleanup, &s3.AbortMultipartUploadInput{
		Bucket: aws.String(b.repo.S3Source.Bucket), Key: aws.String(key), UploadId: id})
	if isS3Code(err, "NoSuchUpload") {
		return nil
	}
	return err
}

func (b *s3BackupStorage) CopyPoint(ctx context.Context, pointPath, localDir string, manifest protocol.BackupManifest) error {
	// copyArtifact verifies each digest while copying.
	stored, _, err := b.StatPoint(ctx, pointPath)
	if err != nil {
		return err
	}
	// Compare encodings: DeepEqual fails on time.Time after a JSON round trip.
	storedJSON, _ := json.Marshal(stored)
	manifestJSON, _ := json.Marshal(manifest)
	if !bytes.Equal(storedJSON, manifestJSON) {
		return ErrBackupConflict
	}
	if !filepath.IsAbs(localDir) {
		return ErrBackupInvalid
	}
	if err := vmhost.MkdirBackupArtifactDirs(localDir, manifest); err != nil {
		return err
	}
	for _, artifact := range vmhost.BackupArtifacts(manifest) {
		if err := b.copyArtifact(ctx, pointPath, artifact.Filename, localDir, artifact.Size, artifact.SHA256); err != nil {
			return err
		}
	}
	return nil
}

func (b *s3BackupStorage) copyArtifact(ctx context.Context, pointPath, name, localDir string, size int64, digest string) error {
	if !filepath.IsAbs(localDir) {
		return ErrBackupInvalid
	}
	return copyVerifiedToLocal(ctx, func() (io.ReadCloser, error) {
		out, err := b.client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(b.repo.S3Source.Bucket), Key: aws.String(b.pointKey(pointPath, name))})
		if err != nil {
			return nil, err
		}
		return out.Body, nil
	}, filepath.Join(localDir, name), size, digest)
}

func (b *s3BackupStorage) list(ctx context.Context, prefix string) ([]string, error) {
	var keys []string
	paginator := s3.NewListObjectsV2Paginator(b.client, &s3.ListObjectsV2Input{Bucket: aws.String(b.repo.S3Source.Bucket), Prefix: aws.String(prefix)})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, obj := range page.Contents {
			// Consoles create an empty "folder/" object; it holds no data.
			if obj.Key != nil && !(*obj.Key == prefix && strings.HasSuffix(prefix, "/") && aws.ToInt64(obj.Size) == 0) {
				keys = append(keys, *obj.Key)
			}
		}
	}
	return keys, nil
}

func (b *s3BackupStorage) SealBase(ctx context.Context, location, digest string) error {
	if write, err := admitBaseSeal(ctx, b.s, b.repo, b, location, digest); err != nil || !write {
		return err
	}
	_, err := b.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(b.repo.S3Source.Bucket), Key: aws.String(b.pointKey(location, backupBaseSealName)),
		Body: strings.NewReader(digest), IfNoneMatch: aws.String("*"), ChecksumSHA256: aws.String(sha256Base64([]byte(digest))),
	})
	return err
}

func (b *s3BackupStorage) SetProtected(ctx context.Context, pointPath string, protected bool) error {
	id, err := s3PointID(pointPath)
	if err != nil {
		return err
	}
	if err := admitBackupProtectionChange(ctx, b.s, b.repo, b, pointPath); err != nil {
		return err
	}
	key := aws.String(b.pointKey(pointPath, protocol.BackupProtectMarkerName))
	if !protected {
		_, err := b.client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(b.repo.S3Source.Bucket), Key: key})
		return err
	}
	_, err = b.client.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(b.repo.S3Source.Bucket), Key: key,
		Body: bytes.NewReader(protocol.NewBackupProtectMarker(id))})
	return err
}

// Delete puts a .deleting-<id> marker naming this cluster beside the point, removes the
// manifest, which takes the point out of listings at once, then the rest of the point and the
// marker. A retry, or Sweep, finishes a delete a crash interrupted.
func (b *s3BackupStorage) Delete(ctx context.Context, pointPath string) error {
	id, err := s3PointID(pointPath)
	if err != nil {
		return err
	}
	if err := requireClusterAuthorityWritable(b.s); err != nil {
		return err
	}
	if err := b.Verify(ctx); err != nil {
		return err
	}
	manifestKey := b.pointKey(pointPath, "manifest.json")
	raw, err := b.read(ctx, manifestKey, protocol.BackupManifestMaxBytes)
	switch {
	case isS3Missing(err):
		// Only this cluster's own folders hold its interrupted deletes.
		if err := requireOwnBackupPath(b.s, b.repo, pointPath); err != nil {
			return err
		}
	case err != nil:
		return err
	default:
		if err := admitBackupPoint(ctx, b.s, b.repo, pointPath, raw); err != nil {
			return err
		}
		if _, err := b.client.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(b.repo.S3Source.Bucket), Key: aws.String(b.deletingKey(pointPath)),
			Body: strings.NewReader(b.s.State.ClusterID + "\n")}); err != nil {
			return err
		}
		if _, err := b.client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(b.repo.S3Source.Bucket), Key: aws.String(manifestKey)}); err != nil {
			return err
		}
	}
	return b.finishDelete(ctx, path.Join(path.Dir(pointPath), backupDeletingPrefix+id), false)
}

func (b *s3BackupStorage) deletingKey(pointPath string) string {
	return b.key(path.Join(path.Dir(pointPath), backupDeletingPrefix+path.Base(pointPath)))
}

// finishDelete removes the point a .deleting-<id> marker names, then the marker. Another
// cluster's marker is errBackupNotOwn and stays.
func (b *s3BackupStorage) finishDelete(ctx context.Context, marker string, checkManifest bool) error {
	owner, err := b.read(ctx, b.key(marker), 128)
	if isS3Missing(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(owner)) != b.s.State.ClusterID {
		return errBackupNotOwn
	}
	point := path.Join(path.Dir(marker), strings.TrimPrefix(path.Base(marker), backupDeletingPrefix))
	if checkManifest {
		if _, err := b.read(ctx, b.pointKey(point, "manifest.json"), protocol.BackupManifestMaxBytes); err == nil {
			return backupRefusal("the backup is listed again; review and confirm before deleting it")
		} else if !isS3Missing(err) {
			return err
		}
	}
	if err := b.removeKeys(ctx, b.pointKey(point, ""), ""); err != nil {
		return err
	}
	_, err = b.client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(b.repo.S3Source.Bucket), Key: aws.String(b.key(marker))})
	return err
}

func (b *s3BackupStorage) Sweep(ctx context.Context, dir string) error {
	// A delete marker names its cluster, so finishDelete leaves any other cluster's.
	if err := requireClusterAuthorityWritable(b.s); err != nil {
		return err
	}
	entries, err := b.List(ctx, dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var failed error
	for _, entry := range entries {
		if id, ok := strings.CutPrefix(entry.Name, backupDeletingPrefix); ok && entry.Type == protocol.BackupFileFile && protocol.ValidSnapshotOperationID(id) {
			digest, sweep := sweepBackupPoint(ctx, b.repo.ID, dir, id)
			if !sweep {
				continue
			}
			if err := b.finishDelete(ctx, path.Join(dir, entry.Name), digest != ""); err != nil && !errors.Is(err, errBackupNotOwn) {
				failed = errors.Join(failed, err)
			}
		}
	}
	return failed
}

func isS3Missing(err error) bool { return isS3Code(err, "NoSuchKey", "NotFound") }

func isS3Precondition(err error) bool {
	return isS3Code(err, "PreconditionFailed", "ConditionalRequestConflict")
}

func isS3Code(err error, codes ...string) bool {
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	for _, code := range codes {
		if apiErr.ErrorCode() == code {
			return true
		}
	}
	return false
}

var _ backupRepositoryStorage = (*s3BackupStorage)(nil)
