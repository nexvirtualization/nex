// SPDX-License-Identifier: AGPL-3.0-only
package controllerrecovery

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	_ "github.com/mattn/go-sqlite3"
	"github.com/nexvirtualization/nex/internal/controllerbundle"
	"github.com/nexvirtualization/nex/internal/websecurity"
)

type Build struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

type File struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type Manifest struct {
	Format   int       `json:"format"`
	Created  time.Time `json:"created"`
	Build    Build     `json:"build"`
	Schema   int       `json:"schema"`
	CA       string    `json:"ca_sha256"`
	Listener string    `json:"listener_sha256"`
	Files    []File    `json:"files"`
}

type BackupOptions struct {
	DataDir, Destination, TLSCert, TLSKey, Configuration, UpdateDir string
	Build                                                           Build
}

type RestoreOptions struct {
	Backup, Target, UpdateDir, AdminUsername, PasswordFile string
	OldControllerExcluded                                  bool
	Build                                                  Build
}

var archiveNames = []string{"controller.db", "host-ca.pem", "host-ca-key.pem", "tls.crt", "tls.key", "configuration"}

func ExecutableBuild(version string) (Build, error) {
	file, err := os.Open("/proc/self/exe")
	if err != nil {
		return Build{}, err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err = io.Copy(hash, file); err != nil {
		return Build{}, err
	}
	return Build{Version: version, SHA256: hex.EncodeToString(hash.Sum(nil))}, nil
}

func validBuild(build Build) bool {
	decoded, err := hex.DecodeString(build.SHA256)
	return build.Version != "" && err == nil && len(decoded) == sha256.Size
}

func updaterLock(path string) (*os.File, error) {
	if path == "" {
		return nil, errors.New("explicit updater directory required")
	}
	path, err := absolute(path)
	if err != nil {
		return nil, err
	}
	_, err = os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		parent, parentErr := openDirectory(filepath.Dir(path), false)
		if parentErr != nil {
			return nil, parentErr
		}
		parent.Close()
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	directory, err := openDirectory(path, false)
	if err != nil {
		return nil, err
	}
	directory.Close()
	lock, err := lockFile(filepath.Join(path, "lock"), true)
	if err != nil {
		return nil, err
	}
	for _, name := range []string{"processing.json", "recovery.json"} {
		if err = absent(filepath.Join(path, name)); err != nil {
			lock.Close()
			return nil, errors.New("pending bundle updater transaction; finish existing update recovery first")
		}
	}
	statusPath := filepath.Join(path, controllerbundle.StatusFile)
	if _, err = os.Lstat(statusPath); err == nil {
		file, readErr := openRegular(statusPath, maxPrivateBytes, false)
		if readErr != nil {
			lock.Close()
			return nil, readErr
		}
		data, readErr := io.ReadAll(io.LimitReader(file, maxPrivateBytes+1))
		file.Close()
		var status controllerbundle.Status
		if readErr == nil {
			readErr = json.Unmarshal(data, &status)
		}
		terminal := status.Operation == nil || (status.Operation.State == "succeeded" || status.Operation.State == "failed" || status.Operation.State == "rolled_back")
		if readErr != nil || !terminal {
			lock.Close()
			return nil, errors.New("invalid or active bundle updater status")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		lock.Close()
		return nil, err
	}
	return lock, nil
}

func openDatabase(path string, readOnly bool) (*sql.DB, error) {
	address := &url.URL{Scheme: "file", Path: path}
	query := address.Query()
	query.Set("_busy_timeout", "1000")
	query.Set("_foreign_keys", "on")
	if readOnly {
		query.Set("mode", "ro")
	} else {
		query.Set("_journal_mode", "DELETE")
		query.Set("_synchronous", "FULL")
	}
	address.RawQuery = query.Encode()
	database, err := sql.Open("sqlite3", address.String())
	if err != nil {
		return nil, err
	}
	database.SetMaxOpenConns(1)
	return database, nil
}

func checkDatabase(ctx context.Context, database *sql.DB) (int, error) {
	var pages, pageSize int64
	if err := database.QueryRowContext(ctx, "PRAGMA page_count").Scan(&pages); err != nil {
		return 0, errors.New("database page count unavailable")
	}
	if err := database.QueryRowContext(ctx, "PRAGMA page_size").Scan(&pageSize); err != nil || pageSize <= 0 || pages < 0 || pages > maxDatabaseBytes/pageSize {
		return 0, errors.New("database logical size exceeds snapshot bound")
	}
	var result string
	if err := database.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&result); err != nil || result != "ok" {
		return 0, errors.New("database integrity check failed")
	}
	rows, err := database.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return 0, err
	}
	invalid := rows.Next()
	err = rows.Err()
	rows.Close()
	if err != nil || invalid {
		return 0, errors.New("database foreign key check failed")
	}
	var count, schema int
	if err = database.QueryRowContext(ctx, "SELECT count(*),min(version) FROM schema_version").Scan(&count, &schema); err != nil || count != 1 || schema != 3 {
		return 0, errors.New("unsupported Controller schema (only 3 supported)")
	}
	queries := []string{"SELECT username,salt,password FROM admins LIMIT 0", "SELECT id,name FROM sites LIMIT 0", "SELECT id,actor,action,resource_id,created_at,detail,credential FROM audit LIMIT 0",
		"SELECT username,role,disabled,full_access FROM account_access LIMIT 0", "SELECT username,scope_kind,scope_id,permission FROM account_grants LIMIT 0"}
	for _, query := range queries {
		rows, err := database.QueryContext(ctx, query)
		if err != nil {
			return 0, errors.New("incomplete Controller-owned schema")
		}
		rows.Close()
	}
	return schema, nil
}

func fileRecord(path string, limit int64) (File, error) {
	file, err := openPrivate(path, limit)
	if err != nil {
		return File{}, err
	}
	defer file.Close()
	hash := sha256.New()
	size, err := io.Copy(hash, io.LimitReader(file, limit+1))
	if err != nil || size > limit {
		return File{}, errors.New("file hash or size check failed")
	}
	return File{Name: filepath.Base(path), Size: size, SHA256: hex.EncodeToString(hash.Sum(nil))}, nil
}

func validateIdentity(directory string) (string, string, error) {
	var fingerprints []string
	for _, pair := range [][2]string{{"host-ca.pem", "host-ca-key.pem"}, {"tls.crt", "tls.key"}} {
		certificate, err := readPrivate(filepath.Join(directory, pair[0]), maxPrivateBytes)
		if err != nil {
			return "", "", err
		}
		key, err := readPrivate(filepath.Join(directory, pair[1]), maxPrivateBytes)
		if err != nil {
			return "", "", err
		}
		identity, err := tls.X509KeyPair(certificate, key)
		if err != nil {
			return "", "", errors.New("certificate/private key mismatch")
		}
		leaf, err := x509.ParseCertificate(identity.Certificate[0])
		if err != nil {
			return "", "", err
		}
		if time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
			return "", "", errors.New("identity certificate is expired or not yet valid; preserve it and use authenticated certificate recovery")
		}
		if pair[0] == "host-ca.pem" {
			key, supported := identity.PrivateKey.(*ecdsa.PrivateKey)
			if !supported || key.Curve != elliptic.P256() || !leaf.IsCA || !leaf.BasicConstraintsValid || leaf.KeyUsage&x509.KeyUsageCertSign == 0 || leaf.CheckSignatureFrom(leaf) != nil {
				return "", "", errors.New("valid self-signed P-256 Controller CA required")
			}
		} else {
			pool := x509.NewCertPool()
			pool.AddCert(leaf)
			if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
				return "", "", errors.New("listener certificate does not permit server authentication")
			}
		}
		digest := sha256.Sum256(leaf.Raw)
		fingerprints = append(fingerprints, hex.EncodeToString(digest[:]))
	}
	return fingerprints[0], fingerprints[1], nil
}

func Backup(ctx context.Context, options BackupOptions) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !validBuild(options.Build) {
		return errors.New("exact executable build identity required")
	}
	dataDir, err := absolute(options.DataDir)
	if err != nil {
		return err
	}
	directory, err := openDirectory(dataDir, true)
	if err != nil {
		return err
	}
	defer directory.Close()
	update, err := updaterLock(options.UpdateDir)
	if err != nil {
		return err
	}
	if update != nil {
		defer update.Close()
	}
	lock, err := lockFile(filepath.Join(dataDir, "controller.lock"), false)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = absent(filepath.Join(dataDir, controllerbundle.RequestFile)); err != nil {
		return errors.New("pending bundle update request; finish update recovery first")
	}
	for _, name := range []string{"controller.db", "controller.db-wal", "controller.db-shm"} {
		file, openErr := openPrivate(filepath.Join(dataDir, name), maxDatabaseBytes)
		if errors.Is(openErr, os.ErrNotExist) && name != "controller.db" {
			continue
		}
		if openErr != nil {
			return openErr
		}
		file.Close()
	}
	stage, parent, err := stageTarget(options.Destination)
	if err != nil {
		return err
	}
	defer parent.Close()
	defer os.RemoveAll(stage)
	if strings.HasPrefix(stage, dataDir+string(filepath.Separator)) {
		return errors.New("backup destination must be outside source state")
	}
	// Open SQLite only on a private copy: even a read-only WAL connection can
	// create source sidecars owned by the backup account instead of the service.
	capture := filepath.Join(stage, ".sqlite-capture")
	if err = os.Mkdir(capture, 0700); err != nil {
		return err
	}
	for _, name := range []string{"controller.db", "controller.db-wal"} {
		source, err := openPrivate(filepath.Join(dataDir, name), maxDatabaseBytes)
		if errors.Is(err, os.ErrNotExist) && name == "controller.db-wal" {
			continue
		}
		if err != nil {
			return err
		}
		target, err := os.OpenFile(filepath.Join(capture, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			source.Close()
			return err
		}
		written, copyErr := io.Copy(target, io.LimitReader(source, maxDatabaseBytes+1))
		source.Close()
		closeErr := target.Close()
		if copyErr != nil {
			return copyErr
		}
		if written > maxDatabaseBytes {
			return errors.New("source database file exceeds size bound")
		}
		if closeErr != nil {
			return closeErr
		}
	}
	database, err := openDatabase(filepath.Join(capture, "controller.db"), true)
	if err != nil {
		return err
	}
	defer database.Close()
	schema, err := checkDatabase(ctx, database)
	if err != nil {
		return err
	}
	snapshot := filepath.Join(stage, "controller.db")
	if err = writePrivate(snapshot, nil); err != nil {
		return err
	}
	if _, err = database.ExecContext(ctx, "VACUUM INTO ?", snapshot); err != nil {
		return fmt.Errorf("consistent SQLite snapshot: %w", err)
	}
	if err = database.Close(); err != nil {
		return err
	}
	if err = os.RemoveAll(capture); err != nil {
		return err
	}
	for name, source := range map[string]string{
		"host-ca.pem": filepath.Join(dataDir, "host-ca.pem"), "host-ca-key.pem": filepath.Join(dataDir, "host-ca-key.pem"),
		"tls.crt": options.TLSCert, "tls.key": options.TLSKey, "configuration": options.Configuration,
	} {
		data, readErr := readPrivate(source, maxPrivateBytes)
		if readErr != nil {
			return fmt.Errorf("capture %s: %w", name, readErr)
		}
		if len(data) == 0 {
			return fmt.Errorf("empty %s", name)
		}
		if err = writePrivate(filepath.Join(stage, name), data); err != nil {
			return err
		}
	}
	manifest := Manifest{Format: 1, Created: time.Now().UTC(), Build: options.Build, Schema: schema}
	manifest.CA, manifest.Listener, err = validateIdentity(stage)
	if err != nil {
		return err
	}
	for _, name := range archiveNames {
		limit := maxPrivateBytes
		if name == "controller.db" {
			limit = maxDatabaseBytes
		}
		record, recordErr := fileRecord(filepath.Join(stage, name), limit)
		if recordErr != nil {
			return recordErr
		}
		manifest.Files = append(manifest.Files, record)
	}
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	if err = writePrivate(filepath.Join(stage, "manifest.json"), data); err != nil {
		return err
	}
	if _, err = validateArchive(ctx, stage, options.Build); err != nil {
		return err
	}
	file, err := os.OpenFile(snapshot, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	err = file.Sync()
	file.Close()
	if err != nil {
		return err
	}
	return publish(ctx, stage, options.Destination, parent)
}

func validateArchive(ctx context.Context, directory string, build Build) (Manifest, error) {
	var manifest Manifest
	data, err := readPrivate(filepath.Join(directory, "manifest.json"), maxPrivateBytes)
	if err != nil {
		return manifest, err
	}
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&manifest); err != nil {
		return manifest, err
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF || manifest.Format != 1 || !validBuild(build) || manifest.Build != build || manifest.Schema != 3 {
		return manifest, errors.New("unsupported manifest, schema, or exact executable build mismatch")
	}
	archive, err := os.Open(directory)
	if err != nil {
		return manifest, err
	}
	entries, err := archive.ReadDir(len(archiveNames) + 2)
	archive.Close()
	if err != nil && err != io.EOF {
		return manifest, err
	}
	if len(entries) != len(archiveNames)+1 || len(manifest.Files) != len(archiveNames) {
		return manifest, errors.New("unexpected or missing archive files")
	}
	for index, name := range archiveNames {
		if manifest.Files[index].Name != name {
			return manifest, errors.New("unexpected archive path or duplicate entry")
		}
		limit := maxPrivateBytes
		if name == "controller.db" {
			limit = maxDatabaseBytes
		}
		record, recordErr := fileRecord(filepath.Join(directory, name), limit)
		if recordErr != nil || record != manifest.Files[index] {
			return manifest, fmt.Errorf("archive hash/size/private-file validation failed: %s", name)
		}
	}
	ca, listener, err := validateIdentity(directory)
	if err != nil {
		return manifest, err
	}
	if ca != manifest.CA || listener != manifest.Listener {
		return manifest, errors.New("identity fingerprint mismatch")
	}
	database, err := openDatabase(filepath.Join(directory, "controller.db"), true)
	if err != nil {
		return manifest, err
	}
	defer database.Close()
	schema, err := checkDatabase(ctx, database)
	if err != nil {
		return manifest, err
	}
	if schema != manifest.Schema {
		return manifest, errors.New("manifest/database schema mismatch")
	}
	return manifest, nil
}

func Restore(ctx context.Context, options RestoreOptions) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !options.OldControllerExcluded {
		return errors.New("explicit confirmation that the old Controller is stopped and restart-excluded required")
	}
	if !utf8.ValidString(options.AdminUsername) || strings.TrimSpace(options.AdminUsername) == "" || len(options.AdminUsername) > 200 || strings.TrimSpace(options.AdminUsername) != options.AdminUsername || strings.ContainsAny(options.AdminUsername, "/\\") || strings.ContainsFunc(options.AdminUsername, unicode.IsControl) || options.AdminUsername == "." || options.AdminUsername == ".." {
		return errors.New("valid explicit recovery administrator username required")
	}
	password, err := readPrivate(options.PasswordFile, 1024)
	if err != nil {
		return err
	}
	defer clear(password)
	if !websecurity.ValidNewPassword(string(password)) {
		return errors.New("password file must contain 1-1024 UTF-8 bytes without NUL or line breaks")
	}
	backup, err := absolute(options.Backup)
	if err != nil {
		return err
	}
	directory, err := openDirectory(backup, true)
	if err != nil {
		return err
	}
	defer directory.Close()
	update, err := updaterLock(options.UpdateDir)
	if err != nil {
		return err
	}
	if update != nil {
		defer update.Close()
	}
	stage, parent, err := stageTarget(options.Target)
	if err != nil {
		return err
	}
	defer parent.Close()
	defer os.RemoveAll(stage)
	if strings.HasPrefix(stage, backup+string(filepath.Separator)) {
		return errors.New("restore target must be outside backup")
	}
	for _, name := range append([]string{"manifest.json"}, archiveNames...) {
		limit := maxPrivateBytes
		if name == "controller.db" {
			limit = maxDatabaseBytes
		}
		source, readErr := openPrivate(filepath.Join(backup, name), limit)
		if readErr != nil {
			return readErr
		}
		target, createErr := os.OpenFile(filepath.Join(stage, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if createErr != nil {
			source.Close()
			return createErr
		}
		size, copyErr := io.Copy(target, io.LimitReader(source, limit+1))
		source.Close()
		if copyErr == nil {
			copyErr = target.Sync()
		}
		closeErr := target.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil || size > limit {
			return errors.New("archive copy failed or exceeded size bound")
		}
	}
	if _, err = validateArchive(ctx, backup, options.Build); err != nil {
		return err
	}
	manifest, err := validateArchive(ctx, stage, options.Build)
	if err != nil {
		return err
	}
	if err = restoreFacts(ctx, stage, manifest, options.AdminUsername, string(password)); err != nil {
		return err
	}
	if err = os.Rename(filepath.Join(stage, "manifest.json"), filepath.Join(stage, "backup-manifest.json")); err != nil {
		return err
	}
	return publish(ctx, stage, options.Target, parent)
}
