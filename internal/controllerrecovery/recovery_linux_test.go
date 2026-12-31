// SPDX-License-Identifier: AGPL-3.0-only
package controllerrecovery

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"golang.org/x/sys/unix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/controller"
)

type fixture struct {
	root    string
	backup  BackupOptions
	restore RestoreOptions
}

func mustWrite(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(root, "source")
	instance, err := controller.Open(controller.Config{DataDir: data, Username: "original-admin", Password: "original-test-password"})
	if err != nil {
		t.Fatal(err)
	}
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "controller.example.test"}, DNSNames: []string{"controller.example.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(root, "listener.pem"), filepath.Join(root, "listener-key.pem")
	mustWrite(t, certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	mustWrite(t, keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	configPath, passwordPath := filepath.Join(root, "configuration"), filepath.Join(root, "password")
	mustWrite(t, configPath, []byte("listen=:8443\nmethod=bundle\nchannel=dev\n"))
	mustWrite(t, passwordPath, []byte("new-recovery-test-password"))
	build := Build{Version: "recovery-test", SHA256: strings.Repeat("a", 64)}
	updater := filepath.Join(root, "updater")
	if err := os.Mkdir(updater, 0755); err != nil {
		t.Fatal(err)
	}
	return fixture{root: root,
		backup:  BackupOptions{DataDir: data, Destination: filepath.Join(root, "backup"), TLSCert: certPath, TLSKey: keyPath, Configuration: configPath, UpdateDir: updater, Build: build},
		restore: RestoreOptions{Backup: filepath.Join(root, "backup"), Target: filepath.Join(root, "restored"), UpdateDir: updater, AdminUsername: "recovery-admin", PasswordFile: passwordPath, OldControllerExcluded: true, Build: build}}
}

func databaseFor(t *testing.T, directory string) *sql.DB {
	t.Helper()
	database, err := openDatabase(filepath.Join(directory, "controller.db"), false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	return database
}

func execSQL(t *testing.T, database *sql.DB, statement string) {
	t.Helper()
	if _, err := database.Exec(statement); err != nil {
		t.Fatal(err)
	}
}

func count(t *testing.T, database *sql.DB, query string, args ...any) int {
	t.Helper()
	var total int
	if err := database.QueryRow(query, args...).Scan(&total); err != nil {
		t.Fatal(err)
	}
	return total
}

func seedState(t *testing.T, directory string) {
	t.Helper()
	database := databaseFor(t, directory)
	execSQL(t, database, `INSERT INTO admins VALUES('operator','salt','historical-password-hash'),('viewer','salt','historical-viewer-hash');
INSERT INTO account_access(username,role,disabled,full_access) VALUES('operator','viewer',0,0),('viewer','viewer',1,0);
INSERT INTO sites VALUES('site-one','First site'),('site-two','Second site');
INSERT INTO clusters(id,site_id,name) VALUES('stable-cluster','site-one','Cluster');
INSERT INTO hosts(id,cluster_id,hostname) VALUES('old-host','stable-cluster','host.example.test');
INSERT INTO account_grants VALUES('operator','cluster','stable-cluster','inventory.read'),('operator','cluster','stable-cluster','vm.power');
INSERT INTO account_grants VALUES('viewer','site','site-two','inventory.read');
INSERT INTO api_tokens VALUES('0123456789abcdef','operator','automation','historical-token-hash',1,NULL,NULL);
INSERT INTO audit(actor,action,resource_id,created_at,detail,credential) VALUES('operator','historical.action','stable-cluster','2026-11-03T00:00:00Z','preserve this history','token:0123456789abcdef:automation');
INSERT INTO sessions(token,username,csrf,expires,idle_expires) VALUES('historical-session','original-admin','historical-csrf',4102444800,4102444800);
INSERT INTO tokens(hash,site_id,expires) VALUES('historical-token','site-one',4102444800);
INSERT INTO certificates(serial,host_id,csr,pem,expires) VALUES('old-serial','old-host','historical-csr','historical-certificate',4102444800);
INSERT INTO operations VALUES('old-task','old-host','vm-power','old-request','queued','','2026-11-03T00:00:00Z','2026-11-03T00:00:00Z','original-admin');
INSERT INTO managed_resources VALUES('old-resource','vm-power','stable-cluster','old-host','old-vm','old-command-request','{}','{"kind":"vm-power"}','old-task');
CREATE TABLE future_cluster_dispatch(secret TEXT);
INSERT INTO future_cluster_dispatch VALUES('must-not-execute');
CREATE TABLE future_role_history(value TEXT);
INSERT INTO future_role_history VALUES('full snapshot retains unrecognized tables');`)
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestWholeStateCaptureFreshTrustRestore(t *testing.T) {
	for _, administrator := range []string{"recovery-admin", "original-admin"} {
		t.Run(administrator, func(t *testing.T) {
			fixture := newFixture(t)
			seedState(t, fixture.backup.DataDir)
			fixture.restore.AdminUsername = administrator
			ctx := context.Background()
			if err := Backup(ctx, fixture.backup); err != nil {
				t.Fatal(err)
			}
			snapshot := databaseFor(t, fixture.restore.Backup)
			if count(t, snapshot, "SELECT count(*) FROM future_role_history") != 1 || count(t, snapshot, "SELECT count(*) FROM operations WHERE status='queued'") != 1 {
				t.Fatal("backup omitted full committed state")
			}
			snapshot.Close()
			before, err := fileRecord(filepath.Join(fixture.restore.Backup, "controller.db"), maxDatabaseBytes)
			if err != nil {
				t.Fatal(err)
			}
			if err := Restore(ctx, fixture.restore); err != nil {
				t.Fatal(err)
			}
			after, err := fileRecord(filepath.Join(fixture.restore.Backup, "controller.db"), maxDatabaseBytes)
			if err != nil || before != after {
				t.Fatal("restore changed backup")
			}
			restored := databaseFor(t, fixture.restore.Target)
			if count(t, restored, "SELECT count(*) FROM sites") != 2 || count(t, restored, "SELECT count(*) FROM audit WHERE action='historical.action' AND credential='token:0123456789abcdef:automation'") != 1 || count(t, restored, "SELECT count(*) FROM audit WHERE action='controller.restore'") != 1 {
				t.Fatal("Controller-owned facts or recovery audit lost")
			}
			if count(t, restored, "SELECT count(*) FROM account_access WHERE disabled=0") != 1 || count(t, restored, "SELECT count(*) FROM account_access WHERE username=? AND disabled=0 AND full_access=1", administrator) != 1 || count(t, restored, "SELECT count(*) FROM account_access WHERE username='original-admin' AND full_access=1") != 1 || count(t, restored, "SELECT count(*) FROM account_access WHERE username='operator' AND disabled=1 AND full_access=0") != 1 || count(t, restored, "SELECT count(*) FROM account_grants WHERE username='operator' AND scope_kind='cluster' AND scope_id='stable-cluster'") != 2 {
				t.Fatal("historical accounts not disabled or their access and stable Core scope references lost")
			}
			if count(t, restored, "SELECT count(*) FROM account_grants WHERE username=?", administrator) != 0 || count(t, restored, "SELECT count(*) FROM api_tokens") != 0 {
				t.Fatal("recovery administrator kept entries or API tokens were recovered")
			}
			if count(t, restored, "SELECT count(*) FROM sqlite_schema WHERE type='table' AND name NOT IN ('admins','sites','audit','sqlite_sequence','schema_version','account_access','account_grants','api_tokens')") != 0 {
				t.Fatal("non-Controller authority copied to restored database")
			}
			var salt, stored string
			if err := restored.QueryRow("SELECT salt,password FROM admins WHERE username=?", administrator).Scan(&salt, &stored); err != nil {
				t.Fatal(err)
			}
			hash, err := pbkdf2.Key(sha256.New, "new-recovery-test-password", []byte(salt), 600000, 32)
			if err != nil || hex.EncodeToString(hash) != stored {
				t.Fatal("recovery administrator not reset using Controller password contract")
			}
			restored.Close()
			instance, err := controller.Open(controller.Config{DataDir: fixture.restore.Target})
			if err != nil {
				t.Fatal(err)
			}
			defer instance.Close()
			request := httptest.NewRequest("POST", "https://controller.example.test/api/v1/session", strings.NewReader(`{"username":"`+administrator+`","password":"new-recovery-test-password"}`))
			response := httptest.NewRecorder()
			instance.Handler().ServeHTTP(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("new administrator login: %d %s", response.Code, response.Body.String())
			}
			request = httptest.NewRequest("POST", "https://controller.example.test/api/v1/session", strings.NewReader(`{"username":"original-admin","password":"original-test-password"}`))
			response = httptest.NewRecorder()
			instance.Handler().ServeHTTP(response, request)
			if response.Code != http.StatusUnauthorized {
				t.Fatalf("historical administrator accepted: %d", response.Code)
			}
			database, err := openDatabase(filepath.Join(fixture.restore.Target, "controller.db"), true)
			if err != nil {
				t.Fatal(err)
			}
			defer database.Close()
			for _, table := range []string{"tokens", "certificates", "operations", "managed_resources", "clusters", "hosts"} {
				if count(t, database, "SELECT count(*) FROM "+table) != 0 {
					t.Fatalf("stale %s returned at startup", table)
				}
			}
		})
	}
}

// Only the current Controller schema is captured; an earlier one is refused.
func TestEarlierSchemaIsRefused(t *testing.T) {
	fixture := newFixture(t)
	database := databaseFor(t, fixture.backup.DataDir)
	execSQL(t, database, "UPDATE schema_version SET version=2")
	database.Close()
	if err := Backup(context.Background(), fixture.backup); err == nil || !strings.Contains(err.Error(), "only 3 supported") {
		t.Fatalf("schema 2 capture = %v", err)
	}
}

func TestWALCommittedStateIsCapturedWithoutUncommittedRows(t *testing.T) {
	fixture := newFixture(t)
	database := databaseFor(t, fixture.backup.DataDir)
	execSQL(t, database, "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; INSERT INTO sites VALUES('wal-site','Committed in WAL')")
	transaction, err := database.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer transaction.Rollback()
	if _, err := transaction.Exec("INSERT INTO sites VALUES('uncommitted','Must not appear')"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"controller.db-wal", "controller.db-shm"} {
		if err := os.Chmod(filepath.Join(fixture.backup.DataDir, name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := Backup(context.Background(), fixture.backup); err != nil {
		t.Fatal(err)
	}
	snapshot := databaseFor(t, fixture.restore.Backup)
	if count(t, snapshot, "SELECT count(*) FROM sites WHERE id='wal-site'") != 1 || count(t, snapshot, "SELECT count(*) FROM sites WHERE id='uncommitted'") != 0 {
		t.Fatal("inconsistent WAL snapshot")
	}
}

func TestPreviouslyValidSessionAndHostCertificateAreRejected(t *testing.T) {
	fixture := newFixture(t)
	seedState(t, fixture.backup.DataDir)
	ca, err := tls.LoadX509KeyPair(filepath.Join(fixture.backup.DataDir, "host-ca.pem"), filepath.Join(fixture.backup.DataDir, "host-ca-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(ca.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(123), Subject: pkix.Name{CommonName: "old-host"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, certificate, certificate.PublicKey, ca.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	client, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	database := databaseFor(t, fixture.backup.DataDir)
	execSQL(t, database, "UPDATE certificates SET serial='123'")
	database.Close()
	original, err := controller.Open(controller.Config{DataDir: fixture.backup.DataDir})
	if err != nil {
		t.Fatal(err)
	}
	login := httptest.NewRequest("POST", "https://controller.example.test/api/v1/session", strings.NewReader(`{"username":"original-admin","password":"original-test-password"}`))
	response := httptest.NewRecorder()
	original.Handler().ServeHTTP(response, login)
	if response.Code != http.StatusOK || len(response.Result().Cookies()) == 0 {
		t.Fatal("original session fixture not authenticated")
	}
	cookie := response.Result().Cookies()[0]
	hostRequest := func() *http.Request {
		request := httptest.NewRequest("GET", "https://controller.example.test/api/v1/agent/media/missing", nil)
		request.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{client}}
		return request
	}
	response = httptest.NewRecorder()
	original.Handler().ServeHTTP(response, hostRequest())
	if response.Code == http.StatusUnauthorized {
		t.Fatal("original host fixture not authenticated")
	}
	if err := original.Close(); err != nil {
		t.Fatal(err)
	}
	if err := Backup(context.Background(), fixture.backup); err != nil {
		t.Fatal(err)
	}
	if err := Restore(context.Background(), fixture.restore); err != nil {
		t.Fatal(err)
	}
	restored, err := controller.Open(controller.Config{DataDir: fixture.restore.Target})
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	session := httptest.NewRequest("GET", "https://controller.example.test/api/v1/session", nil)
	session.AddCookie(cookie)
	response = httptest.NewRecorder()
	restored.Handler().ServeHTTP(response, session)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("historical session returned %d", response.Code)
	}
	response = httptest.NewRecorder()
	restored.Handler().ServeHTTP(response, hostRequest())
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("historical host credential returned %d", response.Code)
	}
}

func TestBackupLeavesSourceFilesAndOwnershipUntouched(t *testing.T) {
	fixture := newFixture(t)
	type originalFile struct {
		data []byte
		uid  uint32
	}
	original := map[string]originalFile{}
	entries, err := os.ReadDir(fixture.backup.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		// Exercise the documented root capture of service-owned state.
		if err := os.Chown(fixture.backup.DataDir, 65534, 65534); err != nil {
			t.Fatal(err)
		}
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		path := filepath.Join(fixture.backup.DataDir, entry.Name())
		if os.Geteuid() == 0 {
			if err := os.Chown(path, 65534, 65534); err != nil {
				t.Fatal(err)
			}
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var stat unix.Stat_t
		if err := unix.Stat(path, &stat); err != nil {
			t.Fatal(err)
		}
		original[entry.Name()] = originalFile{data: data, uid: stat.Uid}
	}
	if err := Backup(context.Background(), fixture.backup); err != nil {
		t.Fatal(err)
	}
	entries, err = os.ReadDir(fixture.backup.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		before, exists := original[entry.Name()]
		if !exists {
			t.Errorf("backup created source coordination file %s", entry.Name())
			continue
		}
		path := filepath.Join(fixture.backup.DataDir, entry.Name())
		data, err := os.ReadFile(path)
		var stat unix.Stat_t
		if err != nil || unix.Stat(path, &stat) != nil || !bytes.Equal(data, before.data) || stat.Uid != before.uid {
			t.Errorf("backup changed source file %s", entry.Name())
		}
		delete(original, entry.Name())
	}
	if len(original) != 0 {
		t.Fatal("backup removed source files")
	}
}
