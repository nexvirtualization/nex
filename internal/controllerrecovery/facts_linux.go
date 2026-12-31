// SPDX-License-Identifier: AGPL-3.0-only
package controllerrecovery

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

func restoreFacts(ctx context.Context, stage string, manifest Manifest, username, password string) error {
	snapshot := filepath.Join(stage, "controller.db")
	retained := filepath.Join(stage, "captured.db")
	if err := os.Rename(snapshot, retained); err != nil {
		return err
	}
	if err := writePrivate(snapshot, nil); err != nil {
		return err
	}
	database, err := openDatabase(snapshot, false)
	if err != nil {
		return err
	}
	defer database.Close()
	if _, err = database.ExecContext(ctx, "ATTACH DATABASE ? AS captured", (&url.URL{Scheme: "file", Path: retained, RawQuery: "mode=ro"}).String()); err != nil {
		return err
	}
	transaction, err := database.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer transaction.Rollback()
	_, err = transaction.ExecContext(ctx, `CREATE TABLE schema_version(version INTEGER NOT NULL);
INSERT INTO schema_version VALUES(3);
CREATE TABLE admins(username TEXT PRIMARY KEY,salt TEXT NOT NULL,password TEXT NOT NULL);
CREATE TABLE sites(id TEXT PRIMARY KEY,name TEXT NOT NULL);
CREATE TABLE audit(id INTEGER PRIMARY KEY AUTOINCREMENT,actor TEXT NOT NULL,action TEXT NOT NULL,resource_id TEXT NOT NULL,created_at TEXT NOT NULL,detail TEXT NOT NULL DEFAULT '',credential TEXT NOT NULL DEFAULT '');
CREATE TABLE account_access(username TEXT PRIMARY KEY REFERENCES admins(username) ON DELETE CASCADE,role TEXT NOT NULL CHECK(role IN ('administrator','operator','viewer')),disabled INTEGER NOT NULL DEFAULT 0,full_access INTEGER NOT NULL DEFAULT 0);
CREATE TABLE account_grants(username TEXT NOT NULL REFERENCES account_access(username) ON DELETE CASCADE,scope_kind TEXT NOT NULL CHECK(scope_kind IN ('global','site','cluster')),scope_id TEXT NOT NULL DEFAULT '',permission TEXT NOT NULL,PRIMARY KEY(username,scope_kind,scope_id,permission));
CREATE TABLE api_tokens(id TEXT PRIMARY KEY,username TEXT NOT NULL REFERENCES admins(username) ON DELETE CASCADE,name TEXT NOT NULL,token_hash TEXT NOT NULL,created INTEGER NOT NULL,expires INTEGER,last_used INTEGER,UNIQUE(username,name));
INSERT INTO admins SELECT username,salt,password FROM captured.admins;
INSERT INTO sites SELECT id,name FROM captured.sites;
INSERT INTO audit SELECT id,actor,action,resource_id,created_at,detail,credential FROM captured.audit;
UPDATE sqlite_sequence SET seq=max(seq,coalesce((SELECT seq FROM captured.sqlite_sequence WHERE name='audit'),seq)) WHERE name='audit';`)
	if err != nil {
		return err
	}
	// Historical accounts keep their full access and grants but return disabled; API tokens are never copied.
	_, err = transaction.ExecContext(ctx, `INSERT INTO account_access(username,role,disabled,full_access) SELECT username,role,1,full_access FROM captured.account_access;
INSERT INTO account_grants SELECT username,scope_kind,scope_id,permission FROM captured.account_grants;`)
	if err != nil {
		return err
	}
	if _, err = transaction.ExecContext(ctx, "INSERT OR IGNORE INTO account_access(username,role,disabled,full_access) SELECT username,'administrator',1,1 FROM admins"); err != nil {
		return err
	}
	saltBytes := make([]byte, 32)
	if _, err = rand.Read(saltBytes); err != nil {
		return err
	}
	salt := hex.EncodeToString(saltBytes)
	hash, err := pbkdf2.Key(sha256.New, password, []byte(salt), 600000, 32)
	if err != nil {
		return err
	}
	if _, err = transaction.ExecContext(ctx, `INSERT INTO admins(username,salt,password) VALUES(?,?,?) ON CONFLICT(username) DO UPDATE SET salt=excluded.salt,password=excluded.password`, username, salt, hex.EncodeToString(hash)); err != nil {
		return err
	}
	if _, err = transaction.ExecContext(ctx, `INSERT INTO account_access(username,role,disabled,full_access) VALUES(?,'administrator',0,1) ON CONFLICT(username) DO UPDATE SET role='administrator',disabled=0,full_access=1`, username); err != nil {
		return err
	}
	if _, err = transaction.ExecContext(ctx, "DELETE FROM account_grants WHERE username=?", username); err != nil {
		return err
	}
	detail := fmt.Sprintf("offline fresh-trust restore; source executable %s; historical accounts disabled except explicit recovery administrator; sessions, tokens, host certificates, commands and Core projections discarded; review account access and reset credentials before re-enabling; re-enroll Core masters", manifest.Build.SHA256)
	if _, err = transaction.ExecContext(ctx, "INSERT INTO audit(actor,action,resource_id,created_at,detail) VALUES(?,?,?,?,?)", username, "controller.restore", "", time.Now().UTC().Format(time.RFC3339Nano), detail); err != nil {
		return err
	}
	if err = transaction.Commit(); err != nil {
		return err
	}
	if _, err = database.ExecContext(ctx, "DETACH DATABASE captured"); err != nil {
		return err
	}
	if _, err = checkDatabase(ctx, database); err != nil {
		return err
	}
	if err = database.Close(); err != nil {
		return err
	}
	if err = os.Remove(retained); err != nil {
		return err
	}
	return nil
}
