// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/nexvirtualization/nex/internal/websecurity"
)

type accessScope struct {
	Global    bool   `json:"global,omitempty"`
	SiteID    string `json:"site_id,omitempty"`
	ClusterID string `json:"cluster_id,omitempty"`
}

type accessEntry struct {
	Scope       accessScope `json:"scope"`
	Permissions []string    `json:"permissions"`
}

type accountAccess struct {
	Username   string        `json:"username"`
	FullAccess bool          `json:"full_access"`
	Disabled   bool          `json:"disabled"`
	Access     []accessEntry `json:"access"`
}

type accountRequest struct {
	Username   string        `json:"username,omitempty"`
	Password   string        `json:"password,omitempty"`
	FullAccess bool          `json:"full_access"`
	Disabled   bool          `json:"disabled"`
	Access     []accessEntry `json:"access"`
}

// New and changed account passwords need this many characters. Login and first-run bootstrap
// stay unchanged so existing accounts keep working.
const minAccountPasswordLength = 12

var accountUsername = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

var errAccessLookup = errors.New("scope lookup failed")

// kind returns the stored scope_kind and scope_id of a scope.
func (scope accessScope) kind() (string, string) {
	switch {
	case scope.Global:
		return "global", ""
	case scope.SiteID != "":
		return "site", scope.SiteID
	}
	return "cluster", scope.ClusterID
}

func (scope accessScope) matches(siteID, clusterID string) bool {
	return scope.Global || (scope.SiteID != "" && scope.SiteID == siteID) || (scope.ClusterID != "" && scope.ClusterID == clusterID)
}

// allows reports whether the account may use permission on a resource in clusterID of siteID.
// A permission counts only from an entry whose scope kind the catalogue allows it in.
func (access accountAccess) allows(permission, siteID, clusterID string) bool {
	if access.FullAccess {
		return true
	}
	p, known := lookupPermission(permission)
	for _, entry := range access.Access {
		kind, _ := entry.Scope.kind()
		if known && entry.Scope.matches(siteID, clusterID) && slices.Contains(p.Scopes, kind) && slices.Contains(entry.Permissions, permission) {
			return true
		}
	}
	return false
}

// usesTokens reports whether the account may use and manage its own API tokens: Own API tokens
// counts from an entry at any scope.
func (access accountAccess) usesTokens() bool {
	return access.FullAccess || slices.ContainsFunc(access.Access, func(entry accessEntry) bool { return slices.Contains(entry.Permissions, "api.tokens") })
}

// covers reports whether any entry of the account reaches clusterID of siteID.
func (access accountAccess) covers(siteID, clusterID string) bool {
	if access.FullAccess {
		return true
	}
	for _, entry := range access.Access {
		if entry.Scope.matches(siteID, clusterID) {
			return true
		}
	}
	return false
}

// validateAccess checks entries against the catalogue and the stored sites and clusters, and adds the
// inventory.read every entry stores. It returns errAccessLookup when storage fails.
func validateAccess(tx *sql.Tx, entries []accessEntry) error {
	if len(entries) > 256 {
		return errors.New("an account has at most 256 access entries")
	}
	seen := map[accessScope]bool{}
	for i := range entries {
		scope := entries[i].Scope
		keys := 0
		for _, set := range []bool{scope.Global, scope.SiteID != "", scope.ClusterID != ""} {
			if set {
				keys++
			}
		}
		if keys != 1 || seen[scope] {
			return errors.New("each access entry must name one unique scope: global, a site or a cluster")
		}
		seen[scope] = true
		kind, id := scope.kind()
		if kind != "global" {
			table := "sites"
			if kind == "cluster" {
				table = "clusters"
			}
			var exists bool
			if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM "+table+" WHERE id=?)", id).Scan(&exists); err != nil {
				return errAccessLookup
			}
			if !exists {
				return errors.New("scope not found")
			}
		}
		permissions := append(slices.Clone(entries[i].Permissions), "inventory.read")
		slices.Sort(permissions)
		entries[i].Permissions = slices.Compact(permissions)
		for _, name := range entries[i].Permissions {
			p, known := lookupPermission(name)
			if !known {
				return fmt.Errorf("unknown permission %q", name)
			}
			if !slices.Contains(p.Scopes, kind) {
				return fmt.Errorf("%s cannot be granted in a %s entry", name, kind)
			}
			for _, required := range p.Requires {
				if !slices.Contains(entries[i].Permissions, required) {
					return fmt.Errorf("%s requires %s in the same entry", name, required)
				}
			}
		}
	}
	return nil
}

// initAccess creates the account tables and gives the first administrator full access. The role
// column stays for writes that set it from full_access; nothing reads it.
func (c *Controller) initAccess() error {
	_, err := c.db.Exec(`CREATE TABLE IF NOT EXISTS account_access (
	 username TEXT PRIMARY KEY REFERENCES admins(username) ON DELETE CASCADE,
	 role TEXT NOT NULL CHECK(role IN ('administrator','operator','viewer')),
	 disabled INTEGER NOT NULL DEFAULT 0,full_access INTEGER NOT NULL DEFAULT 0);
	 CREATE TABLE IF NOT EXISTS account_grants (
	 username TEXT NOT NULL REFERENCES account_access(username) ON DELETE CASCADE,
	 scope_kind TEXT NOT NULL CHECK(scope_kind IN ('global','site','cluster')),
	 scope_id TEXT NOT NULL DEFAULT '',permission TEXT NOT NULL,
	 PRIMARY KEY(username,scope_kind,scope_id,permission));
	 CREATE TABLE IF NOT EXISTS api_tokens (
	 id TEXT PRIMARY KEY,username TEXT NOT NULL REFERENCES admins(username) ON DELETE CASCADE,
	 name TEXT NOT NULL,token_hash TEXT NOT NULL,created INTEGER NOT NULL,expires INTEGER,last_used INTEGER,
	 UNIQUE(username,name));
	 INSERT INTO account_access(username,role,full_access) SELECT username,'administrator',1 FROM admins
	 WHERE NOT EXISTS(SELECT 1 FROM account_access);`)
	return err
}

func (c *Controller) accountAccess(user string) (accountAccess, error) {
	return readAccountAccess(c.readDB, user)
}

// readAccountAccess loads an account's access through q, a database or a transaction.
func readAccountAccess(q interface {
	QueryRow(query string, args ...any) *sql.Row
	Query(query string, args ...any) (*sql.Rows, error)
}, user string) (accountAccess, error) {
	access := accountAccess{Username: user, Access: []accessEntry{}}
	err := q.QueryRow("SELECT full_access,disabled FROM account_access WHERE username=?", user).Scan(&access.FullAccess, &access.Disabled)
	if err != nil {
		return access, err
	}
	rows, err := q.Query("SELECT scope_kind,scope_id,permission FROM account_grants WHERE username=? ORDER BY scope_kind,scope_id,permission", user)
	if err != nil {
		return access, err
	}
	defer rows.Close()
	for rows.Next() {
		var kind, id, permission string
		if err := rows.Scan(&kind, &id, &permission); err != nil {
			return access, err
		}
		scope := accessScope{Global: kind == "global"}
		if kind == "site" {
			scope.SiteID = id
		} else if kind == "cluster" {
			scope.ClusterID = id
		}
		if last := len(access.Access) - 1; last < 0 || access.Access[last].Scope != scope {
			access.Access = append(access.Access, accessEntry{Scope: scope, Permissions: []string{}})
		}
		entry := &access.Access[len(access.Access)-1]
		entry.Permissions = append(entry.Permissions, permission)
	}
	return access, rows.Err()
}

func (c *Controller) accounts(w http.ResponseWriter, r *http.Request, user, csrf string) {
	if r.Method == "POST" {
		c.saveAccount(w, r, user, true)
		return
	}
	rows, err := c.db.Query("SELECT username FROM account_access ORDER BY username")
	if err != nil {
		fail(w, 500, "account lookup failed")
		return
	}
	users := []string{}
	for rows.Next() {
		var name string
		if err = rows.Scan(&name); err != nil {
			break
		}
		users = append(users, name)
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		fail(w, 500, "account lookup failed")
		return
	}
	out := []accountAccess{}
	for _, name := range users {
		access, err := c.accountAccess(name)
		if err != nil {
			fail(w, 500, "account lookup failed")
			return
		}
		out = append(out, access)
	}
	write(w, 200, out)
}

func (c *Controller) updateAccount(w http.ResponseWriter, r *http.Request, user, csrf string) {
	c.saveAccount(w, r, user, false)
}

func (c *Controller) saveAccount(w http.ResponseWriter, r *http.Request, user string, create bool) {
	var body accountRequest
	if !decode(w, r, &body) {
		return
	}
	name := r.PathValue("username")
	if create {
		name = body.Username
	} else if body.Username != "" && body.Username != name {
		fail(w, 400, "username cannot change")
		return
	}
	if !nameValid(name) || name == "." || name == ".." || strings.ContainsFunc(name, unicode.IsControl) || strings.TrimSpace(name) != name || strings.ContainsAny(name, "/\\") || (body.FullAccess && len(body.Access) != 0) {
		fail(w, 400, "a valid username is required; a full-access account has no access entries")
		return
	}
	if create && !accountUsername.MatchString(name) {
		fail(w, 400, "username may contain only letters, digits, dot, dash and underscore")
		return
	}
	if (create || body.Password != "") && !websecurity.ValidNewPassword(body.Password) {
		fail(w, 400, "valid password required (maximum 1024 UTF-8 bytes; no NUL or line breaks)")
		return
	}
	if (create || body.Password != "") && utf8.RuneCountInString(body.Password) < minAccountPasswordLength {
		fail(w, 400, fmt.Sprintf("password must be at least %d characters", minAccountPasswordLength))
		return
	}
	var salt, hash string
	if create || body.Password != "" {
		salt = random()
		derived, err := pbkdf2.Key(sha256.New, body.Password, []byte(salt), 600000, 32)
		if err != nil {
			fail(w, 500, "password derivation failed")
			return
		}
		hash = hex.EncodeToString(derived)
	}
	c.accessMu.Lock()
	actor, err := c.accountAccess(user)
	if err != nil || actor.Disabled || !actor.FullAccess || !c.currentSession(r, user) {
		c.accessMu.Unlock()
		fail(w, 403, "full access required")
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		c.accessMu.Unlock()
		fail(w, 500, "the Controller could not save the account")
		return
	}
	var oldFullAccess, oldDisabled bool
	err = tx.QueryRow("SELECT full_access,disabled FROM account_access WHERE username=?", name).Scan(&oldFullAccess, &oldDisabled)
	if create && err == nil {
		tx.Rollback()
		c.accessMu.Unlock()
		fail(w, 409, "account already exists")
		return
	}
	if !create && err == sql.ErrNoRows {
		tx.Rollback()
		c.accessMu.Unlock()
		fail(w, 404, "account not found")
		return
	}
	if err != nil && err != sql.ErrNoRows {
		tx.Rollback()
		c.accessMu.Unlock()
		fail(w, 500, "account lookup failed")
		return
	}
	if oldFullAccess && !oldDisabled && (!body.FullAccess || body.Disabled) && !anotherFullAccess(tx, name) {
		tx.Rollback()
		c.accessMu.Unlock()
		fail(w, 409, "the last enabled full-access account cannot be removed, disabled or downgraded")
		return
	}
	if err = validateAccess(tx, body.Access); err != nil {
		tx.Rollback()
		c.accessMu.Unlock()
		if err == errAccessLookup {
			fail(w, 500, err.Error())
		} else {
			fail(w, 400, err.Error())
		}
		return
	}
	if create {
		_, err = tx.Exec("INSERT INTO admins(username,salt,password) VALUES(?,?,?)", name, salt, hash)
	} else if body.Password != "" {
		_, err = tx.Exec("UPDATE admins SET salt=?,password=? WHERE username=?", salt, hash, name)
	}
	role := "viewer"
	if body.FullAccess {
		role = "administrator"
	}
	if err == nil {
		_, err = tx.Exec("INSERT INTO account_access(username,role,disabled,full_access) VALUES(?,?,?,?) ON CONFLICT(username) DO UPDATE SET role=excluded.role,disabled=excluded.disabled,full_access=excluded.full_access", name, role, body.Disabled, body.FullAccess)
	}
	if err == nil {
		_, err = tx.Exec("DELETE FROM account_grants WHERE username=?", name)
	}
	for _, entry := range body.Access {
		kind, id := entry.Scope.kind()
		for _, permission := range entry.Permissions {
			if err == nil {
				_, err = tx.Exec("INSERT INTO account_grants(username,scope_kind,scope_id,permission) VALUES(?,?,?,?)", name, kind, id, permission)
			}
		}
	}
	if err == nil && !create {
		_, err = tx.Exec("DELETE FROM sessions WHERE username=?", name)
	}
	if err == nil {
		err = c.audit(tx, user, requestCredential(r), "account.update", name)
	}
	if err != nil || tx.Commit() != nil {
		tx.Rollback()
		c.accessMu.Unlock()
		fail(w, 500, "the Controller could not save the account")
		return
	}
	c.accessMu.Unlock()
	c.revokeAccountConsoles(name)
	access, err := c.accountAccess(name)
	if err != nil {
		fail(w, 500, "account lookup failed")
		return
	}
	status := 200
	if create {
		status = 201
	}
	write(w, status, access)
}

func anotherFullAccess(tx *sql.Tx, name string) bool {
	var exists bool
	return tx.QueryRow("SELECT EXISTS(SELECT 1 FROM account_access WHERE username<>? AND full_access=1 AND disabled=0)", name).Scan(&exists) == nil && exists
}

func (c *Controller) deleteAccount(w http.ResponseWriter, r *http.Request, user, csrf string) {
	c.accessMu.Lock()
	actor, err := c.accountAccess(user)
	if err != nil || actor.Disabled || !actor.FullAccess || !c.currentSession(r, user) {
		c.accessMu.Unlock()
		fail(w, 403, "full access required")
		return
	}
	name := r.PathValue("username")
	tx, err := c.db.Begin()
	if err != nil {
		c.accessMu.Unlock()
		fail(w, 500, "the Controller could not delete the account")
		return
	}
	var fullAccess, disabled bool
	err = tx.QueryRow("SELECT full_access,disabled FROM account_access WHERE username=?", name).Scan(&fullAccess, &disabled)
	if err == sql.ErrNoRows {
		tx.Rollback()
		c.accessMu.Unlock()
		fail(w, 404, "account not found")
		return
	}
	if err != nil {
		tx.Rollback()
		c.accessMu.Unlock()
		fail(w, 500, "account lookup failed")
		return
	}
	if fullAccess && !disabled && !anotherFullAccess(tx, name) {
		tx.Rollback()
		c.accessMu.Unlock()
		fail(w, 409, "the last enabled full-access account cannot be removed, disabled or downgraded")
		return
	}
	_, err = tx.Exec("DELETE FROM sessions WHERE username=?", name)
	if err == nil {
		_, err = tx.Exec("DELETE FROM admins WHERE username=?", name)
	}
	if err == nil {
		err = c.audit(tx, user, requestCredential(r), "account.delete", name)
	}
	if err != nil || tx.Commit() != nil {
		tx.Rollback()
		c.accessMu.Unlock()
		fail(w, 500, "the Controller could not delete the account")
		return
	}
	c.accessMu.Unlock()
	c.revokeAccountConsoles(name)
	write(w, 200, map[string]bool{"deleted": true})
}

// currentSession reports whether the request's session, or its API token, is still user's and valid.
func (c *Controller) currentSession(r *http.Request, user string) bool {
	if bearerRequest(r) {
		owner, _, _, ok := c.bearerAccount(r)
		return ok && owner == user
	}
	cookie, err := r.Cookie("__Host-nex_session")
	return err == nil && c.sessionCurrent(digest(cookie.Value), user)
}

// sessionCurrent reports whether the session with this token digest is user's and unexpired.
func (c *Controller) sessionCurrent(token, user string) bool {
	var valid bool
	return c.readDB.QueryRow("SELECT EXISTS(SELECT 1 FROM sessions WHERE token=? AND username=? AND expires>unixepoch() AND idle_expires>unixepoch())", token, user).Scan(&valid) == nil && valid
}

func (c *Controller) revokeAccountConsoles(user string) {
	c.revokeConsoles(func(s *consoleSession) bool { return s.user == user })
}

// revokeCredentialConsoles closes the consoles one login opened.
func (c *Controller) revokeCredentialConsoles(credential string) {
	c.revokeConsoles(func(s *consoleSession) bool { return s.credential == credential })
}

func (c *Controller) revokeConsoles(match func(*consoleSession) bool) {
	c.consoles.mu.Lock()
	connections := []net.Conn{}
	for key, session := range c.consoles.sessions {
		if !match(session) {
			continue
		}
		if !session.dead && session.done != nil {
			close(session.done)
		}
		session.dead = true
		if session.tunnel != nil {
			connections = append(connections, session.tunnel)
		}
		select {
		case connection := <-session.agent:
			connections = append(connections, connection)
		default:
		}
		delete(c.consoles.sessions, key)
	}
	c.consoles.mu.Unlock()
	for _, connection := range connections {
		connection.SetDeadline(time.Now())
		connection.Close()
	}
}

// recheckConsoles closes each console whose own permission no longer holds where its VM, host or
// application now is. A login session's idle timeout does not apply to an open console.
func (c *Controller) recheckConsoles() {
	c.consoles.mu.Lock()
	sessions := make([]*consoleSession, 0, len(c.consoles.sessions))
	for _, session := range c.consoles.sessions {
		sessions = append(sessions, session)
	}
	c.consoles.mu.Unlock()
	refused := map[*consoleSession]bool{}
	for _, session := range sessions {
		refused[session] = !c.consolePermitted(session)
	}
	c.revokeConsoles(func(s *consoleSession) bool { return refused[s] })
}
