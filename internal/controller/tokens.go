// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// API tokens authenticate as their owner. Only sha256(secret) is stored; the token is shown once.
type apiToken struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Created  int64  `json:"created"`
	Expires  *int64 `json:"expires"`
	LastUsed *int64 `json:"last_used"`
}

const accountTokenLimit = 25

var bearerToken = regexp.MustCompile(`^(?i:bearer) nex_([0-9a-f]{16})_([0-9a-f]{64})$`)

// bearerRequest reports whether the request authenticates by API token: it has an Authorization header
// with the Bearer scheme, in any case. Another scheme, such as Basic added by a reverse proxy, is ignored.
func bearerRequest(r *http.Request) bool {
	for _, value := range r.Header.Values("Authorization") {
		if scheme, _, _ := strings.Cut(value, " "); strings.EqualFold(scheme, "Bearer") {
			return true
		}
	}
	return false
}

type credentialKey struct{}

// withCredential records how the request authenticated, for requestCredential.
func withCredential(r *http.Request, credential string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), credentialKey{}, credential))
}

// requestCredential is the credential admin authenticated the request with: "session" or
// "token:<id>:<name>".
func requestCredential(r *http.Request) string {
	credential, _ := r.Context().Value(credentialKey{}).(string)
	return credential
}

// bearerAccount authenticates the request's Authorization header. Every failure is the same false.
func (c *Controller) bearerAccount(r *http.Request) (user, tokenID, tokenName string, ok bool) {
	match := bearerToken.FindStringSubmatch(r.Header.Get("Authorization"))
	if match == nil || len(r.Header.Values("Authorization")) != 1 {
		return "", "", "", false
	}
	var hash string
	var expires sql.NullInt64
	err := c.readDB.QueryRow("SELECT username,name,token_hash,expires FROM api_tokens WHERE id=?", match[1]).Scan(&user, &tokenName, &hash, &expires)
	if err != nil || subtle.ConstantTimeCompare([]byte(hash), []byte(digest(match[2]))) != 1 || (expires.Valid && expires.Int64 <= time.Now().Unix()) {
		return "", "", "", false
	}
	return user, match[1], tokenName, true
}

// tokenOwner returns the {username} whose tokens the caller may manage: its own, or anyone's with
// full access. It answers 403 before saying whether that account exists.
func (c *Controller) tokenOwner(w http.ResponseWriter, r *http.Request, user string) (string, bool) {
	name := r.PathValue("username")
	if name != user {
		access, err := c.accountAccess(user)
		if err != nil || !access.FullAccess {
			fail(w, 403, "full access required")
			return "", false
		}
	}
	var exists bool
	if err := c.readDB.QueryRow("SELECT EXISTS(SELECT 1 FROM admins WHERE username=?)", name).Scan(&exists); err != nil {
		fail(w, 500, "account lookup failed")
		return "", false
	}
	if !exists {
		fail(w, 404, "account not found")
		return "", false
	}
	return name, true
}

func (c *Controller) listTokens(w http.ResponseWriter, r *http.Request, user, csrf string) {
	name, ok := c.tokenOwner(w, r, user)
	if !ok {
		return
	}
	rows, err := c.readDB.Query("SELECT id,name,created,expires,last_used FROM api_tokens WHERE username=? ORDER BY created,id", name)
	if err != nil {
		fail(w, 500, "token lookup failed")
		return
	}
	defer rows.Close()
	out := []apiToken{}
	for rows.Next() {
		var v apiToken
		if err := rows.Scan(&v.ID, &v.Name, &v.Created, &v.Expires, &v.LastUsed); err != nil {
			fail(w, 500, "token lookup failed")
			return
		}
		out = append(out, v)
	}
	if rows.Err() != nil {
		fail(w, 500, "token lookup failed")
		return
	}
	write(w, 200, out)
}

func (c *Controller) createToken(w http.ResponseWriter, r *http.Request, user, csrf string) {
	name, ok := c.tokenOwner(w, r, user)
	if !ok {
		return
	}
	var v struct {
		Name          string `json:"name"`
		ExpiresInDays *int   `json:"expires_in_days"`
	}
	if !decode(w, r, &v) {
		return
	}
	if strings.TrimSpace(v.Name) == "" || utf8.RuneCountInString(v.Name) > 64 || !utf8.ValidString(v.Name) || strings.ContainsFunc(v.Name, unicode.IsControl) {
		fail(w, 400, "token name must be 1 to 64 characters without control characters")
		return
	}
	token := apiToken{ID: random()[:16], Name: v.Name, Created: time.Now().Unix()}
	if v.ExpiresInDays != nil {
		days := *v.ExpiresInDays
		if days != 30 && days != 90 && days != 365 {
			fail(w, 400, "expires_in_days must be 30, 90 or 365, or omitted for no expiry")
			return
		}
		expires := time.Now().AddDate(0, 0, days).Unix()
		token.Expires = &expires
	}
	secret := random()
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller could not save the token")
		return
	}
	defer tx.Rollback()
	// A credential revoked or expired, or a caller demoted, while this request was in flight mints nothing.
	now := time.Now().Unix()
	var live bool
	if rest, ok := strings.CutPrefix(requestCredential(r), "token:"); ok {
		presenting, _, _ := strings.Cut(rest, ":")
		var expires sql.NullInt64
		err = tx.QueryRow("SELECT expires FROM api_tokens WHERE id=? AND (expires IS NULL OR expires>?)", presenting, now).Scan(&expires)
		live = err == nil
		if err == sql.ErrNoRows {
			err = nil
		}
		// A token cannot mint a token that outlives it.
		if live && expires.Valid && (token.Expires == nil || *token.Expires > expires.Int64) {
			fail(w, 403, "a token cannot create a token that outlives it; choose an earlier expiry or sign in")
			return
		}
	} else {
		session := strings.TrimPrefix(sessionCredential(r), "session:")
		err = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM sessions WHERE token=? AND username=? AND expires>? AND idle_expires>?)", session, user, now, now).Scan(&live)
	}
	if err != nil || !live {
		fail(w, 401, "credential revoked or expired")
		return
	}
	if caller, err := readAccountAccess(tx, user); err != nil || caller.Disabled || !caller.usesTokens() || name != user && !caller.FullAccess {
		fail(w, 403, "operation is not authorized")
		return
	}
	var count int
	var duplicate bool
	if err = tx.QueryRow("SELECT count(*),coalesce(max(name=?),0) FROM api_tokens WHERE username=?", v.Name, name).Scan(&count, &duplicate); err != nil {
		fail(w, 500, "the Controller could not save the token")
		return
	}
	if duplicate {
		fail(w, 409, "a token with this name already exists")
		return
	}
	if count >= accountTokenLimit {
		fail(w, 409, "an account has at most 25 tokens; revoke one first")
		return
	}
	_, err = tx.Exec("INSERT INTO api_tokens(id,username,name,token_hash,created,expires) VALUES(?,?,?,?,?,?)", token.ID, name, token.Name, digest(secret), token.Created, token.Expires)
	if err == nil {
		err = c.auditWithDetail(tx, user, requestCredential(r), "token.create", name, token.ID+" "+token.Name)
	}
	if err != nil || tx.Commit() != nil {
		fail(w, 500, "the Controller could not save the token")
		return
	}
	write(w, 201, struct {
		apiToken
		Token string `json:"token"`
	}{token, "nex_" + token.ID + "_" + secret})
}

func (c *Controller) revokeToken(w http.ResponseWriter, r *http.Request, user, csrf string) {
	name, ok := c.tokenOwner(w, r, user)
	if !ok {
		return
	}
	id := r.PathValue("id")
	// Account writes recheck their caller's credential under this lock, so a revocation lands either
	// before that check or after the write commits.
	c.accessMu.Lock()
	defer c.accessMu.Unlock()
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller could not save the token")
		return
	}
	defer tx.Rollback()
	var tokenName string
	err = tx.QueryRow("DELETE FROM api_tokens WHERE id=? AND username=? RETURNING name", id, name).Scan(&tokenName)
	if err == sql.ErrNoRows {
		fail(w, 404, "token not found")
		return
	}
	if err == nil {
		err = c.auditWithDetail(tx, user, requestCredential(r), "token.revoke", name, id+" "+tokenName)
	}
	if err != nil || tx.Commit() != nil {
		fail(w, 500, "the Controller could not save the token")
		return
	}
	write(w, 200, map[string]bool{"deleted": true})
}
