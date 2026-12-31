// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// Controller trust handover. A replacement Controller that has enrolled the cluster master asks
// it to bring the members across. The master records the work durably in its own Core state and
// hands each ready member, over the authenticated cluster peer channel, the Controller it is
// itself enrolled with plus a single-use enrollment token. The member then takes the ordinary
// re-enrollment path (Enroll with a different Controller), keeping its host and cluster identity.
// A member accepts this only from its own authenticated cluster master and only for itself.

const controllerHandoverPeerPath = "/api/v1/cluster/controller-handover"

var controllerHandoverMu sync.Mutex

// controllerHandoverRetryDelay spaces a member's enrollment attempts, so an unreachable new
// Controller costs the Run loop one attempt a minute rather than one every iteration.
const controllerHandoverRetryDelay = time.Minute

// handoverRetryAt is the earliest next attempt per state directory. It is in memory only: a
// restart simply tries again.
var handoverRetryAt = map[string]time.Time{}

// ControllerHandoverApplied, when set, is told after a member's Store has switched Controller,
// so a caller holding a cached view of the Store's Controller can refresh it.
var ControllerHandoverApplied func(*Store)

type controllerHandoverMember struct {
	Token     string    `json:"token,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
	// Status is pending, acknowledged or refused. Only pending is retried.
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}

// controllerHandoverFile holds both roles of this Core: the work a master has issued and the
// item a member has accepted but not yet enrolled with.
type controllerHandoverFile struct {
	RequestID string                               `json:"request_id,omitempty"`
	ClusterID string                               `json:"cluster_id,omitempty"`
	Members   map[string]controllerHandoverMember  `json:"members,omitempty"`
	Pending   *protocol.ControllerHandoverDelivery `json:"pending,omitempty"`
}

func controllerHandoverPath(s *Store) string { return filepath.Join(s.dir, "controller-handover.json") }

func loadControllerHandover(s *Store) (controllerHandoverFile, error) {
	var f controllerHandoverFile
	b, err := os.ReadFile(controllerHandoverPath(s))
	if os.IsNotExist(err) {
		return f, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &f)
	}
	return f, err
}

func saveControllerHandover(s *Store, f controllerHandoverFile) error {
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	return vmhost.AtomicWrite(controllerHandoverPath(s), b, 0600)
}

// ExecuteControllerHandover records the master's handover work and makes the first delivery
// attempt. The result is definite once the record is durable: "succeeded" when no member needs
// the operator, "needs_attention" naming members that must be reconnected by hand. Members that
// are merely offline stay pending and are retried by RetryControllerHandover with no Controller.
func ExecuteControllerHandover(ctx context.Context, s *Store, cmd protocol.Command) protocol.Result {
	result := protocol.Result{OperationID: cmd.OperationID, Status: "failed", ObservedAt: time.Now().UTC()}
	v := cmd.ControllerHandover
	if v == nil {
		result.Error = "Controller handover command carries no request"
		return result
	}
	if err := v.Valid(); err != nil {
		result.Error = err.Error()
		return result
	}
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID || v.MasterHostID != s.State.HostID || v.ClusterID != membership.ClusterID {
		result.Error = "Only the cluster master can hand its cluster to another Controller."
		return result
	}
	controllerHandoverMu.Lock()
	f, err := loadControllerHandover(s)
	if err == nil && (f.RequestID != v.RequestID || f.ClusterID != v.ClusterID) {
		// A new authorization replaces earlier work. An exact retry of the recorded request
		// keeps what is recorded, including acknowledgements.
		f = controllerHandoverFile{RequestID: v.RequestID, ClusterID: v.ClusterID, Members: map[string]controllerHandoverMember{}, Pending: f.Pending}
		for _, m := range v.Members {
			if member, ok := clusterMemberByID(membership, m.HostID); ok && member.Status == "ready" {
				f.Members[m.HostID] = controllerHandoverMember{Token: m.Token, ExpiresAt: m.ExpiresAt, Status: "pending"}
			} else {
				f.Members[m.HostID] = controllerHandoverMember{Status: "refused", Error: "Not a ready host in this cluster."}
			}
		}
		err = saveControllerHandover(s, f)
	}
	controllerHandoverMu.Unlock()
	if err != nil {
		result.Error = "Could not save the Controller handover."
		return result
	}
	f = deliverControllerHandover(ctx, s)
	var manual []string
	for id, m := range f.Members {
		if m.Status == "refused" {
			manual = append(manual, id)
		}
	}
	sort.Strings(manual)
	if len(manual) > 0 {
		result.Status, result.Error = "needs_attention", "manual reconnect: "+strings.Join(manual, ",")
		return result
	}
	result.Status = "succeeded"
	return result
}

// RetryControllerHandover delivers to members that were offline or not yet serving. It is
// Core recovery work driven from the probe cadence, never from a Controller request.
func RetryControllerHandover(ctx context.Context, s *Store) {
	deliverControllerHandover(ctx, s)
}

// deliverControllerHandover makes one attempt per pending member, records each outcome and
// forgets the work (and its tokens) once nothing is pending. It returns the record it saw.
func deliverControllerHandover(ctx context.Context, s *Store) controllerHandoverFile {
	controllerHandoverMu.Lock()
	f, err := loadControllerHandover(s)
	controllerHandoverMu.Unlock()
	if err != nil || len(f.Members) == 0 {
		return f
	}
	membership, err := Membership(s)
	if err != nil {
		return f
	}
	if membership.MasterHostID != s.State.HostID {
		// Only the current master may deliver handover tokens.
		controllerHandoverMu.Lock()
		defer controllerHandoverMu.Unlock()
		if current, err := loadControllerHandover(s); err == nil && current.Members != nil {
			current.RequestID, current.ClusterID, current.Members = "", "", nil
			_ = saveControllerHandover(s, current)
		}
		return f
	}
	type outcome struct{ status, detail string }
	outcomes := map[string]outcome{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for id, m := range f.Members {
		if m.Status != "pending" {
			continue
		}
		if time.Now().After(m.ExpiresAt) {
			mu.Lock()
			outcomes[id] = outcome{"refused", "the enrollment token expired before the member returned"}
			mu.Unlock()
			continue
		}
		member, ok := clusterMemberByID(membership, id)
		if !ok || member.Status != "ready" || member.PeerOrigin == "" {
			continue
		}
		delivery := protocol.ControllerHandoverDelivery{RequestID: f.RequestID, ClusterID: f.ClusterID, HostID: id, ControllerURL: s.State.Controller, ControllerCAPEM: s.State.TrustPEM, ServerName: s.State.ControllerServerName, Token: m.Token, ExpiresAt: m.ExpiresAt}
		wg.Add(1)
		go func() {
			defer wg.Done()
			status, detail := sendControllerHandover(ctx, s, member, delivery)
			mu.Lock()
			outcomes[id] = outcome{status, detail}
			mu.Unlock()
		}()
	}
	wg.Wait()
	controllerHandoverMu.Lock()
	defer controllerHandoverMu.Unlock()
	current, err := loadControllerHandover(s)
	if err != nil || current.RequestID != f.RequestID {
		return f
	}
	pending := false
	for id, o := range outcomes {
		if o.status != "pending" {
			current.Members[id] = controllerHandoverMember{Status: o.status, Error: o.detail}
		}
	}
	for _, m := range current.Members {
		pending = pending || m.Status == "pending"
	}
	if pending {
		_ = saveControllerHandover(s, current)
		return current
	}
	// Nothing left to retry: forget the work. Its outcome is in the command result.
	resolved := current
	current.RequestID, current.ClusterID, current.Members = "", "", nil
	_ = saveControllerHandover(s, current)
	return resolved
}

func sendControllerHandover(ctx context.Context, s *Store, member protocol.ClusterMember, d protocol.ControllerHandoverDelivery) (status, detail string) {
	client, err := ClusterMemberPeerClient(s, member.PeerOrigin, member.HostID)
	if err != nil {
		return "pending", ""
	}
	body, _ := json.Marshal(d)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(member.PeerOrigin, "/")+controllerHandoverPeerPath, bytes.NewReader(body))
	if err != nil {
		return "pending", ""
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return "pending", ""
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	switch resp.StatusCode {
	case http.StatusNoContent, http.StatusOK:
		return "acknowledged", ""
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusConflict:
		return "refused", "the member refused the handover"
	}
	return "pending", ""
}

// ControllerHandoverHandler is the member route. Only the member's authenticated cluster master
// may use it, and only for this host in this cluster.
func ControllerHandoverHandler(s *Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := AuthenticateClusterMaster(s, r); err != nil {
			http.Error(w, "peer rejected", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var d protocol.ControllerHandoverDelivery
		if json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&d) != nil || d.Valid() != nil {
			http.Error(w, "invalid handover", http.StatusBadRequest)
			return
		}
		if s.State.HostID == "" || d.HostID != s.State.HostID || d.ClusterID != s.State.ClusterID || time.Now().After(d.ExpiresAt) {
			http.Error(w, "handover is not addressed to this host and cluster, or has expired", http.StatusConflict)
			return
		}
		if s.State.Controller == d.ControllerURL && s.State.TrustPEM == d.ControllerCAPEM {
			w.WriteHeader(http.StatusNoContent) // already converged: an exact retry is a success
			return
		}
		log.Printf("Controller handover: cluster master asked this host to move to %s", d.ControllerURL)
		controllerHandoverMu.Lock()
		f, err := loadControllerHandover(s)
		if err == nil {
			f.Pending = &d
			err = saveControllerHandover(s, f)
		}
		controllerHandoverMu.Unlock()
		if err != nil {
			http.Error(w, "handover could not be recorded", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}

// ControllerHandoverPending reports whether this member holds an accepted item to enroll with
// and is due another attempt. It also drops member tokens from the journalled handover command
// once that command has a result: Run journals the whole command on receipt, and the record
// above is the only place the tokens may rest.
func ControllerHandoverPending(s *Store) bool {
	controllerHandoverMu.Lock()
	defer controllerHandoverMu.Unlock()
	f, err := loadControllerHandover(s)
	if err != nil {
		return false
	}
	scrubJournalHandoverTokens(s)
	return f.Pending != nil && !time.Now().Before(handoverRetryAt[s.dir])
}

func scrubJournalHandoverTokens(s *Store) {
	changed := false
	for id, e := range s.State.Journal {
		if e.Status == "pending" || e.Command == nil || e.Command.ControllerHandover == nil {
			continue
		}
		// Copy before blanking: the executing worker may still share the original command.
		h := *e.Command.ControllerHandover
		h.Members = slices.Clone(h.Members)
		held := false
		for i := range h.Members {
			held = held || h.Members[i].Token != ""
			h.Members[i].Token = ""
		}
		if !held {
			continue
		}
		changed = true
		cmd := *e.Command
		cmd.ControllerHandover = &h
		e.Command = &cmd
		s.State.Journal[id] = e
	}
	if changed {
		_ = s.Save()
	}
}

// ApplyControllerHandover enrolls this member with the Controller its master named, through
// the existing replacement-Controller path, and forgets the item when that succeeds. A lost
// response is retried with the same pending key, which the Controller answers identically.
// A failed attempt is not repeated for a minute. The caller must be the only mutator of the
// Store (the Run loop between reports).
func ApplyControllerHandover(ctx context.Context, s *Store) error {
	controllerHandoverMu.Lock()
	f, err := loadControllerHandover(s)
	controllerHandoverMu.Unlock()
	if err != nil || f.Pending == nil {
		return err
	}
	d := *f.Pending
	if d.HostID != s.State.HostID || d.ClusterID != s.State.ClusterID {
		return errors.New("the recorded handover is addressed to another host or cluster")
	}
	converged := s.State.Controller == d.ControllerURL && s.State.TrustPEM == d.ControllerCAPEM
	// Expiry cannot tell us whether the Controller committed an earlier request.
	// Retry the durable pending CSR; only the Controller can reconcile that outcome.
	if !converged {
		if err = Enroll(ctx, s, d.ControllerURL, d.ControllerCAPEM, d.Token, "", d.ServerName); err != nil {
			controllerHandoverMu.Lock()
			handoverRetryAt[s.dir] = time.Now().Add(controllerHandoverRetryDelay)
			controllerHandoverMu.Unlock()
			return err
		}
		log.Printf("Controller handover: this host now reports to %s", d.ControllerURL)
		if ControllerHandoverApplied != nil {
			ControllerHandoverApplied(s)
		}
	}
	controllerHandoverMu.Lock()
	defer controllerHandoverMu.Unlock()
	if f, err = loadControllerHandover(s); err != nil || f.Pending == nil || subtle.ConstantTimeCompare([]byte(f.Pending.Token), []byte(d.Token)) != 1 {
		return err
	}
	f.Pending = nil
	return saveControllerHandover(s, f)
}
