// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const clusterBondPromotionReceiptPath = "/api/v1/cluster/bonds/promotion-receipt"

// This is a read-only recovery handshake, not a permit or a new authority.
// The original signed replica remains intact; only an owner's signed terminal
// journal receipt can supplement its pending reservation during promotion.
type clusterBondPromotionRequest struct {
	ClusterID            string                        `json:"cluster_id"`
	MasterHostID         string                        `json:"master_host_id"`
	MembershipGeneration uint64                        `json:"membership_generation"`
	AuthorityGeneration  uint64                        `json:"authority_generation"`
	AuthorityDigest      string                        `json:"authority_digest"`
	Reservation          protocol.BondChildReservation `json:"reservation"`
	Request              protocol.BondRequest          `json:"request"`
}

type clusterBondPromotionReceipt struct {
	Scope          clusterBondPromotionRequest `json:"scope"`
	Outcome        protocol.BondStatus         `json:"outcome"`
	CertificatePEM string                      `json:"certificate_pem"`
	Signature      string                      `json:"signature"`
}

func (receipt clusterBondPromotionReceipt) signingBytes() ([]byte, error) {
	receipt.Signature = ""
	return json.Marshal(struct {
		Domain  string                      `json:"domain"`
		Receipt clusterBondPromotionReceipt `json:"receipt"`
	}{"nex-bond-promotion-receipt-v1", receipt})
}

func bondPromotionRequest(replica protocol.ClusterAuthorityReplica, bond protocol.BondRegistration, reservation protocol.BondChildReservation) (clusterBondPromotionRequest, error) {
	var scope clusterBondPromotionRequest
	if reservation.Valid() != nil || reservation.Status != "pending" || reservation.BondID != bond.Bond.ID || reservation.Generation != bond.Bond.Generation || reservation.MembershipGeneration != replica.Membership.Generation {
		return scope, errors.New("replicated bond child reservation is not current")
	}
	request := protocol.BondRequest{OperationID: reservation.OperationID, HostID: reservation.HostID, Action: reservation.Action, Bond: bond.Bond}
	if request.Action != "create" {
		request.ExpectedGeneration = reservation.Generation - 1
	}
	if retirement, ok := retiringBondRequest(bond, reservation.HostID); ok && reservation.Action == "remove" {
		request = retirement
		request.OperationID = reservation.OperationID
	}
	want, err := bondChildReservation(request, replica.Membership.Generation)
	if err != nil || !reflect.DeepEqual(want, reservation) {
		return scope, errors.New("replicated bond child body does not match its reservation")
	}
	digest, err := replica.ContentDigest()
	if err != nil {
		return scope, err
	}
	return clusterBondPromotionRequest{ClusterID: replica.ClusterID, MasterHostID: replica.MasterHostID, MembershipGeneration: replica.Membership.Generation, AuthorityGeneration: replica.Generation, AuthorityDigest: digest, Reservation: reservation, Request: request}, nil
}

func verifyBondPromotionReceipt(receipt clusterBondPromotionReceipt, scope clusterBondPromotionRequest, membership protocol.ClusterMembership, bond protocol.BondRegistration) error {
	owner, ok := clusterMemberByID(membership, scope.Reservation.HostID)
	hash, err := certificateHash(receipt.CertificatePEM)
	if !ok || owner.Status != "ready" || err != nil || hash != owner.CertificateSHA256 || !reflect.DeepEqual(receipt.Scope, scope) || receipt.Outcome.ClusterID != scope.ClusterID || receipt.Outcome.Status != "succeeded" && receipt.Outcome.Status != "failed" || !validReservedBondOutcome(receipt.Outcome, bond, scope.Reservation) {
		return errors.New("bond promotion receipt does not match the exact reserved child")
	}
	return verifyClusterCASignature(receipt.CertificatePEM, receipt.Signature, receipt.signingBytes, "bond promotion receipt is not signed by its current certificate-pinned owner")
}

func bondPromotionReceiptFile(s *Store, scope clusterBondPromotionRequest) string {
	body, _ := json.Marshal(scope)
	sum := sha256.Sum256(body)
	return filepath.Join(s.dir, "network/bond-promotion-receipts", hex.EncodeToString(sum[:])+".json")
}

func loadBondPromotionReceipt(s *Store, scope clusterBondPromotionRequest) (*clusterBondPromotionReceipt, error) {
	body, err := os.ReadFile(bondPromotionReceiptFile(s, scope))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil || len(body) > clusterBondOutcomeLimit {
		return nil, errors.New("durable bond promotion receipt is unavailable")
	}
	var receipt clusterBondPromotionReceipt
	if json.Unmarshal(body, &receipt) != nil {
		return nil, errors.New("durable bond promotion receipt is invalid")
	}
	return &receipt, nil
}

// The caller holds clusterBondOutcomeMu. Never replace an authenticated terminal
// body, even if a retry produces a different ECDSA signature for that same body.
func saveBondPromotionReceipt(s *Store, receipt clusterBondPromotionReceipt) error {
	old, err := loadBondPromotionReceipt(s, receipt.Scope)
	if err != nil {
		return err
	}
	if old != nil {
		if !reflect.DeepEqual(old.Scope, receipt.Scope) || !reflect.DeepEqual(old.Outcome, receipt.Outcome) || old.CertificatePEM != receipt.CertificatePEM {
			return errors.New("terminal bond promotion receipt changed")
		}
		return nil
	}
	body, err := json.Marshal(receipt)
	if err != nil || len(body) > clusterBondOutcomeLimit {
		return errors.New("bond promotion receipt exceeds its limit")
	}
	path := bondPromotionReceiptFile(s, receipt.Scope)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return vmhost.AtomicWrite(path, body, 0600)
}

// Called with peer and replica locks held. A different/newer authority is not a
// reason to guess a settlement; the existing supremacy check selects its holder.
func bondPromotionScopeLocked(s *Store, state clusterPeerState, scope clusterBondPromotionRequest) (protocol.BondRegistration, error) {
	var empty protocol.BondRegistration
	if state.Membership.Valid() != nil || state.Membership.ClusterID != scope.ClusterID || state.Membership.MasterHostID != scope.MasterHostID || state.Membership.Generation != scope.MembershipGeneration || scope.Reservation.HostID != s.State.HostID {
		return empty, errors.New("bond promotion receipt membership changed")
	}
	record, err := loadClusterReplicaUnchecked(s)
	if err != nil || !clusterVMReplicaAuthorityCurrent(s, state.Membership, record) || record.Replica.Generation != scope.AuthorityGeneration || record.Replica.Valid() != nil || verifyClusterAuthorityReplica(state.CAPEM, record.Replica) != nil {
		return empty, errors.New("bond promotion receipt has no matching signed authority")
	}
	digest, err := record.Replica.ContentDigest()
	if err != nil || digest != record.Digest || digest != scope.AuthorityDigest {
		return empty, errors.New("bond promotion receipt authority changed")
	}
	for _, bond := range record.Replica.Bonds {
		for _, reservation := range bond.Reservations {
			if !reflect.DeepEqual(reservation, scope.Reservation) {
				continue
			}
			want, err := bondPromotionRequest(record.Replica, bond, reservation)
			if err == nil && reflect.DeepEqual(want, scope) {
				return bond, nil
			}
		}
	}
	return empty, errors.New("bond promotion receipt has no exact pending reservation")
}

func localBondPromotionReceipt(s *Store, scope clusterBondPromotionRequest) (clusterBondPromotionReceipt, error) {
	var empty clusterBondPromotionReceipt
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterReplicaMu.Lock()
	bond, scopeErr := bondPromotionScopeLocked(s, state, scope)
	clusterReplicaMu.Unlock()
	clusterPeerMu.Unlock()
	if err != nil {
		return empty, fmt.Errorf("current signed bond promotion scope is unavailable: %w", err)
	}
	if scopeErr != nil {
		return empty, fmt.Errorf("current signed bond promotion scope is unavailable: %w", scopeErr)
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	command, ok := engine.JournaledCommand(scope.Request.OperationID)
	rehome := command.Kind == "bond-local-rehome" && (scope.Request.Action == "create" || scope.Request.Action == "update")
	if !ok || command.Kind != "bond-local-"+scope.Request.Action && !rehome || command.Bond == nil || !reflect.DeepEqual(*command.Bond, scope.Request) {
		return empty, errors.New("bond owner has no exact journaled child body")
	}
	outcomes, err := engine.LocalBondOutcomes()
	if err != nil {
		return empty, err
	}
	var outcome *protocol.BondStatus
	for i := range outcomes {
		if outcomes[i].HostID == s.State.HostID && outcomes[i].OperationID == scope.Request.OperationID {
			if outcome != nil {
				return empty, errors.New("bond owner child outcome is ambiguous")
			}
			outcome = &outcomes[i]
		}
	}
	if outcome == nil || outcome.ClusterID != scope.ClusterID || outcome.Status != "succeeded" && outcome.Status != "failed" || !validReservedBondOutcome(*outcome, bond, scope.Reservation) {
		return empty, errors.New("bond owner has no exact terminal child receipt")
	}
	signer, err := parsePeerSigningKey(state.KeyPEM, "bond owner peer signing key is unavailable")
	if err != nil {
		return empty, err
	}
	receipt := clusterBondPromotionReceipt{Scope: scope, Outcome: *outcome, CertificatePEM: state.CertificatePEM}
	receipt.Signature, err = signClusterCADigest(signer, receipt.signingBytes)
	if err != nil || verifyBondPromotionReceipt(receipt, scope, state.Membership, bond) != nil {
		return empty, errors.New("bond owner could not authenticate its terminal receipt")
	}
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	current, err := loadClusterPeer(s)
	clusterReplicaMu.Lock()
	defer clusterReplicaMu.Unlock()
	_, scopeErr = bondPromotionScopeLocked(s, current, scope)
	if err != nil || scopeErr != nil || current.CertificatePEM != state.CertificatePEM {
		return empty, errors.New("bond promotion authority changed while reading its receipt")
	}
	clusterBondOutcomeMu.Lock()
	defer clusterBondOutcomeMu.Unlock()
	if err := saveBondPromotionReceipt(s, receipt); err != nil {
		return empty, err
	}
	return receipt, nil
}

// ClusterBondPromotionReceiptHandler serves only a current ready certificate-pinned
// member. It deliberately needs no active master and cannot issue a child permit.
func ClusterBondPromotionReceiptHandler(s *Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "cluster peer certificate is required", http.StatusUnauthorized)
			return
		}
		leaf := r.TLS.PeerCertificates[0]
		hash := fmt.Sprintf("%x", sha256.Sum256(leaf.Raw))
		clusterPeerMu.Lock()
		state, err := loadClusterPeer(s)
		member, ok := clusterMemberByID(state.Membership, leaf.Subject.CommonName)
		clusterPeerMu.Unlock()
		if err != nil || !ok || member.Status != "ready" || member.CertificateSHA256 != hash {
			http.Error(w, "cluster peer is not a current ready member", http.StatusUnauthorized)
			return
		}
		if err := clearClusterHostPoweredOff(s, member.HostID); err != nil {
			http.Error(w, "cluster peer liveness is unavailable", http.StatusConflict)
			return
		}
		var scope clusterBondPromotionRequest
		decoder := json.NewDecoder(io.LimitReader(r.Body, clusterBondOutcomeLimit+1))
		if decoder.Decode(&scope) != nil || decoder.Decode(new(any)) != io.EOF {
			http.Error(w, "invalid bond promotion receipt request", http.StatusBadRequest)
			return
		}
		receipt, err := localBondPromotionReceipt(s, scope)
		if err != nil {
			http.Error(w, "exact terminal bond receipt is unavailable", http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(receipt)
	})
}

func collectBondPromotionReceipt(ctx context.Context, s *Store, replica protocol.ClusterAuthorityReplica, bond protocol.BondRegistration, scope clusterBondPromotionRequest, timeout time.Duration) error {
	clusterBondOutcomeMu.Lock()
	stored, err := loadBondPromotionReceipt(s, scope)
	clusterBondOutcomeMu.Unlock()
	if err != nil {
		return err
	}
	if stored != nil {
		return verifyBondPromotionReceipt(*stored, scope, replica.Membership, bond)
	}
	var receipt clusterBondPromotionReceipt
	if scope.Reservation.HostID == s.State.HostID {
		receipt, err = localBondPromotionReceipt(s, scope)
	} else {
		owner, ok := clusterMemberByID(replica.Membership, scope.Reservation.HostID)
		if !ok || owner.Status != "ready" || owner.PeerOrigin == "" {
			return errors.New("bond child owner is unavailable for terminal receipt recovery")
		}
		if _, err := peerOrigin(owner.PeerOrigin); err != nil {
			return err
		}
		clusterPeerMu.Lock()
		state, stateErr := loadClusterPeer(s)
		clusterPeerMu.Unlock()
		if stateErr != nil || state.Membership.ClusterID != replica.ClusterID || state.Membership.MasterHostID != replica.MasterHostID || state.Membership.Generation > replica.Membership.Generation {
			return errors.New("bond promotion membership changed before receipt collection")
		}
		client, clientErr := clusterMTLSClient(s, state, owner.HostID, owner.CertificateSHA256)
		if clientErr != nil {
			return clientErr
		}
		defer client.CloseIdleConnections()
		if timeout <= 0 {
			timeout = 15 * time.Second
		}
		work, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		body, marshalErr := json.Marshal(scope)
		if marshalErr != nil {
			return marshalErr
		}
		request, requestErr := http.NewRequestWithContext(work, http.MethodPost, strings.TrimRight(owner.PeerOrigin, "/")+clusterBondPromotionReceiptPath, bytes.NewReader(body))
		if requestErr != nil {
			return requestErr
		}
		request.Header.Set("Content-Type", "application/json")
		response, sendErr := client.Do(request)
		if sendErr != nil {
			return errors.New("bond child owner is unreachable for terminal receipt recovery")
		}
		defer response.Body.Close()
		decoder := json.NewDecoder(io.LimitReader(response.Body, clusterBondOutcomeLimit+1))
		if response.StatusCode != http.StatusOK || decoder.Decode(&receipt) != nil || decoder.Decode(new(any)) != io.EOF {
			return errors.New("bond child owner did not provide an exact terminal receipt")
		}
	}
	if err != nil {
		return err
	}
	if err := verifyBondPromotionReceipt(receipt, scope, replica.Membership, bond); err != nil {
		return err
	}
	clusterBondOutcomeMu.Lock()
	defer clusterBondOutcomeMu.Unlock()
	return saveBondPromotionReceipt(s, receipt)
}

// ReconcileClusterBondPromotion collects immutable owner evidence before the
// can-promote gate. Missing, nonterminal and mismatched receipts remain fences;
// powering off an owner or waiting longer never supplies its missing outcome.
func ReconcileClusterBondPromotion(ctx context.Context, s *Store, replica protocol.ClusterAuthorityReplica, timeout time.Duration) error {
	if replicatedPendingBondRefusal(replica) == nil {
		return nil
	}
	if err := validateBondPromotionReplica(s, replica); err != nil {
		return err
	}
	for _, bond := range replica.Bonds {
		for _, reservation := range bond.Reservations {
			if reservation.Status != "pending" {
				continue
			}
			scope, err := bondPromotionRequest(replica, bond, reservation)
			if err != nil {
				return err
			}
			if err := collectBondPromotionReceipt(ctx, s, replica, bond, scope, timeout); err != nil {
				return fmt.Errorf("bond child %s on %s remains unresolved: %w", reservation.OperationID, reservation.HostID, err)
			}
		}
	}
	_, err := settledClusterBondPromotion(s, replica)
	return err
}

func validateBondPromotionReplica(s *Store, replica protocol.ClusterAuthorityReplica) error {
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	self, ready := clusterMemberByID(replica.Membership, s.State.HostID)
	hash, hashErr := certificateHash(state.CertificatePEM)
	if err != nil || state.Membership.Valid() != nil || replica.Valid() != nil || replica.MemberHostID != s.State.HostID || state.Membership.ClusterID != replica.ClusterID || state.Membership.MasterHostID != replica.MasterHostID || state.Membership.Generation > replica.Membership.Generation || !ready || self.Status != "ready" || hashErr != nil || hash != self.CertificateSHA256 || verifyClusterAuthorityReplica(state.CAPEM, replica) != nil {
		return errors.New("current signed bond promotion authority is unavailable")
	}
	return validateClusterBondAdoptionMembership(replica)
}

// Use this copy only for adoption, never as a newly signed/stored replica. The
// signed original plus the separately durable owner proofs are the provenance.
func settledClusterBondPromotion(s *Store, replica protocol.ClusterAuthorityReplica) (protocol.ClusterAuthorityReplica, error) {
	if replicatedPendingBondRefusal(replica) == nil {
		return replica, nil
	}
	if err := validateBondPromotionReplica(s, replica); err != nil {
		return replica, err
	}
	settled := replica
	settled.Bonds = append([]protocol.BondRegistration(nil), replica.Bonds...)
	clusterBondOutcomeMu.Lock()
	defer clusterBondOutcomeMu.Unlock()
	for i, bond := range replica.Bonds {
		settled.Bonds[i].Reservations = append([]protocol.BondChildReservation(nil), bond.Reservations...)
		settled.Bonds[i].MemberAccess = append([]protocol.BondStatus(nil), bond.MemberAccess...)
		for j, reservation := range bond.Reservations {
			if reservation.Status != "pending" {
				continue
			}
			scope, err := bondPromotionRequest(replica, bond, reservation)
			if err != nil {
				return replica, err
			}
			receipt, err := loadBondPromotionReceipt(s, scope)
			if err != nil || receipt == nil {
				return replica, errors.New("a replicated bond child operation has no durable authenticated terminal receipt")
			}
			if err := verifyBondPromotionReceipt(*receipt, scope, replica.Membership, bond); err != nil {
				return replica, err
			}
			found := false
			for k, old := range bond.MemberAccess {
				if old.HostID != reservation.HostID || old.OperationID != reservation.OperationID {
					continue
				}
				if old.Status == "succeeded" || old.Status == "failed" {
					return replica, errors.New("pending bond reservation already contains conflicting terminal evidence")
				}
				settled.Bonds[i].MemberAccess[k], found = receipt.Outcome, true
			}
			if !found {
				settled.Bonds[i].MemberAccess = append(settled.Bonds[i].MemberAccess, receipt.Outcome)
			}
			settled.Bonds[i].Reservations[j].Status = "completed"
		}
	}
	if err := replicatedPendingBondRefusal(settled); err != nil {
		return replica, err
	}
	return settled, nil
}
