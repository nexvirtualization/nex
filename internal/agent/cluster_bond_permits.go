// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const clusterBondPreparePath = "/api/v1/cluster/bonds/prepare"

var errBondPermitPending = errors.New("bond child reservation awaits signed authority acknowledgements")
var errBondPermitCompleted = errors.New("bond child reservation already has a terminal outcome")

type clusterBondPrepareRequest struct {
	MembershipGeneration uint64               `json:"membership_generation"`
	Request              protocol.BondRequest `json:"request"`
}

type preparedBondChild struct{ reservation protocol.BondChildReservation }

func preflightBondDesiredCapacity(s *Store, membership protocol.ClusterMembership, request protocol.BondRequest) error {
	replica, _, err := buildClusterAuthorityReplica(s)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(replica.Membership, membership) {
		return errors.New("bond authority membership changed")
	}
	found := false
	for i := range replica.Bonds {
		if replica.Bonds[i].Bond.ID == request.Bond.ID {
			if replica.Bonds[i].OperationID != request.OperationID || !reflect.DeepEqual(replica.Bonds[i].Bond, request.Bond) {
				return errors.New("bond identity is already reserved")
			}
			found = true
		}
	}
	if !found {
		replica.Bonds = append(replica.Bonds, protocol.BondRegistration{Bond: request.Bond, OperationID: request.OperationID, Status: "succeeded", MemberAccess: []protocol.BondStatus{}})
	}
	clusterPeerMu.Lock()
	peer, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil || !reflect.DeepEqual(peer.Membership, membership) {
		return errors.New("bond authority membership changed")
	}
	return clusterAuthorityReplicaFitsAddressedBodies(s, replica, peer.CAKeyPEM)
}

func preflightBondUpdateCapacity(s *Store, membership protocol.ClusterMembership, request protocol.BondRequest) error {
	replica, _, err := buildClusterAuthorityReplica(s)
	if err != nil || !reflect.DeepEqual(replica.Membership, membership) {
		return errors.New("bond authority is unavailable or membership changed")
	}
	found := false
	for i := range replica.Bonds {
		registration := &replica.Bonds[i]
		if registration.Bond.ID != request.Bond.ID {
			continue
		}
		if registration.Tombstone || registration.Bond.Generation != request.ExpectedGeneration {
			return errors.New("bond generation changed")
		}
		previous := registration.Bond
		registration.Bond, registration.Previous, registration.OperationID = request.Bond, &previous, request.OperationID
		found = true
	}
	if !found {
		return errors.New("bond authority is unavailable")
	}
	clusterPeerMu.Lock()
	peer, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil || !reflect.DeepEqual(peer.Membership, membership) {
		return errors.New("bond authority membership changed")
	}
	return clusterAuthorityReplicaFitsAddressedBodies(s, replica, peer.CAKeyPEM)
}

func bondRequestsMatchIntent(a, b protocol.BondRequest) bool {
	a.OperationID, b.OperationID = "", ""
	return reflect.DeepEqual(a, b)
}

// A definite refusal gets a new receipt; an ambiguous child keeps its original identity.
func nextBondChildRequest(registration protocol.BondRegistration, request protocol.BondRequest) protocol.BondRequest {
	for attempts := 0; attempts < len(registration.MemberAccess); attempts++ {
		retry := false
		for _, outcome := range registration.MemberAccess {
			if outcome.OperationID == request.OperationID && outcome.BondID == request.Bond.ID && outcome.HostID == request.HostID && outcome.Action == request.Action && outcome.Generation == request.Bond.Generation && outcome.Status == "failed" && (outcome.Effect == "not-applied" || outcome.Action == "update" && outcome.Effect == "rolled-back") {
				retry = true
				break
			}
		}
		if !retry {
			break
		}
		sum := sha256.Sum256([]byte("nex-bond-retry-v1\x00" + request.OperationID))
		request.OperationID = hex.EncodeToString(sum[:])
	}
	return request
}

func bondOutcomeReservationFits(state clusterBondOutcomeState) bool {
	encoded, err := json.Marshal(state)
	if err != nil {
		return false
	}
	size := len(encoded)
	for key, reservation := range state.Reservations {
		if reservation.Status == "pending" {
			size += reservation.ReservedResultBytes + len(key) + 4
		}
	}
	return size <= clusterBondOutcomeLimit
}

func bondChildReservation(request protocol.BondRequest, membershipGeneration uint64) (protocol.BondChildReservation, error) {
	var reservation protocol.BondChildReservation
	if err := request.Valid(); err != nil {
		return reservation, err
	}
	var binding *protocol.BondBinding
	for i := range request.Bond.Bindings {
		if request.Bond.Bindings[i].HostID == request.HostID {
			binding = &request.Bond.Bindings[i]
			break
		}
	}
	if binding == nil {
		return reservation, errors.New("bond child has no local binding")
	}
	digest, err := protocol.BondBindingDigest(*binding)
	if err != nil {
		return reservation, err
	}
	reservation = protocol.BondChildReservation{BondID: request.Bond.ID, HostID: request.HostID, OperationID: request.OperationID, Action: request.Action, Generation: request.Bond.Generation, MembershipGeneration: membershipGeneration, BindingSHA256: digest, Binding: *binding, ReservedResultBytes: protocol.BondChildResultReservation, Status: "pending"}
	return reservation, reservation.Valid()
}

// reserveClusterBondChild writes the exact child intent before any permit can be issued.
func reserveClusterBondChild(s *Store, peerID string, prepare clusterBondPrepareRequest) (protocol.BondChildReservation, error) {
	var empty protocol.BondChildReservation
	reservation, err := bondChildReservation(prepare.Request, prepare.MembershipGeneration)
	if err != nil || peerID != prepare.Request.HostID {
		return empty, errors.New("invalid bond child request")
	}
	// Refuse a reservation that cannot fit in the signed replica before making
	// the pending fence durable. Readiness checks the final projection again.
	replica, _, err := buildClusterAuthorityReplica(s)
	if err != nil {
		return empty, err
	}
	prospective := false
	for i := range replica.Bonds {
		retirement, retiring := retiringBondRequest(replica.Bonds[i], prepare.Request.HostID)
		if !(reflect.DeepEqual(replica.Bonds[i].Bond, prepare.Request.Bond) && replica.Bonds[i].Tombstone == (reservation.Action == "remove")) && !(retiring && bondRequestsMatchIntent(retirement, prepare.Request)) {
			continue
		}
		prospective = true
		present := false
		for j, existing := range replica.Bonds[i].Reservations {
			if existing.HostID == reservation.HostID && existing.OperationID == reservation.OperationID {
				replica.Bonds[i].Reservations[j], present = reservation, true
			}
		}
		if !present {
			replica.Bonds[i].Reservations = append(replica.Bonds[i].Reservations, reservation)
		}
	}
	if !prospective {
		return empty, errors.New("bond child no longer matches master desired state")
	}
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil || state.Membership.Valid() != nil || state.Membership.MasterHostID != s.State.HostID || state.Membership.ClusterID != prepare.Request.Bond.ClusterID || state.Membership.Generation != prepare.MembershipGeneration || bondJoinFrozen(s, state) || clusterAuthorityWritable(state) != nil {
		return empty, errors.New("current bond master authority is unavailable")
	}
	if !reflect.DeepEqual(state.Membership, replica.Membership) || clusterAuthorityReplicaFitsAddressedBodies(s, replica, state.CAKeyPEM) != nil {
		return empty, errors.New("bond reservation exceeds authority capacity or membership changed")
	}
	member, ok := clusterMemberByID(state.Membership, peerID)
	if !ok || member.Status != "ready" {
		return empty, errors.New("bond child host is not a ready member")
	}
	bonds, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedBondsForCluster(s.State.ClusterID)
	if err != nil {
		return empty, err
	}
	found := false
	for _, bond := range bonds {
		retirement, retiring := retiringBondRequest(bond, prepare.Request.HostID)
		if bond.Status == "succeeded" && (bond.Tombstone == (reservation.Action == "remove") && reflect.DeepEqual(bond.Bond, prepare.Request.Bond) || retiring && bondRequestsMatchIntent(retirement, prepare.Request)) {
			found = true
			break
		}
	}
	if !found {
		return empty, errors.New("bond child no longer matches master desired state")
	}
	clusterBondOutcomeMu.Lock()
	defer clusterBondOutcomeMu.Unlock()
	authority, err := loadClusterBondOutcomes(s)
	if err != nil {
		return empty, err
	}
	key := reservation.HostID + ":" + reservation.OperationID
	if previous, ok := authority.Reservations[key]; ok {
		if previous.Status == "completed" {
			return empty, errBondPermitCompleted
		}
		if !reflect.DeepEqual(previous, reservation) {
			return empty, errors.New("bond child operation identity changed")
		}
		return previous, nil
	}
	for _, previous := range authority.Reservations {
		if previous.Status == "pending" && previous.BondID == reservation.BondID && previous.HostID == reservation.HostID {
			return empty, errors.New("another bond child operation remains unresolved")
		}
	}
	authority.Reservations[key] = reservation
	if !bondOutcomeReservationFits(authority) {
		return empty, errors.New("bond outcome authority has no room for the child result")
	}
	if err := saveClusterBondOutcomes(s, authority); err != nil {
		return empty, err
	}
	return reservation, nil
}

// pendingBondReservationsLocked is used by authority mutations with clusterBondOutcomeMu held.
func pendingBondReservationsLocked(s *Store) error {
	state, err := loadClusterBondOutcomes(s)
	if err != nil {
		return err
	}
	for _, reservation := range state.Reservations {
		if reservation.Valid() != nil {
			return errors.New("bond reservation authority is invalid")
		}
		if reservation.Status == "pending" {
			return errors.New("a bond child operation remains unresolved")
		}
	}
	return nil
}

// RefusePendingBondReservations is for membership, ejection and master-transfer admission.
func RefusePendingBondReservations(s *Store) error {
	clusterBondOutcomeMu.Lock()
	defer clusterBondOutcomeMu.Unlock()
	return pendingBondReservationsLocked(s)
}

func bondReservationReady(s *Store, reservation protocol.BondChildReservation) (bool, error) {
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID || membership.Generation != reservation.MembershipGeneration {
		return false, errors.New("bond reservation membership changed")
	}
	replica, digest, err := buildClusterAuthorityReplica(s)
	if err != nil {
		return false, err
	}
	found := false
	for _, registration := range replica.Bonds {
		for _, current := range registration.Reservations {
			found = found || reflect.DeepEqual(current, reservation)
		}
	}
	if !found {
		return false, errors.New("bond reservation is absent from authority")
	}
	clusterPeerMu.Lock()
	peer, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil || clusterAuthorityReplicaFitsAddressedBodies(s, replica, peer.CAKeyPEM) != nil {
		return false, errors.New("bond reservation exceeds authority capacity")
	}
	authority := ClusterAuthorityReport(s)
	if authority == nil || authority.Generation == 0 || authority.Digest != digest {
		return false, nil
	}
	poweredOff := clusterHostsPoweredOff(s)
	for _, member := range membership.Members {
		if member.HostID != s.State.HostID && clusterAuthorityReplicaAckRequired(member, poweredOff, true) && !clusterReplicaPostAckMatches(s, member.HostID, authority.Generation, digest) {
			return false, nil
		}
	}
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	current, err := loadClusterPeer(s)
	if err != nil || !reflect.DeepEqual(current.Membership, membership) || current.Membership.Generation != reservation.MembershipGeneration || current.Membership.MasterHostID != s.State.HostID || current.AuthorityGeneration != authority.Generation || current.AuthorityDigest != digest || clusterAuthorityWritable(current) != nil {
		return false, errors.New("bond reservation authority changed")
	}
	clusterBondOutcomeMu.Lock()
	defer clusterBondOutcomeMu.Unlock()
	stored, err := loadClusterBondOutcomes(s)
	if err != nil || !reflect.DeepEqual(stored.Reservations[reservation.HostID+":"+reservation.OperationID], reservation) {
		return false, errors.New("bond reservation is no longer pending")
	}
	return true, nil
}

// ClusterBondPrepareHandler only issues a child after required members acknowledge
// the signed authority containing its pending reservation.
func ClusterBondPrepareHandler(s *Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		member, err := AuthenticateClusterPeer(s, r)
		if err != nil {
			http.Error(w, "peer rejected", http.StatusUnauthorized)
			return
		}
		var prepare clusterBondPrepareRequest
		decoder := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
		if decoder.Decode(&prepare) != nil || decoder.Decode(new(any)) != io.EOF {
			http.Error(w, "invalid bond child request", http.StatusBadRequest)
			return
		}
		reservation, err := reserveClusterBondChild(s, member.HostID, prepare)
		if err != nil {
			http.Error(w, "bond child reservation refused", http.StatusConflict)
			return
		}
		ready, err := bondReservationReady(s, reservation)
		if err != nil || !ready {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(reservation)
	})
}

func prepareLocalBondChild(ctx context.Context, s *Store, membership protocol.ClusterMembership, request protocol.BondRequest) (*preparedBondChild, error) {
	prepare := clusterBondPrepareRequest{MembershipGeneration: membership.Generation, Request: request}
	want, err := bondChildReservation(request, membership.Generation)
	if err != nil {
		return nil, err
	}
	if membership.MasterHostID == s.State.HostID {
		reservation, err := reserveClusterBondChild(s, s.State.HostID, prepare)
		if err != nil {
			return nil, err
		}
		ready, err := bondReservationReady(s, reservation)
		if err != nil {
			return nil, err
		}
		if !ready {
			return nil, errBondPermitPending
		}
		return &preparedBondChild{reservation: reservation}, nil
	}
	master, err := ClusterMasterURL(s)
	if err != nil {
		return nil, err
	}
	client, err := ClusterPeerClient(s, master)
	if err != nil {
		return nil, err
	}
	defer client.CloseIdleConnections()
	body, err := json.Marshal(prepare)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(master, "/")+clusterBondPreparePath, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	response, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusAccepted {
		return nil, errBondPermitPending
	}
	if response.StatusCode != http.StatusOK {
		return nil, errors.New("master refused bond child reservation")
	}
	var got protocol.BondChildReservation
	decoder := json.NewDecoder(io.LimitReader(response.Body, 1<<20))
	if decoder.Decode(&got) != nil || decoder.Decode(new(any)) != io.EOF || !reflect.DeepEqual(got, want) {
		return nil, errors.New("master returned a different bond child reservation")
	}
	return &preparedBondChild{reservation: got}, nil
}
