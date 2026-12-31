// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// bondJoinAdmission is the complete offer-bound source authority, replicated before membership.
type pendingBondJoin struct{ OfferDigest string }

type sourceBondJoin struct {
	OfferHash                                 string
	SourceClusterID                           string
	DestinationClusterID                      string
	BoundAdmission, UnboundAdmission, CSRHash string
	Bonds                                     []protocol.BondRegistration
}

type bondJoinAdmission struct {
	OfferDigest          string                      `json:"offer_digest"`
	CSRHash              string                      `json:"csr_hash"`
	HostID               string                      `json:"host_id"`
	SourceClusterID      string                      `json:"source_cluster_id"`
	DestinationClusterID string                      `json:"destination_cluster_id"`
	MembershipGeneration uint64                      `json:"membership_generation"`
	Expires              time.Time                   `json:"expires"`
	CertificatePEM       string                      `json:"certificate_pem,omitempty"`
	Bonds                []protocol.BondRegistration `json:"bonds"`
}

func destinationRetainedBond(source protocol.BondRegistration, cluster string) protocol.BondRegistration {
	target := source
	target.Bond.ClusterID = cluster
	if source.Previous != nil {
		previous := *source.Previous
		previous.ClusterID = cluster
		target.Previous = &previous
	}
	return target
}

var bondJoinMu sync.Mutex

var exportRetainedBondJoin = func(ctx context.Context, e *vmhost.ManagedEngine, cluster, host string) ([]protocol.BondRegistration, error) {
	return e.ExportRetainedLocalBonds(ctx, cluster, host)
}
var adoptRetainedBondJoin = func(ctx context.Context, e *vmhost.ManagedEngine, oldCluster, newCluster, host string, records []protocol.BondRegistration) error {
	return e.AdoptRetainedLocalBonds(ctx, oldCluster, newCluster, host, records)
}

func decodeBondJoinAdmissions(raw []byte) ([]bondJoinAdmission, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > protocol.ClusterReplicaLimit {
		return nil, errors.New("bond join authority exceeds limit")
	}
	var records []bondJoinAdmission
	d := json.NewDecoder(bytes.NewReader(raw))
	if d.Decode(&records) != nil || d.Decode(new(any)) != io.EOF || len(records) > 256 {
		return nil, errors.New("invalid bond join authority")
	}
	joins, ids, hosts := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, record := range records {
		digest, e1 := hex.DecodeString(record.OfferDigest)
		csr, e2 := hex.DecodeString(record.CSRHash)
		if e1 != nil || e2 != nil || len(digest) != 32 || len(csr) != 32 || record.HostID == "" || record.SourceClusterID == "" || record.DestinationClusterID == "" || record.SourceClusterID == record.DestinationClusterID || record.MembershipGeneration == 0 || record.Expires.IsZero() || len(record.Bonds) == 0 || len(record.Bonds) > 256 || joins[record.OfferDigest] || hosts[record.HostID] {
			return nil, errors.New("invalid bond join admission")
		}
		if record.CertificatePEM != "" {
			if len(record.CertificatePEM) > 16384 {
				return nil, errors.New("retained join certificate exceeds limit")
			}
			block, _ := pem.Decode([]byte(record.CertificatePEM))
			if block == nil || block.Type != "CERTIFICATE" {
				return nil, errors.New("invalid retained join certificate")
			}
			cert, parseErr := x509.ParseCertificate(block.Bytes)
			if parseErr != nil || cert.Subject.CommonName != record.HostID {
				return nil, errors.New("retained join certificate identity is invalid")
			}

		}
		joins[record.OfferDigest] = true
		hosts[record.HostID] = true
		for _, bond := range record.Bonds {
			if bond.Bond.Valid() != nil || !validBondPrevious(bond) || bond.Bond.ClusterID != record.SourceClusterID || len(bond.Bond.Bindings) != 1 || bond.Bond.Bindings[0].HostID != record.HostID || bond.OperationID == "" || bond.Status != "succeeded" || bond.Tombstone || len(bond.Reservations) != 0 || len(bond.MemberAccess) != 1 || len(bond.Observations) != 0 || ids[bond.Bond.ID] {
				return nil, errors.New("invalid retained bond authority")
			}
			if bond.Previous != nil {
				for _, previousBinding := range bond.Previous.Bindings {
					if previousBinding.HostID != record.HostID {
						return nil, errors.New("retained bond predecessor has foreign host bindings")
					}
				}
			}
			outcome := bond.MemberAccess[0]
			if outcome.ClusterID != record.SourceClusterID || outcome.BondID != bond.Bond.ID || outcome.HostID != record.HostID || outcome.Device != bond.Bond.Bindings[0].Device || outcome.Generation != bond.Bond.Generation || outcome.AppliedRevision != bond.Bond.Generation || outcome.Status != "succeeded" {
				return nil, errors.New("retained bond current receipt is invalid")
			}
			ids[bond.Bond.ID] = true
		}
	}
	return records, nil
}
func readBondJoinAdmissions(s *Store) ([]bondJoinAdmission, error) {
	b, err := os.ReadFile(filepath.Join(s.dir, "network/bond-join-admissions.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return decodeBondJoinAdmissions(b)
}
func loadBondJoinAuthority(s *Store) (json.RawMessage, error) {
	bondJoinMu.Lock()
	defer bondJoinMu.Unlock()
	records, err := readBondJoinAdmissions(s)
	if err != nil || len(records) == 0 {
		return nil, err
	}
	return json.Marshal(records)
}
func saveBondJoinAdmissions(s *Store, records []bondJoinAdmission) error {
	sort.Slice(records, func(i, j int) bool { return records[i].OfferDigest < records[j].OfferDigest })
	raw, err := json.Marshal(records)
	if err != nil {
		return err
	}
	if _, err = decodeBondJoinAdmissions(raw); err != nil {
		return err
	}
	return vmhost.AtomicWrite(filepath.Join(s.dir, "network/bond-join-admissions.json"), raw, 0600)
}

// Caller holds the peer lock. An issued certificate is retained even if the
// membership write was interrupted; expiry alone cannot settle that ambiguity.
func pruneExpiredBondJoins(s *Store, state clusterPeerState) error {
	bondJoinMu.Lock()
	defer bondJoinMu.Unlock()
	records, err := readBondJoinAdmissions(s)
	if err != nil {
		return err
	}
	kept := slices.DeleteFunc(slices.Clone(records), func(a bondJoinAdmission) bool {
		member, joined := clusterMemberByID(state.Membership, a.HostID)
		offer, exists := state.Offers[a.OfferDigest]
		return a.CertificatePEM == "" && offer.CertificatePEM == "" && (!joined || member.Status != "ready") && (!exists || !time.Now().Before(a.Expires))
	})
	if len(kept) == len(records) {
		return nil
	}
	return saveBondJoinAdmissions(s, kept)
}

// A new signed invitation can release an old source fence only after every
// unissued offer for that host has been durably revoked.
func supersedeUncommittedBondJoin(s *Store, state *clusterPeerState, host string) ([]string, error) {
	if err := clusterAuthorityWritable(*state); err != nil {
		return nil, err
	}
	if member, found := clusterMemberByID(state.Membership, host); found && member.Status == "ready" {
		return nil, nil
	}
	bondJoinMu.Lock()
	defer bondJoinMu.Unlock()
	records, err := readBondJoinAdmissions(s)
	if err != nil {
		return nil, err
	}
	for _, admission := range records {
		if admission.HostID == host && admission.CertificatePEM != "" {
			return nil, nil
		}
	}
	for _, offer := range state.Offers {
		if offer.HostID == host && offer.CertificatePEM != "" {
			return nil, nil
		}
	}
	var revoked []string
	for _, admission := range records {
		if admission.HostID == host {
			revoked = append(revoked, admission.OfferDigest)
		}
	}
	for key, offer := range state.Offers {
		if offer.HostID == host {
			if !slices.Contains(revoked, key) {
				revoked = append(revoked, key)
			}
			// Zero expiry keeps refusal proof after a lost response, but can never admit a host.
			offer.Expires = time.Time{}
			state.Offers[key] = offer
		}
	}
	if err := saveClusterPeer(s, *state); err != nil {
		return nil, err
	}
	kept := slices.DeleteFunc(slices.Clone(records), func(a bondJoinAdmission) bool { return a.HostID == host })
	if len(kept) != len(records) {
		if err := saveBondJoinAdmissions(s, kept); err != nil {
			return nil, err
		}
	}
	slices.Sort(revoked)
	return revoked, nil
}

func retainExpiredClusterJoinOffers(state *clusterPeerState, admissions []bondJoinAdmission) {
	for key, offer := range state.Offers {
		if time.Now().Before(offer.Expires) || offer.CertificatePEM != "" && slices.ContainsFunc(admissions, func(a bondJoinAdmission) bool { return a.OfferDigest == key }) {
			continue
		}
		member, joined := clusterMemberByID(state.Membership, offer.HostID)
		if offer.CertificatePEM == "" && (!joined || member.Status != "ready") {
			offer.Expires = time.Time{}
			state.Offers[key] = offer
		} else {
			delete(state.Offers, key)
		}
	}
}

// validatePeerJoinOffer authenticates the bearer and key before native recovery.
// Caller holds clusterPeerMu. Expired offers are accepted only for revocation.
func validatePeerJoinOffer(state clusterPeerState, request peerJoinRequest, allowExpired bool) (string, error) {
	if request.HostID == "" || len(request.HostID) > 128 || len(request.Offer) > 4096 || state.Membership.Valid() != nil {
		return "", errors.New("invalid join identity")
	}
	csr := fmt.Sprintf("%x", sha256.Sum256([]byte(request.CSRPEM)))
	digest := offerDigest(request.Offer, state.Membership.ClusterID, state.Membership.MasterHostID, request.HostID, csr)
	offer, ok := state.Offers[digest]
	if !ok {
		digest = offerDigest(request.Offer, state.Membership.ClusterID, state.Membership.MasterHostID, request.HostID, "")
		offer, ok = state.Offers[digest]
	}
	if !ok || offer.Digest != digest || offer.ClusterID != state.Membership.ClusterID || offer.Master != state.Membership.MasterHostID || offer.HostID != request.HostID || offer.CSRHash != "" && offer.CSRHash != csr || !allowExpired && offer.CertificatePEM == "" && !time.Now().Before(offer.Expires) {
		return "", errors.New("invalid join offer")
	}
	if _, err := parsePeerCSR(request.CSRPEM, request.HostID); err != nil {
		return "", err
	}
	return digest, nil
}

func refuseUncommittedPeerJoin(s *Store, request peerJoinRequest) bool {
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil || state.Membership.MasterHostID != s.State.HostID || state.CAKeyPEM == "" {
		return false
	}
	if _, err := validatePeerJoinOffer(state, request, true); err != nil {
		return false
	}
	refused, err := supersedeUncommittedBondJoin(s, &state, request.HostID)
	return err == nil && len(refused) != 0
}

// prepareBondJoin records the exact bearer-offer/CSR-bound source before membership changes.
func prepareBondJoin(s *Store, request *peerJoinRequest) (bool, error) {
	if len(request.RetainedBonds) == 0 {
		if request.BondJoinSource != "" {
			return false, errors.New("empty retained bond inventory")
		}
		return true, nil
	}
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	if err != nil || state.Membership.Valid() != nil || state.Membership.MasterHostID != s.State.HostID || clusterAuthorityWritable(state) != nil {
		clusterPeerMu.Unlock()
		return false, errors.New("join authority unavailable")
	}
	csr := fmt.Sprintf("%x", sha256.Sum256([]byte(request.CSRPEM)))
	digest := offerDigest(request.Offer, state.Membership.ClusterID, state.Membership.MasterHostID, request.HostID, csr)
	offer, ok := state.Offers[digest]
	if !ok {
		digest = offerDigest(request.Offer, state.Membership.ClusterID, state.Membership.MasterHostID, request.HostID, "")
		offer, ok = state.Offers[digest]
	}
	if !ok || offer.HostID != request.HostID || offer.Digest != digest || offer.ClusterID != state.Membership.ClusterID || offer.Master != s.State.HostID || offer.CSRHash != "" && offer.CSRHash != csr || offer.CertificatePEM == "" && time.Now().After(offer.Expires) {
		clusterPeerMu.Unlock()
		return false, errors.New("invalid bond join offer")
	}
	if _, err = parsePeerCSR(request.CSRPEM, request.HostID); err != nil {
		clusterPeerMu.Unlock()
		return false, err
	}
	if err := pruneExpiredBondJoins(s, state); err != nil {
		clusterPeerMu.Unlock()
		return false, err
	}
	membership := state.Membership
	ca := state.CAKeyPEM
	clusterPeerMu.Unlock()
	admission := bondJoinAdmission{OfferDigest: digest, CSRHash: csr, HostID: request.HostID, SourceClusterID: request.BondJoinSource, DestinationClusterID: membership.ClusterID, MembershipGeneration: membership.Generation, Expires: offer.Expires, Bonds: request.RetainedBonds}
	bondJoinMu.Lock()
	records, err := readBondJoinAdmissions(s)
	bondJoinMu.Unlock()
	if err != nil {
		return false, err
	}
	if offer.RecoveryAdmission != "" {
		for _, existing := range records {
			if existing.OfferDigest != offer.RecoveryAdmission {
				continue
			}
			if existing.CSRHash != csr || existing.HostID != request.HostID || existing.SourceClusterID != request.BondJoinSource || existing.DestinationClusterID != membership.ClusterID || !reflect.DeepEqual(existing.Bonds, request.RetainedBonds) || existing.CertificatePEM == "" {
				return false, errors.New("recovery does not match retained join")
			}
			member, ok := clusterMemberByID(membership, request.HostID)
			hash, hashErr := certificateHash(existing.CertificatePEM)
			if !ok || member.Status != "ready" || hashErr != nil || member.CertificateSHA256 != hash {
				return false, errors.New("recovery membership does not match retained certificate")
			}
			return true, nil
		}
		return false, errors.New("retained join recovery is unavailable")
	}
	found := false
	for _, existing := range records {
		if existing.OfferDigest != digest {
			continue
		}
		admission.CertificatePEM = existing.CertificatePEM
		if offer.CertificatePEM != "" {
			admission.MembershipGeneration = existing.MembershipGeneration
		}
		// An unrelated membership change moves the generation an uncommitted preparation was
		// replicated at; it is prepared again at the current one instead of failing every retry.
		moved := existing.MembershipGeneration != admission.MembershipGeneration
		existing.MembershipGeneration = admission.MembershipGeneration
		if !reflect.DeepEqual(existing, admission) {
			return false, errors.New("bond join request changed")
		}
		found = !moved
	}
	if offer.CertificatePEM != "" {
		member, ok := clusterMemberByID(membership, request.HostID)
		if !found || !ok || member.Status != "ready" {
			return false, errors.New("issued bond join is unavailable")
		}
		return true, nil
	}
	if !found {
		current, err := ClusterBondAuthority(s)
		if err != nil {
			return false, err
		}
		engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
		for _, item := range admission.Bonds {
			if _, exists := engine.JournaledCommand(item.OperationID); exists {
				return false, errors.New("retained bond operation identity conflicts with destination")
			}
			for _, other := range current {
				if other.Bond.ID == item.Bond.ID || other.OperationID == item.OperationID {
					return false, errors.New("retained bond identity conflicts with destination")
				}
				for _, a := range item.Bond.Bindings {
					for _, b := range other.Bond.Bindings {
						if strings.EqualFold(a.MAC, b.MAC) {
							return false, errors.New("retained bond MAC conflicts with destination")
						}
					}
				}
			}
		}
		next := append(slices.DeleteFunc(slices.Clone(records), func(a bondJoinAdmission) bool { return a.OfferDigest == digest }), admission)
		raw, err := json.Marshal(next)
		if err != nil {
			return false, err
		}
		if _, err = decodeBondJoinAdmissions(raw); err != nil {
			return false, err
		}
		replica, _, err := buildClusterAuthorityReplica(s)
		if err != nil {
			return false, err
		}
		replica.BondJoinAdmissions = raw
		if !protocol.ValidClusterHostname(request.Hostname) {
			return false, errors.New("invalid joining hostname")
		}
		candidateMembership := membership
		candidateMembership.Members = slices.Clone(membership.Members)
		candidateMembership.Generation++
		for i := range candidateMembership.Members {
			candidateMembership.Members[i].Generation = candidateMembership.Generation
		}
		leaseID, idErr := nextClusterSanlockHostID(&candidateMembership)
		if idErr != nil {
			return false, idErr
		}
		candidate := protocol.ClusterMember{HostID: request.HostID, Hostname: request.Hostname, SanlockHostID: leaseID, CertificateSHA256: strings.Repeat("f", 64), Generation: candidateMembership.Generation, Status: "ready", ObservedAt: time.Now().UTC()}
		replaced := false
		for i, member := range candidateMembership.Members {
			if member.HostID == request.HostID {
				if member.Status != "ejected" {
					return false, errors.New("host is already a cluster member")
				}
				candidateMembership.Members[i] = candidate
				replaced = true
			}
		}
		if !replaced {
			candidateMembership.Members = append(candidateMembership.Members, candidate)
		}
		replica.Membership = candidateMembership
		// Reserve space for both the signed preparation and its eventual desired
		// bond records before making the preparation durable.
		for _, source := range admission.Bonds {
			target := destinationRetainedBond(source, membership.ClusterID)
			target.MemberAccess = nil
			target.Observations = nil
			action := "create"
			if target.Bond.Generation > 1 {
				action = "update"
			}
			binding := target.Bond.Bindings[0]
			bindingDigest, digestErr := protocol.BondBindingDigest(binding)
			if digestErr != nil {
				return false, digestErr
			}
			target.Reservations = []protocol.BondChildReservation{{BondID: target.Bond.ID, HostID: binding.HostID, OperationID: bondChildOperation(target.Bond.ID, binding.HostID, action, target.Bond.Generation), Action: action, Generation: target.Bond.Generation, MembershipGeneration: candidateMembership.Generation, BindingSHA256: bindingDigest, Binding: binding, ReservedResultBytes: protocol.BondChildResultReservation, Status: "pending"}}
			replica.Bonds = append(replica.Bonds, target)
		}
		if replica.Sections, err = replica.SectionDigests(); err != nil {
			return false, err
		}
		if err = clusterAuthorityReplicaFitsAddressedBodies(s, replica, ca); err != nil {
			return false, err
		}
		clusterPeerMu.Lock()
		defer clusterPeerMu.Unlock()
		currentState, e := loadClusterPeer(s)
		if e != nil || !reflect.DeepEqual(currentState.Membership, membership) || clusterAuthorityWritable(currentState) != nil {
			return false, errors.New("join authority changed")
		}
		if currentDigest, err := validatePeerJoinOffer(currentState, *request, false); err != nil || currentDigest != digest {
			return false, errors.New("join offer changed before preparation")
		}
		bondJoinMu.Lock()
		defer bondJoinMu.Unlock()
		now, e := readBondJoinAdmissions(s)
		if e != nil || !reflect.DeepEqual(now, records) {
			return false, errors.New("bond join authority changed")
		}
		if err = saveBondJoinAdmissions(s, next); err != nil {
			return false, err
		}
		return false, nil
	}
	replica, digestValue, err := buildClusterAuthorityReplica(s)
	if err != nil || !reflect.DeepEqual(replica.Membership, membership) {
		return false, errors.New("bond join authority unavailable")
	}
	authority := ClusterAuthorityReport(s)
	if authority == nil || authority.Generation == 0 || authority.Digest != digestValue {
		return false, nil
	}
	for _, member := range membership.Members {
		if member.HostID != s.State.HostID && clusterMemberAcknowledges(member) && !clusterReplicaPostAckMatches(s, member.HostID, authority.Generation, digestValue) {
			return false, nil
		}
	}
	clusterPeerMu.Lock()
	current, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil || !reflect.DeepEqual(current.Membership, membership) || current.AuthorityGeneration != authority.Generation || current.AuthorityDigest != digestValue || clusterAuthorityWritable(current) != nil {
		return false, errors.New("bond join authority changed")
	}
	request.bondJoinGeneration, request.bondJoinDigest = authority.Generation, digestValue
	return true, nil
}

// resumePendingBondJoin completes the committed membership's exact provisional authority
// without holding the peer lock while taking the native journal lock.
func resumePendingBondJoin(ctx context.Context, s *Store) error {
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil || state.PendingBondJoin == nil {
		return err
	}
	bondJoinMu.Lock()
	records, err := readBondJoinAdmissions(s)
	bondJoinMu.Unlock()
	if err != nil {
		return err
	}
	var selected *bondJoinAdmission
	for i := range records {
		if records[i].OfferDigest == state.PendingBondJoin.OfferDigest {
			selected = &records[i]
			break
		}
	}
	if selected == nil || selected.DestinationClusterID != state.Membership.ClusterID {
		return errors.New("pending bond join admission is unavailable")
	}
	member, ok := clusterMemberByID(state.Membership, selected.HostID)
	hash, certErr := certificateHash(selected.CertificatePEM)
	if !ok || member.Status != "ready" || certErr != nil || member.CertificateSHA256 != hash || state.Membership.Generation < selected.MembershipGeneration+1 {
		return errors.New("pending bond join membership changed")
	}
	if state.Membership.MasterHostID != s.State.HostID {
		replica, err := loadClusterReplica(s)
		if err != nil || replica == nil || !replica.Verified || replica.Replica.Valid() != nil || replica.Replica.MemberHostID != s.State.HostID || replica.Replica.ClusterID != state.Membership.ClusterID || replica.Replica.MasterHostID != state.Membership.MasterHostID || !reflect.DeepEqual(replica.Replica.Membership, state.Membership) || verifyClusterAuthorityReplica(state.CAPEM, replica.Replica) != nil {
			return errors.New("pending bond join successor authority is unavailable")
		}
		admissions, err := decodeBondJoinAdmissions(replica.Replica.BondJoinAdmissions)
		if err != nil || !slices.ContainsFunc(admissions, func(a bondJoinAdmission) bool { return reflect.DeepEqual(a, *selected) }) {
			return errors.New("pending bond join successor omitted admission")
		}
		for _, source := range selected.Bonds {
			if !slices.ContainsFunc(replica.Replica.Bonds, func(b protocol.BondRegistration) bool {
				return b.Bond.ID == source.Bond.ID && b.Bond.Generation >= source.Bond.Generation
			}) {
				return errors.New("pending bond join successor omitted bonds")
			}
		}
		clusterPeerMu.Lock()
		defer clusterPeerMu.Unlock()
		fresh, err := loadClusterPeer(s)
		if err != nil || !reflect.DeepEqual(fresh, state) {
			return errors.New("pending bond join successor authority changed")
		}
		fresh.PendingBondJoin = nil
		return saveClusterPeer(s, fresh)
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	current, err := engine.AppliedBondsForCluster(selected.DestinationClusterID)
	if err != nil {
		return err
	}
	for _, old := range selected.Bonds {
		next := destinationRetainedBond(old, selected.DestinationClusterID)
		next.MemberAccess = nil
		next.Observations = nil
		next.Reservations = nil
		found := false
		for _, existing := range current {
			if existing.Bond.ID == next.Bond.ID {
				if !reflect.DeepEqual(existing.Bond, next.Bond) || !reflect.DeepEqual(existing.Previous, next.Previous) || existing.OperationID != next.OperationID || existing.Tombstone {
					return errors.New("pending bond join conflicts with destination authority")
				}
				found = true
			}
		}
		if !found {
			current = append(current, next)
		}
	}
	if err = engine.AdoptBondAuthority(ctx, selected.DestinationClusterID, s.State.HostID, current); err != nil {
		return err
	}
	// Keep the membership fence until every pre-existing ready member has the
	// committed membership and adopted bonds in its signed authority.
	replica, digest, err := buildClusterAuthorityReplica(s)
	if err != nil || !reflect.DeepEqual(replica.Membership, state.Membership) {
		return errors.New("committed bond join authority is unavailable")
	}
	authority := ClusterAuthorityReport(s)
	if authority == nil || authority.Generation == 0 || authority.Digest != digest {
		return errBondPermitPending
	}
	poweredOff := clusterHostsPoweredOff(s)
	for _, member := range state.Membership.Members {
		if member.HostID != s.State.HostID && member.HostID != selected.HostID && clusterAuthorityReplicaAckRequired(member, poweredOff, true) && !clusterReplicaPostAckMatches(s, member.HostID, authority.Generation, digest) {
			return errBondPermitPending
		}
	}
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	fresh, err := loadClusterPeer(s)
	if err != nil || fresh.PendingBondJoin == nil || fresh.PendingBondJoin.OfferDigest != selected.OfferDigest || !reflect.DeepEqual(fresh.Membership, state.Membership) || fresh.AuthorityGeneration != authority.Generation || fresh.AuthorityDigest != digest {
		return errors.New("pending bond join authority changed")
	}
	fresh.PendingBondJoin = nil
	return saveClusterPeer(s, fresh)
}

func adoptBondJoinAuthority(s *Store, raw json.RawMessage, membership protocol.ClusterMembership) error {
	incoming, err := decodeBondJoinAdmissions(raw)
	if err != nil {
		return err
	}
	for _, record := range incoming {
		if record.DestinationClusterID != s.State.ClusterID {
			return errors.New("bond join authority belongs to another cluster")
		}
	}
	bondJoinMu.Lock()
	defer bondJoinMu.Unlock()
	existing, err := readBondJoinAdmissions(s)
	if err != nil {
		return err
	}
	for _, old := range existing {
		if bondJoinRetired(old, membership) {
			continue
		}
		found := false
		for _, next := range incoming {
			if reflect.DeepEqual(old, next) {
				found = true
				break
			}
		}
		if !found {
			return errors.New("signed authority omitted a retained bond join")
		}
	}
	if len(incoming) == 0 && len(existing) == 0 {
		return nil
	}
	return saveBondJoinAdmissions(s, incoming)
}

// bondJoinRetired reports an admission whose host the membership has since ejected or admitted
// again under another certificate. It can no longer be recovered or adopted, so a signed
// authority that dropped it omitted nothing.
func bondJoinRetired(record bondJoinAdmission, membership protocol.ClusterMembership) bool {
	if record.CertificatePEM == "" {
		return true
	}
	member, found := clusterMemberByID(membership, record.HostID)
	if !found || record.CertificatePEM == "" {
		return false
	}
	hash, err := certificateHash(record.CertificatePEM)
	return err == nil && (member.Status == "ejected" || hash != member.CertificateSHA256)
}

// retireBondJoins drops the retained joins admitted for an ejected host and the offers that
// carried them, so neither refuses a later master change nor survives into a rejoin under
// another certificate. The caller holds the peer lock and saves state.
func retireBondJoins(s *Store, state *clusterPeerState, hostID string) error {
	bondJoinMu.Lock()
	defer bondJoinMu.Unlock()
	records, err := readBondJoinAdmissions(s)
	if err != nil {
		return err
	}
	var kept []bondJoinAdmission
	for _, record := range records {
		if record.HostID == hostID {
			delete(state.Offers, record.OfferDigest)
			continue
		}
		kept = append(kept, record)
	}
	if len(kept) == len(records) {
		return nil
	}
	return saveBondJoinAdmissions(s, kept)
}

// Called while peer state is locked before planned transfer or promotion.
func refuseUnsettledBondJoins(s *Store, state clusterPeerState) error {
	if state.PendingBondJoin != nil {
		return errors.New("retained bond join adoption is unresolved")
	}
	bondJoinMu.Lock()
	defer bondJoinMu.Unlock()
	records, err := readBondJoinAdmissions(s)
	if err != nil {
		return err
	}
	changed := false
	kept := records[:0]
	for _, record := range records {
		member, joined := clusterMemberByID(state.Membership, record.HostID)
		if joined && member.Status == "ready" {
			kept = append(kept, record)
			continue
		}
		offer, exists := state.Offers[record.OfferDigest]
		if !exists || offer.CertificatePEM == "" && time.Now().After(record.Expires) {
			changed = true
			continue
		}
		return errors.New("retained bond join preparation is unresolved")
	}
	if changed {
		if err := saveBondJoinAdmissions(s, kept); err != nil {
			return err
		}
	}
	if len(kept) != 0 {
		bonds, err := ClusterBondAuthority(s)
		if err != nil {
			return err
		}
		raw, err := json.Marshal(kept)
		if err != nil {
			return err
		}
		if err := replicatedBondJoinRefusal(protocol.ClusterAuthorityReplica{ClusterID: state.Membership.ClusterID, Membership: state.Membership, Bonds: bonds, BondJoinAdmissions: raw}); err != nil {
			return err
		}
	}
	return nil
}

func replicatedBondJoinRefusal(replica protocol.ClusterAuthorityReplica) error {
	admissions, err := decodeBondJoinAdmissions(replica.BondJoinAdmissions)
	if err != nil {
		return err
	}
	for _, admission := range admissions {
		member, found := clusterMemberByID(replica.Membership, admission.HostID)
		if !found || member.Status != "ready" {
			if time.Now().Before(admission.Expires) {
				return errors.New("replicated retained bond join is still pending")
			}
			continue
		}
		hash, err := certificateHash(admission.CertificatePEM)
		if err != nil || hash != member.CertificateSHA256 {
			return errors.New("replicated retained join certificate is unavailable")
		}
	}
	return nil
}

// provisionalBondJoinHost excludes only a committed member whose certificate has
// not yet been returned. It cannot have promoted away this master while the
// durable membership fence remains in place.
func provisionalBondJoinHost(s *Store, state clusterPeerState) string {
	if state.PendingBondJoin == nil {
		return ""
	}
	bondJoinMu.Lock()
	records, err := readBondJoinAdmissions(s)
	bondJoinMu.Unlock()
	if err != nil {
		return ""
	}
	for _, record := range records {
		if record.OfferDigest == state.PendingBondJoin.OfferDigest && record.DestinationClusterID == state.Membership.ClusterID && record.MembershipGeneration+1 == state.Membership.Generation {
			member, ok := clusterMemberByID(state.Membership, record.HostID)
			offer, issued := state.Offers[record.OfferDigest]
			if ok && member.Status == "ready" && issued && offer.CertificatePEM != "" {
				hash, err := certificateHash(offer.CertificatePEM)
				if err == nil && member.CertificateSHA256 == hash {
					return record.HostID
				}
			}
		}
	}
	return ""
}

// bondJoinReservedGrowth holds room for the joining member, public certificate,
// destination desired bonds and their eventual terminal receipts in every later
// prospective authority write until those items exist.
func bondJoinReservedGrowth(raw json.RawMessage, bonds []protocol.BondRegistration, membership protocol.ClusterMembership) (int, error) {
	admissions, err := decodeBondJoinAdmissions(raw)
	if err != nil {
		return 0, err
	}
	reserved := 0
	add := func(n int) error {
		if n < 0 || n > protocol.ClusterReplicaLimit-reserved {
			return errors.New("bond join reservation exceeds peer capacity")
		}
		reserved += n
		return nil
	}
	for _, admission := range admissions {
		if _, found := clusterMemberByID(membership, admission.HostID); !found {
			if err := add(4096); err != nil {
				return 0, err
			}
		}
		if admission.CertificatePEM == "" {
			if err := add(16384); err != nil {
				return 0, err
			}
		}
		for _, source := range admission.Bonds {
			var target *protocol.BondRegistration
			for i := range bonds {
				if bonds[i].Bond.ID == source.Bond.ID {
					target = &bonds[i]
					break
				}
			}
			if target == nil {
				copy := destinationRetainedBond(source, admission.DestinationClusterID)
				copy.MemberAccess = nil
				copy.Observations = nil
				copy.Reservations = nil
				data, e := json.Marshal(copy)
				if e != nil {
					return 0, e
				}
				if err := add(len(data) + 256); err != nil {
					return 0, err
				}
			}
			found := false
			if target != nil {
				for _, reservation := range target.Reservations {
					if reservation.HostID == admission.HostID && reservation.Generation == target.Bond.Generation {
						found = true
						break
					}
				}
			}
			if !found {
				if err := add(protocol.BondChildResultReservation); err != nil {
					return 0, err
				}
			}
		}
	}
	return reserved, nil
}

func recoveryOfferSigningBytes(offer peerOffer) ([]byte, error) {
	offer.RecoverySignature = ""
	// The joining host binds its existing CSR to a brokered offer after receipt;
	// RecoveryCSRHash is the immutable signed key identity.
	offer.CSRHash = ""
	return json.Marshal(offer)
}
func retainedBondDigest(records []protocol.BondRegistration) (string, error) {
	b, err := json.Marshal(records)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(b)), nil
}
func verifyRetainedJoinRecoveryOffer(offer peerOffer, source *sourceBondJoin) error {
	if source != nil && (slices.Contains(offer.RecoveryRefusedAdmissions, source.BoundAdmission) || slices.Contains(offer.RecoveryRefusedAdmissions, source.UnboundAdmission)) && offer.ClusterID == source.DestinationClusterID && !offer.RecoveryExpires.IsZero() && time.Now().Before(offer.RecoveryExpires) {
		return verifyClusterCASignature(offer.CAPEM, offer.RecoverySignature, func() ([]byte, error) { return recoveryOfferSigningBytes(offer) }, "replacement invitation is not signed by the cluster authority")
	}
	if source == nil || offer.RecoverySignature == "" || offer.RecoveryAdmission == "" || (offer.RecoveryAdmission != source.BoundAdmission && offer.RecoveryAdmission != source.UnboundAdmission) || offer.RecoveryCSRHash != source.CSRHash || offer.ClusterID != source.DestinationClusterID || offer.RecoveryExpires.IsZero() || !time.Now().Before(offer.RecoveryExpires) {
		return errors.New("recovery invitation does not match the original join")
	}
	digest, err := retainedBondDigest(source.Bonds)
	if err != nil || digest != offer.RecoveryBindingsDigest {
		return errors.New("recovery invitation retained bonds differ")
	}
	if err := verifyClusterCASignature(offer.CAPEM, offer.RecoverySignature, func() ([]byte, error) { return recoveryOfferSigningBytes(offer) }, "recovery invitation is not signed by the cluster authority"); err != nil {
		return err
	}
	return nil
}
