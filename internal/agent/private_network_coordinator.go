// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const privateObservationLifetime = 2 * time.Minute

func privateProbeRPC(ctx context.Context, s *Store, member protocol.ClusterMember, request privateProbeRequest) (privateProbeReply, error) {
	if member.HostID == s.State.HostID {
		return executePrivateProbe(ctx, s, request)
	}
	if member.PeerOrigin == "" {
		return privateProbeReply{}, errors.New("private network peer is unavailable")
	}
	client, err := ClusterMemberPeerClient(s, member.PeerOrigin, member.HostID)
	if err != nil {
		return privateProbeReply{}, errors.New("private network peer is unavailable")
	}
	defer client.CloseIdleConnections()
	body, err := json.Marshal(request)
	if err != nil {
		return privateProbeReply{}, err
	}
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(member.PeerOrigin, "/")+clusterNetworkPath+"private-probe", bytes.NewReader(body))
	if err != nil {
		return privateProbeReply{}, err
	}
	httpRequest.Header.Set("Content-Type", "application/json")
	response, err := client.Do(httpRequest)
	if err != nil {
		return privateProbeReply{}, errors.New("private network peer is unavailable")
	}
	defer response.Body.Close()
	var reply privateProbeReply
	if response.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(response.Body, 4096)).Decode(&reply) != nil {
		return reply, errors.New("private network peer refused the probe")
	}
	return reply, nil
}

var privateProbeCall = privateProbeRPC
var privateProbeWait = func(ctx context.Context) error {
	timer := time.NewTimer(500 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func probePrivateDirection(ctx context.Context, s *Store, sender, receiver protocol.ClusterMember, base privateProbeRequest) error {
	operation, _, err := randomHex(16)
	if err != nil {
		return err
	}
	base.Action, base.OperationID, base.PeerHostID = "arm", operation, sender.HostID
	armed, err := privateProbeCall(ctx, s, receiver, base)
	if err != nil {
		return err
	}
	finish := base
	finish.Action, finish.ProbeID = "finish", armed.ProbeID
	if armed.ProbeID == "" || armed.Token == "" {
		return errors.New("private network probe was not armed")
	}
	send := base
	send.Action, send.PeerHostID, send.ProbeID, send.Token = "send", receiver.HostID, armed.ProbeID, armed.Token
	_, sendErr := privateProbeCall(ctx, s, sender, send)
	if sendErr == nil {
		sendErr = privateProbeWait(ctx)
	}
	result, finishErr := privateProbeCall(ctx, s, receiver, finish)
	if sendErr != nil {
		return sendErr
	}
	if finishErr != nil {
		return finishErr
	}
	if !result.Heard {
		return errors.New("private network full-size probe was not received")
	}
	return nil
}

func observePrivateNetwork(ctx context.Context, s *Store, membership protocol.ClusterMembership, network protocol.NetworkRegistration) (observeErr error) {
	defer func() {
		if observeErr != nil {
			clusterNetworkMu.Lock()
			delete(clusterNetworkAccessFor(s), network.ID)
			clusterNetworkMu.Unlock()
		}
	}()
	if network.Private == nil {
		return errors.New("private network configuration is missing")
	}
	started := time.Now().UTC()
	digest, err := privateEndpointDigest(*network.Private, protocol.NetworkGeneration(network), membership.Generation)
	if err != nil {
		return err
	}
	base := privateProbeRequest{NetworkID: network.ID, Generation: protocol.NetworkGeneration(network), MembershipGeneration: membership.Generation, EndpointDigest: digest}
	var participants []protocol.ClusterMember
	for _, binding := range network.Private.Bindings {
		member, ok := clusterMemberByID(membership, binding.HostID)
		if !ok || member.Status != "ready" {
			return errors.New("private network participant is unavailable")
		}
		participants = append(participants, member)
	}
	slices.SortFunc(participants, func(a, b protocol.ClusterMember) int { return strings.Compare(a.HostID, b.HostID) })
	if len(participants) == 0 {
		if err := settlePrivateNetworkMap(s, membership, network, digest); err != nil {
			return err
		}
		clusterNetworkMu.Lock()
		delete(clusterNetworkAccessFor(s), network.ID)
		clusterNetworkMu.Unlock()
		return nil
	}
	observations := map[string]protocol.ClusterNetworkAccess{}
	for _, member := range participants {
		op, _, err := randomHex(16)
		if err != nil {
			return err
		}
		request := base
		request.Action, request.OperationID = "observe", op
		reply, err := privateProbeCall(ctx, s, member, request)
		if err != nil || !reply.PolicyVerified || (reply.Health != "healthy" && reply.Health != "degraded") {
			return errors.New("private network topology or policy is unavailable")
		}
		observations[member.HostID] = protocol.ClusterNetworkAccess{NetworkID: network.ID, HostID: member.HostID, Generation: base.Generation, MembershipGeneration: membership.Generation, EndpointDigest: digest, EffectiveMTU: network.Private.MTU, PolicyVerified: true, State: map[string]string{"healthy": "ready", "degraded": "degraded"}[reply.Health]}
	}
	// Each round pairs distinct hosts, keeping at most one listener per host
	// for this network while independent pairs run concurrently.
	round := append([]protocol.ClusterMember(nil), participants...)
	if len(round)%2 != 0 {
		round = append(round, protocol.ClusterMember{})
	}
	for n := 0; n < len(round)-1; n++ {
		type pairResult struct {
			a, b     protocol.ClusterMember
			observed time.Time
			err      error
		}
		results := make(chan pairResult, len(round)/2)
		count := 0
		for i := 0; i < len(round)/2; i++ {
			a, b := round[i], round[len(round)-1-i]
			if a.HostID == "" || b.HostID == "" {
				continue
			}
			count++
			go func() {
				err := probePrivateDirection(ctx, s, a, b, base)
				if err == nil {
					err = probePrivateDirection(ctx, s, b, a, base)
				}
				results <- pairResult{a, b, time.Now().UTC(), err}
			}()
		}
		var roundErr error
		for i := 0; i < count; i++ {
			result := <-results
			if result.err != nil {
				roundErr = errors.Join(roundErr, result.err)
				continue
			}
			left, right := observations[result.a.HostID], observations[result.b.HostID]
			left.Peers = append(left.Peers, protocol.PrivateNetworkPeerAccess{HostID: result.b.HostID, Forward: true, Reverse: true, ObservedAt: result.observed})
			right.Peers = append(right.Peers, protocol.PrivateNetworkPeerAccess{HostID: result.a.HostID, Forward: true, Reverse: true, ObservedAt: result.observed})
			observations[result.a.HostID], observations[result.b.HostID] = left, right
		}
		if roundErr != nil {
			return roundErr
		}
		last := round[len(round)-1]
		copy(round[2:], round[1:len(round)-1])
		round[1] = last
	}
	// Re-read durable desired state and membership before publishing any grant.
	currentMembership, err := Membership(s)
	if err != nil || currentMembership.Generation != membership.Generation || currentMembership.MasterHostID != s.State.HostID {
		return errors.New("private network membership changed during probes")
	}
	for _, participant := range participants {
		current, ok := clusterMemberByID(currentMembership, participant.HostID)
		if !ok || current.Status != "ready" || current.CertificateSHA256 != participant.CertificateSHA256 || current.PeerOrigin != participant.PeerOrigin {
			return errors.New("private network participant changed during probes")
		}
	}
	current, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedNetworks()
	if err != nil {
		return err
	}
	valid := false
	for _, n := range current {
		if n.ID == network.ID && !n.Tombstone && n.Private != nil && protocol.NetworkGeneration(n) == base.Generation {
			nowDigest, digestErr := privateEndpointDigest(*n.Private, base.Generation, membership.Generation)
			valid = digestErr == nil && nowDigest == digest
		}
	}
	if !valid {
		return errors.New("private network desired state changed during probes")
	}
	now, expires := time.Now().UTC(), started.Add(privateObservationLifetime)
	if !now.Before(expires) {
		return errors.New("private network observations expired during probes")
	}
	if err := settlePrivateNetworkMap(s, membership, network, digest); err != nil {
		return err
	}
	clusterNetworkMu.Lock()
	defer clusterNetworkMu.Unlock()
	accesses := clusterNetworkAccessFor(s)
	if accesses[network.ID] == nil {
		accesses[network.ID] = map[string]protocol.ClusterNetworkAccess{}
	}
	for host, access := range observations {
		access.ObservedAt, access.ExpiresAt = now, &expires
		accesses[network.ID][host] = access
	}
	return nil
}

func settlePrivateNetworkMap(s *Store, membership protocol.ClusterMembership, network protocol.NetworkRegistration, digest string) error {
	key := clusterResourceMutationKey("network", network.ID)
	clusterStorageMu.Lock()
	storage, err := loadClusterStorage(s)
	operation := storage.Mutations[key]
	clusterStorageMu.Unlock()
	if err != nil {
		return errors.New("private network mutation state is unavailable")
	}
	if operation == "" {
		return nil
	}
	settled, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).PrivateNetworkMapSettled(network.ID, operation, protocol.NetworkGeneration(network))
	if err != nil || !settled {
		return errors.New("private network map has not completed locally")
	}
	clusterNetworkMu.Lock()
	for _, member := range membership.Members {
		if member.HostID == s.State.HostID || member.Status != "ready" {
			continue
		}
		observation := privateNetworkReconciled[s.dir][network.ID][member.HostID]
		if observation.Generation != protocol.NetworkGeneration(network) || observation.MembershipGeneration != membership.Generation || observation.EndpointDigest != digest || observation.ObservedAt.IsZero() || time.Since(observation.ObservedAt) < 0 || time.Since(observation.ObservedAt) > privateObservationLifetime {
			clusterNetworkMu.Unlock()
			return errors.New("private network map awaits member reconciliation")
		}
	}
	clusterNetworkMu.Unlock()
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	peer, err := loadClusterPeer(s)
	if err != nil || peer.Membership.Valid() != nil || peer.Membership.MasterHostID != s.State.HostID || peer.Membership.Generation != membership.Generation || clusterAuthorityWritable(peer) != nil {
		return errors.New("private network authority changed during map settlement")
	}
	clusterStorageMu.Lock()
	defer clusterStorageMu.Unlock()
	storage, err = loadClusterStorage(s)
	if err != nil || storage.Mutations[key] != operation {
		return errors.New("private network map marker changed during settlement")
	}
	delete(storage.Mutations, key)
	if err := saveClusterStorage(s, storage); err != nil {
		return errors.New("private network map settlement could not be stored")
	}
	return nil
}

// privateObservationWorkers bounds concurrent network probes. A host arms one
// listener per probe and refuses more than four, so this stays below that cap.
const privateObservationWorkers = 3

// observePrivateNetworks refreshes networks concurrently so one pass of N
// networks takes about N/workers probe times instead of N, keeping each proof
// refreshed inside privateObservationLifetime.
func observePrivateNetworks(ctx context.Context, networks []protocol.NetworkRegistration, observe func(context.Context, protocol.NetworkRegistration)) {
	slots := make(chan struct{}, privateObservationWorkers)
	var wg sync.WaitGroup
	defer wg.Wait()
	for _, network := range networks {
		if network.Kind != "private" || network.Tombstone {
			continue
		}
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			work, cancel := context.WithTimeout(ctx, privateObservationLifetime)
			defer cancel()
			observe(work, network)
		}()
	}
}

// RunPrivateNetworkCoordinator refreshes ephemeral all-pair observations on Core.
func RunPrivateNetworkCoordinator(ctx context.Context, s *Store) {
	for {
		membership, err := Membership(s)
		if err == nil && membership.MasterHostID == s.State.HostID {
			_ = reconcileMasterPrivateNetworks(ctx, s, 3*time.Second)
			networks, readErr := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedNetworks()
			if readErr == nil {
				observePrivateNetworks(ctx, networks, func(work context.Context, network protocol.NetworkRegistration) {
					_ = observePrivateNetwork(work, s, membership, network)
				})
				if ctx.Err() != nil {
					return
				}
			}
		}
		timer := time.NewTimer(30 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
