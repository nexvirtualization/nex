// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

type clusterConvergenceRecord struct {
	ClusterID         string                      `json:"cluster_id"`
	MemberCertificate string                      `json:"member_certificate"`
	Sample            protocol.ClusterConvergence `json:"sample"`
	Desired           map[string]string           `json:"desired"`
}

type clusterConvergencePass struct {
	s                *Store
	active           bool
	phase            string
	completed, total int
	current          string
	reportSoon       chan<- struct{}
	failed           *protocol.ClusterConvergence
	err              error
}

type clusterConvergenceContextKey struct{}

func clusterConvergencePath(s *Store) string { return filepath.Join(s.dir, "cluster/convergence.json") }

// Called with convergenceMu held. A restarted Core retains the logical operation, but
// never claims the old process is still working until the new pass actually starts.
func loadClusterConvergence(s *Store) {
	if s.convergenceLoaded {
		return
	}
	s.convergenceLoaded = true
	b, err := os.ReadFile(clusterConvergencePath(s))
	if err != nil {
		return
	}
	var record clusterConvergenceRecord
	if json.Unmarshal(b, &record) != nil || record.Sample.Valid() != nil {
		return
	}
	if record.Desired == nil {
		record.Desired = map[string]string{}
	}
	if record.Sample.Status == "running" {
		record.Sample.Status = "failed"
		record.Sample.Error = "Syncing with the cluster master was interrupted. It will try again."
	}
	s.convergence = &record
}

func saveClusterConvergence(s *Store) error {
	b, err := json.Marshal(s.convergence)
	if err != nil {
		return err
	}
	return vmhost.AtomicWrite(clusterConvergencePath(s), b, 0600)
}

func convergenceMember(s *Store) (protocol.ClusterMembership, protocol.ClusterMember, bool) {
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID == s.State.HostID {
		return membership, protocol.ClusterMember{}, false
	}
	member, ok := clusterMemberByID(membership, s.State.HostID)
	return membership, member, ok && member.Status == "ready"
}

func ClusterConvergenceReport(s *Store) *protocol.ClusterConvergence {
	membership, member, ok := convergenceMember(s)
	if !ok {
		return nil
	}
	s.convergenceMu.Lock()
	defer s.convergenceMu.Unlock()
	loadClusterConvergence(s)
	record := s.convergence
	if record == nil || record.ClusterID != membership.ClusterID || record.MemberCertificate != member.CertificateSHA256 {
		return nil
	}
	copy := record.Sample
	// The sampler is live even when a native call cannot return by its deadline.
	if copy.Status == "running" {
		copy.ObservedAt = time.Now().UTC()
	}
	return &copy
}

func beginClusterConvergence(ctx context.Context, s *Store) (context.Context, *clusterConvergencePass) {
	membership, member, ok := convergenceMember(s)
	if !ok {
		return ctx, nil
	}
	p := &clusterConvergencePass{s: s, phase: "storage"}
	s.convergenceMu.Lock()
	defer s.convergenceMu.Unlock()
	loadClusterConvergence(s)
	if s.convergence == nil || s.convergence.ClusterID != membership.ClusterID || s.convergence.MemberCertificate != member.CertificateSHA256 {
		now := time.Now().UTC()
		s.convergence = &clusterConvergenceRecord{ClusterID: membership.ClusterID, MemberCertificate: member.CertificateSHA256,
			Sample: protocol.ClusterConvergence{OperationID: "converge-" + newUUID(), Status: "running", Phase: "storage", StartedAt: now, ObservedAt: now}, Desired: map[string]string{}}
		p.active = true
	} else if s.convergence.Sample.Status != "succeeded" {
		p.active = true
		s.convergence.Sample.Status, s.convergence.Sample.Error = "running", ""
		s.convergence.Sample.Phase, s.convergence.Sample.CurrentItem = "storage", ""
		s.convergence.Sample.CompletedItems, s.convergence.Sample.TotalItems = 0, 0
		s.convergence.Sample.ObservedAt = time.Now().UTC()
	}
	if p.active {
		p.err = saveClusterConvergence(s)
	}
	return context.WithValue(ctx, clusterConvergenceContextKey{}, p), p
}

func convergencePass(ctx context.Context) *clusterConvergencePass {
	p, _ := ctx.Value(clusterConvergenceContextKey{}).(*clusterConvergencePass)
	return p
}

func (p *clusterConvergencePass) publish() {
	if !p.active {
		return
	}
	defer requestReport(p.reportSoon)
	s := p.s
	s.convergenceMu.Lock()
	defer s.convergenceMu.Unlock()
	v := &s.convergence.Sample
	v.Phase, v.CompletedItems, v.TotalItems, v.CurrentItem = p.phase, p.completed, p.total, p.current
	v.ObservedAt = time.Now().UTC()
}

func convergenceItems(ctx context.Context, items []string) {
	p := convergencePass(ctx)
	if p == nil {
		return
	}
	sort.Strings(items)
	digest := sha256.Sum256([]byte(strings.Join(items, "\x00")))
	signature := hex.EncodeToString(digest[:])
	p.total = len(items)
	p.s.convergenceMu.Lock()
	if p.s.convergence.Desired[p.phase] != signature {
		p.s.convergence.Desired[p.phase] = signature
		if !p.active {
			now := time.Now().UTC()
			p.s.convergence.Sample = protocol.ClusterConvergence{OperationID: "converge-" + newUUID(), Status: "running", Phase: p.phase, StartedAt: now, ObservedAt: now}
			p.active = true
		}
		if err := saveClusterConvergence(p.s); err != nil {
			p.err = err
		}
	}
	p.s.convergenceMu.Unlock()
	p.publish()
}

func convergenceItem(ctx context.Context, id, name string, orphan bool) {
	if p := convergencePass(ctx); p != nil {
		if orphan {
			p.total++
			if !p.active {
				p.s.convergenceMu.Lock()
				now := time.Now().UTC()
				p.s.convergence.Sample = protocol.ClusterConvergence{OperationID: "converge-" + newUUID(), Status: "running", Phase: p.phase, StartedAt: now, ObservedAt: now}
				p.active = true
				if err := saveClusterConvergence(p.s); err != nil {
					p.err = err
				}
				p.s.convergenceMu.Unlock()
			}
		}
		p.current = name
		if p.current == "" {
			p.current = id
		}
		p.publish()
	}
}

func convergenceItemDone(ctx context.Context, err error) {
	if p := convergencePass(ctx); p != nil {
		if err == nil {
			p.completed++
		}
		p.publish()
		p.fail(err)
	}
}

func (p *clusterConvergencePass) stage(ctx context.Context, phase string, run func(context.Context, *Store, time.Duration) error, timeout time.Duration) {
	p.phase, p.completed, p.total, p.current = phase, 0, 0, ""
	p.publish()
	err := run(ctx, p.s, timeout)
	if err == nil {
		err = ctx.Err()
	}
	p.fail(err)
	if p.failed != nil && p.failed.Phase == phase {
		p.failed.CompletedItems, p.failed.TotalItems = p.completed, p.total
	}
	if phase == "networks" {
		recordClusterConverge(p.s, clusterNetworkConvergeCheck, err)
	}
}

func (p *clusterConvergencePass) fail(err error) {
	if err == nil || p.failed != nil {
		return
	}
	p.s.convergenceMu.Lock()
	if !p.active {
		now := time.Now().UTC()
		p.s.convergence.Sample = protocol.ClusterConvergence{OperationID: "converge-" + newUUID(), Status: "running", StartedAt: now, ObservedAt: now}
		p.active = true
	}
	p.s.convergenceMu.Unlock()
	p.publish()
	p.s.convergenceMu.Lock()
	failed := p.s.convergence.Sample
	p.s.convergenceMu.Unlock()
	failed.Status = "failed"
	failed.Error = "Syncing " + p.phase + " with the cluster master failed."
	var refusal clusterConvergeRefusal
	if errors.As(err, &refusal) {
		failed.Error = "Syncing " + p.phase + " with the cluster master failed: " + refusal.detail
	}
	if errors.Is(err, context.Canceled) {
		failed.Error = "Syncing " + p.phase + " with the cluster master was cancelled."
	}
	if errors.Is(err, context.DeadlineExceeded) {
		failed.Error = "Syncing " + p.phase + " with the cluster master timed out."
	}
	p.failed = &failed
}

func (p *clusterConvergencePass) finish() {
	if !p.active {
		return
	}
	defer requestReport(p.reportSoon)
	p.s.convergenceMu.Lock()
	defer p.s.convergenceMu.Unlock()
	v := &p.s.convergence.Sample
	if p.failed != nil {
		*v = *p.failed
	} else if p.err != nil {
		v.Status, v.Error = "failed", "Could not save this host's sync progress."
	} else {
		v.Status, v.Phase, v.CurrentItem, v.Error = "succeeded", "complete", "", ""
	}
	v.ObservedAt = time.Now().UTC()
	if err := saveClusterConvergence(p.s); err != nil {
		v.Status, v.Error = "failed", "Could not save this host's sync progress."
		if v.Phase == "complete" {
			v.Phase = "networks"
		}
	}
}

func reconcileClusterMember(ctx context.Context, s *Store, timeout time.Duration, reportSoon chan<- struct{}) {
	ctx, pass := beginClusterConvergence(ctx, s)
	if pass == nil {
		return
	}
	defer pass.finish()
	pass.reportSoon = reportSoon
	if pass.active {
		requestReport(reportSoon)
	}
	pass.stage(ctx, "storage", reconcileClusterStorageFromMaster, timeout)
	if ctx.Err() != nil {
		return
	}
	pass.stage(ctx, "networks", reconcileClusterNetworksFromMaster, timeout)
}
