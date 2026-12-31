// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

var operationsEngines sync.Map

func startOperations(store *Store) (func(), error) {
	path := filepath.Join(store.dir, "operations.json")
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			return nil, errors.New("operations record must be a private regular file")
		}
	} else if !os.IsNotExist(err) {
		return nil, errors.New("operations record is unavailable")
	}
	engine, err := newOperationsEngine(path, func(data []byte) error { return writePrivate(path, data, 0600) })
	if err != nil {
		return nil, err
	}
	if _, loaded := operationsEngines.LoadOrStore(store.dir, engine); loaded {
		return nil, errors.New("Core operations already running")
	}
	return func() { operationsEngines.CompareAndDelete(store.dir, engine) }, nil
}

func OperationsHandler(stateDir string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		value, ok := operationsEngines.Load(stateDir)
		if !ok {
			http.Error(w, "Core operations are unavailable", http.StatusServiceUnavailable)
			return
		}
		value.(*operationsEngine).ServeHTTP(w, r)
	})
}

func observeOperations(store *Store, inventory *protocol.Inventory, results []ProbeResult) {
	value, ok := operationsEngines.Load(store.dir)
	if !ok {
		return
	}
	observation := operationsObservation{HostID: store.State.HostID, ClusterID: store.State.ClusterID, At: time.Now().UTC()}
	membership, err := Membership(store)
	if err == nil {
		observation.Master = membership.MasterHostID == store.State.HostID
	} else {
		observation.Facts = append(observation.Facts, operationsFact{Code: "observation-unknown", ResourceID: "membership"})
	}
	counts := map[string]int{}
	add := func(fact operationsFact) {
		if fact.ObservedAt.IsZero() {
			fact.ObservedAt = observation.At
		}
		if counts[fact.Code] >= 512 {
			observation.Truncated = true
			return
		}
		counts[fact.Code]++
		observation.Facts = append(observation.Facts, fact)
	}
	addOperationsCertificateFacts(add, store.State.HostID+"/enrollment", store.State.CertificatePEM)
	addOperationsCertificateFacts(add, store.State.HostID+"/controller-trust", store.State.TrustPEM)
	clusterPeerMu.Lock()
	peerState, peerErr := loadClusterPeer(store)
	clusterPeerMu.Unlock()
	if peerErr == nil {
		addOperationsCertificateFacts(add, store.State.HostID+"/cluster-peer", peerState.CertificatePEM)
		addOperationsCertificateFacts(add, store.State.HostID+"/cluster-trust", peerState.CAPEM)
	} else {
		add(operationsFact{Code: "observation-unknown", ResourceID: "cluster-certificates"})
	}
	journalIDs := make([]string, 0, len(store.State.Journal))
	for id := range store.State.Journal {
		journalIDs = append(journalIDs, id)
	}
	sort.Strings(journalIDs)
	for _, id := range journalIDs {
		entry := store.State.Journal[id]
		if entry.Status == "failed" || entry.Status == "needs_attention" {
			add(operationsFact{Code: "task-failed", ResourceID: id, Status: entry.Status, At: entry.ObservedAt})
		}
	}
	for _, check := range inventory.Checks {
		if check.Status != "healthy" && check.Status != "unsupported" {
			add(operationsFact{Code: "observation-unknown", ResourceID: check.Name})
		}
		if check.Name == "disk" && check.Status == "healthy" && observation.At.Sub(check.ObservedAt) <= 2*time.Minute {
			for _, disk := range inventory.Disks {
				if disk.AvailableBytes != nil {
					add(operationsFact{Code: "capacity-low", ResourceID: disk.Name, Status: "fresh", Total: disk.SizeBytes, Available: *disk.AvailableBytes, At: check.ObservedAt})
				}
			}
		}
	}
	if inventory.Managed != nil {
		for _, registration := range inventory.Managed.Storage {
			if registration.Tombstone {
				continue
			}
			// The master also lists the pools Nex created on other hosts; each host reports its own.
			if pools := registration.ZFSHostAccess; len(pools) > 0 && !slices.ContainsFunc(pools, func(pool protocol.ZFSHostAccess) bool { return pool.HostID == store.State.HostID }) {
				continue
			}
			addOperationsStorageFact(add, registration.ID, registration.Access, observation.At)
			for _, access := range registration.MemberAccess {
				addOperationsStorageFact(add, registration.ID+"/"+access.HostID, protocol.StorageAccess{Readable: access.Readable, Writable: access.Writable, ObservedAt: access.ObservedAt}, observation.At)
			}
		}
	}
	if observation.Master {
		for _, result := range results {
			if result.Name == "operations-members" && result.Status == "healthy" && observation.At.Sub(result.ObservedAt) <= 2*time.Minute {
				if sample, ok := result.Data.(operationsPeerSample); ok {
					observation.Truncated = observation.Truncated || sample.Truncated
					for _, fact := range sample.Facts {
						add(fact)
					}
				}
			}
		}
		policies, policyErr := ListClusterBackupPolicies(store)
		repositories, repositoryErr := ListClusterBackupRepositories(store)
		if policyErr != nil || repositoryErr != nil {
			add(operationsFact{Code: "observation-unknown", ResourceID: "backup-policy-repository"})
		}
		for _, repository := range repositories {
			addOperationsStorageFact(add, repository.ID, repository.Access, observation.At)
		}
		if len(policies) > 0 {
			clusterBackupAuthorityMu.Lock()
			runs, runErr := listClusterBackupRuns(store)
			clusterBackupAuthorityMu.Unlock()
			if runErr != nil {
				add(operationsFact{Code: "observation-unknown", ResourceID: "backup-history"})
			} else {
				latest := map[string]time.Time{}
				for _, run := range runs {
					if run.Status == "succeeded" && (run.Kind == protocol.BackupKindBackupNow || run.Kind == protocol.BackupKindScheduled) && run.UpdatedAt.After(latest[run.VMID]) {
						latest[run.VMID] = run.UpdatedAt
					}
				}
				for _, policy := range policies {
					if !policy.Enabled || policy.Paused {
						continue
					}
					for _, vmID := range policy.VMIDs {
						add(operationsFact{Code: "backup-old", ResourceID: vmID, At: latest[vmID]})
					}
				}
			}
		}
	}
	sort.Slice(observation.Facts, func(first, second int) bool {
		return observation.Facts[first].Code+observation.Facts[first].ResourceID < observation.Facts[second].Code+observation.Facts[second].ResourceID
	})
	value.(*operationsEngine).observe(observation)
}

func addOperationsStorageFact(add func(operationsFact), id string, access protocol.StorageAccess, now time.Time) {
	usable := !access.ObservedAt.IsZero() && now.Sub(access.ObservedAt) <= 2*time.Minute && !access.ObservedAt.After(now.Add(time.Minute)) && access.Readable && access.Writable
	status := "healthy"
	if !usable || storageAccessDegraded(access) {
		status = "unknown"
	}
	add(operationsFact{Code: "storage-degraded", ResourceID: id, Status: status, At: access.ObservedAt})
	if usable && access.AvailableBytes != nil {
		add(operationsFact{Code: "capacity-low", ResourceID: id, Status: "fresh", Total: access.TotalBytes, Available: *access.AvailableBytes, At: access.ObservedAt})
	}
}

func storageAccessDegraded(access protocol.StorageAccess) bool {
	switch access.Status {
	case "degraded", "unhealthy", "unavailable", "failed", "offline", "unknown":
		return true
	}
	return access.ZFSPool != nil && (access.ZFSPool.NeedsAttention || access.ZFSPool.State != "ONLINE")
}

func addOperationsCertificateFacts(add func(operationsFact), resource, certificatePEM string) {
	data := []byte(certificatePEM)
	found := false
	for range 16 {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		data = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		add(operationsFact{Code: "certificate-expiring", ResourceID: resource + "/" + operationsHash(string(certificate.Raw)), At: certificate.NotAfter})
		found = true
	}
	if !found {
		add(operationsFact{Code: "certificate-expiring", ResourceID: resource})
	}
}
