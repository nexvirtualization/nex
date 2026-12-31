// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

var prepareClusterStorageAt = storagePrepareAt

// PrepareClusterStorage is the member-side, idempotent native preparation boundary for the
// cluster-shared kinds: NFS, SMB and shared LVM on iSCSI.
func PrepareClusterStorage(ctx context.Context, agentStateDir string, s protocol.StorageRegistration) (protocol.StorageRegistration, error) {
	if !protocol.IsClusterSharedStorage(s) {
		return s, errors.New("this storage cannot be set up on cluster members")
	}
	access, err := prepareClusterStorageAt(ctx, s, filepath.Join(agentStateDir, "storage-credentials"))
	if err != nil {
		return s, err
	}
	if access.ReadOnly || access.Health != "healthy" {
		return s, errors.New("cluster repository is not writable")
	}
	if err = clusterStorageQEMUAccess(ctx, s, access.Path); err != nil {
		return s, err
	}
	s.Path, s.Identity = access.Path, access.Observed
	s.Access = observedStorageAccess(access, time.Now().UTC())
	return s, nil
}

// ValidateClusterStorageAccess is the no-mutation reconciliation path for an already
// registered member repository. It re-inspects the active mount/session and proves
// libvirt-qemu access without mounting, logging in, or creating a managed journal entry.
func ValidateClusterStorageAccess(ctx context.Context, s protocol.StorageRegistration) (protocol.StorageRegistration, error) {
	if !protocol.IsClusterSharedStorage(s) {
		return s, errors.New("this storage cannot be set up on cluster members")
	}
	access, err := storageInspect(ctx, s)
	if err != nil {
		return s, err
	}
	if access.ReadOnly || access.Health != "healthy" {
		return s, errors.New("cluster repository is not writable")
	}
	if err = clusterStorageQEMUAccess(ctx, s, access.Path); err != nil {
		return s, err
	}
	s.Path, s.Identity = access.Path, access.Observed
	s.Access = observedStorageAccess(access, time.Now().UTC())
	return s, nil
}

// clusterStorageQEMUAccess proves libvirt-qemu can write a file repository. A shared volume group
// has no directory: QEMU opens the logical volumes Core activates for each VM.
func clusterStorageQEMUAccess(ctx context.Context, s protocol.StorageRegistration, path string) error {
	if protocol.IsSharedLVM(s) {
		return nil
	}
	return qemuStorageAccess(ctx, path)
}

// ClusterStorageCredential returns only the selected SMB credential to an already
// authenticated cluster peer. Callers must never log or persist its return outside the
// recipient Core credential store.
func ClusterStorageCredential(stateDir, receipt string) (protocol.StorageCredentials, error) {
	if !storageID.MatchString(receipt) {
		return protocol.StorageCredentials{}, errors.New("invalid storage credential receipt")
	}
	credentialStoreMu.Lock()
	defer credentialStoreMu.Unlock()
	dir, err := credentialDir(stateDir)
	if err != nil {
		return protocol.StorageCredentials{}, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return protocol.StorageCredentials{}, err
	}
	for _, entry := range entries {
		if filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		b, err := readSmall(filepath.Join(dir, entry.Name()), 1<<20)
		if err != nil {
			return protocol.StorageCredentials{}, err
		}
		var stored storedCredential
		if json.Unmarshal(b, &stored) == nil && stored.Receipt == receipt && stored.Status == "ready" {
			path := filepath.Join(dir, receipt)
			body, err := readSmall(path, 1<<17)
			private, privateErr := mountCredentialCurrent(path, body)
			c := parseSMBAuthFile(string(body))
			proof := fmt.Sprintf("%x", sha256.Sum256(body))
			if err != nil || privateErr != nil || !private || c.Secret == "" || subtle.ConstantTimeCompare([]byte(proof), []byte(stored.Proof)) != 1 {
				return protocol.StorageCredentials{}, errors.Join(err, privateErr, errors.New("storage credential is unreadable or differs from its receipt proof"))
			}
			return c, nil
		}
	}
	return protocol.StorageCredentials{}, errors.New("storage credential is unavailable")
}

// SaveClusterStorageCredential materializes peer-delivered SMB credentials under this
// member's private state with a member-scoped receipt; it never reuses the master's receipt.
func SaveClusterStorageCredential(stateDir, clusterID, hostID, repositoryID string, generation uint64, credentials protocol.StorageCredentials) (string, error) {
	request := ClusterStorageCredentialRequestID(repositoryID, generation)
	receipt, err := saveStorageCredential(stateDir, protocol.StorageCredentialHandoff{Offer: protocol.StorageCredentialOffer{RequestID: request, RegistrationRequestID: request, ClusterID: clusterID, HostID: hostID, RepositoryID: repositoryID}, Credentials: credentials}, true)
	if err != nil {
		return "", err
	}
	return receipt.Receipt, nil
}

// ClusterStorageCredentialRequestID is member-local and generation-bound. It must replace
// the master's request ID before ManagedEngine binds the member's opaque receipt.
func ClusterStorageCredentialRequestID(repositoryID string, generation uint64) string {
	return fmt.Sprintf("cluster-peer-%s-%d", repositoryID, generation)
}
