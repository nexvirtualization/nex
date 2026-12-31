// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

type retiredPrivateAuthority struct {
	ClusterID    string                           `json:"cluster_id"`
	Reservations []protocol.PrivateVNIReservation `json:"reservations"`
}

func retiredPrivateReservations(s *Store, cluster string, current []protocol.PrivateVNIReservation) ([]protocol.PrivateVNIReservation, error) {
	all := append([]protocol.PrivateVNIReservation(nil), current...)
	dir := filepath.Join(s.dir, "retired/private-authority")
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return all, nil
	}
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasPrefix(entry.Name(), ".write-") {
			continue
		}
		if entry.IsDir() {
			return nil, errors.New("retired private authority archive is invalid")
		}
		b, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		var saved retiredPrivateAuthority
		if err != nil || json.Unmarshal(b, &saved) != nil || saved.ClusterID == "" || validatePrivateVNIs(saved.Reservations) != nil {
			return nil, errors.New("retired private authority archive is invalid")
		}
		canonical, err := json.Marshal(saved.Reservations)
		key := append(append([]byte(saved.ClusterID), 0), canonical...)
		if err != nil || entry.Name() != fmt.Sprintf("%x.json", sha256.Sum256(key)) {
			return nil, errors.New("retired private authority archive identity changed")
		}
		for _, reservation := range saved.Reservations {
			if reservation.Request.Network.ClusterID != saved.ClusterID {
				return nil, errors.New("retired private authority cluster changed")
			}
		}
		if saved.ClusterID != cluster {
			continue
		}
		for _, reservation := range saved.Reservations {
			duplicate := false
			for _, existing := range all {
				if reflect.DeepEqual(existing, reservation) {
					duplicate = true
					break
				}
			}
			if !duplicate {
				all = append(all, reservation)
			}
		}
	}
	return all, nil
}

// Caller holds clusterPeerMu; allocation and native private admission use the same fence.
func verifySourcePrivateRetirement(s *Store, engine *vmhost.ManagedEngine) error {
	privateVNIMu.Lock()
	defer privateVNIMu.Unlock()
	reservations, err := loadPrivateVNIs(s)
	if err != nil {
		return err
	}
	for _, reservation := range reservations {
		if reservation.Request.Network.ClusterID != s.State.ClusterID {
			return errors.New("private allocation belongs to another source cluster")
		}
	}
	all, err := retiredPrivateReservations(s, s.State.ClusterID, reservations)
	if err != nil {
		return err
	}
	return engine.VerifyRetiredPrivateNetworks(s.State.ClusterID, all)
}

// archiveSourcePrivateAuthority runs only after membership was committed and
// while PendingRehome keeps the new cluster from using the old authority.
func archiveSourcePrivateAuthority(s *Store, oldCluster string) error {
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	return archivePrivateAuthority(s, oldCluster, engine.VerifyRetiredPrivateNetworks)
}

func archiveEjectedPrivateAuthority(s *Store, oldCluster string, generation uint64) error {
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	return archivePrivateAuthority(s, oldCluster, func(cluster string, reservations []protocol.PrivateVNIReservation) error {
		return engine.VerifyEjectedPrivateNetworks(cluster, s.State.HostID, generation, reservations)
	})
}

func archivePrivateAuthority(s *Store, oldCluster string, verify func(string, []protocol.PrivateVNIReservation) error) error {
	privateVNIMu.Lock()
	defer privateVNIMu.Unlock()
	current, err := loadPrivateVNIs(s)
	if err != nil {
		return err
	}
	if len(current) == 0 {
		return nil
	}
	if oldCluster == "" {
		return errors.New("source private authority cluster is unavailable")
	}
	for _, reservation := range current {
		if reservation.Request.Network.ClusterID != oldCluster {
			return errors.New("private allocation belongs to another source cluster")
		}
	}
	all, err := retiredPrivateReservations(s, oldCluster, current)
	if err != nil {
		return err
	}
	if err := verify(oldCluster, all); err != nil {
		return err
	}
	canonical, err := json.Marshal(current)
	if err != nil {
		return err
	}
	key := append(append([]byte(oldCluster), 0), canonical...)
	path := filepath.Join(s.dir, "retired/private-authority", fmt.Sprintf("%x.json", sha256.Sum256(key)))
	b, err := os.ReadFile(path)
	if err == nil {
		var saved retiredPrivateAuthority
		if json.Unmarshal(b, &saved) != nil || saved.ClusterID != oldCluster || validatePrivateVNIs(saved.Reservations) != nil || !reflect.DeepEqual(saved.Reservations, current) {
			return errors.New("retired private authority archive conflicts")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	} else {
		b, err = json.Marshal(retiredPrivateAuthority{ClusterID: oldCluster, Reservations: current})
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return err
		}
		if err := vmhost.AtomicWrite(path, b, 0600); err != nil {
			return err
		}
	}
	return savePrivateVNIs(s, nil)
}
