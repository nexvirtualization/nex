// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/nexvirtualization/nex/internal/protocol"
)

var nativeZFSName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]*(/[A-Za-z0-9][A-Za-z0-9_.:-]*)*$`)

// prepareZFS only admits an already imported and mounted filesystem dataset.  In
// particular it must not make an unavailable mountpoint look like a directory
// suitable for VM disks.
func prepareZFS(ctx context.Context, s protocol.StorageRegistration) (storageAccess, error) {
	a, err := inspectZFS(ctx, s)
	if err != nil {
		return storageAccess{}, err
	}
	if s.Path == "" {
		alias := remoteMountPath(s)
		dataset := s.Source.ZFS.Dataset
		if dataset != s.Source.ZFS.Pool && !strings.HasPrefix(dataset, s.Source.ZFS.Pool+"/") {
			dataset = s.Source.ZFS.Pool + "/" + dataset
		}
		if err := prepareZFSBind(ctx, s, dataset, a.Path, alias); err != nil {
			return storageAccess{}, err
		}
		a.Path = alias
	}
	path, err := storagePathAccess(a.Path, a.Identity, false)
	if err != nil {
		return storageAccess{}, err
	}
	// Dataset available includes its quota and reservation constraints; Statfs alone
	// can report free space in the pool that this dataset cannot consume.
	path.Available = a.Available
	path.Observed = a.Observed
	path.Health = a.Health
	path.ZFSPool = a.ZFSPool
	return path, nil
}

// inspectZFS reads the currently imported dataset and pool only.  It is safe to
// call before guest start: it never imports a pool, mounts a dataset, or changes
// any ZFS property.
func inspectZFS(ctx context.Context, s protocol.StorageRegistration) (storageAccess, error) {
	if s.Source.ZFS == nil {
		return storageAccess{}, errors.New("ZFS storage source is required")
	}
	v := s.Source.ZFS
	if !nativeZFSName.MatchString(v.Pool) || !nativeZFSName.MatchString(v.Dataset) || !protocolStoragePath(v.MountPath) || strings.ContainsAny(v.MountPath, "%\\") || strings.IndexFunc(v.MountPath, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return storageAccess{}, errors.New("invalid ZFS storage source")
	}
	dataset := v.Dataset
	if dataset != v.Pool && !strings.HasPrefix(dataset, v.Pool+"/") {
		dataset = v.Pool + "/" + dataset
	}
	poolGUID, datasetGUID, available, mounted, mountpoint, health, err := zfsProbe(ctx, v.Pool, dataset)
	if err != nil {
		return storageAccess{}, err
	}
	if mounted != "yes" || mountpoint != v.MountPath {
		return storageAccess{}, errors.New("ZFS dataset is not mounted at its registered mount path")
	}
	// A DEGRADED pool has lost redundancy but still serves every read and write, so the
	// repository stays in service until the failed device is replaced.  FAULTED, UNAVAIL,
	// SUSPENDED and REMOVED do not serve data and remain inaccessible.
	switch health {
	case "ONLINE":
		health = "healthy"
	case "DEGRADED":
		health = "degraded"
	default:
		return storageAccess{}, fmt.Errorf("ZFS pool health is %s", health)
	}
	if want := s.Identity.ZFS; want != nil && ((want.PoolGUID != "" && want.PoolGUID != poolGUID) || (want.DatasetGUID != "" && want.DatasetGUID != datasetGUID)) {
		return storageAccess{}, errors.New("ZFS dataset identity does not match its registration")
	}
	mount, err := nativeRun(ctx, "findmnt", "--noheadings", "--output", "SOURCE,FSTYPE", "--target", mountpoint)
	if err != nil || strings.TrimSpace(string(mount)) != dataset+" zfs" {
		return storageAccess{}, errors.New("ZFS mount source does not match its dataset")
	}
	path := mountpoint
	if s.Path != "" {
		alias := remoteMountPath(s)
		if s.Path == alias {
			if err := verifyZFSBind(ctx, dataset, alias); err != nil {
				return storageAccess{}, err
			}
			path = alias
		} else if s.Path != mountpoint {
			return storageAccess{}, errors.New("ZFS storage path is neither its dataset mount nor Core alias")
		}
	}
	a, err := storagePathAccess(path, "zfs:"+poolGUID+":"+datasetGUID, false)
	if err != nil {
		return storageAccess{}, err
	}
	a.Available = available
	a.Observed = protocol.StorageIdentity{ZFS: &protocol.ZFSStorageIdentity{PoolGUID: poolGUID, DatasetGUID: datasetGUID}}
	a.Health = health
	a.ZFSPool = zfsPoolStatus(ctx, v.Pool)
	return a, nil
}

// Imported datasets are bound into Core's writable, host-visible root; a dataset Core
// provisioned mounts directly beneath it and has no alias.
func prepareZFSBind(ctx context.Context, s protocol.StorageRegistration, dataset, source, alias string) error {
	return enableManagedMount(ctx, alias, zfsBindUnit(source, alias), func() error { return verifyZFSBind(ctx, dataset, alias) })
}

// enableManagedMount writes Core's mount unit for path, enables it for every boot and starts it,
// then verifies the mount. A unit it created is removed again when any step fails.
func enableManagedMount(ctx context.Context, path string, content []byte, verify func() error) error {
	if err := os.MkdirAll(path, 0755); err != nil {
		return err
	}
	unit := systemdMountUnit(path)
	unitPath := filepath.Join(storageUnitRoot, unit)
	_, statErr := os.Lstat(unitPath)
	created := errors.Is(statErr, os.ErrNotExist)
	if statErr != nil && !created {
		return statErr
	}
	if err := writeManagedMountUnit(unitPath, content); err != nil {
		return err
	}
	if _, err := nativeRun(ctx, "systemctl", "daemon-reload"); err != nil {
		if created {
			if rollbackErr := rollbackManagedMount(ctx, unit, unitPath); rollbackErr != nil {
				return fmt.Errorf("%w: %v", ErrStorageRollbackUncertain, rollbackErr)
			}
		}
		return err
	}
	_, err := nativeRun(ctx, "systemctl", "enable", "--now", unit)
	if err == nil {
		err = verify()
	}
	if err != nil {
		if created {
			if rollbackErr := rollbackManagedMount(ctx, unit, unitPath); rollbackErr != nil {
				return fmt.Errorf("%w: %v", ErrStorageRollbackUncertain, rollbackErr)
			}
		}
		_, _ = nativeRun(ctx, "systemctl", "daemon-reload")
		return err
	}
	return nil
}

func rollbackManagedMount(ctx context.Context, unit, path string) error {
	var errs []error
	if _, err := nativeRun(ctx, "systemctl", "disable", "--now", unit); err != nil {
		errs = append(errs, err)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err)
	}
	if _, err := nativeRun(ctx, "systemctl", "daemon-reload"); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func zfsBindUnit(source, alias string) []byte {
	return []byte(nexMountMarker + "[Unit]\nAfter=zfs-mount.service\nRequiresMountsFor=" + source + "\nBefore=libvirtd.service\n\n[Mount]\nWhat=" + source + "\nWhere=" + alias + "\nType=none\nOptions=bind\n\n[Install]\nWantedBy=multi-user.target\n")
}

func verifyZFSBind(ctx context.Context, dataset, alias string) error {
	out, err := nativeRun(ctx, "findmnt", "--noheadings", "--output", "SOURCE,FSTYPE,TARGET", "--target", alias)
	var parts []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		row := strings.Fields(line)
		if len(row) != 3 || (parts != nil && strings.Join(parts, "\x00") != strings.Join(row, "\x00")) {
			return errors.New("ZFS Core alias does not match its dataset mount")
		}
		parts = row
	}
	if err != nil || len(parts) != 3 || (parts[0] != dataset && parts[0] != dataset+"[/]") || parts[1] != "zfs" || parts[2] != alias {
		return errors.New("ZFS Core alias does not match its dataset mount")
	}
	return nil
}

func detachZFSBind(ctx context.Context, s protocol.StorageRegistration) error {
	alias := remoteMountPath(s)
	if s.Path != alias {
		return nil // No alias was bound for this registration.
	}
	unit := systemdMountUnit(alias)
	path := filepath.Join(storageUnitRoot, unit)
	content, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if s.Source.ZFS == nil {
		return errors.New("ZFS storage source is required")
	}
	expected := zfsBindUnit(s.Source.ZFS.MountPath, alias)
	if string(content) != string(expected) {
		return errors.New("refusing to remove an administrator ZFS alias unit")
	}
	if _, err := nativeRun(ctx, "systemctl", "disable", "--now", unit); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	_, err = nativeRun(ctx, "systemctl", "daemon-reload")
	return err
}

func zfsProbe(ctx context.Context, pool, dataset string) (poolGUID, datasetGUID string, available uint64, mounted, mountpoint, health string, err error) {
	values, err := nativeRun(ctx, "zfs", "get", "-H", "-p", "-o", "value", "guid,available,mounted,mountpoint", dataset)
	if err != nil {
		var failed *commandError
		if errors.As(err, &failed) && strings.Contains(failed.stderr, "does not exist") {
			if pools, listErr := zfsImportedPools(ctx); listErr == nil && !slices.Contains(pools, pool) {
				return "", "", 0, "", "", "", errors.New("Pool " + pool + " is not imported on this host. Use Import existing data to add it, or check the pool name.")
			}
			return "", "", 0, "", "", "", errors.New("Pool " + pool + " has no dataset " + dataset + ". Check the dataset name.")
		}
		return "", "", 0, "", "", "", fmt.Errorf("read ZFS dataset: %w", err)
	}
	parts := strings.Split(strings.TrimSpace(string(values)), "\n")
	if len(parts) != 4 || parts[0] == "" || parts[1] == "" || parts[2] == "" || parts[3] == "" {
		return "", "", 0, "", "", "", errors.New("invalid ZFS dataset properties")
	}
	available, err = strconv.ParseUint(parts[1], 10, 64)
	if err != nil {
		return "", "", 0, "", "", "", errors.New("invalid ZFS available capacity")
	}
	poolOut, err := nativeRun(ctx, "zpool", "get", "-H", "-p", "-o", "value", "guid", pool)
	if err != nil || strings.TrimSpace(string(poolOut)) == "" {
		if err != nil {
			return "", "", 0, "", "", "", fmt.Errorf("read ZFS pool: %w", err)
		}
		return "", "", 0, "", "", "", errors.New("invalid ZFS pool GUID")
	}
	healthOut, err := nativeRun(ctx, "zpool", "list", "-H", "-o", "health", pool)
	if err != nil {
		return "", "", 0, "", "", "", fmt.Errorf("read ZFS pool health: %w", err)
	}
	health = strings.TrimSpace(string(healthOut))
	if health == "" || strings.ContainsAny(health, " \t\r\n") {
		return "", "", 0, "", "", "", errors.New("invalid ZFS pool health")
	}
	return strings.TrimSpace(string(poolOut)), parts[0], available, parts[2], parts[3], health, nil
}

// protocolStoragePath duplicates the protocol's intentionally private syntax check at
// the Core trust boundary; protocol validation must not be the only defence here.
func protocolStoragePath(path string) bool {
	return filepath.IsAbs(path) && path != "/" && filepath.Clean(path) == path
}

var zfsLastAccessedBy = regexp.MustCompile(`Last accessed by ([!-~][ -~]*?) \(hostid=`)

// importZFSSource attaches the pool Import existing data names, importing it into the cache file
// when it is not imported yet, and returns the dataset to register: the one named, or else the
// one dataset that carries nex:repository and has a mount path, with that mount path. A pool
// another system imported last is refused with that system's name until the operator confirms
// it is powered off, or Core proves it was an earlier installation on this same machine; only then
// does Core import with -f. imported says this call imported the
// pool, which it exports again when the dataset cannot be used.
func importZFSSource(ctx context.Context, v protocol.ZFSStorageSource, formerHostPoweredOff bool) (source protocol.ZFSStorageSource, imported bool, err error) {
	pools, err := zfsImportedPools(ctx)
	if err != nil {
		return v, false, err
	}
	if !slices.Contains(pools, v.Pool) {
		args := []string{"import", "-N", "-o", "cachefile=/etc/zfs/zpool.cache"}
		if formerHostPoweredOff {
			if err := claimZFSPoolBeforeForcedImport(ctx, v.Pool); err != nil {
				return v, false, err
			}
			args = append(args, "-f")
		}
		if _, err := zfsProvisionRun(ctx, "zpool", append(args, v.Pool)...); err != nil {
			var failed *commandError
			if errors.As(err, &failed) && strings.Contains(failed.stderr, "in use from another system") {
				if _, same := zfsPoolLastSystem(ctx, v.Pool); same && !formerHostPoweredOff {
					return importZFSSource(ctx, v, true)
				}
				host := "another system"
				if m := zfsLastAccessedBy.FindStringSubmatch(failed.stderr); m != nil {
					host = "host " + m[1]
					if own, _ := os.Hostname(); strings.EqualFold(own, m[1]) {
						host = "another installation named " + m[1]
					}
				}
				return v, false, errors.New("This pool was last used by " + host + ". Confirm that host is powered off, then import again.")
			}
			return v, false, fmt.Errorf("the ZFS pool could not be imported: %w", err)
		}
		imported = true
		defer func() {
			if err != nil {
				err = errors.Join(err, exportImportedZFSPool(v.Pool))
			}
		}()
	}
	want := v.Dataset
	if want != "" && want != v.Pool && !strings.HasPrefix(want, v.Pool+"/") {
		want = v.Pool + "/" + want
	}
	listed, err := nativeRun(ctx, "zfs", "list", "-H", "-r", "-t", "filesystem", "-o", "name,nex:repository,mountpoint,mounted", v.Pool)
	if err != nil {
		return v, imported, fmt.Errorf("read the pool's datasets: %w", err)
	}
	var chosen [][]string
	for _, line := range strings.Split(strings.TrimSpace(string(listed)), "\n") {
		row := strings.Split(line, "\t")
		if len(row) == 4 && (row[0] == want || want == "" && row[1] != "-" && strings.HasPrefix(row[2], "/")) {
			chosen = append(chosen, row)
		}
	}
	switch {
	case len(chosen) == 0 && want != "":
		return v, imported, errors.New("This pool has no dataset " + want + ".")
	case len(chosen) == 0:
		return v, imported, errors.New("This pool has no dataset marked as Nex storage; name the dataset to import.")
	case len(chosen) > 1:
		return v, imported, errors.New("This pool has more than one dataset marked as Nex storage; name the dataset to import.")
	}
	dataset, mountpoint := chosen[0][0], chosen[0][2]
	if !strings.HasPrefix(mountpoint, "/") {
		return v, imported, errors.New("The dataset " + dataset + " has no mount path; set its mountpoint, then import again.")
	}
	if chosen[0][3] != "yes" {
		if _, err := zfsProvisionRun(ctx, "zfs", "mount", dataset); err != nil {
			return v, imported, fmt.Errorf("the dataset could not be mounted: %w", err)
		}
	}
	return protocol.ZFSStorageSource{Pool: v.Pool, Dataset: dataset, MountPath: mountpoint}, imported, nil
}

// claimZFSPoolBeforeForcedImport runs the import's claim check on the GUID zpool import lists for
// pool, before -f takes the pool from the system that imported it last: it refuses while another
// host that answers reports a ZFS repository on that pool, whatever the repository's ID, since a
// pool's GUID is unique.
func claimZFSPoolBeforeForcedImport(ctx context.Context, pool string) error {
	check, _ := ctx.Value(storageImportClaimKey{}).(StorageImportClaim)
	if check == nil {
		return nil
	}
	raw, err := nativeRun(ctx, "zpool", "import")
	if err != nil {
		return fmt.Errorf("list the pools to import: %w", err)
	}
	pools := parseZFSImportablePools(string(raw))
	i := slices.IndexFunc(pools, func(p protocol.ZFSImportablePool) bool { return p.Name == pool })
	if i < 0 {
		return errors.New("This host finds no pool " + pool + " to import.")
	}
	return check(ctx, "", protocol.StorageIdentity{ZFS: &protocol.ZFSStorageIdentity{PoolGUID: pools[i].GUID}})
}

// exportImportedZFSPool exports a pool an import refused after it imported it, so a refused
// import leaves the pool as it found it.
func exportImportedZFSPool(pool string) error {
	if _, err := zfsProvisionRun(context.Background(), "zpool", "export", pool); err != nil {
		return fmt.Errorf("%w: export the pool again: %v", ErrStorageRollbackUncertain, err)
	}
	return nil
}
