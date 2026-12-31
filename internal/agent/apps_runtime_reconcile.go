// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/nexvirtualization/nex/internal/appruntime"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

type runtimeEvidencePaths struct {
	containers   string
	tasks        []string
	cgroup, proc string
}

// These are the pinned Docker engine's runc and containerd task roots. Missing
// task directories alone say nothing about processes left behind by native GC.
var appRuntimeEvidence = runtimeEvidencePaths{
	containers: "/var/lib/docker/containers",
	tasks:      []string{"/run/docker/runtime-runc/moby", "/run/docker/containerd/daemon/io.containerd.runtime.v2.task/moby", "/run/containerd/runc/moby", "/run/containerd/io.containerd.runtime.v2.task/moby"},
	cgroup:     "/sys/fs/cgroup", proc: "/proc",
}

// Reconcile only local execution intent, even on members with Docker switched off.
// The VM admission lock covers the journal snapshot, native proof and durable write,
// serializing with runtime create/delete and logical reservation CAS operations.
func reconcileAppRuntimeConsumers(ctx context.Context, dir string) error {
	managed := filepath.Join(dir, vmhost.JournalDir)
	if _, err := os.Lstat(managed); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	lock, err := runtimeLock(ctx, managed)
	if err != nil {
		return err
	}
	defer lock.Close()
	path := filepath.Join(managed, "apps-runtime-containers.json")
	var consumers map[string]appruntime.Grant
	if err := runtimeRead(path, &consumers); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if _, activeErr := os.Lstat(filepath.Join(managed, "apps-hardware.active")); errors.Is(activeErr, os.ErrNotExist) {
				return nil
			}
		}
		return err
	}
	if consumers == nil {
		return errors.New("invalid runtime consumer journal")
	}
	// Validate the whole snapshot before considering any release.
	for id, g := range consumers {
		if !runtimeContainerID.MatchString(id) || g.AppID == "" || g.Service == "" || g.Revision == "" || g.Digest == "" || g.Token == "" || g.SwarmServiceName == "" || g.SwarmServiceID == "" {
			return errors.New("invalid runtime consumer record")
		}
	}
	changed := false
	for id := range consumers {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := appRuntimeAbsent(id, appRuntimeEvidence); err != nil {
			continue
		}
		delete(consumers, id)
		changed = true
	}
	if !changed {
		return nil
	}
	return appHardwareWrite(path, consumers)
}

func runtimeDirectory(path string) ([]os.DirEntry, error) {
	f, err := runtimeOpen(path, syscall.O_RDONLY|syscall.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.ReadDir(-1)
}

func runtimeAbsentDirectory(path string) error {
	f, err := runtimeOpen(path, syscall.O_RDONLY|syscall.O_DIRECTORY)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	f.Close()
	return errors.New("native container state remains")
}

func appRuntimeAbsent(id string, paths runtimeEvidencePaths) error {
	// A missing Docker metadata root is incomplete evidence, not an empty inventory.
	if _, err := runtimeDirectory(paths.containers); err != nil {
		return err
	}
	if err := runtimeAbsentDirectory(filepath.Join(paths.containers, id)); err != nil {
		return err
	}
	for _, root := range paths.tasks {
		if err := runtimeAbsentDirectory(filepath.Join(root, id)); err != nil {
			return err
		}
	}
	// Nex uses cgroup v2 and a systemd scope under nex-apps.slice. Search the
	// whole hierarchy as well, retaining old or unexpectedly placed native scopes.
	controllers, err := runtimeOpen(filepath.Join(paths.cgroup, "cgroup.controllers"), syscall.O_RDONLY|syscall.O_NONBLOCK)
	if err != nil {
		return err
	}
	st, statErr := controllers.Stat()
	if statErr != nil || !st.Mode().IsRegular() {
		controllers.Close()
		return errors.New("unexpected cgroup controller evidence")
	}
	_, err = io.ReadAll(io.LimitReader(controllers, 1<<20))
	controllers.Close()
	if err != nil {
		return err
	}
	var walk func(string) error
	walk = func(path string) error {
		entries, err := runtimeDirectory(path)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if strings.Contains(entry.Name(), id) {
				return errors.New("native container cgroup remains")
			}
			if entry.Type()&os.ModeSymlink != 0 {
				return errors.New("unexpected cgroup link")
			}
			if entry.IsDir() {
				if err := walk(filepath.Join(path, entry.Name())); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := walk(paths.cgroup); err != nil {
		return err
	}
	// Daemon GC can erase OCI state while an orphan is still alive. Inspect every
	// process, including non-root containers, for references to this exact native ID.
	entries, err := runtimeDirectory(paths.proc)
	if err != nil {
		return err
	}
	sawInit := false
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 {
			continue
		}
		if !entry.IsDir() {
			return errors.New("unexpected process entry")
		}
		if pid == 1 {
			sawInit = true
		}
		path := filepath.Join(paths.proc, entry.Name(), "cgroup")
		f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if errors.Is(err, os.ErrNotExist) {
			// Only a process that has actually exited can disappear during this scan.
			if _, gone := os.Lstat(filepath.Dir(path)); errors.Is(gone, os.ErrNotExist) {
				continue
			}
		}
		if err != nil {
			return err
		}
		st, statErr := f.Stat()
		if statErr != nil || !st.Mode().IsRegular() {
			f.Close()
			return errors.New("unexpected process cgroup evidence")
		}
		data, err := io.ReadAll(io.LimitReader(f, 1<<20))
		f.Close()
		if err != nil {
			return err
		}
		if len(data) == 0 || len(data) >= 1<<20 {
			return errors.New("incomplete process cgroup evidence")
		}
		for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
			fields := strings.SplitN(line, ":", 3)
			if len(fields) != 3 || fields[0] != "0" || fields[1] != "" || !filepath.IsAbs(fields[2]) || filepath.Clean(fields[2]) != fields[2] {
				return errors.New("unknown process cgroup evidence")
			}
			if strings.Contains(fields[2], id) {
				return errors.New("native consumer process remains")
			}
		}
	}
	if !sawInit {
		return errors.New("incomplete process inventory")
	}
	return nil
}
