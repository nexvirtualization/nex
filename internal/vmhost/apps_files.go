// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// appFilesRoot resolves only a Nex volume or a checked, currently mounted share bind.
func appFilesRoot(ctx context.Context, volume string, bind *protocol.AppsBind) (string, error) {
	if bind == nil {
		if !appVolumeName.MatchString(volume) {
			return "", errors.New("not an application volume")
		}
		return appVolumeDir(ctx, volume, false)
	}
	if err := validBinds([]protocol.AppsBind{*bind}); err != nil {
		return "", err
	}
	r, err := loadAppsHost()
	if err != nil {
		return "", err
	}
	expected := filepath.Join(storageMountRoot, bind.StorageID, bind.Directory, bind.Path)
	target := filepath.Join(AppsBindDir, bind.Name)
	found := false
	for _, b := range r.Binds {
		if b == *bind {
			found = true
		}
	}
	if !found || r.Bound[bind.Name] != expected {
		return "", errors.New("application share bind is not ready")
	}
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return "", err
	}
	mounted := false
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 5 && fields[4] == target {
			mounted = true
		}
	}
	if !mounted {
		return "", errors.New("application share is not mounted")
	}
	// Verify both paths still name the same directory; the bind pins the checked root.
	sourceInfo, err := os.Stat(expected)
	if err != nil {
		return "", err
	}
	targetInfo, err := os.Stat(target)
	if err != nil {
		return "", err
	}
	if !os.SameFile(sourceInfo, targetInfo) {
		return "", errors.New("application share changed")
	}
	return target, nil
}

// Pin the checked mount so an unmount cannot redirect an upload to the mountpoint.
func openAppFilesRoot(ctx context.Context, volume string, bind *protocol.AppsBind) (*os.File, error) {
	path, err := appFilesRoot(ctx, volume, bind)
	if err != nil {
		return nil, err
	}
	f, err := openHostPath(path, unix.O_PATH|unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	if bind != nil {
		sf, e := openHostPath(filepath.Join(storageMountRoot, bind.StorageID, bind.Directory, bind.Path), unix.O_PATH|unix.O_DIRECTORY)
		if e != nil {
			f.Close()
			return nil, e
		}
		sourceInfo, e := sf.Stat()
		sf.Close()
		targetInfo, te := f.Stat()
		if e != nil || te != nil || !os.SameFile(sourceInfo, targetInfo) {
			f.Close()
			return nil, errors.New("application share changed while opening")
		}
	}
	return f, nil
}

// OpenAppFilesOperation keeps native bind/engine changes and volume imports out of
// the operation. Running containers may keep using the folder.
func OpenAppFilesOperation(ctx context.Context, volume string, bind *protocol.AppsBind) (*os.File, func(), error) {
	appsHostMu.Lock()
	if err := checkAppsHostPowerHold(); err != nil {
		appsHostMu.Unlock()
		return nil, nil, err
	}
	// A timed-out bind reconciliation may still be unwinding after its host
	// request returned. Do not race that background mount worker either.
	if !appsBinding.TryLock() {
		appsHostMu.Unlock()
		return nil, nil, errors.New("application storage bindings are changing; retry when ready")
	}
	releaseHost := func() { appsBinding.Unlock(); appsHostMu.Unlock() }
	release := releaseHost
	if bind == nil {
		if _, busy := appVolumeWriting.LoadOrStore(volume, true); busy {
			release()
			return nil, nil, ErrAppVolumeBusy
		}
		release = func() { appVolumeWriting.Delete(volume); releaseHost() }
	}
	if err := ctx.Err(); err != nil {
		release()
		return nil, nil, err
	}
	root, err := openAppFilesRoot(ctx, volume, bind)
	if err != nil {
		release()
		return nil, nil, err
	}
	return root, release, nil
}
