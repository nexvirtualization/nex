// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// Bundled VirtIO Windows drivers ISO. The Core installer places it, from the full ISO or a
// net install's download, at PayloadDir/<sha256>/virtio-win.iso, and Core publishes it into
// the host ISO library on first enroll. Fedora's public virtio-win build ships BSD drivers
// plus GPL/LGPL guest tools; pin version, digest and retained corresponding source in the
// ISO builder, installer/netinst-manifest.py and docs/LICENSING.md together.
const (
	BundledVirtIOWinName    = "virtio-win.iso"
	BundledVirtIOWinVersion = "0.1.302"
)

// Digests are vars so unit tests can seed a miniature fixture without shipping 837 MiB.
var (
	BundledVirtIOWinSHA256 = "303f7ae40dad495d6ae474fdc571df58958a4dbc5c37a522d80f9a203867949d"
	BundledVirtIOWinSize   = int64(877373440)
)

// PayloadDir holds the installer's and the update engine's payloads on nex-data, one
// directory per SHA-256 of the file inside. A var so tests can stage a fixture.
var PayloadDir = "/var/lib/nex/payload"

const bundledVirtIOSeedMarker = "bundled-virtio-win-seeded"

// SeedBundledMedia copies the installer-placed virtio-win ISO into the host's
// default local ISO folder (nex/iso/virtio-win.iso) once per host when the payload
// is present. Idempotent; a missing payload (a net install whose download failed,
// a dev package install) is a no-op. Directory scanning makes the file visible in
// the ISO library automatically without a separate journal entry.
func (e *ManagedEngine) SeedBundledMedia(ctx context.Context, cluster, host string) error {
	return e.seedBundledMedia(ctx, cluster, host, DefaultStoragePath)
}

// seedBundledMedia takes the default storage path so tests use a temporary tree while the
// production path stays a constant.
func (e *ManagedEngine) seedBundledMedia(ctx context.Context, cluster, host, defaultPath string) error {
	if !identifier.MatchString(host) || !identifier.MatchString(cluster) {
		return errors.New("bundled media needs the enrolled host and cluster identity")
	}
	marker := filepath.Join(e.stateDir, bundledVirtIOSeedMarker)
	if _, err := os.Stat(marker); err == nil {
		return nil
	}
	src := filepath.Join(PayloadDir, BundledVirtIOWinSHA256, BundledVirtIOWinName)
	info, err := os.Lstat(src)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if !info.Mode().IsRegular() || info.Size() != BundledVirtIOWinSize {
		return errors.New("bundled virtio-win ISO is missing or the wrong size")
	}
	js, err := e.journals()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	storageID, storagePath := bundledMediaTarget(js, defaultPath)
	if storageID == "" {
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}
	dir := filepath.Join(storagePath, protocol.NexShareISODir)
	for _, d := range []string{filepath.Dir(dir), dir} {
		if _, _, err := managedDirectory(d); err != nil {
			return err
		}
	}
	dest := filepath.Join(dir, BundledVirtIOWinName)
	if _, err := os.Lstat(dest); err == nil {
		_ = os.MkdirAll(e.stateDir, 0700)
		return AtomicWrite(marker, []byte(BundledVirtIOWinSHA256+"\n"), 0600)
	}
	if err := publishBundledISO(ctx, src, dest); err != nil {
		return err
	}
	if _, err := inspectISOFile(ctx, dest); err != nil {
		_ = os.Remove(dest)
		return err
	}
	// Re-verify the default registration still exists under the operations lock before
	// marking the seed complete, so a concurrent detach does not leave an orphan file.
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		_ = os.Remove(dest)
		return err
	}
	defer unlock(lock)
	if js, err = e.journals(); err != nil && !errors.Is(err, os.ErrNotExist) {
		_ = os.Remove(dest)
		return err
	}
	if id, p := bundledMediaTarget(js, defaultPath); id != storageID || p != storagePath {
		return os.Remove(dest)
	}
	return AtomicWrite(marker, []byte(BundledVirtIOWinSHA256+"\n"), 0600)
}

// bundledMediaTarget returns the live default storage that should receive the bundled ISO,
// or nothing when no live registration holds the default path.
func bundledMediaTarget(js []managedJournal, defaultPath string) (storageID, storagePath string) {
	for id, s := range storageProjection(js) {
		if s.Path == defaultPath && (storageID == "" || id < storageID) {
			storageID, storagePath = id, storageRegistrationPath(s)
		}
	}
	if storagePath == "" {
		return "", ""
	}
	return storageID, storagePath
}

func publishBundledISO(ctx context.Context, src, dest string) error {
	if _, err := os.Lstat(dest); !errors.Is(err, os.ErrNotExist) {
		return errors.New("ISO destination already exists or cannot be inspected")
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	partial := dest + ".partial"
	out, err := os.OpenFile(partial, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer os.Remove(partial)
	defer out.Close()
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(out, h), &managedContextReader{ctx: ctx, r: in}); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != BundledVirtIOWinSHA256 {
		return errors.New("bundled virtio-win ISO SHA-256 mismatch")
	}
	if err := out.Chmod(0444); err != nil {
		return err
	}
	if err := out.Sync(); err != nil {
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	// Link publishes without replacing an operator import that took the name meanwhile.
	if err := os.Link(partial, dest); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(dest))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
