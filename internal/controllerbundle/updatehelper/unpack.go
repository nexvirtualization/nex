// SPDX-License-Identifier: AGPL-3.0-only
package updatehelper

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const (
	maxUnpacked = 2 << 30
	maxEntries  = 100000
)

// unpack extracts the bundle tarball into dest, which it creates fresh. The archive must have the single top
// directory top; it is stripped. Only directories, regular files and links that stay inside the release are
// accepted, and every write goes through os.Root, so no entry can leave dest even through a link the
// archive itself planted. Names come from the archive and are never trusted.
func unpack(archive, dest, top string) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("the bundle is not a gzip file: %w", err)
	}
	defer zr.Close()
	if err = os.RemoveAll(dest); err != nil {
		return err
	}
	if err = os.MkdirAll(dest, 0o755); err != nil {
		return err
	}
	root, err := os.OpenRoot(dest)
	if err != nil {
		return err
	}
	defer root.Close()
	tr := tar.NewReader(zr)
	var total int64
	for entries := 0; ; entries++ {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("the bundle is malformed: %w", err)
		}
		if entries >= maxEntries {
			return errors.New("the bundle has too many entries")
		}
		name := strings.TrimSuffix(strings.TrimPrefix(h.Name, "./"), "/")
		if !fs.ValidPath(name) || strings.Contains(name, "\\") {
			return fmt.Errorf("the bundle has an unsafe path %q", h.Name)
		}
		rel, ok := strings.CutPrefix(name, top+"/")
		if name == top && h.Typeflag == tar.TypeDir {
			continue
		}
		if !ok {
			return fmt.Errorf("the bundle entry %q is outside %s/", h.Name, top)
		}
		switch h.Typeflag {
		case tar.TypeDir:
			err = root.MkdirAll(rel, 0o755)
		case tar.TypeReg:
			total += h.Size
			if h.Size < 0 || total > maxUnpacked {
				return errors.New("the bundle is larger than allowed")
			}
			err = writeFile(root, rel, h.Size, h.Mode&0o111 != 0, tr)
		case tar.TypeSymlink:
			if path.IsAbs(h.Linkname) || strings.HasPrefix(path.Join(path.Dir(rel), h.Linkname), "..") {
				return fmt.Errorf("the bundle link %q leaves the release", h.Name)
			}
			if err = root.MkdirAll(path.Dir(rel), 0o755); err == nil {
				err = root.Symlink(h.Linkname, rel)
			}
		default:
			return fmt.Errorf("the bundle entry %q is not a file, directory or link", h.Name)
		}
		if err != nil {
			return err
		}
	}
}

func writeFile(root *os.Root, rel string, size int64, exec bool, src io.Reader) error {
	if err := root.MkdirAll(path.Dir(rel), 0o755); err != nil {
		return err
	}
	mode := os.FileMode(0o644)
	if exec {
		mode = 0o755
	}
	f, err := root.OpenFile(filepath.FromSlash(rel), os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	n, err := io.Copy(f, io.LimitReader(src, size))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && n != size {
		err = errors.New("the bundle is truncated")
	}
	if err == nil {
		err = root.Chmod(filepath.FromSlash(rel), mode)
	}
	return err
}
