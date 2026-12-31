// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"
)

// detachedImage names the qcow2 at path with its backing file left unopened, so Core reads what
// that layer holds itself.
func detachedImage(path string) string {
	driver := "file"
	if strings.HasPrefix(path, "/dev/") {
		driver = "host_device"
	}
	raw, _ := json.Marshal(map[string]any{"driver": "qcow2", "file": map[string]string{"driver": driver, "filename": path}, "backing": nil})
	return "json:" + string(raw)
}

// diskMapExtent is one line of qemu-img map --output=json.
type diskMapExtent struct {
	BackupRegion
	Present *bool `json:"present"`
	Zero    bool  `json:"zero"`
}

// heldRegions returns data and explicit zeroes from one frozen layer, without
// opening its backing file.
func heldRegions(ctx context.Context, path string, disk BackupDiskSource) ([]BackupRegion, error) {
	return diskMap(ctx, disk, path)
}

// With no layer selected, read through to the backing chain for all data.
func diskMap(ctx context.Context, disk BackupDiskSource, layer string) ([]BackupRegion, error) {
	args := []string{"-f", "qcow2", disk.Source}
	if layer != "" {
		args = []string{detachedImage(layer)}
	}
	cmd := exec.CommandContext(ctx, "qemu-img", append([]string{"map", "--output=json", "--force-share"}, args...)...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	if disk.lock != nil {
		cmd.ExtraFiles = []*os.File{disk.lock}
	}
	cmd.WaitDelay = time.Second
	var stderr cappedOutput
	cmd.Stderr = &stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	regions, decodeErr := readDiskMap(out, disk.Bytes, layer != "")
	_, _ = io.Copy(io.Discard, out)
	if err := cmd.Wait(); err != nil {
		return nil, fmt.Errorf("qemu-img map failed: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return regions, decodeErr
}

// Decode a single extent at a time. A fragmented disk can produce gigabytes
// of JSON. Never use a partial list of changes to skip a changed block.
func readDiskMap(r io.Reader, size int64, held bool) ([]BackupRegion, error) {
	invalid := errors.New("qemu-img returned an incomplete or invalid disk map")
	d := json.NewDecoder(r)
	if tok, err := d.Token(); err != nil || tok != json.Delim('[') {
		return nil, invalid
	}
	regions := []BackupRegion{}
	var end int64
	for d.More() {
		var x diskMapExtent
		if d.Decode(&x) != nil || x.Offset != end || x.Length <= 0 || x.Length > size-end {
			return nil, invalid
		}
		end += x.Length
		include := !x.Zero
		if held {
			if x.Present == nil {
				return nil, invalid
			}
			include = *x.Present
		}
		if !include {
			continue
		}
		n := len(regions)
		if n > 0 && regions[n-1].Offset+regions[n-1].Length == x.Offset {
			regions[n-1].Length += x.Length
		} else if n == maxBackupRegions {
			if held {
				return nil, errors.New("the layer has too many changes to track")
			}
			// Include intervening holes in the final read instead of retaining
			// more extents. Read those bytes and inspect them like any other data.
			regions[n-1].Length = end - regions[n-1].Offset
		} else {
			regions = append(regions, x.BackupRegion)
		}
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim(']') || end == 0 || end != size {
		return nil, invalid
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, invalid
	}
	return regions, nil
}
