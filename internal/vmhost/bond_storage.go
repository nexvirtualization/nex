// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
)

// leaveBondNFSSanlock only leaves the exact selected lockspace and never evicts a holder.
const leaveBondNFSSanlock = `
import json, sys, sanlock
r=json.load(sys.stdin)
name=r["lockspace"].encode("ascii")
path=r["path"]
host=r["host_id"]
try:
  state=sanlock.inq_lockspace(name, host, path, offset=0, wait=False)
  if state is not False:
    sanlock.rem_lockspace(name, host, path, offset=0, wait=True, unused=True)
  if sanlock.inq_lockspace(name, host, path, offset=0, wait=True) is not False:
    sys.exit(2)
except Exception:
  sys.exit(3)
`

// LeaveBondNFSSanlock leaves one registered file lease after its consumers and
// authority holder have been released. Uncertain native results must retain the guard.
func LeaveBondNFSSanlock(ctx context.Context, cfg SanlockLockspaceConfig) error {
	if !sanlockName(cfg.Lockspace) || cfg.LocalHostID == 0 || cfg.LocalHostID > 2000 ||
		!validSanlockLockspacePath(cfg.LeasePath, cfg.Lockspace) {
		return errors.New("invalid sanlock lockspace configuration")
	}
	data, err := json.Marshal(struct {
		Lockspace string `json:"lockspace"`
		Path      string `json:"path"`
		HostID    uint64 `json:"host_id"`
	}{cfg.Lockspace, cfg.LeasePath, cfg.LocalHostID})
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-c", leaveBondNFSSanlock)
	cmd.Stdin = bytes.NewReader(data)
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	if err := cmd.Run(); err != nil {
		return errors.New("sanlock lockspace leave is uncertain or still in use")
	}
	return nil
}

// LeaveBondSharedLVM stops only the named shared volume group; lvmlockd refuses
// while a local logical volume still holds a lease.
func LeaveBondSharedLVM(ctx context.Context, vg string) error {
	if !sharedVolumeGroupName.MatchString(vg) {
		return errors.New("invalid shared volume group name")
	}
	if err := stopSharedLVMLockspace(ctx, vg); err != nil {
		return err
	}
	status, err := sharedLVMLockspace(ctx, vg)
	if err != nil || status.Found {
		return errors.New("shared LVM lockspace leave is uncertain")
	}
	return nil
}
