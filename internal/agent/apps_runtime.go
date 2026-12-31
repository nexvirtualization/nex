// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/nexvirtualization/nex/internal/appruntime"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

var runtimeContainerID = regexp.MustCompile(`^[0-9a-f]{64}$`)
var appRuntimePrepare = func(id, projectionPath string) (*appruntime.Grant, error) {
	return (appruntime.Authorizer{DockerRoot: "/var/lib/docker", ProjectionPath: projectionPath}).Prepare(id)
}
var appRuntimeCommand = func(ctx context.Context, args []string, in io.Reader, out, stderr io.Writer) error {
	cmd := exec.CommandContext(ctx, "/usr/sbin/runc", args...)
	cmd.Stdin = in
	cmd.Stdout = out
	cmd.Stderr = stderr
	return cmd.Run()
}

// runtimeOpen walks canonical root-owned directories without following symlinks.
func runtimeOpen(path string, flags int) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("runtime path must be canonical and absolute")
	}
	fd, err := syscall.Open("/", syscall.O_DIRECTORY|syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for i, p := range parts {
		mode := syscall.O_RDONLY | syscall.O_DIRECTORY
		if i == len(parts)-1 {
			mode = flags
		}
		next, e := syscall.Openat(fd, p, mode|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		syscall.Close(fd)
		if e != nil {
			return nil, e
		}
		fd = next
		var st syscall.Stat_t
		if e = syscall.Fstat(fd, &st); e != nil || st.Uid != 0 || st.Mode&0022 != 0 {
			syscall.Close(fd)
			return nil, errors.New("runtime path is not protected by root")
		}
	}
	return os.NewFile(uintptr(fd), path), nil
}
func runtimeRead(path string, v any) error {
	f, err := runtimeOpen(path, syscall.O_RDONLY)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > 4<<20 {
		return errors.New("invalid runtime state file")
	}
	dec := json.NewDecoder(io.LimitReader(f, 4<<20))
	if err = dec.Decode(v); err != nil {
		return err
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		return errors.New("trailing runtime state")
	}
	return nil
}
func runtimeLock(ctx context.Context, dir string) (*os.File, error) {
	parent, err := runtimeOpen(dir, syscall.O_RDONLY|syscall.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	fd, err := syscall.Openat(int(parent.Fd()), "operations.lock", syscall.O_RDWR|syscall.O_CREAT|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "operations.lock")
	var st syscall.Stat_t
	if err = syscall.Fstat(fd, &st); err != nil || st.Uid != 0 || st.Mode&0022 != 0 || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		f.Close()
		return nil, errors.New("untrusted operations lock")
	}
	for {
		err = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return f, nil
		}
		if err != syscall.EWOULDBLOCK {
			f.Close()
			return nil, err
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// runtimeLogError supplies the same error fields containerd reads from runc's log.
// Refuse redirects and special files before writing as the privileged adapter.
func runtimeLogError(inv appruntime.Invocation, failure error) error {
	if !filepath.IsAbs(inv.Log) || filepath.Clean(inv.Log) != inv.Log {
		return errors.New("runtime log path must be canonical and absolute")
	}
	parent, err := runtimeOpen(filepath.Dir(inv.Log), syscall.O_RDONLY|syscall.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer parent.Close()
	fd, err := syscall.Openat(int(parent.Fd()), filepath.Base(inv.Log), syscall.O_WRONLY|syscall.O_CREAT|syscall.O_APPEND|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), inv.Log)
	defer f.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Uid != 0 || st.Mode&0022 != 0 || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 {
		return errors.New("untrusted runtime log")
	}
	now := time.Now().UTC()
	switch inv.LogFormat {
	case "json":
		err = json.NewEncoder(f).Encode(struct {
			Time  time.Time `json:"time"`
			Level string    `json:"level"`
			Msg   string    `json:"msg"`
		}{now, "error", failure.Error()})
	case "", "text":
		_, err = fmt.Fprintf(f, "time=%q level=error msg=%q\n", now.Format(time.RFC3339Nano), failure.Error())
	default:
		return errors.New("invalid runtime log format")
	}
	if err != nil {
		return err
	}
	return f.Sync()
}

// RunAppRuntime is dispatched before OpenStore. It uses no Docker RPC and holds the
// same VM admission lock while authorizing, recording intent and waiting for Debian runc.
func RunAppRuntime(ctx context.Context, dir string, args []string, in io.Reader, out, stderr io.Writer) (result error) {
	inv, err := appruntime.ParseInvocation(args)
	defer func() {
		var exit *exec.ExitError
		if result != nil && inv.Log != "" && !errors.As(result, &exit) {
			if logErr := runtimeLogError(inv, result); logErr != nil {
				result = errors.Join(result, fmt.Errorf("runtime error log: %w", logErr))
			}
		}
	}()
	if err != nil {
		return err
	}
	deleting := inv.Verb == "delete"
	if !inv.CreatesContainer() && !deleting {
		return appRuntimeCommand(ctx, args, in, out, stderr)
	}
	if inv.CreatesContainer() {
		grant, err := appRuntimePrepare(inv.ContainerID, appHardwareProjectionPath(dir))
		if err != nil {
			return err
		}
		if grant == nil {
			return appRuntimeCommand(ctx, args, in, out, stderr)
		}
	}
	managed := filepath.Join(dir, vmhost.JournalDir)
	if deleting {
		if _, err := os.Lstat(managed); errors.Is(err, os.ErrNotExist) {
			return appRuntimeCommand(ctx, args, in, out, stderr)
		}
	}
	lock, err := runtimeLock(ctx, managed)
	if err != nil {
		return err
	}
	defer lock.Close()
	claimsPath := filepath.Join(managed, "apps-runtime-containers.json")
	claims := map[string]appruntime.Grant{}
	if err = runtimeRead(claimsPath, &claims); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if _, e := os.Lstat(filepath.Join(managed, "apps-hardware.active")); !errors.Is(e, os.ErrNotExist) {
			return errors.New("runtime consumer journal missing after hardware activation")
		}
	}
	if claims == nil {
		return errors.New("invalid runtime consumer journal")
	}
	if deleting {
		id := args[len(args)-1]
		if !runtimeContainerID.MatchString(id) {
			return errors.New("invalid runtime delete ID")
		}
		return deleteAppRuntimeContainer(ctx, claimsPath, id, args, in, out, stderr, claims)
	}
	bundle, err := runtimeOpen(inv.Bundle, syscall.O_RDONLY|syscall.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer bundle.Close()
	fd, err := syscall.Openat(int(bundle.Fd()), "config.json", syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), "config.json")
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > 4<<20 {
		f.Close()
		return errors.New("invalid OCI bundle")
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != 0 || st.Mode().Perm()&0022 != 0 {
		f.Close()
		return errors.New("untrusted OCI bundle file")
	}
	data, err := io.ReadAll(io.LimitReader(f, 4<<20))
	f.Close()
	if err != nil {
		return err
	}
	authorizer := appruntime.Authorizer{DockerRoot: "/var/lib/docker", ProjectionPath: appHardwareProjectionPath(dir)}
	patched, err := authorizer.AuthorizeAndPatch(inv.ContainerID, data, func(g appruntime.Grant) error {
		var projection appHardwareProjection
		if err := runtimeRead(appHardwareProjectionPath(dir), &projection); err != nil {
			return err
		}
		var logical vmhost.AppHardwareProjection
		if err := runtimeRead(filepath.Join(managed, "apps-hardware.json"), &logical); err != nil {
			return err
		}
		if logical.Version != projection.Version || !slices.ContainsFunc(projection.Grants, func(other appruntime.Grant) bool { return sameAppsJSON(other, g) }) {
			return errors.New("runtime policy projection changed")
		}
		var peer clusterPeerState
		if err := runtimeRead(filepath.Join(dir, clusterPeerStateFile), &peer); err != nil {
			return err
		}
		if err := clusterAuthorityWritable(peer); err != nil {
			return err
		}
		if peer.Membership.MasterHostID != projection.HostID {
			var replica clusterReplicaRecord
			if err := runtimeRead(filepath.Join(dir, clusterReplicaFileName), &replica); err != nil {
				return err
			}
			snapshot := &Store{State: State{HostID: projection.HostID, ClusterID: peer.Membership.ClusterID}}
			if !clusterVMReplicaAuthorityCurrent(snapshot, peer.Membership, &replica) {
				return errors.New("runtime policy replica authority changed")
			}
			peer.Membership = replica.Replica.Membership
		}
		if appHardwarePolicyDigest(peer.Membership) != projection.Authority {
			return errors.New("runtime authority is stale")
		}
		app, ok := copyClusterApps(peer.Membership.Apps).Application(g.AppID)
		mapped, allowed := appHardwareHost(peer.Membership, app, g.Service, projection.HostID)
		expected := appHardwareRender(peer.Membership, app)[g.Service]
		if expected.Digest != g.Digest || expected.Token != g.Token {
			return errors.New("runtime service policy changed")
		}
		if !ok || !allowed || fmt.Sprint(app.Revision) != g.Revision {
			return errors.New("runtime application revision or host mapping changed")
		}
		mappedClaims := appHardwareClaims(g.AppID, g.Service, mapped)
		for _, device := range g.Devices {
			if !slices.ContainsFunc(mappedClaims, func(c vmhost.AppHardwareClaim) bool { return c.Key() == appRuntimeDeviceKey(device) }) {
				return errors.New("runtime device no longer mapped")
			}
		}
		if mapped.Mode == protocol.AppHardwareDevices && len(g.Devices) == 0 {
			return errors.New("missing mapped devices cannot become hardware-free")
		}
		var releasing []string
		if err := runtimeRead(filepath.Join(managed, "apps-runtime-releasing.json"), &releasing); err != nil {
			return err
		}
		if releasing == nil {
			return errors.New("invalid runtime release journal")
		}
		for _, d := range g.Devices {
			if slices.Contains(releasing, appRuntimeDeviceKey(d)) {
				return errors.New("hardware reservation release is being reconciled")
			}
		}
		// Every descriptor must resolve from the retained exact logical reservation now.
		var actual []appruntime.Device
		for _, c := range logical.Claims {
			if c.ApplicationID != g.AppID || c.Service != g.Service {
				continue
			}
			nodes, err := appHardwareResolve("", c)
			if err != nil {
				return err
			}
			for _, n := range nodes {
				actual = append(actual, appRuntimeDevice(c, n))
			}
		}
		for _, d := range g.Devices {
			if !slices.Contains(actual, d) {
				return errors.New("native hardware identity or driver changed")
			}
		}
		if err := reserveAppRuntimeContainer(claims, inv.ContainerID, g); err != nil {
			return err
		}
		return appHardwareWrite(claimsPath, claims)
	})
	if err != nil {
		return err
	}
	// Use a directory fd for replacement so a renamed parent cannot redirect the write.
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return err
	}
	name := fmt.Sprintf(".nex-config-%x", nonce)
	tmpfd, err := syscall.Openat(int(bundle.Fd()), name, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	tmp := os.NewFile(uintptr(tmpfd), name)
	defer syscall.Unlinkat(int(bundle.Fd()), name)
	_, err = tmp.Write(patched)
	if err == nil {
		err = tmp.Sync()
	}
	e := tmp.Close()
	if err == nil {
		err = e
	}
	if err == nil {
		err = syscall.Renameat(int(bundle.Fd()), name, int(bundle.Fd()), "config.json")
	}
	if err != nil {
		return err
	}
	if err = bundle.Sync(); err != nil {
		return err
	}
	// Never exec: Go's lock fd is close-on-exec. Failed or interrupted creates retain intent.
	return appRuntimeCommand(ctx, args, in, out, stderr)
}

func reserveAppRuntimeContainer(claims map[string]appruntime.Grant, id string, g appruntime.Grant) error {
	for otherID, other := range claims {
		if otherID == id {
			if !sameAppsJSON(other, g) {
				return errors.New("runtime create retry changed grant")
			}
			continue
		}
		if other.AppID == g.AppID && other.Service == g.Service {
			return errors.New("application service retains another native task")
		}
		for _, a := range other.Devices {
			for _, b := range g.Devices {
				if appRuntimeDeviceKey(a) == appRuntimeDeviceKey(b) || a.Major == b.Major && a.Minor == b.Minor {
					return errors.New("device retained by another native task")
				}
			}
		}
	}
	claims[id] = g
	return nil
}

func deleteAppRuntimeContainer(ctx context.Context, path, id string, args []string, in io.Reader, out, stderr io.Writer, claims map[string]appruntime.Grant) error {
	if err := appRuntimeCommand(ctx, args, in, out, stderr); err != nil {
		return err
	}
	if _, ok := claims[id]; !ok {
		return nil
	}
	// Forced delete can succeed after native state was GC'd while its process lives.
	// Keep uncertain consumers for the reconciler to release after complete proof.
	if err := appRuntimeAbsent(id, appRuntimeEvidence); err != nil {
		return nil
	}
	delete(claims, id)
	return appHardwareWrite(path, claims)
}
