// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

// This host's part of the cluster's applications: Debian's Docker, which ships disabled and runs
// only while the host serves applications, its place in the cluster's swarm, and the checked share
// folders its containers mount.
//
// The host owns this and records it in host.json, so after a reboot it binds the share folders and
// starts Docker again itself, without the master or a Controller. Docker is never started before
// its binds, so a container never writes into an empty folder on the host's disk.

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// AppsDir holds the host's record; AppsBindDir the checked share folders containers mount.
var (
	AppsDir     = "/var/lib/nex/apps"
	AppsBindDir = "/var/lib/nex/apps/binds"
)

// Swarm settings the master uses when it starts a swarm: the overlay keeps clear of UDP 4789,
// which Nex private networks own, and of the common home and office address ranges.
const (
	SwarmDataPathPort = "4790"
	SwarmAddressPool  = "172.31.0.0/16"
	swarmPort         = "2377"
)

var appsHostMu sync.Mutex

// swarmArg is what a node ID, join token or manager address may hold before it becomes an argument.
var swarmArg = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.:\[\]_-]{0,255}$`)

// AppsHostRecord is host.json.
type AppsHostRecord struct {
	Enabled bool `json:"enabled"`
	// SwarmSwept records that this host already verified sole-voter status and swept leftover
	// Core-labelled custom Swarm overlays before stopping cluster peers, so retries, restarts, or
	// interrupted final stops do not repeat the sweep or deadlock when Docker is already stopped.
	SwarmSwept bool                `json:"swarm_swept,omitempty"`
	Binds      []protocol.AppsBind `json:"binds,omitempty"`
	// Bound is the share folder each application folder is bound to now, by name.
	Bound map[string]string `json:"bound,omitempty"`
	// Links are the network attachments the host keeps; Retired those it still removes.
	Links   []protocol.AppsLink `json:"links,omitempty"`
	Retired []protocol.AppsLink `json:"retired,omitempty"`
}

func loadAppsHost() (AppsHostRecord, error) {
	var r AppsHostRecord
	b, err := readSmall(filepath.Join(AppsDir, "host.json"), 1<<20)
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &r)
	}
	return r, err
}

// AppsHostEnabled reports, from the host's record and without asking Docker, whether this host
// serves applications. A host that does not must never start Docker by connecting to its socket.
func AppsHostEnabled() bool {
	r, err := loadAppsHost()
	return err == nil && r.Enabled
}

// AppsHostSwarmSwept reports whether the master persisted completion of the empty-cluster Swarm
// overlay sweep before stopping peer managers.
func AppsHostSwarmSwept() bool {
	r, err := loadAppsHost()
	return err == nil && r.Enabled && r.SwarmSwept
}

// MarkAppsHostSwarmSwept records on disk that this host completed the empty-cluster Swarm overlay
// sweep and sole-voter check before stopping peers, so retries, restarts, and interrupted final
// stops can finish cleanly without repeating the sweep.
func MarkAppsHostSwarmSwept() error {
	appsHostMu.Lock()
	defer appsHostMu.Unlock()
	r, err := loadAppsHost()
	if err != nil {
		return err
	}
	if !r.Enabled || r.SwarmSwept {
		return nil
	}
	r.SwarmSwept = true
	return saveAppsHost(r)
}

func saveAppsHost(r AppsHostRecord) error {
	if err := os.MkdirAll(AppsDir, 0700); err != nil {
		return err
	}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(AppsDir, "host.json"), b)
}

// Docker runs one docker command against this host's own Docker, over its local socket only. Tests
// replace it.
var Docker = func(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "docker", args...)
	// A minimal environment: docker stack deploy fills empty variables from its own environment.
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root"}
	cmd.Stdin = bytes.NewReader(stdin)
	var out, errOut cappedOutput
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		message := strings.TrimSpace(errOut.String())
		if message == "" {
			message = err.Error()
		}
		return out.Bytes(), errors.New(message)
	}
	return out.Bytes(), nil
}

// systemctl runs one systemctl command. Tests replace it.
var systemctl = func(ctx context.Context, args ...string) error {
	_, err := run(ctx, "systemctl", args...)
	return err
}

// systemctlOutput runs one systemctl command and returns stdout. Tests replace it.
var systemctlOutput = func(ctx context.Context, args ...string) ([]byte, error) {
	return run(ctx, "systemctl", args...)
}

// AppsDockerUnitsInactive reports whether systemd affirmatively confirms both docker.socket and
// docker.service have ActiveState=inactive (not active, activating, deactivating, reloading, or
// failed). Any error fails closed by returning false.
func AppsDockerUnitsInactive(ctx context.Context) bool {
	for _, unit := range []string{"docker.socket", "docker.service"} {
		out, err := systemctlOutput(ctx, "show", "--property=ActiveState", "--value", unit)
		if err != nil {
			return false
		}
		if strings.TrimSpace(string(out)) != "inactive" {
			return false
		}
	}
	return true
}

// SwarmInfo is what this host's Docker says about its swarm.
type SwarmInfo struct {
	NodeID           string
	LocalNodeState   string
	ControlAvailable bool
	Managers         int // a manager's count of the swarm's managers
	Cluster          *struct{ ID string }
	workerSwarmID    string
}

func (i SwarmInfo) swarmID() string {
	if i.Cluster != nil && i.Cluster.ID != "" {
		return i.Cluster.ID
	}
	return i.workerSwarmID
}

// LocalSwarm reads this host's swarm state from its Docker.
func LocalSwarm(ctx context.Context) (SwarmInfo, error) {
	var i SwarmInfo
	b, err := Docker(ctx, nil, "info", "--format", "{{json .Swarm}}")
	if err == nil {
		err = json.Unmarshal(b, &i)
	}
	if err != nil || i.LocalNodeState != "active" || i.swarmID() != "" {
		return i, err
	}
	// Docker's Cluster is manager-only. SwarmKit's persisted node certificate holds
	// the swarm ID in O and the node ID in CN; use Docker's own data root, not a
	// remembered join request, so foreign membership and restarts are observed too.
	root, err := Docker(ctx, nil, "info", "--format", "{{.DockerRootDir}}")
	if err != nil {
		return i, err
	}
	dir := strings.TrimSpace(string(root))
	if !filepath.IsAbs(dir) {
		return i, errors.New("Docker reported an invalid data root")
	}
	certPEM, err := readSmall(filepath.Join(dir, "swarm", "certificates", "swarm-node.crt"), 1<<20)
	if err != nil {
		return i, fmt.Errorf("could not read Docker's swarm node certificate: %w", err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return i, errors.New("Docker's swarm node certificate is not PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return i, fmt.Errorf("could not parse Docker's swarm node certificate: %w", err)
	}
	if i.NodeID == "" || cert.Subject.CommonName != i.NodeID || len(cert.Subject.Organization) != 1 || cert.Subject.Organization[0] == "" {
		return i, errors.New("Docker's swarm node certificate does not identify this node and swarm")
	}
	i.workerSwarmID = cert.Subject.Organization[0]
	return i, nil
}

// EnsureAppsHost brings this host's Docker to what the master asks and reports it.
func EnsureAppsHost(ctx context.Context, req protocol.AppsHostRequest) protocol.AppsHostEngine {
	appsHostMu.Lock()
	defer appsHostMu.Unlock()
	if err := ctx.Err(); err != nil {
		return protocol.AppsHostEngine{State: protocol.AppNodeFailed, Error: err.Error()}
	}
	status, err := ensureAppsHost(ctx, req)
	if err != nil {
		status.State, status.Error = protocol.AppNodeFailed, err.Error()
	}
	return status
}

// dockerSwarmState is the file Docker keeps while it belongs to a swarm, across restarts too.
var dockerSwarmState = "/var/lib/docker/swarm/docker-state.json"

// LeaveAppsSwarm takes this host out of its cluster's swarm when it leaves the cluster, which stops
// its copies of that cluster's applications. The master removes the host's node, but only the host
// can forget the swarm: until it does, its Docker keeps retrying the swarm and never takes another
// join. A stopped Docker still holds the swarm, so it starts to leave and stops again. A manager
// with other managers waits for the master to demote it, so its leaving never costs the swarm its
// majority. The only manager leaves at once: no master can demote it, as the master only asks the
// cluster's own hosts, and once that wait runs out it starts a new swarm whether this host stays or not.
func LeaveAppsSwarm(ctx context.Context) error {
	appsHostMu.Lock()
	defer appsHostMu.Unlock()
	if _, err := os.Stat(dockerSwarmState); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("could not read whether Docker is in the applications swarm: %w", err)
	}
	if err := checkAppsHostPowerHold(); err != nil {
		return err
	}
	r, err := loadAppsHost()
	if err != nil {
		return err
	}
	if err = systemctl(ctx, "start", "docker.service"); err != nil {
		return fmt.Errorf("could not start Docker to leave the applications swarm: %w", err)
	}
	info, err := LocalSwarm(ctx)
	if err != nil {
		return fmt.Errorf("could not read Docker's applications swarm: %w", err)
	}
	if info.ControlAvailable && info.Managers > 1 {
		return errors.New("Waiting for the cluster master to take this host out of the applications control.")
	}
	if _, err = Docker(ctx, nil, "swarm", "leave", "--force"); err != nil {
		return fmt.Errorf("could not leave the applications swarm: %w", err)
	}
	if !r.Enabled {
		if err = systemctl(ctx, "stop", "docker.socket", "docker.service"); err != nil {
			return fmt.Errorf("could not stop Docker after leaving the applications swarm: %w", err)
		}
	}
	return nil
}

func ensureAppsHost(ctx context.Context, req protocol.AppsHostRequest) (status protocol.AppsHostEngine, resultErr error) {
	if err := checkAppsHostPowerHold(); err != nil {
		return protocol.AppsHostEngine{}, err
	}
	r, err := loadAppsHost()
	if err != nil {
		return protocol.AppsHostEngine{}, err
	}
	if !req.Enabled {
		// The master drained this host first; stopping Docker stops its containers. The binds
		// stay until the record has none, so a later start finds them. It holds no address now.
		// Stop Docker before clearing host.json so a failed stop followed by a Core restart still
		// retains durable shutdown intent (and SwarmSwept) and retries stopping Docker cleanly.
		holdLeases(nil, nil)
		if err = systemctl(ctx, "stop", "docker.socket", "docker.service"); err != nil {
			return protocol.AppsHostEngine{}, err
		}
		if r.Enabled || r.SwarmSwept {
			r.Enabled, r.SwarmSwept = false, false
			if err = saveAppsHost(r); err != nil {
				return protocol.AppsHostEngine{}, err
			}
		}
		return protocol.AppsHostEngine{State: protocol.AppNodeStopped}, nil
	}
	if err = validBinds(req.Binds); err != nil {
		return protocol.AppsHostEngine{}, err
	}
	if err = validLinks(req.Links); err != nil {
		return protocol.AppsHostEngine{}, err
	}
	r.Enabled, r.SwarmSwept, r.Binds = true, false, req.Binds
	if req.LAN {
		r.Retired, r.Links = retireLinks(r.Links, r.Retired, req.Links), req.Links
	}
	var problems []string
	r.Bound, problems = applyBindsBounded(r.Binds, r.Bound)
	linkProblems := applyLinks(ctx, r.Links)
	if err = saveAppsHost(r); err != nil {
		return protocol.AppsHostEngine{}, err
	}
	status = protocol.AppsHostEngine{State: protocol.AppNodeCreating}
	note := func(err error) {
		if err != nil {
			problems = append(problems, err.Error())
		}
	}
	defer func() {
		if len(problems) > 0 {
			resultErr = errors.Join(resultErr, errors.New(strings.Join(problems, " ")))
		}
	}()
	if err = systemctl(ctx, "start", "docker.service"); err != nil {
		return status, err
	}
	info, err := LocalSwarm(ctx)
	if err != nil {
		return status, err
	}
	if req.SwarmID != "" && info.LocalNodeState == "active" && info.swarmID() != req.SwarmID {
		// Left behind by a swarm that is no longer the cluster's: its copies must not run on.
		if _, err = Docker(ctx, nil, "swarm", "leave", "--force"); err != nil {
			return status, err
		}
		info = SwarmInfo{LocalNodeState: "inactive"}
	}
	if info.LocalNodeState == "error" && req.Join != nil {
		// A node that lost its swarm cannot rejoin until it leaves.
		if _, err = Docker(ctx, nil, "swarm", "leave", "--force"); err != nil {
			return status, err
		}
		info = SwarmInfo{LocalNodeState: "inactive"}
	}
	if info.LocalNodeState == "inactive" && req.Join != nil {
		if net.ParseIP(req.Advertise) == nil || !swarmArg.MatchString(req.Join.Token) || !swarmArg.MatchString(req.Join.Manager) {
			return status, errors.New("the master sent an invalid request to join the swarm")
		}
		if _, err = Docker(ctx, nil, "swarm", "join", "--token", req.Join.Token, "--advertise-addr", req.Advertise, "--listen-addr", net.JoinHostPort(req.Advertise, swarmPort), req.Join.Manager); err != nil {
			return status, err
		}
		if info, err = LocalSwarm(ctx); err != nil {
			return status, err
		}
	}
	status.NodeID, status.SwarmID, status.Manager = info.NodeID, info.swarmID(), info.ControlAvailable
	if slices.ContainsFunc(req.Promote, func(id string) bool { return !swarmArg.MatchString(id) }) {
		return status, errors.New("the master sent an invalid node to promote")
	}
	if len(req.Promote) > 0 && info.ControlAvailable {
		_, err = Docker(ctx, nil, append([]string{"node", "promote"}, req.Promote...)...)
		note(err)
	}
	if req.ManagerToken && info.ControlAvailable {
		token, err := Docker(ctx, nil, "swarm", "join-token", "-q", "manager")
		note(err)
		status.ManagerToken = strings.TrimSpace(string(token))
	}
	out, err := Docker(ctx, nil, "ps", "--format", `{{.Label "com.docker.stack.namespace"}}`)
	if err != nil {
		return status, fmt.Errorf("could not list running application containers: %w", err)
	}
	for _, stack := range strings.Fields(string(out)) {
		if !slices.Contains(status.Running, stack) {
			status.Running = append(status.Running, stack)
		}
	}
	status.ContainerNetworks, status.ContainerNetworksError = observeAppContainerNetworks(ctx, status.NodeID)
	if req.RemoveVolumes != "" {
		note(removeVolumes(ctx, req.RemoveVolumes))
	}
	if retired := ensureLinkNetworks(ctx, r.Links, r.Retired, linkProblems); !slices.Equal(retired, r.Retired) {
		r.Retired = retired
		note(saveAppsHost(r))
	}
	status.Links = linkStatuses(r.Links, linkProblems)
	if req.LAN {
		status.Leases = holdLeases(req.Leases, r.Links)
	}
	if info.LocalNodeState == "active" {
		status.State = protocol.AppNodeReady
	}
	return status, nil
}

func removeVolumes(ctx context.Context, prefix string) error {
	if !strings.HasPrefix(prefix, "nex-") || len(prefix) < 8 {
		return errors.New("only an application's volumes can be removed")
	}
	out, err := Docker(ctx, nil, "volume", "ls", "-q", "--filter", "name="+prefix)
	if err != nil {
		return err
	}
	var names []string
	for _, n := range strings.Fields(string(out)) {
		if strings.HasPrefix(n, prefix) {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return nil
	}
	_, err = Docker(ctx, nil, append([]string{"volume", "rm"}, names...)...)
	return err
}

// appVolumeName is the volume holding one "This host" folder of an application (apps.VolumeName).
var appVolumeName = regexp.MustCompile(`^nex-[0-9a-f]{12}-[a-z0-9_]{1,64}$`)

// appVolumeDir is the folder holding a volume's files; create makes the volume first. Tests replace it.
var appVolumeDir = func(ctx context.Context, name string, create bool) (string, error) {
	if create {
		if _, err := Docker(ctx, nil, "volume", "create", name); err != nil {
			return "", err
		}
	}
	out, err := Docker(ctx, nil, "volume", "inspect", "--format", "{{.Driver}} {{.Mountpoint}}", name)
	if err != nil {
		return "", err
	}
	driver, dir, _ := strings.Cut(strings.TrimSpace(string(out)), " ")
	if driver != "local" || !filepath.IsAbs(dir) || filepath.Base(dir) != "_data" {
		return "", fmt.Errorf("%s is not kept on this host's disk", name)
	}
	return dir, nil
}

// streamSum counts and hashes an archive stream as it passes.
type streamSum struct {
	hash hash.Hash
	n    int64
}

func (s *streamSum) Write(p []byte) (int, error) {
	s.hash.Write(p)
	s.n += int64(len(p))
	return len(p), nil
}

func (s *streamSum) result() protocol.AppVolumeCopy {
	return protocol.AppVolumeCopy{SHA256: hex.EncodeToString(s.hash.Sum(nil)), Bytes: s.n}
}

// PullAppImages pulls an application's images, each by digest, ahead of the application moving to
// this host, so its start need not wait for them.
func PullAppImages(ctx context.Context, images []string) error {
	var errs []error
	for _, image := range images {
		// A digest also keeps a name that starts with "-" from reading as an option.
		if !strings.Contains(image, "@sha256:") || strings.HasPrefix(image, "-") {
			errs = append(errs, fmt.Errorf("%q is not an image digest", image))
			continue
		}
		if _, err := Docker(ctx, nil, "pull", "--quiet", image); err != nil {
			errs = append(errs, fmt.Errorf("pull %s: %w", image, err))
		}
	}
	return errors.Join(errs...)
}

// ReadAppVolume writes one application volume to w as a tar stream, for a move to another host. The
// application is stopped; see ReadAppFolder.
func ReadAppVolume(ctx context.Context, name string, w io.Writer) (protocol.AppVolumeCopy, error) {
	c, err := ReadAppFolder(ctx, AppFolderSource{Volume: name}, false, w)
	return protocol.AppVolumeCopy{SHA256: c.SHA256, Bytes: c.Bytes}, err
}

// appVolumeWriting holds the volumes being written, so two copies never fill one volume at once.
var appVolumeWriting sync.Map

// ErrAppVolumeBusy means an earlier writer is still unwinding; retry without removing its data.
var ErrAppVolumeBusy = errors.New("this folder is already being copied")

func reserveAppFolder(key string) (func(), error) {
	appsHostPowerMu.Lock()
	defer appsHostPowerMu.Unlock()
	if err := checkAppsHostPowerHoldLocked(); err != nil {
		return nil, err
	}
	if _, busy := appVolumeWriting.LoadOrStore(key, true); busy {
		return nil, ErrAppVolumeBusy
	}
	return func() { appVolumeWriting.Delete(key) }, nil
}

// WriteAppVolume replaces one application volume's files with a stream from ReadAppVolume on another
// host. Every entry is made through the volume's root, so neither a name nor a link in the stream can
// lead any entry outside it.
func WriteAppVolume(ctx context.Context, name string, r io.Reader) (protocol.AppVolumeCopy, error) {
	if !appVolumeName.MatchString(name) {
		return protocol.AppVolumeCopy{}, errors.New("not an application volume")
	}
	release, err := reserveAppFolder(name)
	if err != nil {
		return protocol.AppVolumeCopy{}, err
	}
	defer release()
	dir, err := appVolumeDir(ctx, name, true)
	if err != nil {
		return protocol.AppVolumeCopy{}, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return protocol.AppVolumeCopy{}, err
	}
	defer root.Close()
	// The stream replaces whatever an earlier, interrupted copy left.
	old, err := os.ReadDir(dir)
	for _, entry := range old {
		if err == nil {
			err = root.RemoveAll(entry.Name())
		}
	}
	if err != nil {
		return protocol.AppVolumeCopy{}, err
	}
	sum := &streamSum{hash: sha256.New()}
	stream := io.TeeReader(r, sum)
	err = extractVolume(ctx, root, tar.NewReader(stream))
	if err == nil {
		// Only padding follows the end of the archive; the sum covers the whole stream.
		_, err = io.Copy(io.Discard, stream)
	}
	return sum.result(), err
}

func extractVolume(ctx context.Context, root *os.Root, tr *tar.Reader) error {
	type folder struct {
		name  string
		mode  fs.FileMode
		mtime time.Time
	}
	var folders []folder
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err == nil {
			err = ctx.Err()
		}
		if err != nil {
			return err
		}
		name, err := volumeEntryName(header)
		if err != nil {
			return err
		}
		mode := volumeMode(header)
		switch header.Typeflag {
		case tar.TypeDir:
			if name != "." {
				err = root.Mkdir(name, 0700)
			}
			folders = append(folders, folder{name, mode, header.ModTime})
		case tar.TypeReg:
			var f *os.File
			if f, err = root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600); err == nil {
				_, err = io.Copy(f, tr)
				err = errors.Join(err, f.Close())
			}
		case tar.TypeSymlink:
			err = root.Symlink(header.Linkname, name)
		default:
			return fmt.Errorf("the copy holds %q, which is not a file, folder or link", header.Name)
		}
		if err == nil {
			err = root.Lchown(name, header.Uid, header.Gid)
		}
		// The mode follows the owner, whose change clears set-ID bits.
		if err == nil && header.Typeflag == tar.TypeReg {
			err = errors.Join(root.Chmod(name, mode), root.Chtimes(name, header.ModTime, header.ModTime))
		}
		if err != nil {
			return err
		}
	}
	// Folders last: filling a folder changes its time, and a read-only one could not be filled.
	for _, f := range slices.Backward(folders) {
		if err := errors.Join(root.Chmod(f.name, f.mode), root.Chtimes(f.name, f.mtime, f.mtime)); err != nil {
			return err
		}
	}
	return nil
}

// volumeEntryName is the checked name of an entry in a volume copy.
func volumeEntryName(header *tar.Header) (string, error) {
	name := path.Clean(header.Name)
	if !fs.ValidPath(name) || name == "." && header.Typeflag != tar.TypeDir {
		return "", fmt.Errorf("the copy holds an unsafe name %q", header.Name)
	}
	// A copy Core wrote has no sparse files; the reader would expand one into a different file.
	for key := range header.PAXRecords {
		if strings.HasPrefix(key, "GNU.sparse.") {
			return "", fmt.Errorf("the copy holds %q as a sparse file, which Core never writes", header.Name)
		}
	}
	return name, nil
}

// volumeMode is the part of an entry's mode a volume copy keeps.
func volumeMode(header *tar.Header) fs.FileMode {
	return header.FileInfo().Mode() & (fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky)
}

// RestoreAppsHost binds the recorded share folders after a host restart and starts Docker if the
// host serves applications. Bind mounts do not survive a reboot; the record does.
func RestoreAppsHost(ctx context.Context) error {
	appsHostMu.Lock()
	defer appsHostMu.Unlock()
	if err := checkAppsHostPowerHold(); err != nil {
		return err
	}
	r, err := loadAppsHost()
	if err != nil || !r.Enabled {
		return err
	}
	var problems []string
	r.Bound, problems = applyBindsBounded(r.Binds, r.Bound)
	if err = saveAppsHost(r); err != nil {
		return err
	}
	// The links come back before Docker, which starts the copies that use them, and the leases
	// on them are renewed without waiting for the master.
	for name, problem := range applyLinks(ctx, r.Links) {
		problems = append(problems, name+": "+problem)
	}
	restoreLeases()
	if err = systemctl(ctx, "start", "docker.service"); err == nil && len(problems) > 0 {
		err = errors.New(strings.Join(problems, " "))
	}
	return err
}

func validBinds(binds []protocol.AppsBind) error {
	seen := map[string]bool{}
	for _, b := range binds {
		app, variable, ok := strings.Cut(b.Name, "/")
		if !ok || !uuidPattern.MatchString(app) || variable == "" || strings.ContainsAny(variable, "/.") || seen[b.Name] {
			return fmt.Errorf("invalid application folder %q", b.Name)
		}
		seen[b.Name] = true
		if !identifier.MatchString(b.StorageID) || (b.Directory != "" && !protocol.ValidAppSharePath(b.Directory)) || !protocol.ValidAppSharePath(b.Path) {
			return fmt.Errorf("invalid share folder for %s", b.Name)
		}
		// Of the folders Nex keeps for itself on a share, only nex/apps is the applications'.
		apps := strings.HasPrefix(strings.ToLower(b.Path), protocol.NexShareAppsDir+"/")
		if !apps && protocol.NexSharePath(b.Path) {
			return fmt.Errorf("%s is a folder Nex keeps for itself; choose another folder", b.Path)
		}
		// Under nex/apps an application reaches only a folder below its own, never another's.
		if apps {
			folder, volume, _ := strings.Cut(b.Path[len(protocol.NexShareAppsDir)+1:], "/")
			if !protocol.StorageFolderOf(folder, app) || volume == "" {
				return fmt.Errorf("%s belongs to another application; choose another folder", b.Path)
			}
		}
	}
	return nil
}

// applyBinds makes AppsBindDir hold exactly the requested binds and returns what is bound where,
// with a plain reason for each folder it could not bind. A folder that is not bound is absent, never
// an empty directory: Swarm then refuses to start the copy instead of letting it write to the host's
// disk, as it would after a reboot that came before its share.
func applyBinds(binds []protocol.AppsBind, bound map[string]string) (map[string]string, []string) {
	mounts, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return bound, []string{err.Error()}
	}
	mounted := map[string]bool{}
	for _, line := range strings.Split(string(mounts), "\n") {
		if f := strings.Fields(line); len(f) > 4 {
			mounted[unescapeMount(f[4])] = true
		}
	}
	var problems []string
	// Folders left from before a reboot, or from a bind that failed, go first.
	apps, _ := os.ReadDir(AppsBindDir)
	for _, app := range apps {
		folders, _ := os.ReadDir(filepath.Join(AppsBindDir, app.Name()))
		for _, f := range folders {
			// Retained files are not bind targets; do not rename them again on each retry.
			if strings.Contains(f.Name(), ".unbound-") {
				continue
			}
			target := filepath.Join(AppsBindDir, app.Name(), f.Name())
			if mounted[target] || os.Remove(target) == nil {
				continue
			}
			// Something wrote here while nothing was bound. Keep it, out of the way.
			aside := target + ".unbound-" + strconv.FormatInt(time.Now().Unix(), 10)
			if err := os.Rename(target, aside); err != nil {
				problems = append(problems, fmt.Sprintf("Could not clear %s: %v.", target, err))
			} else {
				problems = append(problems, fmt.Sprintf("Files written while %s was not bound to its share were moved to %s.", app.Name()+"/"+f.Name(), aside))
			}
		}
	}
	unbind := func(target string) error {
		if err := syscall.Unmount(target, syscall.MNT_DETACH); err != nil {
			return err
		}
		_ = os.Remove(target)
		return nil
	}
	now := map[string]string{}
	want := map[string]bool{}
	for _, b := range binds {
		target := filepath.Join(AppsBindDir, b.Name)
		want[target] = true
		share := filepath.Join(storageMountRoot, b.StorageID)
		source := filepath.Join(share, b.Directory, b.Path)
		if mounted[target] {
			if bound[b.Name] == source {
				now[b.Name] = source
				continue
			}
			// The application now uses another folder, or this host does not know which one is
			// bound: bind again.
			if err := unbind(target); err != nil {
				problems = append(problems, fmt.Sprintf("Could not move %s to its new folder: %v.", b.Name, err))
				continue
			}
		}
		if !mounted[share] {
			problems = append(problems, fmt.Sprintf("Storage %s is not mounted on this host.", b.StorageID))
			continue
		}
		if err := os.MkdirAll(source, 0755); err != nil {
			problems = append(problems, err.Error())
			continue
		}
		// A symlink inside the share must not lead the bind anywhere else.
		if real, err := filepath.EvalSymlinks(source); err != nil || real != source {
			problems = append(problems, fmt.Sprintf("The share folder %s is a link; choose the folder itself.", b.Path))
			continue
		}
		if err := os.MkdirAll(target, 0700); err != nil {
			problems = append(problems, err.Error())
			continue
		}
		if err := syscall.Mount(source, target, "", syscall.MS_BIND|syscall.MS_NOSUID|syscall.MS_NODEV, ""); err != nil {
			_ = os.Remove(target)
			problems = append(problems, fmt.Sprintf("Could not bind %s: %v.", b.Name, err))
			continue
		}
		// The share's own folders can change under the check; the bound folder must still be it.
		if real, err := filepath.EvalSymlinks(source); err != nil || real != source {
			_ = unbind(target)
			problems = append(problems, fmt.Sprintf("The share folder %s changed while it was bound.", b.Path))
			continue
		}
		now[b.Name] = source
	}
	for target := range mounted {
		if strings.HasPrefix(target, AppsBindDir+"/") && !want[target] {
			if err := unbind(target); err != nil {
				problems = append(problems, err.Error())
			}
		}
	}
	return now, problems
}

// appsBindTimeout bounds applyBinds: a share that stops answering must not hold up the host or the
// master. The work it started finishes on its own; the next request binds again.
var appsBindTimeout = 30 * time.Second

var appsBinding sync.Mutex

func applyBindsBounded(binds []protocol.AppsBind, bound map[string]string) (map[string]string, []string) {
	if !appsBinding.TryLock() {
		return bound, []string{"A share is not answering; applications that use it wait."}
	}
	type result struct {
		now      map[string]string
		problems []string
	}
	done := make(chan result, 1)
	go func() {
		defer appsBinding.Unlock()
		now, problems := applyBinds(binds, bound)
		done <- result{now, problems}
	}()
	select {
	case r := <-done:
		return r.now, r.problems
	case <-time.After(appsBindTimeout):
		return bound, []string{"A share is not answering; applications that use it wait."}
	}
}

// unescapeMount decodes the octal escapes mountinfo uses for spaces and similar characters.
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
