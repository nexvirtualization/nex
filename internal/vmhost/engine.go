// SPDX-License-Identifier: AGPL-3.0-only
// Package vmhost owns the narrowly scoped, local-disk Controller appliance lifecycle.
package vmhost

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/websecurity"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type Config struct {
	StateDir, StorageDir, Bridge, ImagePath, ManifestPath, SignaturePath, PublicKeyPath, VirshURI string
	// SystemImage selects the two-disk Controller profile: the payload and its digest pinned in Core's
	// verified root or selected from a signed release manifest. Empty keeps the single-disk qcow2 appliance.
	SystemImage, SystemImageSHA256 string
}
type Engine struct {
	config Config
	// swapHook, swapPoll, shutdownWait, statfs and syncPath are test seams (the Controller swap's stages, its polling and
	// shutdown waits, the host's filesystem report and the staged image's fsync); zero values are the production behavior.
	swapHook     func(stage string) error
	swapPoll     time.Duration
	shutdownWait time.Duration
	statfs       func(string, *syscall.Statfs_t) error
	syncPath     func(string) error
}
type DeploySpec struct {
	RequestID      string   `json:"request_id"`
	Name           string   `json:"name"`
	Hostname       string   `json:"hostname"`
	CPUs           int      `json:"cpus"`
	MemoryMiB      int      `json:"memory_mib"`
	DiskGiB        int      `json:"disk_gib"`
	NetworkMode    string   `json:"network_mode,omitempty"`
	AddressCIDR    string   `json:"address_cidr"`
	Gateway        string   `json:"gateway"`
	DNS            []string `json:"dns"`
	AdminPassword  string   `json:"admin_password"`
	TLSCertificate string   `json:"tls_certificate"`
	TLSPrivateKey  string   `json:"tls_private_key"`
}
type Operation struct {
	ID                   string `json:"id"`
	VMID                 string `json:"vm_id"`
	Kind                 string `json:"kind"`
	Status               string `json:"status"`
	Stage                string `json:"stage"`
	Progress             int    `json:"progress"`
	Error                string `json:"error,omitempty"`
	ControllerURL        string `json:"controller_url,omitempty"`
	ControllerCertSHA256 string `json:"controller_cert_sha256,omitempty"`
}
type VM struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	State         string `json:"state"`
	Managed       bool   `json:"managed"`
	PowerAllowed  bool   `json:"power_allowed"`
	BlockedReason string `json:"blocked_reason,omitempty"`
}
type Preflight struct {
	ImageVerification string   `json:"image_verification"`
	Ready             bool     `json:"ready"`
	Blockers          []string `json:"blockers"`
	CPUs              int      `json:"cpus"`
	MemoryMiB         int      `json:"memory_mib"`
	DiskGiB           int      `json:"disk_gib"`
	Bridge            string   `json:"bridge"`
	StorageDir        string   `json:"storage_dir"`
}
type manifest struct {
	FormatVersion    int    `json:"format_version"`
	Version          string `json:"version"`
	Architecture     string `json:"architecture"`
	ProtocolVersion  int    `json:"protocol_version"`
	Format           string `json:"format"`
	ImageSHA256      string `json:"image_sha256"`
	MinimumVCPUs     int    `json:"minimum_vcpus"`
	MinimumMemoryMiB int    `json:"minimum_memory_mib"`
	MinimumDiskGiB   int    `json:"minimum_disk_gib"`
}

// journal is one operation's durable record. A Controller deployment with a System image is the
// two-disk profile: a read-only system disk that appliance_swap.go replaces, and Disk, the
// persistent controller-data.qcow2 that keeps the Controller's own state across a swap.
type journal struct {
	Operation
	Digest string `json:"digest"`
	Name   string `json:"name"`
	Disk   string `json:"disk"`
	Bridge string `json:"bridge"`
	// System is the system image the domain boots; empty for the single-disk qcow2 appliance.
	System string `json:"system,omitempty"`
	// PreviousSystem is the image the last swap replaced, kept until the next update.
	PreviousSystem string     `json:"previous_system,omitempty"`
	Swap           *swapState `json:"swap,omitempty"`
}

var identifier = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)
var hostname = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func New(c Config) (*Engine, error) {
	for _, p := range []string{c.StateDir, c.StorageDir} {
		if !filepath.IsAbs(p) || filepath.Clean(p) == "/" {
			return nil, errors.New("state and local storage require absolute non-root paths")
		}
		if err := os.MkdirAll(p, 0700); err != nil {
			return nil, err
		}
		real, err := filepath.EvalSymlinks(p)
		if err != nil || real != filepath.Clean(p) {
			return nil, errors.New("state and storage paths must not use symlinks")
		}
	}
	if c.StateDir == c.StorageDir {
		return nil, errors.New("state and VM storage must be separate directories")
	}
	if err := os.Chmod(c.StateDir, 0700); err != nil {
		return nil, err
	}
	if err := os.Chmod(c.StorageDir, 0711); err != nil {
		return nil, err
	}
	if c.VirshURI == "" {
		c.VirshURI = "qemu:///system"
	}
	if c.VirshURI != "qemu:///system" && c.VirshURI != "qemu:///session" {
		return nil, errors.New("only local libvirt connections supported")
	}
	return &Engine{config: c}, nil
}
func defaults(s DeploySpec) DeploySpec {
	if s.CPUs == 0 {
		s.CPUs = 2
	}
	if s.MemoryMiB == 0 {
		s.MemoryMiB = 4096
	}
	if s.DiskGiB == 0 {
		s.DiskGiB = 32
	}
	if s.Name == "" {
		s.Name = "nex-controller"
	}
	if s.Hostname == "" {
		s.Hostname = s.Name
	}
	return s
}
func Validate(s DeploySpec) error { return validate(defaults(s)) }
func validate(s DeploySpec) error {
	if !identifier.MatchString(s.RequestID) || !hostname.MatchString(s.Name) || !hostname.MatchString(s.Hostname) {
		return errors.New("invalid request ID, VM name or hostname")
	}
	if s.CPUs < 2 || s.CPUs > 64 || s.MemoryMiB < 4096 || s.MemoryMiB > 262144 || s.DiskGiB < 32 || s.DiskGiB > 2048 {
		return errors.New("resources outside supported range: 2–64 CPUs, 4096–262144 MiB RAM, 32–2048 GiB disk")
	}
	if s.NetworkMode != "" && s.NetworkMode != "static" && s.NetworkMode != "dhcp" {
		return errors.New("network_mode must be static or dhcp")
	}
	if s.NetworkMode == "dhcp" {
		if s.AddressCIDR != "" || s.Gateway != "" || len(s.DNS) != 0 {
			return errors.New("DHCP network settings must omit static address, gateway and DNS")
		}
	} else {
		prefix, err := netip.ParsePrefix(s.AddressCIDR)
		if err != nil || !prefix.Addr().Is4() || !prefix.Addr().IsGlobalUnicast() || prefix.Bits() > 30 || prefix.Bits() < 8 || prefix.Addr() == prefix.Masked().Addr() {
			return errors.New("require usable static IPv4 address/CIDR (/8 through /30)")
		}
		gateway, err := netip.ParseAddr(s.Gateway)
		if err != nil || !gateway.Is4() || !prefix.Contains(gateway) || gateway == prefix.Addr() || gateway == prefix.Masked().Addr() {
			return errors.New("gateway must be another usable address in the subnet")
		}
		last := prefix.Masked().Addr().As4()
		bits := uint32(last[0])<<24 | uint32(last[1])<<16 | uint32(last[2])<<8 | uint32(last[3])
		bits |= uint32(1)<<(32-prefix.Bits()) - 1
		broadcast := netip.AddrFrom4([4]byte{byte(bits >> 24), byte(bits >> 16), byte(bits >> 8), byte(bits)})
		if gateway == broadcast || prefix.Addr() == broadcast {
			return errors.New("broadcast address cannot be used")
		}
		if len(s.DNS) == 0 || len(s.DNS) > 3 {
			return errors.New("supply one to three DNS addresses")
		}
		for _, d := range s.DNS {
			a, e := netip.ParseAddr(d)
			if e != nil || !a.Is4() || !a.IsGlobalUnicast() {
				return errors.New("invalid IPv4 DNS address")
			}
		}
	}
	if !websecurity.ValidNewPassword(s.AdminPassword) || strings.ContainsAny(s.AdminPassword, "\x00\r\n") {
		return errors.New("administrator password is required (maximum 1024 UTF-8 bytes, without NUL or line breaks)")
	}
	if _, err := tls.X509KeyPair([]byte(s.TLSCertificate), []byte(s.TLSPrivateKey)); err != nil {
		return errors.New("invalid Controller TLS certificate/key pair")
	}
	return nil
}

// kvmCPUInfo and kvmModules are the host files KVMBlocker reads beyond the device itself;
// tests point them at fakes.
var kvmCPUInfo, kvmModules = "/proc/cpuinfo", "/sys/module"

// KVMBlocker says why the KVM device cannot be used, or returns "" when it opens. A missing
// device is told apart by what the kernel shows: CPU flags and the kvm_intel / kvm_amd module.
// Firmware that locks VT-x or SVM off hides the CPU flag, so an absent flag cannot be
// told from a CPU without the feature and the message names both.
func KVMBlocker() string {
	f, err := os.OpenFile(managedKVMDevice, os.O_RDWR, 0)
	if err == nil {
		f.Close()
		return ""
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "/dev/kvm exists but the Nex agent cannot open it; check the device permissions"
	}
	flags := map[string]bool{}
	text, _ := os.ReadFile(kvmCPUInfo)
	for _, line := range strings.Split(string(text), "\n") {
		if key, value, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(key) == "flags" {
			for _, flag := range strings.Fields(value) {
				flags[flag] = true
			}
			break
		}
	}
	_, intel := os.Stat(filepath.Join(kvmModules, "kvm_intel"))
	_, amd := os.Stat(filepath.Join(kvmModules, "kvm_amd"))
	switch {
	case len(flags) == 0:
		return "KVM is unavailable"
	case flags["vmx"] || flags["svm"]:
		if intel == nil || amd == nil {
			return "/dev/kvm is missing although the KVM kernel module is loaded"
		}
		return "the KVM kernel module did not load; enable Intel VT-x or AMD SVM in the BIOS and check dmesg"
	case flags["hypervisor"]:
		return "this host is a virtual machine without nested virtualization; enable it on the outer hypervisor"
	default:
		return "the CPU reports no Intel VT-x or AMD SVM; enable it in the BIOS, or this CPU cannot run virtual machines"
	}
}
func (e *Engine) Preflight(ctx context.Context, s DeploySpec) (Preflight, error) {
	s = defaults(s)
	p := Preflight{ImageVerification: "Signed manifest checked; full image integrity and format verification runs during deployment", CPUs: s.CPUs, MemoryMiB: s.MemoryMiB, DiskGiB: s.DiskGiB, Bridge: e.config.Bridge, StorageDir: e.config.StorageDir, Blockers: []string{}}
	if e.config.SystemImage != "" {
		p.ImageVerification = "The Controller system image file is present; deployment checks its SHA-256 against the host's trusted digest while it copies the file"
	}
	if s.RequestID != "" {
		if err := validate(s); err != nil {
			p.Blockers = append(p.Blockers, err.Error())
		}
	}
	if !identifier.MatchString(e.config.Bridge) {
		p.Blockers = append(p.Blockers, "configure an existing management bridge")
	} else if _, err := os.Stat("/sys/class/net/" + e.config.Bridge + "/bridge"); err != nil {
		p.Blockers = append(p.Blockers, "configured management bridge does not exist; do not alter live networking during deployment")
	}
	if msg := KVMBlocker(); msg != "" {
		p.Blockers = append(p.Blockers, msg)
	}
	if runtime.GOARCH != "amd64" {
		p.Blockers = append(p.Blockers, "appliance requires amd64")
	}
	if s.CPUs > runtime.NumCPU() {
		p.Blockers = append(p.Blockers, "insufficient host CPUs")
	}
	mem, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return p, err
	}
	available := uint64(0)
	for _, line := range strings.Split(string(mem), "\n") {
		f := strings.Fields(line)
		if len(f) > 1 && f[0] == "MemAvailable:" {
			available, _ = strconv.ParseUint(f[1], 10, 64)
		}
	}
	if available < uint64(s.MemoryMiB+2048)*1024 {
		p.Blockers = append(p.Blockers, "insufficient available RAM including 2 GiB host reserve")
	}
	stat, err := e.statfsOf(e.config.StorageDir)
	if err != nil {
		return p, err
	}
	// Only known local filesystems: cluster registration never establishes shared-disk ownership.
	switch uint64(stat.Type) {
	case 0xef53, 0x58465342, 0x9123683e:
	default:
		p.Blockers = append(p.Blockers, "appliance storage must be local ext4, XFS or Btrfs")
	}
	if stat.Bavail*uint64(stat.Bsize) < uint64(s.DiskGiB+4)<<30 {
		p.Blockers = append(p.Blockers, "insufficient storage including full virtual disk and 4 GiB reserve")
	}
	for _, bin := range []string{"virsh", "qemu-img", "genisoimage"} {
		if _, err = exec.LookPath(bin); err != nil {
			p.Blockers = append(p.Blockers, bin+" is not installed")
		}
	}
	if _, err = e.virsh(ctx, "list", "--all", "--uuid"); err != nil {
		p.Blockers = append(p.Blockers, "local libvirt unavailable")
	}
	if e.config.SystemImage == "" {
		if _, err = e.verifyManifest(); err != nil {
			p.Blockers = append(p.Blockers, err.Error())
		}
	} else if !layerHex.MatchString(e.config.SystemImageSHA256) {
		p.Blockers = append(p.Blockers, "Controller system image digest is not configured")
	} else if st, err := os.Stat(e.config.SystemImage); err != nil || !st.Mode().IsRegular() {
		p.Blockers = append(p.Blockers, "Controller system image is not staged; fetch the Controller image component first")
	}
	p.Ready = len(p.Blockers) == 0
	return p, nil
}

// Keep the buffer private so io.Copy always calls the bounded Write method.
type cappedOutput struct{ buf bytes.Buffer }

func (b *cappedOutput) Bytes() []byte  { return b.buf.Bytes() }
func (b *cappedOutput) String() string { return b.buf.String() }

func (b *cappedOutput) Write(p []byte) (int, error) {
	if len(p) > 1<<20-b.buf.Len() {
		return 0, errors.New("command output too large")
	}
	return b.buf.Write(p)
}
func run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return runCommand(ctx, "", nil, name, args...)
}

// runEnv is run with extra environment variables appended after the default LC_ALL=C environment.
func runEnv(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
	return runCommandEnv(ctx, "", append(append(os.Environ(), "LC_ALL=C"), env...), nil, name, args...)
}

// runInput is run with stdin, for commands that must read a secret without it touching disk.
func runInput(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	return runCommand(ctx, "", stdin, name, args...)
}

// runWithDir retains the normal bounded command behavior while anchoring a child's
// working directory to a descriptor held by this process. The parent keeps dir open
// until the child exits, so a renamed path cannot redirect the child.
func runWithDir(ctx context.Context, dir *os.File, name string, args ...string) ([]byte, error) {
	if dir == nil {
		return nil, errors.New("working directory is unavailable")
	}
	output, err := runCommand(ctx, fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), dir.Fd()), nil, name, args...)
	runtime.KeepAlive(dir)
	return output, err
}

func runCommand(ctx context.Context, dir string, stdin []byte, name string, args ...string) ([]byte, error) {
	return runCommandEnv(ctx, dir, append(os.Environ(), "LC_ALL=C"), stdin, name, args...)
}

// commandCap bounds every native command, whatever its caller's context allows.
var commandCap = 10 * time.Minute

// runCommandEnv is runCommand with an explicit child environment.
func runCommandEnv(ctx context.Context, dir string, env []string, stdin []byte, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, commandCap)
	defer cancel()
	return execCommand(ctx, dir, env, stdin, nil, name, args...)
}

// runUncapped is run bounded by ctx alone, for the one command whose caller allows it longer
// than commandCap: a live migration.
func runUncapped(ctx context.Context, name string, args ...string) ([]byte, error) {
	return execCommand(ctx, "", append(os.Environ(), "LC_ALL=C"), nil, nil, name, args...)
}

// execCommand runs one native command; watch, when set, follows a qemu-img -p command.
func execCommand(ctx context.Context, dir string, env []string, stdin []byte, watch *commandWatch, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	cmd.Env = env
	cmd.WaitDelay = time.Second
	var out, stderr cappedOutput
	cmd.Stdout = &out
	if watch != nil {
		cmd.Stdout = &percentWriter{out: &out, report: watch.percent}
	}
	cmd.Stderr = &stderr
	err := cmd.Start()
	if err == nil {
		stop := func() {}
		if watch != nil {
			stop = watchCommandIO(cmd.Process.Pid, watch.alive)
		}
		err = cmd.Wait()
		stop()
	}
	if err != nil {
		// The reason is the last stderr line (libvirt prints "error: ..."), skipping libvirt's own
		// log when the caller asked for it; it carries no secrets.
		lines := strings.Split(strings.TrimSpace(stderr.String()), "\n")
		reason := strings.TrimSpace(lines[len(lines)-1])
		for i := len(lines) - 1; i >= 0; i-- {
			if line := strings.TrimSpace(lines[i]); line != "" && !libvirtLogLine.MatchString(line) {
				reason = line
				break
			}
		}
		message := fmt.Sprintf("%s failed: %v", name, err)
		if reason != "" {
			message += ": " + reason
		}
		wrappedErr := err
		if ctxErr := ctx.Err(); ctxErr != nil && !errors.Is(err, ctxErr) {
			wrappedErr = errors.Join(ctxErr, err)
		}
		return nil, &commandError{message: message, reason: reason, stderr: stderr.String(), err: wrappedErr}
	}
	return out.Bytes(), nil
}

// commandError is a failed command. Its message is the exit status and the reason; stderr keeps
// everything the command wrote there, for a caller that must read more than the reason.
type commandError struct {
	message, reason, stderr string
	err                     error
}

func (e *commandError) Error() string { return e.message }
func (e *commandError) Unwrap() error { return e.err }

// exitedWithError reports whether a command failed by exiting with an error status of its own,
// rather than being killed by a signal when its bound or its caller's context expired.
func exitedWithError(err error) bool {
	var exit *exec.ExitError
	return errors.As(err, &exit) && exit.Exited()
}

// libvirtErrorLog makes the libvirt client library in virsh log every error it raises to stderr,
// with the function that raised it, whatever logging Core's own environment asks for.
var libvirtErrorLog = []string{"LIBVIRT_LOG_OUTPUTS=4:stderr", "LIBVIRT_LOG_FILTERS=", "LIBVIRT_DEBUG="}

// libvirtLogLine matches a line of libvirt's own log on stderr, as libvirt 11.3 writes it:
// "2026-10-16 02:59:39.706+0000: 383760: error : virNetClientProgramDispatchError:170 : <message>".
// The version and hostname lines carry no function.
var libvirtLogLine = regexp.MustCompile(`^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3}[+-]\d{4}: \d+: (debug|info|warning|error) : (?:(\w+):\d+ : )?`)

// libvirtAnswered reports whether a virsh call run with libvirtErrorLog failed only on errors the
// libvirt daemon sent back as its answer. virNetClientProgramDispatchError decodes the daemon's
// error reply. Every other error is the client's own: a connection lost while the daemon read or
// ran the call ("End of file while reading data", "Cannot recv data", "client socket is closed"),
// a keepalive timeout ("connection closed due to keepalive timeout"), a socket or decoding fault.
// The daemon may still be running the call then: libvirt 11.3 went on to start a guest whose virsh
// had already exited on a keepalive timeout. virsh's own "Disconnected from" notice counts as a
// lost connection too. A virsh killed by a signal answered nothing.
func libvirtAnswered(err error) bool {
	var failed *commandError
	if !exitedWithError(err) || !errors.As(err, &failed) {
		return false
	}
	answered := false
	for _, line := range strings.Split(failed.stderr, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "error: Disconnected from ") {
			return false
		}
		m := libvirtLogLine.FindStringSubmatch(line)
		if m == nil || m[1] != "error" {
			continue
		}
		if m[2] != "virNetClientProgramDispatchError" {
			return false
		}
		answered = true
	}
	return answered
}

// virshTimeout allows for libvirt's per-domain job lock. Windows shutdown can
// hold it for over three minutes, blocking even define and domrename. Device
// detach also waits for the guest. Killing virsh loses the result without
// cancelling the operation.
//
// Queries bypass the job and must fail quickly to avoid stalling Core's shared
// engine lock. Guest-agent calls contend for the job but have a one-second
// libvirt timeout, so an unresponsive guest needn't stall observation for minutes.
func virshTimeout(command string) time.Duration {
	switch command {
	case "shutdown", "reboot", "reset", "start", "destroy",
		"define", "undefine", "attach-device", "detach-device", "change-media", "domrename",
		"snapshot-create-as", "snapshot-revert":
		return 5 * time.Minute
	}
	return 20 * time.Second
}

func (e *Engine) virsh(ctx context.Context, args ...string) ([]byte, error) {
	return e.virshEnv(ctx, nil, args...)
}

// virshEnv is virsh with extra environment for the client, such as libvirtErrorLog.
func (e *Engine) virshEnv(ctx context.Context, env []string, args ...string) ([]byte, error) {
	command := ""
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			command = a
			break
		}
	}
	ctx, cancel := context.WithTimeout(ctx, virshTimeout(command))
	defer cancel()
	env = append(append(os.Environ(), "LC_ALL=C"), env...)
	return runCommandEnv(ctx, "", env, nil, "virsh", append([]string{"--connect", e.config.VirshURI}, args...)...)
}
func readSmall(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// Size the buffer from the file, as os.ReadFile does: growing it from empty cost several
	// reads and copies per file when Core reads thousands of journals.
	var buf bytes.Buffer
	if info, err := f.Stat(); err == nil && info.Size() <= limit {
		buf.Grow(int(info.Size()) + bytes.MinRead)
	}
	_, err = buf.ReadFrom(io.LimitReader(f, limit+1))
	if int64(buf.Len()) > limit {
		return nil, errors.New("file too large")
	}
	return buf.Bytes(), err
}
func (e *Engine) verifyManifest() (manifest, error) {
	var m manifest
	b, err := readSmall(e.config.ManifestPath, 65536)
	if err != nil {
		return m, errors.New("appliance manifest unavailable")
	}
	sig, err := readSmall(e.config.SignaturePath, 64)
	if err != nil {
		return m, errors.New("appliance signature unavailable")
	}
	key, err := readSmall(e.config.PublicKeyPath, 32)
	if err != nil || len(key) != 32 || !ed25519.Verify(key, b, sig) {
		return m, errors.New("appliance signature verification failed")
	}
	if json.Unmarshal(b, &m) != nil || m.FormatVersion != 1 || m.ProtocolVersion != 1 || m.Architecture != "amd64" || m.Format != "qcow2" || len(m.ImageSHA256) != 64 {
		return m, errors.New("unsupported appliance manifest")
	}
	st, err := os.Stat(e.config.ImagePath)
	if err != nil || !st.Mode().IsRegular() {
		return m, errors.New("appliance image unavailable or not a regular file")
	}
	return m, nil
}

// Deployment always hashes image bytes; polling preflight checks only signed metadata.
func (e *Engine) verifyImage(ctx context.Context) (manifest, error) {
	m, err := e.verifyManifest()
	if err != nil {
		return m, err
	}
	f, err := os.Open(e.config.ImagePath)
	if err != nil {
		return m, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return m, errors.New("appliance must be a regular file")
	}
	h := sha256.New()
	buf := make([]byte, 1<<20)
	for {
		if ctx.Err() != nil {
			return m, ctx.Err()
		}
		n, rerr := f.Read(buf)
		if n > 0 {
			h.Write(buf[:n])
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return m, rerr
		}
	}
	if hex.EncodeToString(h.Sum(nil)) != m.ImageSHA256 {
		return m, errors.New("appliance image digest mismatch")
	}
	if err = checkImage(ctx, e.config.ImagePath); err != nil {
		return m, err
	}
	return m, nil
}
func checkImage(ctx context.Context, path string) error {
	return checkImageWithBacking(ctx, path, false)
}

func checkImageWithBacking(ctx context.Context, path string, allowBacking bool) error {
	b, err := run(ctx, "qemu-img", "info", "--force-share", "--output=json", path)
	if err != nil {
		return err
	}
	var v map[string]any
	if json.Unmarshal(b, &v) != nil || v["format"] != "qcow2" {
		return errors.New("image must be qcow2")
	}
	if unsupportedImageMetadata(v, allowBacking) {
		return errors.New("backing chains, external data files and encrypted images are unsupported")
	}
	return nil
}

func unsupportedImageMetadata(x any, allowBacking bool) bool {
	var unsafe func(any) bool
	unsafe = func(x any) bool {
		switch v := x.(type) {
		case map[string]any:
			for k, x := range v {
				if (strings.Contains(k, "backing") && !allowBacking || k == "data-file" || k == "encrypted") && x != nil && x != "" && x != false {
					return true
				}
				if unsafe(x) {
					return true
				}
			}
		case []any:
			for _, x := range v {
				if unsafe(x) {
					return true
				}
			}
		}
		return false
	}
	return unsafe(x)
}

func (e *Engine) lock(ctx context.Context) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(e.config.StateDir, "operations.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return f, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			f.Close()
			return nil, err
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}
func unlock(f *os.File)                       { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); _ = f.Close() }
func atomicWrite(path string, b []byte) error { return AtomicWrite(path, b, 0600) }

// AtomicWrite replaces path with a fsynced temp file created 0600 in the same
// directory, chmodded to mode before any data is written, then fsyncs the directory.
func AtomicWrite(path string, b []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".write-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	// Always set the mode: CreateTemp's 0600 is still subject to the umask.
	if err = f.Chmod(mode); err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Sync()
	}
	if ce := f.Close(); err == nil {
		err = ce
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
func (e *Engine) save(j journal) error {
	b, err := json.Marshal(j)
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(e.config.StateDir, j.ID+".json"), b)
}
func (e *Engine) load(id string) (journal, error) {
	var j journal
	if !identifier.MatchString(id) {
		return j, errors.New("invalid operation ID")
	}
	b, err := readSmall(filepath.Join(e.config.StateDir, id+".json"), 65536)
	if err != nil {
		return j, err
	}
	err = json.Unmarshal(b, &j)
	return j, err
}
func (e *Engine) Operation(ctx context.Context, id string) (Operation, error) {
	j, err := e.load(id)
	return j.Operation, err
}
func (e *Engine) journals() ([]journal, error) {
	entries, err := os.ReadDir(e.config.StateDir)
	if err != nil {
		return nil, err
	}
	var out []journal
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".json") {
			j, err := e.load(strings.TrimSuffix(entry.Name(), ".json"))
			if err != nil {
				return nil, err
			}
			out = append(out, j)
		}
	}
	return out, nil
}
func newUUID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	b[6] = (b[6] & 15) | 64
	b[8] = (b[8] & 63) | 128
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], nil
}

// Deploy executes once. Ambiguous or interrupted requests retain their disk and UUID;
// retries observe the existing operation and never replay an uncertain side effect.
func (e *Engine) Deploy(ctx context.Context, s DeploySpec) (Operation, error) {
	s = defaults(s)
	if err := validate(s); err != nil {
		return Operation{}, err
	}
	b, _ := json.Marshal(s)
	sum := sha256.Sum256(b)
	digest := hex.EncodeToString(sum[:])
	lock, err := e.lock(ctx)
	if err != nil {
		return Operation{}, err
	}
	defer unlock(lock)
	id := ""
	if j, err := e.load(s.RequestID); err == nil {
		if j.Digest != digest || j.Kind != "deploy" {
			return Operation{}, errors.New("request ID already used with different input")
		}
		if !e.undefinedDeploy(ctx, j) {
			return e.reconcile(ctx, j)
		}
		// Interrupted before its domain was defined: only its own partial files exist.
		// Start the copy again under the same UUID.
		if err = os.RemoveAll(filepath.Dir(j.Disk)); err != nil {
			return Operation{}, err
		}
		if err = os.RemoveAll(filepath.Join(e.config.StateDir, j.VMID+"-seed")); err != nil {
			return Operation{}, err
		}
		id = j.VMID
	} else if !errors.Is(err, os.ErrNotExist) {
		return Operation{}, err
	} else {
		entries, err := e.journals()
		if err != nil {
			return Operation{}, err
		}
		for _, j := range entries {
			if j.Kind == "deploy" {
				return Operation{}, errors.New("this host already has an appliance deployment; inspect its existing operation")
			}
		}
	}
	p, err := e.Preflight(ctx, s)
	if err != nil {
		return Operation{}, err
	}
	if !p.Ready {
		return Operation{}, fmt.Errorf("preflight blocked: %s", strings.Join(p.Blockers, "; "))
	}
	profile := e.config.SystemImage != ""
	var m manifest
	if !profile {
		if m, err = e.verifyImage(ctx); err != nil {
			return Operation{}, err
		}
		if s.CPUs < m.MinimumVCPUs || s.MemoryMiB < m.MinimumMemoryMiB || s.DiskGiB < m.MinimumDiskGiB {
			return Operation{}, errors.New("selected resources below signed appliance requirements")
		}
	}
	vms, err := e.List(ctx)
	if err != nil {
		return Operation{}, err
	}
	for _, v := range vms {
		if v.Name == s.Name {
			return Operation{}, errors.New("VM name already exists")
		}
	}
	if id == "" {
		if id, err = newUUID(); err != nil {
			return Operation{}, err
		}
	}
	dir := applianceDir(e.config.StorageDir, id)
	j := journal{Operation: Operation{ID: s.RequestID, VMID: id, Kind: "deploy", Status: "running", Stage: "copying_disk", Progress: 10, ControllerURL: staticURL(s)}, Digest: digest, Name: s.Name, Disk: filepath.Join(dir, "controller.qcow2"), Bridge: e.config.Bridge}
	srcPath, dstPath, wantSHA := e.config.ImagePath, j.Disk, m.ImageSHA256
	if profile {
		// The system image is checked against the host's trusted digest; the data disk starts empty
		// and is the only part that persists a swap.
		j.System = filepath.Join(dir, "system-"+e.config.SystemImageSHA256+".img")
		j.Disk = filepath.Join(dir, dataDiskName(j))
		srcPath, dstPath, wantSHA = e.config.SystemImage, j.System, e.config.SystemImageSHA256
	}
	if err = e.save(j); err != nil {
		return j.Operation, err
	}
	fail := func(cause error) (Operation, error) {
		j.Status = "needs_attention"
		j.Error = cause.Error()
		if err := e.save(j); err != nil {
			return j.Operation, err
		}
		return j.Operation, cause
	}
	for _, parent := range []string{filepath.Dir(filepath.Dir(dir)), filepath.Dir(dir)} {
		if _, _, err = managedDirectory(parent); err != nil {
			return fail(err)
		}
	}
	if err = createDiskDir(dir); err != nil {
		return fail(err)
	}
	// Independent copy, verified before qemu-img can inspect or change it. Never an overlay.
	src, err := os.Open(srcPath)
	if err != nil {
		return fail(err)
	}
	dst, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		src.Close()
		return fail(err)
	}
	h := sha256.New()
	buf := make([]byte, 1<<20)
	for {
		if ctx.Err() != nil {
			err = ctx.Err()
			break
		}
		n, re := src.Read(buf)
		if n > 0 {
			_, err = io.MultiWriter(dst, h).Write(buf[:n])
			if err != nil {
				break
			}
		}
		if re == io.EOF {
			break
		}
		if re != nil {
			err = re
			break
		}
	}
	src.Close()
	if err == nil {
		err = dst.Sync()
	}
	ce := dst.Close()
	if err == nil {
		err = ce
	}
	if err != nil {
		return fail(err)
	}
	if hex.EncodeToString(h.Sum(nil)) != wantSHA {
		return fail(errors.New("copied appliance digest mismatch"))
	}
	if profile {
		_, err = run(ctx, "qemu-img", "create", "-f", "qcow2", j.Disk, strconv.Itoa(s.DiskGiB)+"G")
	} else if err = checkImage(ctx, j.Disk); err == nil {
		_, err = run(ctx, "qemu-img", "resize", j.Disk, strconv.Itoa(s.DiskGiB)+"G")
	}
	if err != nil {
		return fail(err)
	}
	j.Stage = "creating_seed"
	j.Progress = 40
	if err = e.save(j); err != nil {
		return fail(err)
	}
	if err = e.seed(ctx, j, s); err != nil {
		return fail(err)
	}
	domain := makeDomain(j, s)
	xmlBytes, err := xml.MarshalIndent(domain, "", "  ")
	if err != nil {
		return fail(err)
	}
	domainPath := filepath.Join(dir, "domain.xml")
	if err = atomicWrite(domainPath, xmlBytes); err != nil {
		return fail(err)
	}
	j.Stage = "defining_vm"
	j.Progress = 65
	if err = e.save(j); err != nil {
		return fail(err)
	}
	if _, err = e.virsh(ctx, "define", domainPath); err != nil {
		return fail(err)
	}
	if err = e.owned(ctx, j); err != nil {
		return fail(err)
	}
	if _, err = e.virsh(ctx, "autostart", id); err != nil {
		return fail(err)
	}
	j.Stage = "starting_vm"
	j.Progress = 80
	if err = e.save(j); err != nil {
		return fail(err)
	}
	if _, err = e.virsh(ctx, "start", id); err != nil {
		return fail(err)
	}
	state, err := e.virsh(ctx, "domstate", id)
	if err != nil || strings.TrimSpace(string(state)) != "running" {
		return fail(errors.New("VM start outcome unknown; inspect existing VM before recovery"))
	}
	j.Status = "booted"
	j.Stage = "vm_running"
	j.Progress = 90
	j.ControllerURL = staticURL(s)
	err = e.save(j)
	return j.Operation, err
}
func staticURL(s DeploySpec) string {
	if s.NetworkMode == "dhcp" {
		return ""
	}
	return "https://" + strings.Split(s.AddressCIDR, "/")[0] + ":8443"
}

// DiscoverControllerURL only trusts the guest agent of the recorded, owned VM,
// and only addresses reported for its management MAC. Never use ARP guesses.
func (e *Engine) DiscoverControllerURL(ctx context.Context, id string) (string, error) {
	lock, err := e.lock(ctx)
	if err != nil {
		return "", err
	}
	defer unlock(lock)
	j, err := e.load(id)
	if err != nil {
		return "", err
	}
	if err = e.owned(ctx, j); err != nil {
		return "", err
	}
	return e.discoverURL(ctx, j)
}

// discoverURL reads the management address from the guest agent and records it. The caller holds the engine lock.
func (e *Engine) discoverURL(ctx context.Context, j journal) (string, error) {
	data, err := e.virsh(ctx, "qemu-agent-command", j.VMID, `{"execute":"guest-network-get-interfaces"}`)
	if err != nil {
		return "", errors.New("waiting for the Controller guest agent and DHCP address")
	}
	address, err := managementAddress(data, mac(j.VMID))
	if err != nil {
		return "", err
	}
	j.ControllerURL = "https://" + address + ":8443"
	if err = e.save(j); err != nil {
		return "", err
	}
	return j.ControllerURL, nil
}

// WaitControllerURL bounds DHCP discovery and is safe to repeat for the same VM.
func (e *Engine) WaitControllerURL(ctx context.Context, id string) (string, error) {
	wait, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	for {
		address, err := e.DiscoverControllerURL(wait, id)
		if err == nil {
			return address, nil
		}
		select {
		case <-wait.Done():
			return "", fmt.Errorf("Controller network is not ready: %v; check DHCP and retry this deployment", err)
		case <-time.After(time.Second):
		}
	}
}

func managementAddress(data []byte, managementMAC string) (string, error) {
	var result struct {
		Interfaces []struct {
			MAC       string `json:"hardware-address"`
			Addresses []struct {
				Address string `json:"ip-address"`
				Type    string `json:"ip-address-type"`
				Prefix  int    `json:"prefix"`
			} `json:"ip-addresses"`
		} `json:"return"`
	}
	if err := json.Unmarshal(data, &result); err != nil {
		return "", errors.New("invalid Controller guest-agent network response")
	}
	found := ""
	for _, nic := range result.Interfaces {
		if !strings.EqualFold(nic.MAC, managementMAC) {
			continue
		}
		for _, ip := range nic.Addresses {
			a, err := netip.ParseAddr(ip.Address)
			if err != nil || ip.Type != "ipv4" || !a.Is4() || !a.IsGlobalUnicast() || ip.Prefix < 1 || ip.Prefix > 32 {
				continue
			}
			if ip.Prefix < 31 {
				p := netip.PrefixFrom(a, ip.Prefix)
				if a == p.Masked().Addr() || !p.Contains(a.Next()) {
					continue
				}
			}
			if found != "" && found != a.String() {
				return "", errors.New("the Controller VM's management interface has more than one IPv4 address; fix its DHCP lease")
			}
			found = a.String()
		}
	}
	if found == "" {
		return "", errors.New("waiting for a usable DHCP IPv4 address on the Controller management interface")
	}
	return found, nil
}

// undefinedDeploy reports a deploy interrupted before "defining_vm" whose domain libvirt
// definitely does not have: a successful listing shows neither its UUID nor its name. Any
// observation failure keeps the operation for reconcile, which never replays effects.
func (e *Engine) undefinedDeploy(ctx context.Context, j journal) bool {
	if (j.Status != "running" && j.Status != "needs_attention") || (j.Stage != "copying_disk" && j.Stage != "creating_seed") ||
		!uuidPattern.MatchString(j.VMID) || j.Disk != filepath.Join(applianceDir(e.config.StorageDir, j.VMID), dataDiskName(j)) {
		return false
	}
	vms, err := e.List(ctx)
	if err != nil {
		return false
	}
	for _, v := range vms {
		if v.ID == j.VMID || v.Name == j.Name {
			return false
		}
	}
	return true
}

func (e *Engine) reconcile(ctx context.Context, j journal) (Operation, error) {
	if j.Status != "running" && j.Status != "needs_attention" {
		return j.Operation, nil
	}
	if err := e.owned(ctx, j); err != nil {
		j.Status = "needs_attention"
		j.Error = "interrupted: Core cannot confirm who owns the VM or its state, so it changed nothing more; check the VM before retrying"
	} else {
		state, err := e.virsh(ctx, "domstate", j.VMID)
		if err == nil && strings.TrimSpace(string(state)) == "running" && j.Kind == "deploy" {
			j.Status = "booted"
			j.Stage = "vm_running"
			j.Progress = 90
			j.Error = ""
		} else {
			j.Status = "needs_attention"
			j.Error = "interrupted; check the VM, then use a recovery action instead of repeating the request"
		}
	}
	err := e.save(j)
	return j.Operation, err
}
func (e *Engine) Operations(ctx context.Context) ([]Operation, error) {
	js, err := e.journals()
	if err != nil {
		return nil, err
	}
	ops := make([]Operation, 0, len(js))
	for _, j := range js {
		ops = append(ops, j.Operation)
	}
	return ops, nil
}

func (e *Engine) seed(ctx context.Context, j journal, s DeploySpec) error {
	seedDir := filepath.Join(e.config.StateDir, j.VMID+"-seed")
	if err := os.Mkdir(seedDir, 0700); err != nil {
		return err
	}
	data, _ := json.Marshal(map[string]any{"admin_password": s.AdminPassword, "tls_certificate": s.TLSCertificate, "tls_private_key": s.TLSPrivateKey, "hostname": s.Hostname, "network_mode": s.NetworkMode, "address_cidr": s.AddressCIDR, "gateway": s.Gateway, "dns": s.DNS})
	var b strings.Builder
	fmt.Fprintf(&b, "#cloud-config\nhostname: %s\nmanage_etc_hosts: true\nssh_pwauth: true\ndisable_root: false\nwrite_files:\n", s.Hostname)
	fmt.Fprintf(&b, "  - path: /etc/nex-controller/bootstrap.json\n    owner: root:root\n    permissions: '0600'\n    encoding: b64\n    content: %s\n", base64.StdEncoding.EncodeToString(data))
	userData := b.String()
	meta := "instance-id: " + j.VMID + "\nlocal-hostname: " + s.Hostname + "\n"
	network := fmt.Sprintf("version: 2\nethernets:\n  management:\n    match:\n      macaddress: '%s'\n    set-name: nex0\n    dhcp4: false\n    addresses: [%s]\n    routes:\n      - to: default\n        via: %s\n    nameservers:\n      addresses: [%s]\n", mac(j.VMID), s.AddressCIDR, s.Gateway, strings.Join(s.DNS, ", "))
	if s.NetworkMode == "dhcp" {
		network = fmt.Sprintf("version: 2\nethernets:\n  management:\n    match:\n      macaddress: '%s'\n    set-name: nex0\n    dhcp4: true\n", mac(j.VMID))
	}
	for name, data := range map[string]string{"user-data": userData, "meta-data": meta, "network-config": network} {
		if err := atomicWrite(filepath.Join(seedDir, name), []byte(data)); err != nil {
			return err
		}
	}
	isoPath := filepath.Join(filepath.Dir(j.Disk), "seed.iso")
	iso, err := os.OpenFile(isoPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err = iso.Close(); err != nil {
		return err
	}
	_, err = run(ctx, "genisoimage", "-quiet", "-output", isoPath, "-volid", "cidata", "-joliet", "-rock", filepath.Join(seedDir, "user-data"), filepath.Join(seedDir, "meta-data"), filepath.Join(seedDir, "network-config"))
	return err
}

func mac(id string) string {
	h := strings.ReplaceAll(id, "-", "")
	return "52:54:00:" + h[0:2] + ":" + h[2:4] + ":" + h[4:6]
}

type domainXML struct {
	XMLName  xml.Name    `xml:"domain"`
	Type     string      `xml:"type,attr"`
	Name     string      `xml:"name"`
	UUID     string      `xml:"uuid"`
	Memory   memoryXML   `xml:"memory"`
	VCPU     int         `xml:"vcpu"`
	CPU      cpuXML      `xml:"cpu"`
	OS       osXML       `xml:"os"`
	Features featuresXML `xml:"features"`
	Devices  devicesXML  `xml:"devices"`
}
type cpuXML struct {
	Mode  string `xml:"mode,attr"`
	Check string `xml:"check,attr,omitempty"`
}
type memoryXML struct {
	Unit  string `xml:"unit,attr"`
	Value int    `xml:",chardata"`
}
type osXML struct {
	// Firmware "efi" lets libvirt choose guest UEFI; the controller profile boots a verity system image through it.
	Firmware string `xml:"firmware,attr,omitempty"`
	// FirmwareFeatures pins the profile's UEFI build: no Secure Boot, no enrolled keys. The system image's boot loader
	// and UKI are unsigned; libvirt would otherwise be free to pick an enforcing build.
	FirmwareFeatures *firmwareXML `xml:"firmware,omitempty"`
	Type             osTypeXML    `xml:"type"`
}
type osTypeXML struct {
	Arch    string `xml:"arch,attr"`
	Machine string `xml:"machine,attr"`
	Value   string `xml:",chardata"`
}
type featuresXML struct {
	ACPI struct{} `xml:"acpi"`
	APIC struct{} `xml:"apic"`
}
type devicesXML struct {
	Disks       []diskXML      `xml:"disk"`
	Interfaces  []interfaceXML `xml:"interface"`
	Channels    []channelXML   `xml:"channel"`
	Graphics    []graphicsXML  `xml:"graphics"`
	Hostdev     []struct{}     `xml:"hostdev"`
	Filesystems []struct{}     `xml:"filesystem"`
}
type diskXML struct {
	Type      string    `xml:"type,attr"`
	Device    string    `xml:"device,attr"`
	Driver    driverXML `xml:"driver"`
	Source    sourceXML `xml:"source"`
	Target    targetXML `xml:"target"`
	Readonly  *struct{} `xml:"readonly,omitempty"`
	Shareable *struct{} `xml:"shareable,omitempty"`
	Backing   *struct{} `xml:"backingStore,omitempty"`
}
type driverXML struct {
	ErrorPolicy string `xml:"error_policy,attr,omitempty"`
	Name        string `xml:"name,attr,omitempty"`
	Type        string `xml:"type,attr,omitempty"`
	IOThread    int    `xml:"iothread,attr,omitempty"`
	Cache       string `xml:"cache,attr,omitempty"`
	Discard     string `xml:"discard,attr,omitempty"`
}
type sourceXML struct {
	File     string `xml:"file,attr,omitempty"`
	Bridge   string `xml:"bridge,attr,omitempty"`
	Path     string `xml:"path,attr,omitempty"`
	Mode     string `xml:"mode,attr,omitempty"`
	Dev      string `xml:"dev,attr,omitempty"`
	Protocol string `xml:"protocol,attr,omitempty"`
}
type targetXML struct {
	Dev          string `xml:"dev,attr,omitempty"`
	Bus          string `xml:"bus,attr,omitempty"`
	Type         string `xml:"type,attr,omitempty"`
	Name         string `xml:"name,attr,omitempty"`
	RotationRate int    `xml:"rotation_rate,attr,omitempty"`
}
type interfaceXML struct {
	Type   string    `xml:"type,attr"`
	Source sourceXML `xml:"source"`
	MAC    struct {
		Address string `xml:"address,attr"`
	} `xml:"mac"`
	Model struct {
		Type string `xml:"type,attr"`
	} `xml:"model"`
}
type channelXML struct {
	Type   string            `xml:"type,attr"`
	Source *channelSourceXML `xml:"source,omitempty"`
	Target targetXML         `xml:"target"`
}

// channelSourceXML carries the qemu-vdagent options: clipboard relay between the VNC
// client and a spice-vdagent in the guest; mouse stays with the tablet device.
type channelSourceXML struct {
	Clipboard struct {
		Copypaste string `xml:"copypaste,attr"`
	} `xml:"clipboard"`
	Mouse struct {
		Mode string `xml:"mode,attr"`
	} `xml:"mouse"`
}
type inputXML struct {
	Type    string         `xml:"type,attr"`
	Bus     string         `xml:"bus,attr"`
	Address *usbAddressXML `xml:"address,omitempty"`
}

type usbAddressXML struct {
	Type string `xml:"type,attr"`
	Bus  string `xml:"bus,attr"`
	Port string `xml:"port,attr"`
}
type videoXML struct {
	Model struct {
		Type string `xml:"type,attr"`
	} `xml:"model"`
}
type graphicsXML struct {
	Type     string `xml:"type,attr"`
	Socket   string `xml:"socket,attr,omitempty"`
	Autoport string `xml:"autoport,attr"`
	Listen   struct {
		Type   string `xml:"type,attr"`
		Socket string `xml:"socket,attr,omitempty"`
	} `xml:"listen"`
}

func makeDomain(j journal, s DeploySpec) domainXML {
	d := domainXML{Type: "kvm", Name: j.Name, UUID: j.VMID, Memory: memoryXML{"MiB", s.MemoryMiB}, VCPU: s.CPUs, CPU: cpuXML{Mode: "host-passthrough", Check: "none"}, OS: osXML{Type: osTypeXML{"x86_64", "q35", "hvm"}}}
	d.Devices.Disks = []diskXML{{Type: "file", Device: "disk", Driver: driverXML{Name: "qemu", Type: "qcow2"}, Source: sourceXML{File: j.Disk}, Target: targetXML{Dev: "vda", Bus: "virtio"}}, {Type: "file", Device: "cdrom", Driver: driverXML{Name: "qemu", Type: "raw"}, Source: sourceXML{File: filepath.Join(filepath.Dir(j.Disk), "seed.iso")}, Target: targetXML{Dev: "sda", Bus: "sata"}, Readonly: &struct{}{}}}
	if j.System != "" {
		d.OS.Firmware = "efi"
		d.OS.FirmwareFeatures = &firmwareXML{Features: []firmwareFeatureXML{{Enabled: "no", Name: "secure-boot"}, {Enabled: "no", Name: "enrolled-keys"}}}
		d.Devices.Disks = []diskXML{
			{Type: "file", Device: "disk", Driver: driverXML{Name: "qemu", Type: "raw"}, Source: sourceXML{File: j.System}, Target: targetXML{Dev: "vda", Bus: "virtio"}, Readonly: &struct{}{}},
			{Type: "file", Device: "disk", Driver: driverXML{Name: "qemu", Type: "qcow2"}, Source: sourceXML{File: j.Disk}, Target: targetXML{Dev: "vdb", Bus: "virtio"}},
			d.Devices.Disks[1],
		}
	}
	nic := interfaceXML{Type: "bridge", Source: sourceXML{Bridge: j.Bridge}}
	nic.MAC.Address = mac(j.VMID)
	nic.Model.Type = "virtio"
	d.Devices.Interfaces = []interfaceXML{nic}
	d.Devices.Channels = []channelXML{{Type: "unix", Target: targetXML{Type: "virtio", Name: "org.qemu.guest_agent.0"}}}
	g := graphicsXML{Type: "vnc", Autoport: "no"}
	g.Listen.Type = "socket"
	d.Devices.Graphics = []graphicsXML{g}
	return d
}

// Deployments lists the Controller appliance VMs the local engine deployed under stateDir, the
// host's durable ownership record the agent reports so a replaced Controller re-adopts them.
// Unreadable entries are skipped; a missing directory means no deployments.
func Deployments(stateDir string) []protocol.Appliance {
	e := &Engine{config: Config{StateDir: stateDir}}
	entries, err := os.ReadDir(stateDir)
	if err != nil {
		return nil
	}
	var out []protocol.Appliance
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		j, err := e.load(strings.TrimSuffix(entry.Name(), ".json"))
		if err != nil || j.Kind != "deploy" || !uuidPattern.MatchString(j.VMID) {
			continue
		}
		out = append(out, protocol.Appliance{ID: j.VMID, Name: j.Name, RequestID: j.ID, Role: "controller"})
	}
	return out
}
func (e *Engine) deployment(id string) (journal, error) {
	js, err := e.journals()
	if err != nil {
		return journal{}, err
	}
	for _, j := range js {
		if j.Kind == "deploy" && j.VMID == id {
			return j, nil
		}
	}
	return journal{}, errors.New("Local power control is only available for the Controller appliance deployed from this page")
}
func (e *Engine) owned(ctx context.Context, j journal) error {
	if err := e.ownedDisks(ctx, j); err != nil {
		return err
	}
	return e.powerState(ctx, j.VMID)
}

// powerOwned checks the deployment for a power action in state. A paused or crashed VM, whose QEMU
// process only Force stop ends, skips the power-state check that refuses it.
func (e *Engine) powerOwned(ctx context.Context, j journal, state string) error {
	if state == "paused" || state == "crashed" {
		return e.ownedDisks(ctx, j)
	}
	return e.owned(ctx, j)
}

// ownedDisks checks the deployment's files, its definitions and its disk image, whatever the VM's
// power state.
func (e *Engine) ownedDisks(ctx context.Context, j journal) error {
	if err := e.ownedFiles(ctx, j); err != nil {
		return err
	}
	if err := e.ownedDomain(ctx, j); err != nil {
		return err
	}
	// Inspect backing metadata too: a local pathname alone cannot establish exclusive storage.
	return checkImage(ctx, j.Disk)
}

// applianceDir is the appliance VM's directory, <storage>/nex/controller/<uuid>. It stays out
// of nex/vms so the storage guard and VM inventories never mistake it for a managed VM.
func applianceDir(storage, vmID string) string {
	return filepath.Join(storage, protocol.NexShareControllerDir, vmID)
}

// dataDiskName is the writable disk's file name in the VM's directory.
func dataDiskName(j journal) string {
	if j.System != "" {
		return "controller-data.qcow2"
	}
	return "controller.qcow2"
}

func (e *Engine) ownedFiles(ctx context.Context, j journal) error {
	if !uuidPattern.MatchString(j.VMID) || j.Disk != filepath.Join(applianceDir(e.config.StorageDir, j.VMID), dataDiskName(j)) || j.Bridge != e.config.Bridge {
		return errors.New("persisted ownership is not valid for this host configuration")
	}
	if j.System != "" && filepath.Dir(j.System) != filepath.Dir(j.Disk) {
		return errors.New("persisted system image is not valid for this host configuration")
	}
	real, err := filepath.EvalSymlinks(j.Disk)
	if err != nil || real != j.Disk {
		return errors.New("owned disk missing or replaced by a symlink")
	}
	if err = e.exclusiveDisk(ctx, j); err != nil {
		return err
	}
	stat, err := e.statfsOf(j.Disk)
	if err != nil {
		return err
	}
	switch uint64(stat.Type) {
	case 0xef53, 0x58465342, 0x9123683e:
	default:
		return errors.New("owned disk is no longer on supported local storage")
	}
	return nil
}

// statfsOf reports the filesystem holding path.
func (e *Engine) statfsOf(path string) (syscall.Statfs_t, error) {
	var stat syscall.Statfs_t
	if e.statfs != nil {
		return stat, e.statfs(path, &stat)
	}
	return stat, syscall.Statfs(path, &stat)
}

// ownedDomain checks the running and the persistent definition against the journal.
func (e *Engine) ownedDomain(ctx context.Context, j journal) error {
	for _, args := range [][]string{{"dumpxml", j.VMID}, {"dumpxml", j.VMID, "--inactive"}} {
		b, err := e.virsh(ctx, args...)
		if err != nil {
			return errors.New("cannot establish current and persistent VM ownership")
		}
		if err = checkDomain(b, j); err != nil {
			return err
		}
	}
	return nil
}

func checkDomain(b []byte, j journal) error {
	var d domainXML
	if xml.Unmarshal(b, &d) != nil || d.UUID != j.VMID || d.Name != j.Name || d.Type != "kvm" {
		return errors.New("domain identity does not match persisted ownership")
	}
	maxDisks := 2
	if j.System != "" {
		maxDisks = 3
	}
	if len(d.Devices.Disks) < 1 || len(d.Devices.Disks) > maxDisks || len(d.Devices.Interfaces) != 1 || len(d.Devices.Hostdev) > 0 || len(d.Devices.Filesystems) > 0 {
		return errors.New("unsupported domain devices; local power blocked")
	}
	writable, system := 0, 0
	for _, disk := range d.Devices.Disks {
		switch {
		case disk.Device == "disk" && j.System != "" && disk.Source.File == j.System:
			system++
			if disk.Type != "file" || disk.Driver.Type != "raw" || disk.Readonly == nil || disk.Shareable != nil {
				return errors.New("VM system image is not attached read-only")
			}
		case disk.Device == "disk":
			writable++
			if disk.Type != "file" || disk.Source.File != j.Disk || disk.Driver.Type != "qcow2" || disk.Readonly != nil || disk.Shareable != nil || disk.Source.Dev != "" || disk.Source.Protocol != "" {
				return errors.New("VM writable disk ownership changed")
			}
		case disk.Device != "cdrom" || disk.Readonly == nil || (disk.Source.File != "" && disk.Source.File != filepath.Join(filepath.Dir(j.Disk), "seed.iso")):
			return errors.New("unsupported VM media")
		}
	}
	if writable != 1 || (j.System != "") != (system == 1) || d.Devices.Interfaces[0].Type != "bridge" || d.Devices.Interfaces[0].Source.Bridge != j.Bridge || !strings.EqualFold(d.Devices.Interfaces[0].MAC.Address, mac(j.VMID)) {
		return errors.New("VM disk/network assignment changed")
	}
	return nil
}
func (e *Engine) powerState(ctx context.Context, id string) error {
	state, err := e.virsh(ctx, "domstate", id)
	if err != nil {
		return errors.New("cannot establish VM execution state")
	}
	if strings.TrimSpace(string(state)) == "shut off" {
		return nil
	}
	if strings.TrimSpace(string(state)) != "running" {
		return errors.New("VM execution state is not eligible for local control")
	}
	info, err := e.virsh(ctx, "domjobinfo", id)
	if err != nil {
		return errors.New("cannot rule out an active migration or other domain job")
	}
	if !strings.Contains(string(info), "None") {
		return errors.New("VM has an active or unknown domain job")
	}
	return nil
}
func (e *Engine) List(ctx context.Context) ([]VM, error) {
	b, err := e.virsh(ctx, "list", "--all", "--uuid")
	if err != nil {
		return nil, err
	}
	ids := strings.Fields(string(b))
	if len(ids) > 256 {
		return nil, errors.New("VM observation limit exceeded (256)")
	}
	out := make([]VM, 0, len(ids))
	for _, id := range ids {
		if !uuidPattern.MatchString(id) {
			return nil, errors.New("invalid observed VM identity")
		}
		vm := VM{ID: id, State: "unknown"}
		name, err := e.virsh(ctx, "domname", id)
		if err != nil {
			return nil, err
		}
		vm.Name = strings.TrimSpace(string(name))
		state, err := e.virsh(ctx, "domstate", id)
		if err != nil {
			return nil, err
		}
		vm.State = strings.TrimSpace(string(state))
		j, err := e.deployment(id)
		if err == nil {
			vm.Managed = true
			err = e.powerOwned(ctx, j, vm.State)
			vm.PowerAllowed = err == nil
		}
		if err != nil {
			vm.BlockedReason = err.Error()
		}
		out = append(out, vm)
	}
	return out, nil
}
func (e *Engine) Power(ctx context.Context, requestID, id, action string) (Operation, error) {
	if !identifier.MatchString(requestID) || !uuidPattern.MatchString(id) {
		return Operation{}, errors.New("invalid request or VM ID")
	}
	switch action {
	case "start", "shutdown", "force-stop":
	default:
		return Operation{}, errors.New("unsupported power action")
	}
	lock, err := e.lock(ctx)
	if err != nil {
		return Operation{}, err
	}
	defer unlock(lock)
	digest := id + ":" + action
	if old, err := e.load(requestID); err == nil {
		if old.Kind != "power" || old.Digest != digest {
			return Operation{}, errors.New("request ID already used with different input")
		}
		return e.reconcile(ctx, old)
	} else if !errors.Is(err, os.ErrNotExist) {
		return Operation{}, err
	}
	owner, err := e.deployment(id)
	if err != nil {
		return Operation{}, err
	}
	state, err := e.virsh(ctx, "domstate", id)
	if err != nil {
		return Operation{}, err
	}
	current := strings.TrimSpace(string(state))
	if (current == "paused" || current == "crashed") && action != "force-stop" {
		return Operation{}, errors.New("VM is " + current + "; force stop it, then start it again")
	}
	if err = e.powerOwned(ctx, owner, current); err != nil {
		return Operation{}, err
	}
	j := owner
	j.Operation = Operation{ID: requestID, VMID: id, Kind: "power", Status: "running", Stage: action, Progress: 20}
	j.Digest = digest
	if err = e.save(j); err != nil {
		return j.Operation, err
	}
	if (action == "start" && current == "shut off") || (action != "start" && current != "shut off") {
		command := action
		if command == "force-stop" {
			command = "destroy"
		}
		_, err = e.virsh(ctx, command, id)
	}
	if err != nil {
		j.Status = "needs_attention"
		j.Error = "power outcome uncertain; refresh observation before a new recovery request"
	} else {
		j.Status = "completed"
		j.Progress = 100
		if action == "shutdown" && current == "running" {
			j.Stage = "shutdown_requested"
		} else {
			j.Stage = "command_completed"
		}
	}
	saveErr := e.save(j)
	if saveErr != nil {
		return j.Operation, saveErr
	}
	return j.Operation, err
}

// RemoveSeed is called only after the caller verifies Controller readiness. It
// removes bootstrap secrets, never the VM's writable disk. Repeated calls are safe.
func (e *Engine) RemoveSeed(ctx context.Context, id string) error {
	lock, err := e.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(lock)
	j, err := e.deployment(id)
	if err != nil {
		return err
	}
	if err = e.owned(ctx, j); err != nil {
		return err
	}
	for _, live := range []bool{false, true} {
		args := []string{"dumpxml", id}
		if !live {
			args = append(args, "--inactive")
		}
		b, err := e.virsh(ctx, args...)
		if err != nil {
			return err
		}
		var d domainXML
		if err = xml.Unmarshal(b, &d); err != nil {
			return err
		}
		for _, disk := range d.Devices.Disks {
			if disk.Device == "cdrom" && disk.Source.File != "" {
				args = []string{"change-media", id, disk.Target.Dev, "--eject"}
				if live {
					state, err := e.virsh(ctx, "domstate", id)
					if err != nil {
						return err
					}
					if strings.TrimSpace(string(state)) == "shut off" {
						continue
					}
					args = append(args, "--live")
				} else {
					args = append(args, "--config")
				}
				if _, err = e.virsh(ctx, args...); err != nil {
					return err
				}
			}
		}
	}
	path := filepath.Join(filepath.Dir(j.Disk), "seed.iso")
	if err = os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	seedDir := filepath.Join(e.config.StateDir, id+"-seed")
	for _, name := range []string{"user-data", "meta-data", "network-config"} {
		if err = os.Remove(filepath.Join(seedDir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err = os.Remove(seedDir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Check both running and persistent assignments; a pathname is not proof that
// another libvirt domain has not been attached to the same writable image.
// ErrOwnershipUnconfirmed means a libvirt query failed, as during a restart, so VM state or another
// domain's storage could not be confirmed. It is transient: callers keep the operation and retry
// rather than fail it. Only a query that succeeds and shows a conflict is a definite refusal.
var ErrOwnershipUnconfirmed = errors.New("cannot confirm VM or domain storage state")

func (e *Engine) exclusiveDisk(ctx context.Context, j journal) error {
	return e.exclusiveDisks(ctx, j, []string{j.Disk})
}

func (e *Engine) exclusiveDisks(ctx context.Context, j journal, paths []string) error {
	owned := make([]os.FileInfo, len(paths))
	for i, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			return err
		}
		if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Nlink != 1 {
			return errors.New("owned disk has unsupported hardlink aliases")
		}
		owned[i] = info
	}
	ids, err := e.virsh(ctx, "list", "--all", "--uuid")
	if err != nil {
		return errors.Join(ErrOwnershipUnconfirmed, err)
	}
	if len(strings.Fields(string(ids))) > 256 {
		return errors.New("VM ownership observation limit exceeded")
	}
	for _, id := range strings.Fields(string(ids)) {
		if id == j.VMID {
			continue
		}
		if !uuidPattern.MatchString(id) {
			return errors.New("invalid observed VM identity")
		}
		for _, args := range [][]string{{"dumpxml", id}, {"dumpxml", id, "--inactive"}} {
			b, err := e.virsh(ctx, args...)
			if err != nil {
				return errors.Join(ErrOwnershipUnconfirmed, fmt.Errorf("domain %s definition cannot be read: %w", id, err))
			}
			files, err := domainDiskSourceFiles(b)
			if err != nil {
				// libvirt answered; a definition Core cannot parse will not parse on a retry.
				return fmt.Errorf("domain %s definition cannot be inspected for exclusive ownership: %w", id, err)
			}
			for _, head := range files {
				otherHead, statErr := os.Stat(head)
				if errors.Is(statErr, os.ErrNotExist) {
					continue
				}
				if statErr != nil {
					return errors.New("other domain disk cannot be inspected for exclusive ownership")
				}
				for _, own := range owned {
					if os.SameFile(own, otherHead) {
						return errors.New("another domain backing chain references the appliance disk; local control blocked")
					}
				}
				chain, err := imageChainFiles(ctx, head)
				if err != nil {
					return errors.New("other domain backing chain cannot be inspected for exclusive ownership")
				}
				for _, path := range chain {
					other, err := os.Stat(path)
					if err != nil {
						return errors.New("other domain disk cannot be inspected for exclusive ownership")
					}
					for _, own := range owned {
						if os.SameFile(own, other) {
							return errors.New("another domain backing chain references the appliance disk; local control blocked")
						}
					}
				}
			}
		}
	}
	return nil
}

func domainDiskSourceFiles(b []byte) ([]string, error) {
	decoder := xml.NewDecoder(bytes.NewReader(b))
	diskDepth, depth := 0, 0
	diskDevice := ""
	var files []string
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return files, nil
		}
		if err != nil {
			return nil, err
		}
		switch element := token.(type) {
		case xml.StartElement:
			depth++
			if element.Name.Local == "disk" {
				diskDepth, diskDevice = depth, "disk"
				for _, attr := range element.Attr {
					if attr.Name.Local == "device" {
						diskDevice = attr.Value
					}
				}
			}
			if diskDepth != 0 && diskDevice == "disk" && element.Name.Local == "source" {
				for _, attr := range element.Attr {
					if (attr.Name.Local == "file" || attr.Name.Local == "dev") && filepath.IsAbs(attr.Value) {
						files = append(files, filepath.Clean(attr.Value))
					}
				}
			}
		case xml.EndElement:
			if element.Name.Local == "disk" && depth == diskDepth {
				diskDepth, diskDevice = 0, ""
			}
			depth--
		}
	}
}

func imageChainFiles(ctx context.Context, head string) ([]string, error) {
	b, err := run(ctx, "qemu-img", "info", "--force-share", "--backing-chain", "--output=json", head)
	if err != nil {
		return nil, err
	}
	layers, err := parseImageChain(head, b)
	if err != nil {
		return nil, err
	}
	paths := make([]string, len(layers))
	for i, layer := range layers {
		paths[i] = layer.Path
	}
	return paths, nil
}

// createDiskDir makes a VM folder, or takes one that is already there and empty; a folder that
// holds anything is refused.
func createDiskDir(path string) error {
	if err := os.Mkdir(path, 0711); errors.Is(err, os.ErrExist) {
		if busy, busyErr := vmFolderBusy(path); busyErr != nil || busy {
			return errors.Join(err, busyErr)
		}
		return nil
	} else if err != nil {
		return err
	}
	// The service's UMask=0077 must not remove QEMU's directory traversal.
	return os.Chmod(path, 0711)
}

// removeEmptyVMFolder removes a VM folder that holds nothing; any other folder, or something that
// is not a folder, stays.
func removeEmptyVMFolder(path string) error {
	err := syscall.Rmdir(path)
	if err == nil {
		return syncManagedDir(filepath.Dir(path))
	}
	for _, kept := range []error{syscall.ENOENT, syscall.ENOTEMPTY, syscall.EEXIST, syscall.ENOTDIR} {
		if errors.Is(err, kept) {
			return nil
		}
	}
	return err
}
