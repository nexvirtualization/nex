// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// Host access settings an operator changes from the host console: the management network, the
// host name, the root password and SSH. Each is the host's own /etc or systemd state; none
// belongs to the Controller. Every command the host runs sits behind a variable, so tests never
// touch the machine they run on.
func (s *Service) registerAccessRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/local/v1/management-network", s.auth(s.managementNetwork))
	m.HandleFunc("POST /api/local/v1/management-network", s.auth(s.changeManagementNetwork))
	m.HandleFunc("PUT /api/local/v1/hostname", s.auth(s.putHostname))
	m.HandleFunc("POST /api/local/v1/root-password", s.auth(s.rootPassword))
	m.HandleFunc("GET /api/local/v1/ssh", s.auth(s.ssh))
	m.HandleFunc("PUT /api/local/v1/ssh", s.auth(s.putSSH))
}

// Hostname

// hostLabel is an RFC 1123 label: the host name is one label, not a domain.
var hostLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// setHostname changes the host's name; a variable for tests.
var setHostname = func(name string) error { return applyHostname("/etc", name, syscall.Sethostname) }

func (s *Service) putHostname(w http.ResponseWriter, r *http.Request) {
	var v struct {
		Name string `json:"name"`
	}
	if !decode(w, r, &v) {
		return
	}
	if !hostLabel.MatchString(v.Name) {
		fail(w, 400, "the host name must be 1–63 letters, digits or hyphens, and not start or end with a hyphen")
		return
	}
	if s.managementChangeApplied() {
		fail(w, 409, "a management network change is waiting to be confirmed; confirm or cancel it before renaming the host")
		return
	}
	handoffAgents.Lock()
	a, err := getHandoffAgent(s.cfg.AgentStateDir)
	handoffAgents.Unlock()
	if err != nil {
		fail(w, 503, "host state unavailable")
		return
	}
	err = agent.RenameClusterHost(a.store, v.Name, func() error { return setHostname(v.Name) })
	if errors.Is(err, agent.ErrClusterHostnameLocked) || errors.Is(err, agent.ErrClusterJoinInFlight) {
		fail(w, 409, err.Error())
		return
	}
	if err != nil {
		fail(w, 500, "the host name could not be changed: "+err.Error())
		return
	}
	reply(w, 200, map[string]string{"hostname": v.Name})
}

// applyHostname writes /etc/hostname and the 127.0.1.1 line of /etc/hosts, each atomically, then
// sets the kernel's name. systemd reads the static name from the file, so no daemon is involved.
func applyHostname(etc, name string, kernel func([]byte) error) error {
	if err := vmhost.AtomicWrite(filepath.Join(etc, "hostname"), []byte(name+"\n"), 0644); err != nil {
		return err
	}
	hosts := filepath.Join(etc, "hosts")
	old, err := os.ReadFile(hosts)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err = vmhost.AtomicWrite(hosts, hostsWithName(string(old), name), 0644); err != nil {
		return err
	}
	return kernel([]byte(name))
}

// hostsWithName points the 127.0.1.1 line at name, adding the line when the file has none.
func hostsWithName(hosts, name string) []byte {
	line, found := "127.0.1.1\t"+name, false
	lines := strings.Split(strings.TrimSuffix(hosts, "\n"), "\n")
	if hosts == "" {
		lines = nil
	}
	for i, l := range lines {
		if f := strings.Fields(l); len(f) > 0 && f[0] == "127.0.1.1" {
			lines[i], found = line, true
		}
	}
	if !found {
		lines = append(lines, line)
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}

// Root password

// chpasswdPath is the tool that sets the password; a variable so a test can point it at a fake.
var chpasswdPath = "/usr/sbin/chpasswd"

var errPasswordRefused = errors.New("the new password was not accepted")

// setRootPassword hands the password to chpasswd on stdin. A colon in the password is fine:
// chpasswd splits the line at the first one, which the fixed "root:" prefix supplies.
func setRootPassword(ctx context.Context, password string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, chpasswdPath)
	cmd.Stdin = strings.NewReader("root:" + password + "\n")
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	cmd.WaitDelay = time.Second
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return fmt.Errorf("%w: %s", errPasswordRefused, strings.TrimSpace(string(out)))
	}
	return err
}

func (s *Service) rootPassword(w http.ResponseWriter, r *http.Request) {
	var v struct {
		Current string `json:"current_password"`
		New     string `json:"new_password"`
	}
	if !decode(w, r, &v) {
		return
	}
	if v.Current == "" || v.New == "" || len(v.New) > 512 || strings.ContainsAny(v.New, "\x00\r\n") {
		fail(w, 400, "the new password must be 1–512 bytes with no line break or NUL")
		return
	}
	if !s.loginGate.Acquire(r.RemoteAddr, time.Now()) {
		fail(w, 429, "password checks are rate limited or busy; retry shortly")
		return
	}
	defer s.loginGate.Release()
	if s.cfg.Authenticate(r.Context(), v.Current) != nil {
		fail(w, 401, "invalid credentials")
		return
	}
	switch err := setRootPassword(r.Context(), v.New); {
	case errors.Is(err, errPasswordRefused):
		fail(w, 400, err.Error())
	case err != nil:
		fail(w, 500, "the root password could not be changed")
	default:
		// Whoever signed in with the old password has to prove the new one.
		s.mu.Lock()
		clear(s.sessions)
		s.mu.Unlock()
		w.WriteHeader(204)
	}
}

// SSH

// systemctl runs one systemctl query or change; a variable for tests. is-enabled and is-active
// report their answer on stdout and a failing exit status for "no", so the output is returned
// whatever the status was.
var systemctl = func(ctx context.Context, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/systemctl", args...).Output()
	return strings.TrimSpace(string(out)), err
}

type sshState struct {
	Enabled bool `json:"enabled"`
	Active  bool `json:"active"`
}

func readSSH(ctx context.Context) (sshState, error) {
	enabled, err1 := systemctl(ctx, "is-enabled", "ssh")
	active, err2 := systemctl(ctx, "is-active", "ssh")
	if (enabled == "" && err1 != nil) || (active == "" && err2 != nil) {
		return sshState{}, errors.New("the SSH service state is unavailable")
	}
	return sshState{Enabled: enabled == "enabled", Active: active == "active"}, nil
}

func (s *Service) ssh(w http.ResponseWriter, r *http.Request) {
	state, err := readSSH(r.Context())
	if err != nil {
		fail(w, 503, err.Error())
		return
	}
	reply(w, 200, state)
}

// putSSH turns SSH on or off. Switching it off from inside an SSH session ends the operator's
// way back in, so the console says it is in one (via_ssh) and Core wants it confirmed.
func (s *Service) putSSH(w http.ResponseWriter, r *http.Request) {
	var v struct {
		Enabled           *bool `json:"enabled"`
		ConfirmDisconnect bool  `json:"confirm_disconnect"`
		ViaSSH            bool  `json:"via_ssh"`
	}
	if !decode(w, r, &v) {
		return
	}
	if v.Enabled == nil {
		fail(w, 400, "enabled is required")
		return
	}
	if !*v.Enabled && v.ViaSSH && !v.ConfirmDisconnect {
		reply(w, 409, map[string]any{"error": "this session is using SSH; turning SSH off ends it and nothing else can reconnect it", "confirm_disconnect_required": true})
		return
	}
	verb := "disable"
	if *v.Enabled {
		verb = "enable"
	}
	if _, err := systemctl(r.Context(), verb, "--now", "ssh"); err != nil {
		fail(w, 500, "SSH could not be changed")
		return
	}
	s.ssh(w, r)
}
