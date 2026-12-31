// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"

	"github.com/nexvirtualization/nex/internal/appruntime"
	appspec "github.com/nexvirtualization/nex/internal/apps"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func appHardwarePolicyDigest(m protocol.ClusterMembership) string {
	hardware := map[string][]protocol.AppHardware{}
	for _, app := range copyClusterApps(m.Apps).Applications {
		if len(app.Settings.Hardware) > 0 {
			hardware[app.ID] = app.Settings.Hardware
		}
	}
	b, _ := json.Marshal(struct {
		Cluster, Master string
		Generation      uint64
		HA              *protocol.ClusterHA
		Hardware        map[string][]protocol.AppHardware
	}{m.ClusterID, m.MasterHostID, m.Generation, m.HA, hardware})
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

// appHardwareService is one service's hardware: the application's own devices on their host,
// and the HA policy's choices for its other hosts.
type appHardwareService struct {
	Home     protocol.AppHardware
	Fallback []protocol.HAApplicationHardwareHost
	Avoid    []string
}

func appHardwareMappings(m protocol.ClusterMembership, app protocol.Application) map[string]appHardwareService {
	out := map[string]appHardwareService{}
	for _, h := range app.Settings.Hardware {
		out[h.Service] = appHardwareService{Home: h}
	}
	if m.HA != nil {
		for _, p := range m.HA.Policies {
			for _, a := range p.ApplicationHardware {
				if svc, ok := out[a.Service]; ok && a.ApplicationID == app.ID {
					svc.Fallback, svc.Avoid = a.Hosts, p.Placement.AvoidHostIDs
					out[a.Service] = svc
				}
			}
		}
	}
	return out
}

// entry is what the service gets on host: its own devices on the device host, the policy's
// choice on a host the policy names, and no hardware anywhere else.
func (svc appHardwareService) entry(host string) protocol.HAApplicationHardwareHost {
	if host == svc.Home.HostID {
		return protocol.HAApplicationHardwareHost{HostID: host, Mode: protocol.AppHardwareDevices, Devices: svc.Home.Devices, USBDevices: svc.Home.USBDevices}
	}
	for _, h := range svc.Fallback {
		if h.HostID == host {
			return h
		}
	}
	return protocol.HAApplicationHardwareHost{HostID: host, Mode: protocol.AppHardwareNone}
}

// hosts are the hosts with an explicit choice: the device host, then those the policy names.
func (svc appHardwareService) hosts() []string {
	hosts := []string{svc.Home.HostID}
	for _, h := range svc.Fallback {
		if h.HostID != svc.Home.HostID {
			hosts = append(hosts, h.HostID)
		}
	}
	return hosts
}

func appHardwareHost(m protocol.ClusterMembership, app protocol.Application, service, host string) (protocol.HAApplicationHardwareHost, bool) {
	svc, ok := appHardwareMappings(m, app)[service]
	if !ok || slices.Contains(svc.Avoid, host) {
		return protocol.HAApplicationHardwareHost{}, false
	}
	if !copyClusterApps(m.Apps).HostEnabled(host) || len(app.Settings.HostIDs) > 0 && !slices.Contains(app.Settings.HostIDs, host) {
		return protocol.HAApplicationHardwareHost{}, false
	}
	member, ok := clusterMemberByID(m, host)
	if !ok || member.Status != "ready" {
		return protocol.HAApplicationHardwareHost{}, false
	}
	h := svc.entry(host)
	return h, h.Mode != protocol.AppHardwareDisallow
}

// appHardwareClaims are the device claims a host's entry makes for one service.
func appHardwareClaims(appID, service string, h protocol.HAApplicationHardwareHost) []vmhost.AppHardwareClaim {
	var claims []vmhost.AppHardwareClaim
	for _, d := range h.Devices {
		claims = append(claims, vmhost.AppHardwareClaim{ApplicationID: appID, Service: service, Device: d})
	}
	for _, u := range h.USBDevices {
		claims = append(claims, vmhost.AppHardwareClaim{ApplicationID: appID, Service: service, USB: vmhost.NewAppUSBClaim(u)})
	}
	return claims
}

// Structural admission is also used on app updates, scaling, removal and move commits.
func validateAppHardware(m protocol.ClusterMembership) error {
	reserved := map[string]string{}
	for _, app := range copyClusterApps(m.Apps).Applications {
		services := appHardwareMappings(m, app)
		if len(services) == 0 {
			continue
		}
		pkg, err := appsParseExisting(app.Compose)
		if err != nil {
			return err
		}
		if app.Settings.Copies != 1 {
			return errors.New("application hardware requires exactly one copy")
		}
		for name, svc := range services {
			if !slices.Contains(pkg.Services, name) {
				return fmt.Errorf("hardware service %s does not exist", name)
			}
			if _, ok := clusterMemberByID(m, svc.Home.HostID); !ok {
				return fmt.Errorf("hardware service %s names an unknown host", name)
			}
			for _, host := range svc.hosts() {
				for _, c := range appHardwareClaims(app.ID, name, svc.entry(host)) {
					key, owner := host+"/"+c.Key(), app.ID+"/"+name
					if other, ok := reserved[key]; ok && other != owner {
						return errors.New("a device is mapped to more than one application service")
					}
					reserved[key] = owner
				}
			}
		}
		if err = appHardwareReachCheck(m, app, nil); err != nil {
			return err
		}
	}
	return nil
}

// appHardwareProjection includes retained logical claims separately from grants: an omitted
// grant revokes future creates but never proves an existing native consumer has gone.
type appHardwareProjection struct {
	HostID    string                    `json:"host_id"`
	Authority string                    `json:"authority"`
	Version   vmhost.AppHardwareVersion `json:"version"`
	appruntime.Projection
}

func appHardwareProjectionPath(dir string) string {
	return filepath.Join(dir, vmhost.JournalDir, "apps-runtime.json")
}

type appHardwareImageUpdater interface {
	CheckApplicationHardware(context.Context) error
	PrepareApplicationHardware(context.Context) error
}

func appHardwareWired() bool {
	b, err := os.ReadFile("/etc/docker/daemon.json")
	if err != nil {
		return false
	}
	var cfg struct {
		Default  string `json:"default-runtime"`
		Runtimes map[string]struct {
			Path string `json:"path"`
		} `json:"runtimes"`
	}
	if json.Unmarshal(b, &cfg) != nil || cfg.Default != "nex-app" || cfg.Runtimes["nex-app"].Path != "/usr/lib/nex/nex-app-runc" {
		return false
	}
	for _, path := range []string{cfg.Runtimes["nex-app"].Path, "/usr/lib/nex/nex-core-agent", "/usr/sbin/runc"} {
		st, e := os.Stat(path)
		if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0111 == 0 {
			return false
		}
	}
	u, ok := currentImageUpdater().(appHardwareImageUpdater)
	if !ok {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), imageCheckDeadline)
	defer cancel()
	return u.CheckApplicationHardware(ctx) == nil
}

func appHardwarePrepare(ctx context.Context) error {
	u, ok := currentImageUpdater().(appHardwareImageUpdater)
	if !ok {
		return errors.New("application hardware requires the Core image updater; upgrade Core and its fallback image before retrying")
	}
	return u.PrepareApplicationHardware(ctx)
}

var appHardwareRead = runtimeRead
var appHardwareResolve = vmhost.ResolveAppClaim

// appRuntimeDevice is a claim's native node as the runtime adapter grants it.
func appRuntimeDevice(c vmhost.AppHardwareClaim, n vmhost.AppCharDevice) appruntime.Device {
	d := appruntime.Device{Path: n.Path, Major: int64(n.Major), Minor: int64(n.Minor), PCIAddress: n.PCIAddress, Driver: n.Driver, Access: "rw"}
	if c.USB != (vmhost.AppUSBClaim{}) {
		d.USB = c.Key()
	}
	return d
}

// appRuntimeDeviceKey is the claim key (vmhost.AppHardwareClaim.Key) a granted node belongs to.
func appRuntimeDeviceKey(d appruntime.Device) string {
	if d.USB != "" {
		return d.USB
	}
	return d.PCIAddress
}

var appHardwareAvailable = appHardwareWired

func appHardwareApply(ctx context.Context, s *Store, req protocol.AppHardwarePeerRequest) (protocol.AppHardwarePeerResult, error) {
	result := protocol.AppHardwarePeerResult{Capability: protocol.AppHardwareCapability}
	if !appHardwareAvailable() {
		return result, errors.New("Core application hardware is unavailable; finish the Core update and upgrade its fallback image, then verify the application runtime is installed")
	}
	m, err := appHardwareMembership(s)
	if err != nil {
		return result, err
	}
	if req.ClusterID != m.ClusterID || req.MasterHostID != m.MasterHostID || req.Generation != m.Generation || req.PolicyDigest != appHardwarePolicyDigest(m) {
		return result, errors.New("application hardware authority or policy digest is stale; replicate and retry")
	}
	// Check requests also reserve the compatibility floor before a policy save.
	// Empty cleanup on an ordinary hardware-free host creates no intent.
	if req.Check || len(req.Grants) > 0 {
		if err := appHardwarePrepare(ctx); err != nil {
			return result, err
		}
	}
	var claims []vmhost.AppHardwareClaim
	projection := appruntime.Projection{NodeID: req.NodeID}
	if len(req.Grants) > 4096 {
		return result, errors.New("too many hardware grants")
	}
	for _, g := range req.Grants {
		if !protocol.ValidAppID(g.ApplicationID) || g.Service == "" || len(g.Service) > 63 {
			return result, errors.New("invalid application hardware grant identity")
		}
		grant := appruntime.Grant{AppID: g.ApplicationID, Service: g.Service, Revision: g.Revision, Digest: g.Digest, Token: g.Token, SwarmServiceID: g.SwarmServiceID}
		app, ok := copyClusterApps(m.Apps).Application(g.ApplicationID)
		if !req.Check {
			h, allowed := appHardwareHost(m, app, g.Service, s.State.HostID)
			expected := appHardwareRender(m, app)[g.Service]
			if g.Digest != expected.Digest || g.Token != expected.Token {
				return result, errors.New("hardware grant digest/token differs from committed service")
			}
			if !ok || !allowed || g.Revision != strconv.FormatUint(app.Revision, 10) || !slices.Equal(h.Devices, g.Devices) || !reflect.DeepEqual(h.USBDevices, g.USBDevices) {
				return result, errors.New("hardware grant differs from committed mapping")
			}
		}
		if !req.Check {
			grant.SwarmServiceName = app.StackName() + "_" + appspec.RenderedServiceName(app.ID, g.Service)
		}
		// One service's missing device must not withdraw the other services' grants on this host.
		var granted []vmhost.AppHardwareClaim
		var resolveErr error
		for _, c := range appHardwareClaims(g.ApplicationID, g.Service, protocol.HAApplicationHardwareHost{Devices: g.Devices, USBDevices: g.USBDevices}) {
			nodes, err := appHardwareResolve("", c)
			if err != nil {
				resolveErr = err
				break
			}
			granted = append(granted, c)
			for _, n := range nodes {
				grant.Devices = append(grant.Devices, appRuntimeDevice(c, n))
			}
		}
		if resolveErr != nil {
			if req.Check {
				return result, resolveErr
			}
			message := resolveErr.Error()
			if len(message) > 512 {
				message = message[:512]
			}
			result.Refused = append(result.Refused, protocol.AppHardwareRefusal{ApplicationID: g.ApplicationID, Service: g.Service, Error: message})
			continue
		}
		claims = append(claims, granted...)
		projection.Grants = append(projection.Grants, grant)
	}
	managed := filepath.Join(s.dir, vmhost.JournalDir)
	if err = os.MkdirAll(managed, 0700); err != nil {
		return result, err
	}
	if req.Check {
		if err = vmhost.NewManaged(managed).CheckAppHardwareClaims(ctx, "", claims); err != nil {
			return result, err
		}
		result.Digest = req.PolicyDigest
		return result, nil
	}
	engine := vmhost.NewManaged(managed)
	old, err := engine.AppHardwareClaims(ctx)
	if err != nil {
		return result, err
	}
	if old.Version.Revision == 0 && len(req.Grants) == 0 {
		result.Digest = req.PolicyDigest
		return result, nil
	}
	// Initialize once, before any runtime grant can exist. Never reconstruct a missing
	// journal after activation: absence then cannot establish consumer release.
	claimsPath := filepath.Join(managed, "apps-runtime-containers.json")
	if old.Version.Revision == 0 {
		if err = appHardwareInitialize(claimsPath, []byte("{}")); err != nil {
			return result, err
		}
		if err = appHardwareInitialize(filepath.Join(managed, "apps-runtime-releasing.json"), []byte("[]")); err != nil {
			return result, err
		}
	}

	var removed []vmhost.AppHardwareClaim
	if old.Version.Revision != 0 {
		err = engine.WithAppHardwareClaims(ctx, old.Version, func(p vmhost.AppHardwareProjection) error {
			var consumers map[string]appruntime.Grant
			if e := appHardwareRead(claimsPath, &consumers); e != nil {
				return e
			}
			if consumers == nil {
				return errors.New("invalid runtime consumer journal")
			}
			for _, c := range p.Claims {
				if slices.Contains(claims, c) {
					continue
				}
				// A still-mapped reservation cannot be released merely because a service ID
				// was unavailable in this request. Old grants may still authorize its create.
				app, _ := copyClusterApps(m.Apps).Application(c.ApplicationID)
				if svc, mapped := appHardwareMappings(m, app)[c.Service]; mapped && slices.Contains(appHardwareClaims(app.ID, c.Service, svc.entry(s.State.HostID)), c) {
					continue
				}
				held := false
				for _, g := range consumers {
					for _, d := range g.Devices {
						if appRuntimeDeviceKey(d) == c.Key() {
							held = true
						}
					}
				}
				if !held {
					removed = append(removed, c)
				}
			}
			// Fence the gap between this positive consumer check and the CAS install.
			// A newly committed/re-added mapping cannot create against released claims.
			var blocked []string
			if e := appHardwareRead(filepath.Join(managed, "apps-runtime-releasing.json"), &blocked); e != nil {
				return e
			}
			if blocked == nil {
				return errors.New("invalid runtime release journal")
			}
			for _, c := range removed {
				if !slices.Contains(blocked, c.Key()) {
					blocked = append(blocked, c.Key())
				}
			}
			return appHardwareWrite(filepath.Join(managed, "apps-runtime-releasing.json"), blocked)
		})
		if err != nil {
			return result, err
		}
	}
	installed, err := engine.InstallAppHardwareClaims(ctx, "", old.Version, old.Version.Revision+1, claims, removed)
	if err != nil {
		return result, err
	}
	err = engine.WithAppHardwareClaims(ctx, installed.Version, func(_ vmhost.AppHardwareProjection) error {
		// Recheck the replicated record after reservation and before publication.
		current, e := appHardwareMembership(s)
		if e != nil || appHardwarePolicyDigest(current) != req.PolicyDigest {
			return errors.New("hardware authority changed during publication")
		}
		if e = appHardwareWrite(appHardwareProjectionPath(s.dir), appHardwareProjection{s.State.HostID, req.PolicyDigest, installed.Version, projection}); e != nil {
			return e
		}
		return appHardwareWrite(filepath.Join(managed, "apps-runtime-releasing.json"), []string{})
	})
	result.Digest = req.PolicyDigest
	return result, err
}
func appHardwareWrite(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".app-hardware-")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(name, path)
	}
	if err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// appHardwareRefused is a publication the host accepted except for these services.
type appHardwareRefused []protocol.AppHardwareRefusal

func (r appHardwareRefused) Error() string {
	return fmt.Sprintf("hardware for %s/%s is unavailable: %s", r[0].ApplicationID, r[0].Service, r[0].Error)
}

func (r appHardwareRefused) refuses(appID, service string) bool {
	return slices.ContainsFunc(r, func(x protocol.AppHardwareRefusal) bool { return x.ApplicationID == appID && x.Service == service })
}

func appHardwareResult(result protocol.AppHardwarePeerResult, err error) error {
	if err == nil && len(result.Refused) > 0 {
		return appHardwareRefused(result.Refused)
	}
	return err
}

func appHardwareRequest(m protocol.ClusterMembership) protocol.AppHardwarePeerRequest {
	return protocol.AppHardwarePeerRequest{ClusterID: m.ClusterID, MasterHostID: m.MasterHostID, Generation: m.Generation, PolicyDigest: appHardwarePolicyDigest(m)}
}

var appHardwareCall = func(ctx context.Context, s *Store, host string, req protocol.AppHardwarePeerRequest) error {
	ctx, cancel := context.WithTimeout(ctx, clusterAppsHostTimeout)
	defer cancel()
	if host == s.State.HostID {
		return appHardwareResult(appHardwareApply(ctx, s, req))
	}
	client, origin, err := appsPeer(s, host)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	b, _ := json.Marshal(req)
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+clusterAppsPath+"hardware", bytes.NewReader(b))
	if err != nil {
		return err
	}
	r.Header.Set("Content-Type", "application/json")
	response, err := client.Do(r)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return appsPeerRefusal(host, response)
	}
	var got protocol.AppHardwarePeerResult
	if err = json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&got); err != nil {
		return err
	}
	if got.Capability != protocol.AppHardwareCapability || got.Digest != req.PolicyDigest {
		return errors.New("peer does not acknowledge application hardware contract")
	}
	return appHardwareResult(got, nil)
}

func serveAppHardwarePeer(s *Store, w http.ResponseWriter, r *http.Request) {
	var req protocol.AppHardwarePeerRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	if dec.Decode(&req) != nil {
		http.Error(w, "invalid hardware projection", 400)
		return
	}
	result, err := appHardwareApply(r.Context(), s, req)
	if err != nil {
		http.Error(w, err.Error(), 409)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}

// appHardwareCheck preflights new claims and newly allowed explicit host choices.
// Unchanged hosts and removal-only edits need no live check.
func appHardwareCheck(ctx context.Context, s *Store, current, proposed protocol.ClusterMembership) error {
	if err := validateAppHardware(proposed); err != nil {
		return err
	}
	grants := map[string][]protocol.AppHardwarePeerGrant{}
	checkHosts := map[string]bool{}
	var changed []protocol.Application
	for _, app := range copyClusterApps(proposed.Apps).Applications {
		old, _ := copyClusterApps(current.Apps).Application(app.ID)
		appChanged := false
		for name, svc := range appHardwareMappings(proposed, app) {
			for _, id := range svc.hosts() {
				h, allowed := appHardwareHost(proposed, app, name, id)
				if !allowed {
					continue
				}
				grants[id] = append(grants[id], protocol.AppHardwarePeerGrant{ApplicationID: app.ID, Service: name, Devices: h.Devices, USBDevices: h.USBDevices})
				before, allowed := appHardwareHost(current, old, name, id)
				if !allowed {
					checkHosts[id], appChanged = true, true
				}
				oldClaims := appHardwareClaims(app.ID, name, before)
				for _, claim := range appHardwareClaims(app.ID, name, h) {
					if !slices.Contains(oldClaims, claim) {
						checkHosts[id], appChanged = true, true
					}
				}
			}
		}
		if appChanged {
			changed = append(changed, app)
		}
	}
	// Retained mappings and the compatibility intent already hold the master
	// floor. Removals and unrelated edits need no live destination preflight.
	if len(changed) == 0 {
		return nil
	}
	if err := appHardwarePrepare(ctx); err != nil {
		return err
	}
	facts := appsFacts(s, proposed, copyClusterApps(proposed.Apps), "")
	for _, app := range changed {
		if err := appHardwareReachCheck(proposed, app, appspec.Reach(app.Settings, facts)); err != nil {
			return err
		}
	}
	// Resolve all proposed reservations together, including unchanged services on a
	// changed host: distinct USB selectors can refer to the same physical device.
	for host := range checkHosts {
		req := appHardwareRequest(current)
		req.Check = true
		req.Grants = grants[host]
		if err := appHardwareCall(ctx, s, host, req); err != nil {
			return fmt.Errorf("hardware host %s: %w", host, err)
		}
	}
	return nil
}

// Network facts are read at admission and publication, never inside runtime's operations lock.
func appHardwareReachCheck(m protocol.ClusterMembership, app protocol.Application, reach []string) error {
	for svc := range appHardwareMappings(m, app) {
		if !slices.ContainsFunc(m.Members, func(member protocol.ClusterMember) bool {
			_, allowed := appHardwareHost(m, app, svc, member.HostID)
			return allowed && (reach == nil || slices.Contains(reach, member.HostID))
		}) {
			return fmt.Errorf("hardware service %s has no host it may run on", svc)
		}
	}
	return nil
}

// Publish the whole current set even for stopped applications or missing service IDs.
// An empty identity revokes creates while retaining the mapped device reservation.
func appHardwareGrants(ctx context.Context, m protocol.ClusterMembership, host string, facts appspec.ClusterFacts) []protocol.AppHardwarePeerGrant {
	var grants []protocol.AppHardwarePeerGrant
	for _, app := range copyClusterApps(m.Apps).Applications {
		reach := appspec.Reach(app.Settings, facts)
		for svc, h := range appHardwareRender(m, app) {
			mapped, allowed := appHardwareHost(m, app, svc, host)
			if !allowed || reach != nil && !slices.Contains(reach, host) {
				continue
			}
			var id string
			_ = appsDockerJSON(ctx, &id, "service", "inspect", "--format", "{{json .ID}}", app.StackName()+"_"+appspec.RenderedServiceName(app.ID, svc))
			grants = append(grants, protocol.AppHardwarePeerGrant{ApplicationID: app.ID, Service: svc, Digest: h.Digest, Revision: h.Revision, Token: h.Token, SwarmServiceID: id, Devices: mapped.Devices, USBDevices: mapped.USBDevices})
		}
	}
	return grants
}

func appHardwareRender(m protocol.ClusterMembership, app protocol.Application) map[string]appspec.HardwareService {
	out := map[string]appspec.HardwareService{}
	for svc, mapping := range appHardwareMappings(m, app) {
		b, _ := json.Marshal(struct {
			Mapping    appHardwareService
			Master     string
			Generation uint64
		}{mapping, m.MasterHostID, m.Generation})
		digest := fmt.Sprintf("%x", sha256.Sum256(b))
		sum := sha256.Sum256([]byte(app.ID + "/" + svc))
		token := sha256.Sum256([]byte(digest + "/" + app.ID + "/" + svc + "/" + strconv.FormatUint(app.Revision, 10)))
		out[svc] = appspec.HardwareService{Label: fmt.Sprintf("nex.hardware.%x", sum[:12]), Digest: digest, Revision: strconv.FormatUint(app.Revision, 10), Token: fmt.Sprintf("%x", token)}
	}
	return out
}

func appHardwareNodeLabel(ctx context.Context, node, key, value string) error {
	var labels map[string]string
	if err := appsDockerJSON(ctx, &labels, "node", "inspect", "--format", "{{json .Spec.Labels}}", node); err != nil {
		return err
	}
	current, exists := labels[key]
	if value == "" {
		if !exists {
			return nil
		}
		_, err := appsDocker(ctx, nil, "node", "update", "--label-rm", key, node)
		return err
	}
	if exists && current == value {
		return nil
	}
	_, err := appsDocker(ctx, nil, "node", "update", "--label-add", key+"="+value, node)
	return err
}

// Stage only when Docker's currently stored task grant differs. A process restart does not
// zero healthy services. The exact service ID is learned before grants and labels are published.
func appHardwareDeploy(ctx context.Context, s *Store, m protocol.ClusterMembership, app protocol.Application, in appspec.RenderInput, seen appsObservation) (appspec.RenderInput, error) {
	return appHardwareDeployInner(appsMoveFence{ctx: ctx, store: s, membership: m}, false, app, in, seen)
}

// appHardwareDeployFenced runs appHardwareDeploy while rechecking cluster master authority
// immediately before any staging `stack deploy` mutation.
func appHardwareDeployFenced(fence appsMoveFence, app protocol.Application, in appspec.RenderInput, seen appsObservation) (appspec.RenderInput, error) {
	return appHardwareDeployInner(fence, true, app, in, seen)
}

func appHardwareDeployInner(fence appsMoveFence, enforceFence bool, app protocol.Application, in appspec.RenderInput, seen appsObservation) (appspec.RenderInput, error) {
	ctx, s, m := fence.ctx, fence.store, fence.membership
	in.Hardware = appHardwareRender(m, app)
	if len(in.Hardware) == 0 {
		return in, nil
	}
	stage := false
	for svc, h := range in.Hardware {
		var labels map[string]string
		err := appsDockerJSON(ctx, &labels, "service", "inspect", "--format", "{{json .Spec.TaskTemplate.ContainerSpec.Labels}}", app.StackName()+"_"+appspec.RenderedServiceName(app.ID, svc))
		if err != nil || labels[appruntime.LabelToken] != h.Token {
			h.Stage = true
			in.Hardware[svc] = h
			stage = true
		}
	}
	if stage {
		if enforceFence {
			if err := fence.check(); err != nil {
				return in, err
			}
		}
		delete(appsRendered, app.ID)
		rendered, err := appsRender(app, in)
		if err != nil {
			return in, err
		}
		if enforceFence {
			if err := fence.check(); err != nil {
				return in, err
			}
		}
		if err = appsStackDeploy(ctx, appsRegistries(m), rendered, app.StackName()); err != nil {
			return in, err
		}
	}
	for svc, h := range in.Hardware {
		h.Stage = false
		in.Hardware[svc] = h
	}
	facts := appsFacts(s, m, copyClusterApps(m.Apps), "")
	reach := appspec.Reach(app.Settings, facts)
	accepted := map[string]bool{}
	refused := map[string]appHardwareRefused{}
	for host, e := range seen.Hosts {
		if e.State != protocol.AppNodeReady || e.NodeID == "" {
			continue
		}
		req := appHardwareRequest(m)
		req.NodeID = e.NodeID
		req.Grants = appHardwareGrants(ctx, m, host, facts)
		for _, g := range req.Grants {
			if g.ApplicationID == app.ID && g.SwarmServiceID == "" {
				return in, errors.New("could not inspect hardware service identity")
			}
		}
		err := appHardwareCall(ctx, s, host, req)
		var partial appHardwareRefused
		if errors.As(err, &partial) {
			refused[host], err = partial, nil
		}
		accepted[host] = err == nil
	}
	canRun := func(svc, host string) bool {
		_, eligible := appHardwareHost(m, app, svc, host)
		return eligible && accepted[host] && !refused[host].refuses(app.ID, svc) && (reach == nil || slices.Contains(reach, host)) && (in.Reach == nil || slices.Contains(in.Reach, host))
	}
	acknowledged := map[string]int{}
	for host, e := range seen.Hosts {
		if e.State != protocol.AppNodeReady || e.NodeID == "" {
			continue
		}
		for svc, h := range in.Hardware {
			// While its device host can run it, a service runs only there; Swarm moves it
			// back when that host returns.
			home := appHardwareMappings(m, app)[svc].Home.HostID
			value := ""
			if canRun(svc, host) && (host == home || !canRun(svc, home)) {
				value = h.Digest
				acknowledged[svc]++
			}
			if labelErr := appHardwareNodeLabel(ctx, e.NodeID, h.Label, value); labelErr != nil {
				return in, labelErr
			}
		}
	}
	for svc := range in.Hardware {
		if acknowledged[svc] == 0 {
			return in, fmt.Errorf("no host acknowledged current hardware grants for %s", svc)
		}
	}
	return in, nil
}

func appHardwareCleanup(ctx context.Context, s *Store, m protocol.ClusterMembership, seen appsObservation) {
	facts := appsFacts(s, m, copyClusterApps(m.Apps), "")
	for host, e := range seen.Hosts {
		if e.State != protocol.AppNodeReady || e.NodeID == "" {
			continue
		}
		req := appHardwareRequest(m)
		req.NodeID = e.NodeID
		req.Grants = appHardwareGrants(ctx, m, host, facts)
		_ = appHardwareCall(ctx, s, host, req)
	}
}

// Caller holds clusterPeerMu. Members project only a verified current authority
// replica; their local membership contains identity, not the master's settings.
func appHardwareMembershipLocked(s *Store) (protocol.ClusterMembership, error) {
	peer, err := loadClusterPeer(s)
	if err != nil {
		return protocol.ClusterMembership{}, err
	}
	if err = clusterAuthorityWritable(peer); err != nil {
		return peer.Membership, err
	}
	m := peer.Membership
	if m.Valid() != nil {
		return m, errors.New("invalid hardware membership")
	}
	if m.MasterHostID != s.State.HostID {
		stored, e := loadClusterReplicaUnchecked(s)
		if e != nil {
			return m, e
		}
		if !clusterVMReplicaAuthorityCurrent(s, m, stored) {
			return m, errors.New("current verified hardware policy replica is required")
		}
		m = stored.Replica.Membership
	}
	return m, nil
}

func appHardwareMembership(s *Store) (protocol.ClusterMembership, error) {
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	return appHardwareMembershipLocked(s)
}

func appHardwareInitialize(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	e := f.Close()
	if err == nil {
		err = e
	}
	return err
}
