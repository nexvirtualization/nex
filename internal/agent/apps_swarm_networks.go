// SPDX-License-Identifier: AGPL-3.0-only
package agent

// Custom Docker Swarm overlay networks. Durable definitions live on
// the cluster master in ClusterMembership.Apps.SwarmNetworks (replicated in the signed authority
// replica), so a promoted master and a fresh Controller recover every network and attachment.
// The reconciler creates each recorded network with --driver overlay --scope swarm --opt encrypted,
// verifies its effective Docker settings, and tracks deletions in
// ClusterMembership.Apps.SwarmNetworkRemovals until Docker confirms removal.

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	appspec "github.com/nexvirtualization/nex/internal/apps"
	"github.com/nexvirtualization/nex/internal/nexupdate"
	"github.com/nexvirtualization/nex/internal/protocol"
)

const swarmNetworksJoinHeader = "Nex-App-Swarm-Networks"

const swarmNetworksReservePath = "/api/v1/cluster/apps/swarm-networks/reserve"

type appSwarmReserveError struct {
	status int
	detail string
}

func (e appSwarmReserveError) Error() string {
	if e.detail != "" {
		return e.detail
	}
	return fmt.Sprintf("reserve failed (HTTP %d)", e.status)
}

// Keep every installed boot slot on at least state_format 13 before saving custom Swarm networks.
var reserveLocalAppSwarmNetworks = func(ctx context.Context) error {
	updater, ok := currentImageUpdater().(interface {
		PrepareAppSwarmNetworks(context.Context) error
	})
	if !ok {
		return nil
	}
	return updater.PrepareAppSwarmNetworks(ctx)
}

// localAppSwarmNetworksReserved reports whether this host has already opted into state_format 13
// (custom Docker Swarm networks). Default-only clusters that never created a custom Swarm network
// must not silently raise the host rollback floor for internal reconciler flags.
var localAppSwarmNetworksReserved = func() bool {
	updater, ok := currentImageUpdater().(interface{ AppSwarmNetworksReserved() bool })
	if !ok {
		return true
	}
	return updater.AppSwarmNetworksReserved()
}

func isAppSwarmNetworksIncompatible(err error) bool {
	if errors.Is(err, errAppSwarmNetworksMemberIncompatible) {
		return true
	}
	var ne *nexupdate.Error
	return errors.As(err, &ne) && ne.Status == http.StatusConflict && ne.Code == "app_swarm_networks_image_incompatible"
}

var reserveMemberAppSwarmNetworks = func(ctx context.Context, s *Store, member protocol.ClusterMember) error {
	client, err := ClusterMemberPeerClient(s, member.PeerOrigin, member.HostID)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(member.PeerOrigin, "/")+swarmNetworksReservePath, nil)
	if err != nil {
		return err
	}
	reply, err := client.Do(req)
	if err != nil {
		return err
	}
	defer reply.Body.Close()
	if reply.StatusCode != http.StatusNoContent {
		body, _ := io.ReadAll(io.LimitReader(reply.Body, 512))
		return appSwarmReserveError{
			status: reply.StatusCode,
			detail: strings.TrimSpace(strings.ToValidUTF8(string(body), "")),
		}
	}
	return nil
}

func serveAppSwarmNetworksReserve(s *Store, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if _, err := AuthenticateClusterMaster(s, r); err != nil {
		http.Error(w, "peer rejected", http.StatusUnauthorized)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if err := reserveLocalAppSwarmNetworks(ctx); err != nil {
		status := http.StatusInternalServerError
		var refusal *nexupdate.Error
		if errors.As(err, &refusal) && refusal.Status >= 400 {
			status = refusal.Status
		}
		http.Error(w, err.Error(), status)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// appsLocalDockerPool and appsSwarmDefaultPool are Docker's reserved local and Swarm pools;
// custom Swarm overlays with explicit subnets must not overlap either.
var (
	appsLocalDockerPool  = netip.MustParsePrefix("172.30.0.0/16")
	appsSwarmDefaultPool = netip.MustParsePrefix("172.31.0.0/16")
)

func appsCreateSwarmNetwork(ctx context.Context, s *Store, a *protocol.ClusterApps, v protocol.AppsCommand) error {
	if a.Generation != v.ExpectedGeneration {
		return errAppsGenerationChanged
	}
	n := *v.SwarmNetwork
	if len(a.SwarmNetworks) >= protocol.AppMaxSwarmNetworks {
		return fmt.Errorf("a cluster keeps at most %d Docker Swarm networks", protocol.AppMaxSwarmNetworks)
	}
	id := cmp.Or(n.ID, newUUID())
	for _, existing := range a.SwarmNetworks {
		if existing.ID == id {
			return errors.New("a Docker Swarm network with this ID already exists")
		}
		if strings.EqualFold(existing.Name, n.Name) {
			return fmt.Errorf("a Docker Swarm network named %s already exists", existing.Name)
		}
	}
	for _, removing := range a.SwarmNetworkRemovals {
		if removing.ID == id {
			return errors.New("a Docker Swarm network with this ID is still being removed")
		}
		if strings.EqualFold(removing.Name, n.Name) {
			return fmt.Errorf("Docker Swarm network %s is still being removed; try again when removal finishes", removing.Name)
		}
	}
	var lanNetworks []appspec.LANFacts
	if s != nil {
		if membership, err := Membership(s); err == nil {
			lanNetworks, _ = appsLANNetworks(s, membership)
			appsUsedAddresses(lanNetworks, *a, "")
		}
	}
	if err := appsSwarmSubnetConflicts(n, a.SwarmNetworks, a.SwarmNetworkRemovals, lanNetworks); err != nil {
		return err
	}
	n.ID = id
	n.CreatedAt = time.Now().UTC()
	a.SwarmNetworks = append(a.SwarmNetworks, n)
	return nil
}

func appsRemoveSwarmNetwork(a *protocol.ClusterApps, v protocol.AppsCommand) error {
	if slices.ContainsFunc(a.SwarmNetworkRemovals, func(x protocol.AppSwarmNetwork) bool { return x.ID == v.SwarmNetworkID }) {
		return errAppsUnchanged
	}
	i := slices.IndexFunc(a.SwarmNetworks, func(x protocol.AppSwarmNetwork) bool { return x.ID == v.SwarmNetworkID })
	if i < 0 {
		return errAppsUnchanged
	}
	if a.Generation != v.ExpectedGeneration {
		return errAppsGenerationChanged
	}
	if user, kept := appsSwarmNetworkUser(a, v.SwarmNetworkID); user != "" {
		if kept {
			return fmt.Errorf("cannot remove Docker Swarm network %s while kept application %s references it; reinstall it onto another network or delete its kept data first", a.SwarmNetworks[i].Name, user)
		}
		return fmt.Errorf("cannot remove Docker Swarm network %s while application %s uses it", a.SwarmNetworks[i].Name, user)
	}
	removed := a.SwarmNetworks[i]
	a.SwarmNetworks = slices.Delete(a.SwarmNetworks, i, i+1)
	a.SwarmNetworkRemovals = append(a.SwarmNetworkRemovals, removed)
	return nil
}

// appsSwarmNetworkUser names an installed, removing, or kept application attached to networkID.
func appsSwarmNetworkUser(a *protocol.ClusterApps, networkID string) (name string, kept bool) {
	if a == nil {
		return "", false
	}
	uses := func(app protocol.Application) bool {
		return app.Settings.PrimaryNetwork == networkID ||
			slices.ContainsFunc(app.Settings.SwarmNetworks, func(att protocol.AppSwarmAttachment) bool { return att.NetworkID == networkID }) ||
			slices.ContainsFunc(app.PreviousSwarmNetworks, func(att protocol.AppSwarmAttachment) bool { return att.NetworkID == networkID })
	}
	for _, app := range a.Applications {
		if uses(app) {
			return app.Settings.Name, false
		}
	}
	for _, r := range a.Removals {
		if uses(r.Application) {
			return r.Application.Settings.Name, false
		}
	}
	for _, k := range a.Kept {
		if uses(k.Application) {
			return k.Application.Settings.Name, true
		}
	}
	return "", false
}

func appsSwarmSubnetConflicts(n protocol.AppSwarmNetwork, existing, removing []protocol.AppSwarmNetwork, lans []appspec.LANFacts) error {
	if n.Subnet == "" {
		return nil
	}
	sub, err := netip.ParsePrefix(n.Subnet)
	if err != nil {
		return err
	}
	if sub.Overlaps(appsLocalDockerPool) {
		return fmt.Errorf("subnet %s overlaps Docker's local bridge pool (%s)", sub, appsLocalDockerPool)
	}
	if sub.Overlaps(appsSwarmDefaultPool) {
		return fmt.Errorf("subnet %s overlaps Docker Swarm's automatic address pool (%s)", sub, appsSwarmDefaultPool)
	}
	for _, other := range existing {
		if other.Subnet == "" {
			continue
		}
		if oSub, err := netip.ParsePrefix(other.Subnet); err == nil && sub.Overlaps(oSub) {
			return fmt.Errorf("subnet %s overlaps Docker Swarm network %s (%s)", sub, other.Name, oSub)
		}
	}
	for _, other := range removing {
		if other.Subnet == "" {
			continue
		}
		if oSub, err := netip.ParsePrefix(other.Subnet); err == nil && sub.Overlaps(oSub) {
			return fmt.Errorf("subnet %s overlaps removing Docker Swarm network %s (%s)", sub, other.Name, oSub)
		}
	}
	for _, lan := range lans {
		if lan.Prefix != "" {
			if lSub, err := netip.ParsePrefix(lan.Prefix); err == nil && sub.Overlaps(lSub) {
				return fmt.Errorf("subnet %s overlaps cluster network %s (%s)", sub, lan.Name, lSub)
			}
		}
		for _, used := range lan.Used {
			if uSub, err := netip.ParsePrefix(used); err == nil {
				masked := uSub.Masked()
				if sub.Overlaps(masked) {
					return fmt.Errorf("subnet %s overlaps cluster network %s (%s)", sub, lan.Name, masked)
				}
			}
		}
	}
	return nil
}

// appsSwarmNetworkBlock returns the first custom Swarm network error affecting app, or "".
func appsSwarmNetworkBlock(app protocol.Application, errs map[string]string) string {
	if len(errs) == 0 {
		return ""
	}
	for _, att := range app.Settings.SwarmNetworks {
		if msg := errs[att.NetworkID]; msg != "" {
			return msg
		}
	}
	return ""
}

// appsSwarmNetworksReported projects recorded and removing custom Swarm networks with their live
// observed state. A network is reported ready only when the latest pass verified it in Docker.
func appsSwarmNetworksReported(networks, removals []protocol.AppSwarmNetwork, seen appsObservation) []protocol.AppSwarmNetworkStatus {
	if len(networks) == 0 && len(removals) == 0 {
		return nil
	}
	out := make([]protocol.AppSwarmNetworkStatus, 0, len(networks)+len(removals))
	for _, n := range networks {
		st := protocol.AppSwarmNetworkStatus{
			ID:         n.ID,
			Name:       n.Name,
			Internal:   n.Internal,
			Attachable: n.Attachable,
			MTU:        n.MTU,
			Subnet:     n.Subnet,
			Gateway:    n.Gateway,
			IPRange:    n.IPRange,
			Labels:     n.Labels,
			CreatedAt:  n.CreatedAt,
			State:      protocol.AppSwarmNetworkPending,
		}
		if msg := seen.SwarmNetworkErrors[n.ID]; msg != "" {
			st.State = protocol.AppSwarmNetworkError
			st.Error = msg
		} else if seen.Orchestration && seen.SwarmNetworksReady[n.ID] {
			st.State = protocol.AppSwarmNetworkReady
		}
		out = append(out, st)
	}
	for _, r := range removals {
		st := protocol.AppSwarmNetworkStatus{
			ID:         r.ID,
			Name:       r.Name,
			Internal:   r.Internal,
			Attachable: r.Attachable,
			MTU:        r.MTU,
			Subnet:     r.Subnet,
			Gateway:    r.Gateway,
			IPRange:    r.IPRange,
			Labels:     r.Labels,
			CreatedAt:  r.CreatedAt,
			State:      protocol.AppSwarmNetworkRemoving,
			Error:      seen.SwarmNetworkErrors[r.ID],
		}
		out = append(out, st)
	}
	return out
}

// appsKeepSwarmNetworks preserves recorded custom Swarm network attachments when a client
// omits settings.swarm_networks (explicit == false). When the caller explicitly sent
// settings.swarm_networks (even as []), its value is honored verbatim; if the caller omitted
// primary_network while detaching the previous custom Swarm primary, primary falls back to "host".
func appsKeepSwarmNetworks(explicit bool, rawPrimary string, settings, previous protocol.AppSettings) protocol.AppSettings {
	if explicit {
		if len(settings.SwarmNetworks) == 0 {
			settings.SwarmNetworks = nil
		}
		if rawPrimary == "" &&
			slices.ContainsFunc(previous.SwarmNetworks, func(a protocol.AppSwarmAttachment) bool { return a.NetworkID == settings.PrimaryNetwork }) &&
			!slices.ContainsFunc(settings.SwarmNetworks, func(a protocol.AppSwarmAttachment) bool { return a.NetworkID == settings.PrimaryNetwork }) {
			settings.PrimaryNetwork = "host"
		}
		return settings
	}
	if len(previous.SwarmNetworks) == 0 || len(settings.SwarmNetworks) > 0 {
		return settings
	}
	settings.SwarmNetworks = previous.SwarmNetworks
	if (settings.PrimaryNetwork == "" || settings.PrimaryNetwork == "host") &&
		slices.ContainsFunc(previous.SwarmNetworks, func(a protocol.AppSwarmAttachment) bool { return a.NetworkID == previous.PrimaryNetwork }) {
		settings.PrimaryNetwork = previous.PrimaryNetwork
	}
	return settings
}

var errAppSwarmNetworksMemberIncompatible = errors.New("a cluster member's fallback image cannot keep custom Docker Swarm networks")

var pushRequiredAppsAuthorityReplicas = pushRequiredClusterAuthorityReplicas

func appsHasExplicitSwarmNetworks(apps *protocol.ClusterApps) bool {
	if apps == nil {
		return false
	}
	if len(apps.SwarmNetworks) > 0 || len(apps.SwarmNetworkRemovals) > 0 {
		return true
	}
	has := func(app protocol.Application) bool {
		return len(app.Settings.SwarmNetworks) > 0 || len(app.PreviousSwarmNetworks) > 0
	}
	return slices.ContainsFunc(apps.Applications, has) ||
		slices.ContainsFunc(apps.Removals, func(r protocol.AppRemoval) bool { return has(r.Application) }) ||
		slices.ContainsFunc(apps.Kept, func(k protocol.AppKept) bool { return has(k.Application) })
}

func appsHasSwarmNetworks(apps *protocol.ClusterApps) bool {
	if apps == nil {
		return false
	}
	if appsHasExplicitSwarmNetworks(apps) || apps.EmptySwarmSwept {
		return true
	}
	has := func(app protocol.Application) bool { return app.StopPending }
	return slices.ContainsFunc(apps.Applications, has) ||
		slices.ContainsFunc(apps.Removals, func(r protocol.AppRemoval) bool { return has(r.Application) }) ||
		slices.ContainsFunc(apps.Kept, func(k protocol.AppKept) bool { return has(k.Application) })
}

// appsSwarmNetworksMembersFor verifies every non-ejected member host is reachable and reserves
// state_format 13 across its installed boot slots before introducing custom Swarm network fields
// into ClusterMembership.Apps (which every member verifies in the signed authority replica).
func appsSwarmNetworksMembersFor(ctx context.Context, s *Store, membership protocol.ClusterMembership, allowPoweredOff bool) error {
	if s == nil {
		return nil
	}
	for _, m := range membership.Members {
		if m.Status == "ejected" || m.HostID == s.State.HostID {
			continue
		}
		if allowPoweredOff && clusterHostPoweredOff(s, m.HostID) {
			continue
		}
		if !appsMemberReachable(ctx, s, m) {
			return fmt.Errorf("reconnect %s before creating custom Docker Swarm networks", clusterMemberName(m))
		}
		if err := reserveMemberAppSwarmNetworks(ctx, s, m); err != nil {
			var resErr appSwarmReserveError
			if errors.As(err, &resErr) {
				switch resErr.status {
				case http.StatusServiceUnavailable:
					return fmt.Errorf("an image update or check is in progress on %s; retry shortly", clusterMemberName(m))
				case http.StatusConflict:
					return fmt.Errorf("update the fallback image of %s before creating custom Docker Swarm networks: %w", clusterMemberName(m), errAppSwarmNetworksMemberIncompatible)
				}
			}
			return fmt.Errorf("reconnect %s (and retry) before creating custom Docker Swarm networks: %w", clusterMemberName(m), err)
		}
	}
	return nil
}

// appsSwarmNetworkDNSNames returns the DNS names an application publishes on each custom Swarm
// network ID (primary service app DNS name + previous DNS name when pending rename + explicit
// aliases, plus draining PreviousSwarmNetworks attachments when includePrevious is true).
func appsSwarmNetworkDNSNames(app protocol.Application, primaryService string, includePrevious bool) map[string][]string {
	if len(app.Settings.SwarmNetworks) == 0 && (!includePrevious || len(app.PreviousSwarmNetworks) == 0) {
		return nil
	}
	if primaryService == "" {
		if pkg, err := appsParseExisting(app.Compose); err == nil {
			primaryService = pkg.PrimaryService
		}
	}
	out := map[string][]string{}
	add := func(atts []protocol.AppSwarmAttachment) {
		for _, att := range atts {
			svc := cmp.Or(att.Service, primaryService)
			if svc == primaryService {
				out[att.NetworkID] = append(out[att.NetworkID], protocol.AppDNSName(app.Settings.Name))
				if includePrevious && app.PreviousDNSName != "" {
					out[att.NetworkID] = append(out[att.NetworkID], app.PreviousDNSName)
				}
			}
			for _, alias := range att.Aliases {
				out[att.NetworkID] = append(out[att.NetworkID], alias)
			}
		}
	}
	add(app.Settings.SwarmNetworks)
	if includePrevious && len(app.PreviousSwarmNetworks) > 0 {
		add(app.PreviousSwarmNetworks)
	}
	return out
}

// appsSwarmAliasProblems checks for DNS name/alias collisions on any custom Swarm overlay network
// within app itself and against other installed or removing applications.
func appsSwarmAliasProblems(app protocol.Application, primaryService string, others []protocol.Application, networks []protocol.AppSwarmNetwork) []string {
	if len(app.Settings.SwarmNetworks) == 0 {
		return nil
	}
	netNames := map[string]string{}
	for _, n := range networks {
		netNames[n.ID] = n.Name
	}
	netLabel := func(id string) string { return cmp.Or(netNames[id], id) }
	var problems []string
	mine := appsSwarmNetworkDNSNames(app, primaryService, false)
	// Check duplicate DNS names claimed by multiple attachments of this app on the same overlay.
	for netID, names := range mine {
		seen := map[string]bool{}
		for _, name := range names {
			if seen[name] {
				problems = append(problems, fmt.Sprintf("DNS name %s is used more than once on Docker Swarm network %s.", name, netLabel(netID)))
				continue
			}
			seen[name] = true
		}
	}
	// Check collisions against other installed or removing applications on the same overlay.
	reported := map[[3]string]bool{}
	for _, o := range others {
		if o.ID == app.ID || (len(o.Settings.SwarmNetworks) == 0 && len(o.PreviousSwarmNetworks) == 0) {
			continue
		}
		otherNames := appsSwarmNetworkDNSNames(o, "", true)
		for netID, names := range mine {
			held := otherNames[netID]
			if len(held) == 0 {
				continue
			}
			for _, name := range names {
				if !slices.Contains(held, name) {
					continue
				}
				key := [3]string{netID, name, o.ID}
				if reported[key] {
					continue
				}
				reported[key] = true
				problems = append(problems, fmt.Sprintf("DNS name %s is already used by %s on Docker Swarm network %s.", name, o.Settings.Name, netLabel(netID)))
			}
		}
	}
	return problems
}

// releasedAppSwarmAttachments returns only the attachments and aliases released when moving from
// previous to next (order-insensitively, normalizing empty Service to primaryService). Adding a
// network, adding an alias, or reordering attachments releases nothing and returns nil so live
// services keep running without a drain.
func releasedAppSwarmAttachments(previous, next []protocol.AppSwarmAttachment, primaryService string) []protocol.AppSwarmAttachment {
	if len(previous) == 0 {
		return nil
	}
	nextAliases := map[[2]string]map[string]bool{}
	for _, att := range next {
		key := [2]string{att.NetworkID, cmp.Or(att.Service, primaryService)}
		m := nextAliases[key]
		if m == nil {
			m = map[string]bool{}
			nextAliases[key] = m
		}
		for _, alias := range att.Aliases {
			m[alias] = true
		}
	}
	var released []protocol.AppSwarmAttachment
	for _, att := range previous {
		svc := cmp.Or(att.Service, primaryService)
		key := [2]string{att.NetworkID, svc}
		kept, stillAttached := nextAliases[key]
		if !stillAttached {
			att.Aliases = slices.Clone(att.Aliases)
			released = append(released, att)
			continue
		}
		var dropped []string
		for _, alias := range att.Aliases {
			if !kept[alias] {
				dropped = append(dropped, alias)
			}
		}
		if len(dropped) > 0 {
			released = append(released, protocol.AppSwarmAttachment{
				NetworkID: att.NetworkID,
				Service:   att.Service,
				Aliases:   dropped,
			})
		}
	}
	return released
}

func mergeAppSwarmAttachments(existing, added []protocol.AppSwarmAttachment, primaryService string) []protocol.AppSwarmAttachment {
	out := slices.Clone(existing)
	normSvc := func(svc string) string {
		if svc == "" {
			return primaryService
		}
		return svc
	}
	for _, att := range added {
		wantSvc := normSvc(att.Service)
		i := slices.IndexFunc(out, func(x protocol.AppSwarmAttachment) bool {
			return x.NetworkID == att.NetworkID && normSvc(x.Service) == wantSvc
		})
		if i < 0 {
			att.Aliases = slices.Clone(att.Aliases)
			out = append(out, att)
			continue
		}
		for _, alias := range att.Aliases {
			if !slices.Contains(out[i].Aliases, alias) {
				out[i].Aliases = append(out[i].Aliases, alias)
			}
		}
	}
	return out
}

func appsPrimarySwarmInternal(app protocol.Application, networks []protocol.AppSwarmNetwork) bool {
	if app.Settings.PrimaryNetwork == "" || app.Settings.PrimaryNetwork == "host" {
		return false
	}
	i := slices.IndexFunc(networks, func(n protocol.AppSwarmNetwork) bool { return n.ID == app.Settings.PrimaryNetwork })
	return i >= 0 && networks[i].Internal
}
