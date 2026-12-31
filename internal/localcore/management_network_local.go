// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// managementTickInterval is how often the host looks after an unconfirmed management network
// change; the agent's own probe tick runs at the same pace.
const managementTickInterval = 5 * time.Second

const managementStepLedgerLimit = 32

// managementHostname returns this host's name for apply confirmation; a variable for tests.
var managementHostname = os.Hostname

// managementStepsMu serializes reads and writes of the durable host-local step replay ledger.
var managementStepsMu sync.Mutex

type managementNetworkCheckView struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

type managementLastStep struct {
	OperationID string `json:"operation_id"`
	Action      string `json:"action"`
	ChangeID    string `json:"change_id"`
	Status      string `json:"status"`
	Error       string `json:"error"`
	Conflict    bool   `json:"conflict"`
}

type managementStepRecord struct {
	RequestID string             `json:"request_id"`
	Action    string             `json:"action"`
	Digest    string             `json:"digest"`
	Last      managementLastStep `json:"last"`
}

func managementStepsPath(dir string) string {
	return filepath.Join(dir, "network/management-network-steps.json")
}

func readManagementStepsLocked(dir string) []managementStepRecord {
	var steps []managementStepRecord
	b, err := os.ReadFile(managementStepsPath(dir))
	if err != nil {
		return nil
	}
	_ = json.Unmarshal(b, &steps)
	return steps
}

func recordManagementStep(dir, requestID, action, digest, changeID, errMsg string, conflict bool) {
	if dir == "" || requestID == "" {
		return
	}
	managementStepsMu.Lock()
	defer managementStepsMu.Unlock()
	steps := readManagementStepsLocked(dir)
	filtered := steps[:0]
	for _, st := range steps {
		if st.RequestID == requestID && st.Action == action {
			continue
		}
		filtered = append(filtered, st)
	}
	status := "succeeded"
	if errMsg != "" {
		status = "failed"
	}
	filtered = append(filtered, managementStepRecord{
		RequestID: requestID,
		Action:    action,
		Digest:    digest,
		Last: managementLastStep{
			OperationID: requestID,
			Action:      action,
			ChangeID:    changeID,
			Status:      status,
			Error:       errMsg,
			Conflict:    conflict,
		},
	})
	if len(filtered) > managementStepLedgerLimit {
		filtered = filtered[len(filtered)-managementStepLedgerLimit:]
	}
	if err := os.MkdirAll(filepath.Dir(managementStepsPath(dir)), 0700); err != nil {
		return
	}
	if data, err := json.Marshal(filtered); err == nil {
		_ = vmhost.AtomicWrite(managementStepsPath(dir), data, 0600)
	}
}

func lookupManagementStep(dir, requestID, action string) (managementStepRecord, bool) {
	managementStepsMu.Lock()
	defer managementStepsMu.Unlock()
	for _, st := range readManagementStepsLocked(dir) {
		if st.RequestID == requestID && st.Action == action {
			return st, true
		}
	}
	return managementStepRecord{}, false
}

func lastManagementStep(dir string) *managementLastStep {
	managementStepsMu.Lock()
	defer managementStepsMu.Unlock()
	steps := readManagementStepsLocked(dir)
	if len(steps) == 0 {
		return nil
	}
	last := steps[len(steps)-1].Last
	return &last
}

// managementStatus is the host's own report of its management network. A host whose files Nex
// did not write has no record and no current configuration, which reads as stage "none".
func (s *Service) managementStatus() (*protocol.ManagementNetworkStatus, error) {
	status, err := vmhost.ReadManagementNetworkStatus(s.cfg.AgentStateDir)
	if err == nil && status == nil {
		status = &protocol.ManagementNetworkStatus{Stage: protocol.ManagementNetworkNone, ObservedAt: time.Now().UTC()}
	}
	return status, err
}

func (s *Service) managementNetwork(w http.ResponseWriter, r *http.Request) {
	status, err := s.managementStatus()
	if err != nil {
		fail(w, 500, "the management network record is unreadable")
		return
	}
	// nics are the cards management can move to; an unreadable list offers none.
	nics, _ := hostNICs()
	if nics == nil {
		nics = []protocol.NIC{}
	}
	hostname, _ := managementHostname()
	hostID := ""
	privateTransports := []protocol.PrivateTransportOption{}
	bondChanges := []protocol.BondRequest{}
	bondInterfaces := []agent.HostBondInterface{}
	if store := s.currentStore(); store != nil && store.State.HostID != "" {
		hostID = store.State.HostID
		if opts, optErr := vmhost.NewManaged(filepath.Join(s.cfg.AgentStateDir, vmhost.JournalDir)).PrivateTransportOptions(hostID); optErr == nil && opts != nil {
			privateTransports = opts
		}
		if changes, chErr := agent.BondManagementChanges(r.Context(), store); chErr == nil && changes != nil {
			bondChanges = changes
		}
		bondInterfaces = agent.HostBondInterfaces(store)
	}
	check := &managementNetworkCheckView{
		Name:   "management-network",
		Status: "healthy",
	}
	if status.Stage == protocol.ManagementNetworkRolledBack && !status.RequestedRollback {
		check.Status = "failed"
		check.Detail = status.LastError
	}
	reply(w, 200, struct {
		*protocol.ManagementNetworkStatus
		NICs              []protocol.NIC                    `json:"nics"`
		HostID            string                            `json:"host_id,omitempty"`
		Hostname          string                            `json:"hostname,omitempty"`
		HostNICs          []protocol.NIC                    `json:"host_nics"`
		PrivateTransports []protocol.PrivateTransportOption `json:"private_transports"`
		BondChanges       []protocol.BondRequest            `json:"bond_changes"`
		BondInterfaces    []agent.HostBondInterface         `json:"bond_interfaces"`
		Check             *managementNetworkCheckView       `json:"check,omitempty"`
		LastOperation     *managementLastStep               `json:"last_operation,omitempty"`
	}{
		ManagementNetworkStatus: status,
		NICs:                    managementCards(nics),
		HostID:                  hostID,
		Hostname:                hostname,
		HostNICs:                nics,
		PrivateTransports:       privateTransports,
		BondChanges:             bondChanges,
		BondInterfaces:          bondInterfaces,
		Check:                   check,
		LastOperation:           lastManagementStep(s.cfg.AgentStateDir),
	})
}

// hostNICs is the host's interface observation; a variable for tests.
var hostNICs = agent.HostNICs

// managementCards are the physical cards, outside any bond, that can carry management.
func managementCards(nics []protocol.NIC) []protocol.NIC {
	bonds := map[string]bool{}
	for _, nic := range nics {
		if nic.Kind == "bond" {
			bonds[nic.Name] = true
		}
	}
	cards := []protocol.NIC{}
	for _, nic := range nics {
		if nic.Kind == "physical" && !bonds[nic.Master] {
			cards = append(cards, nic)
		}
	}
	return cards
}

// managementNetworkRequest is one step of a change made from the host itself (or relayed by the
// cluster master). Stage creates a change named after its request_id; apply, confirm and cancel
// act on the staged change named by change_id.
type managementNetworkRequest struct {
	RequestID        string            `json:"request_id"`
	Action           string            `json:"action"`
	ChangeID         string            `json:"change_id,omitempty"`
	Spec             *managementChange `json:"spec,omitempty"`
	ExpectedRevision uint64            `json:"expected_revision,omitempty"`
	WindowSeconds    int               `json:"window_seconds,omitempty"`
	Confirmation     string            `json:"confirmation,omitempty"`
}

// managementChange is what the operator chooses, in one of two forms:
//   - whole configuration (management-network-v2): Interfaces, Bond, DNS
//   - management card only (v1): Interface, Mode, Address, Gateway, DNS
type managementChange struct {
	Interfaces []protocol.ManagementNIC `json:"interfaces,omitempty"`
	Bond       *protocol.BondRequest    `json:"bond,omitempty"`
	Interface  string                   `json:"interface,omitempty"`
	Mode       string                   `json:"mode,omitempty"`
	Address    string                   `json:"address,omitempty"`
	Gateway    string                   `json:"gateway,omitempty"`
	DNS        []string                 `json:"dns,omitempty"`
}

func (c *managementChange) isWhole() bool {
	return c != nil && (len(c.Interfaces) > 0 || c.Bond != nil)
}

func (c *managementChange) hasCardFields() bool {
	return c != nil && (c.Interface != "" || c.Mode != "" || c.Address != "" || c.Gateway != "")
}

func managementRequestDigest(v managementNetworkRequest) string {
	b, _ := json.Marshal(v)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func (s *Service) changeManagementNetwork(w http.ResponseWriter, r *http.Request) {
	extendDeadlines(w, 30*time.Second, 135*time.Second)
	if strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/json" {
		fail(w, http.StatusUnsupportedMediaType, "application/json required")
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 128<<10))
	if err != nil {
		fail(w, http.StatusBadRequest, "invalid JSON request")
		return
	}
	var v managementNetworkRequest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		fail(w, http.StatusBadRequest, "invalid JSON request")
		return
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		fail(w, http.StatusBadRequest, "one JSON object required")
		return
	}
	if !validID.MatchString(v.RequestID) {
		fail(w, http.StatusBadRequest, "request_id must contain 8–64 letters, digits, underscores or hyphens")
		return
	}
	switch v.Action {
	case "stage", "apply", "confirm", "cancel":
	default:
		fail(w, http.StatusBadRequest, "action must be stage, apply, confirm or cancel")
		return
	}
	if v.Action == "stage" && v.ChangeID != "" && v.ChangeID != v.RequestID {
		fail(w, http.StatusBadRequest, "staging a management network change names no other change")
		return
	}
	if v.Action != "stage" && v.Spec != nil {
		fail(w, http.StatusBadRequest, "only stage carries a spec")
		return
	}
	if v.WindowSeconds < 0 || v.WindowSeconds > 3600 {
		fail(w, http.StatusBadRequest, "invalid management network rollback window")
		return
	}
	target := v.ChangeID
	if v.Action == "stage" {
		target = v.RequestID
	} else if target == "" {
		fail(w, http.StatusBadRequest, "this management network action must name the staged change it targets")
		return
	}
	dir := s.cfg.AgentStateDir
	digest := managementRequestDigest(v)
	if prior, found := lookupManagementStep(dir, v.RequestID, v.Action); found && prior.Last.Status == "succeeded" {
		if prior.Digest == digest {
			s.managementNetwork(w, r)
			return
		}
		fail(w, http.StatusConflict, fmt.Sprintf("request_id %s was already used for another management network %s; use a new request_id", v.RequestID, v.Action))
		return
	}
	if v.ExpectedRevision != 0 && v.Action != "stage" {
		if status, stErr := s.managementStatus(); stErr == nil && status != nil && status.Revision != v.ExpectedRevision {
			fail(w, http.StatusConflict, "this host's management network settings changed since you loaded the page; reload the host network page and try again")
			return
		}
	}
	if v.Action == "apply" {
		name, _ := managementHostname()
		if !strings.EqualFold(strings.TrimSpace(v.Confirmation), strings.TrimSpace(name)) {
			fail(w, http.StatusBadRequest, fmt.Sprintf("the confirmation must be the host name %q", name))
			return
		}
	}

	// The change must outlive a client that disconnects: applying it may cut that very client off.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 2*time.Minute)
	defer cancel()
	failStatus := http.StatusInternalServerError
	switch v.Action {
	case "stage":
		failStatus = http.StatusBadRequest
		var spec vmhost.ManagementNetworkSpec
		spec, err = s.resolveManagementStageSpec(v)
		if err == nil {
			_, err = vmhost.StageManagementNetworkAdmitted(ctx, dir, spec, target, v.ExpectedRevision, time.Duration(v.WindowSeconds)*time.Second, s.admitManagementBonds)
		}
	case "apply":
		status, statusErr := vmhost.ReadManagementNetworkStatus(dir)
		if statusErr != nil || status == nil || status.OperationID != target {
			err = errors.Join(vmhost.ErrManagementNetworkConflict, errors.New("management network change is unavailable"))
			break
		}
		admit := s.admitManagementBonds
		prepared := false
		var store *agent.Store
		if status.Stage == protocol.ManagementNetworkStaged {
			var needsStorage bool
			needsStorage, err = vmhost.ManagementBondNeedsStorage(dir, target)
			if err != nil {
				break
			}
			if needsStorage {
				handoffAgents.Lock()
				a, agentErr := getHandoffAgent(dir)
				handoffAgents.Unlock()
				if agentErr != nil {
					err = agentErr
					break
				}
				store = a.store
				var interfaces []string
				interfaces, err = vmhost.ManagementBondStorageInterfaces(dir, target)
				if err != nil {
					break
				}
				if err = agent.PrepareBondStorageChange(ctx, store, target, interfaces); err != nil {
					break
				}
				prepared = true
				if status.Spec == nil {
					err = errors.New("the management network settings are unavailable")
				} else {
					admit, err = agent.PrepareManagementBondAdmission(ctx, store, *status.Spec)
				}
				if err != nil {
					err = errors.Join(err, agent.RecoverBondStorageChange(ctx, store, target))
					break
				}
			}
		}
		if status.Stage == protocol.ManagementNetworkApplied && status.Spec != nil && status.Spec.Bond != nil {
			handoffAgents.Lock()
			a, agentErr := getHandoffAgent(dir)
			handoffAgents.Unlock()
			if agentErr != nil {
				err = agentErr
				break
			}
			admit, err = agent.PrepareManagementBondAdmission(ctx, a.store, *status.Spec)
			if err != nil {
				break
			}
		}
		_, err = vmhost.ApplyManagementNetworkAdmitted(ctx, dir, target, admit)
		if err != nil && prepared {
			_, stage, scoped, stateErr := vmhost.BondStorageGuardState(dir)
			if stateErr != nil {
				err = errors.Join(err, stateErr)
			} else if stage == protocol.ManagementNetworkStaged && scoped {
				err = errors.Join(err, agent.RecoverBondStorageChange(ctx, store, target))
			} else {
				err = errors.Join(err, agent.ReconcileBondStorageChange(ctx, store))
			}
		}
	case "confirm":
		_, err = vmhost.ConfirmManagementNetwork(dir, target)
		if err == nil {
			err = s.reconcileManagementBondStorage(ctx)
		}
	case "cancel":
		if status, stErr := vmhost.ReadManagementNetworkStatus(dir); stErr == nil && status != nil && status.OperationID == target && status.Stage == "cancelled" {
			err = errors.Join(vmhost.ErrManagementNetworkConflict, fmt.Errorf("management network change %s is already cancelled", target))
			break
		}
		_, err = vmhost.CancelManagementNetwork(ctx, dir, target)
		if err == nil {
			err = s.reconcileManagementBondStorage(ctx)
		}
	}
	if errors.Is(err, vmhost.ErrManagementNetworkConflict) {
		recordManagementStep(dir, v.RequestID, v.Action, digest, target, err.Error(), true)
		fail(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		recordManagementStep(dir, v.RequestID, v.Action, digest, target, err.Error(), false)
		fail(w, failStatus, err.Error())
		return
	}
	recordManagementStep(dir, v.RequestID, v.Action, digest, target, "", false)
	s.managementNetwork(w, r)
}

func (s *Service) resolveManagementStageSpec(v managementNetworkRequest) (vmhost.ManagementNetworkSpec, error) {
	if v.Spec == nil {
		return vmhost.ManagementNetworkSpec{}, errors.New("spec.mode must be dhcp or static")
	}
	if v.Spec.isWhole() {
		if v.Spec.hasCardFields() {
			return vmhost.ManagementNetworkSpec{}, errors.New("spec is either the whole configuration (interfaces, bond, dns) or a change of the management card (interface, mode, address, gateway, dns), not both")
		}
		if n := len(v.Spec.Interfaces); n == 0 || n > 64 {
			return vmhost.ManagementNetworkSpec{}, fmt.Errorf("a management network spec needs 1-64 interfaces, %d given", n)
		}
		if len(v.Spec.DNS) > 8 {
			return vmhost.ManagementNetworkSpec{}, errors.New("a management network spec allows at most 8 DNS servers")
		}
		spec := vmhost.ManagementNetworkSpec{
			Interfaces: slices.Clone(v.Spec.Interfaces),
			Bond:       v.Spec.Bond,
			DNS:        slices.Clone(v.Spec.DNS),
		}
		if err := vmhost.ValidateManagementNetworkSpec(spec); err != nil {
			return vmhost.ManagementNetworkSpec{}, err
		}
		return spec, nil
	}
	return s.managementSpec(v)
}

func (s *Service) reconcileManagementBondStorage(ctx context.Context) error {
	id, _, _, err := vmhost.BondStorageGuardState(s.cfg.AgentStateDir)
	if err != nil || id == "" {
		return err
	}
	handoffAgents.Lock()
	a, err := getHandoffAgent(s.cfg.AgentStateDir)
	handoffAgents.Unlock()
	if err != nil {
		return err
	}
	return agent.ReconcileBondStorageChange(ctx, a.store)
}

// The native engine invokes this while holding operations.lock; retain the same
// membership and signed-authority guard used by agent commands until it completes.
func (s *Service) admitManagementBonds(spec protocol.ManagementNetworkSpec) ([]protocol.Bond, func(), error) {
	handoffAgents.Lock()
	a, err := getHandoffAgent(s.cfg.AgentStateDir)
	handoffAgents.Unlock()
	if err != nil {
		return nil, nil, err
	}
	return agent.AdmitManagementBonds(a.store, spec)
}

func nicUnconfigured(nic vmhost.ManagementNIC) bool {
	return nic.Mode == "disabled" && nic.VLAN == 0 && nic.IPv6Address == "" && nic.BondID == ""
}

// managementSpec is the whole configuration to stage: the host's current one with the
// management card, its mode and address, and the DNS servers replaced by the request. Naming a
// card binds management to the card that has that name now. Moving management to another card
// takes the VLAN, IPv6 address and bridge MAC with it and leaves the old card unconfigured, or out
// of the configuration when it no longer exists, such as a card that came back under another
// name. Unconfigured cards that no longer match a physical card outside a bond on this host are
// left out too; cards with settings of their own stay, so the host check refuses rather than
// discarding them. A card with a configuration of its own is refused rather than overwritten.
func (s *Service) managementSpec(v managementNetworkRequest) (vmhost.ManagementNetworkSpec, error) {
	if v.Spec == nil || (v.Spec.Mode != "dhcp" && v.Spec.Mode != "static") {
		return vmhost.ManagementNetworkSpec{}, errors.New("spec.mode must be dhcp or static")
	}
	status, err := s.managementStatus()
	if err != nil {
		return vmhost.ManagementNetworkSpec{}, errors.New("the management network record is unreadable")
	}
	if status.Current == nil {
		return vmhost.ManagementNetworkSpec{}, errors.New("this host's network configuration was not written by Nex Core, so it cannot be changed here")
	}
	nics, err := hostNICs()
	if err != nil {
		return vmhost.ManagementNetworkSpec{}, errors.New("this host's network interfaces could not be read")
	}
	cards := map[string]string{}
	for _, nic := range managementCards(nics) {
		cards[nic.Name] = nic.MAC
	}
	var old vmhost.ManagementNIC
	for _, nic := range status.Current.Interfaces {
		if nic.Management {
			old = nic
		}
	}
	management := old
	moving := v.Spec.Interface != "" && v.Spec.Interface != old.Name
	if v.Spec.Interface != "" {
		if old.BondID != "" {
			return vmhost.ManagementNetworkSpec{}, errors.New("management is on a bond; move it to another card from Nex Controller")
		}
		mac, ok := cards[v.Spec.Interface]
		if !ok {
			return vmhost.ManagementNetworkSpec{}, fmt.Errorf("%s is not a network card on this host", v.Spec.Interface)
		}
		for _, nic := range status.Current.Interfaces {
			if moving && nic.Name == v.Spec.Interface && !nicUnconfigured(nic) {
				return vmhost.ManagementNetworkSpec{}, fmt.Errorf("%s has a configuration of its own; change it from Nex Controller", nic.Name)
			}
		}
		management.Name, management.MAC = v.Spec.Interface, mac
		if strings.EqualFold(management.BridgeMAC, management.MAC) {
			management.BridgeMAC = ""
		}
	}
	management.Mode, management.Address, management.Gateway = v.Spec.Mode, "", ""
	if management.Mode == "static" {
		management.Address, management.Gateway = v.Spec.Address, v.Spec.Gateway
	}
	spec := vmhost.ManagementNetworkSpec{DNS: v.Spec.DNS}
	for _, nic := range status.Current.Interfaces {
		switch {
		case nic.Management:
			spec.Interfaces = append(spec.Interfaces, management)
			if mac, exists := cards[old.Name]; moving && exists && !strings.EqualFold(mac, management.MAC) {
				spec.Interfaces = append(spec.Interfaces, vmhost.ManagementNIC{Name: old.Name, MAC: mac, Mode: "disabled"})
			}
		case nic.Name != management.Name:
			if nicUnconfigured(nic) {
				if mac, exists := cards[nic.Name]; !exists || !strings.EqualFold(mac, nic.MAC) || strings.EqualFold(mac, management.MAC) {
					continue
				}
			}
			spec.Interfaces = append(spec.Interfaces, nic)
		}
	}
	return spec, nil
}

// managementChangeApplied is true while a change waits to be confirmed or rolled back.
func (s *Service) managementChangeApplied() bool {
	status, err := vmhost.ReadManagementNetworkStatus(s.cfg.AgentStateDir)
	return err == nil && status != nil && status.Stage == protocol.ManagementNetworkApplied
}

// rebindWebPage makes the host web page follow the management address: core-local-setup
// restarts this service, which finds the address and certificate again. A host whose address
// root configured by hand is left as it is. A variable so tests never restart anything.
var rebindWebPage = func(ctx context.Context) error {
	return exec.CommandContext(ctx, "/usr/lib/nex/core-local-setup", "rebind").Run()
}

// managementAddress is the address the web page should be served on; a variable for tests.
var managementAddress = vmhost.ManagementAddress

// recoverManagementNetwork is the durable rollback pass; a variable so tests can force a
// recovery failure without simulating native network undo.
var recoverManagementNetwork = vmhost.RecoverManagementNetwork

// watchManagementNetwork is the host's own timer for an unconfirmed management network change.
// An enrolled host's agent does the same on its probe tick, but a host that is not enrolled runs
// no agent, and it is the host that most needs its rollback.
func (s *Service) watchManagementNetwork() {
	bound := managementAddress()
	if host, _, err := net.SplitHostPort(s.cfg.ListenAddr); err == nil {
		if addr, err := netip.ParseAddr(host); err == nil {
			bound = addr
		}
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		ticker := time.NewTicker(managementTickInterval)
		defer ticker.Stop()
		for {
			s.managementTick(&bound)
			select {
			case <-s.ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

// managementTick restores an applied change whose deadline has passed and notes an SSH connection
// that proves the new address works. Once no change is waiting it moves the web page to the
// management address. bound is the address the web page was started on.
//
// The move restarts this service, and a restart reruns the setup that finds the address again,
// which fails on a host whose new configuration has no default route. While a change is applied
// this service is the only thing that can roll it back, so it must stay up until the change is
// confirmed or rolled back.
func (s *Service) managementTick(bound *netip.Addr) {
	dir := s.cfg.AgentStateDir
	ctx, cancel := context.WithTimeout(s.ctx, time.Minute)
	defer cancel()
	rec, err := recoverManagementNetwork(ctx, dir)
	if err != nil {
		log.Printf("management network recovery: %v", err)
	}
	// Match the agent probe path: storage reconcile still runs after a recover failure.
	if recErr := s.reconcileManagementBondStorage(ctx); recErr != nil {
		log.Printf("management bond storage recovery: %v", recErr)
	}
	if err != nil {
		return
	}
	if rec != nil && rec.Stage == protocol.ManagementNetworkApplied {
		if rec.ConnectivityAt.IsZero() {
			if err = vmhost.ObserveManagementSSH(dir, time.Now()); err != nil {
				log.Printf("management network SSH evidence: %v", err)
			}
		}
		return
	}
	current := managementAddress()
	switch {
	case !current.IsValid() || current == *bound:
	case !bound.IsValid():
		*bound = current
	default:
		if err = rebindWebPage(ctx); err != nil {
			log.Printf("moving the host web page to %s: %v", current, err)
			return
		}
		*bound = current
	}
}
