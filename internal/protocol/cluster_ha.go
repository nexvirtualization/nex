// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// HA continuity policies. A policy says which VMs it covers, when Nex acts (triggers) and what it
// does (actions). The whole setting lives in the cluster master's membership, so a promoted
// master and a fresh Controller both recover it.

// Trigger kinds.
const (
	HATriggerHostDown   = "host-down"   // the VM's host stopped answering the master
	HATriggerVMStopped  = "vm-stopped"  // the VM crashed or stopped without an operator asking
	HATriggerGuestAgent = "guest-agent" // the VM's guest agent stopped answering
	HATriggerPing       = "ping"        // an address stopped answering ping
	HATriggerTCP        = "tcp"         // a host:port stopped accepting connections
	HATriggerHTTP       = "http"        // a URL failed: status, text or response time
	HATriggerDNS        = "dns"         // a name stopped resolving
)

// Action kinds.
const (
	HAActionNotify           = "notify"            // raise a condition and an event
	HAActionRestart          = "restart"           // restart the VM on its own host
	HAActionRestartElsewhere = "restart-elsewhere" // start it on another host; host-down only
	HAActionMove             = "move"              // live-move it to another host
)

// Return modes for VMs moved or restarted away from their original host.
const (
	HAReturnStay     = "stay"
	HAReturnMoveBack = "move-back"
	HAReturnAsk      = "ask"
)

// Balancing modes and metrics.
const (
	HABalanceOff     = "off"
	HABalanceSuggest = "suggest"
	HABalanceAuto    = "auto"

	HAMetricCPU     = "cpu"
	HAMetricMemory  = "memory"
	HAMetricNetwork = "network"
)

// Check states in HA status.
const (
	HACheckOK      = "ok"
	HACheckFailing = "failing" // failed, but fewer times in a row than the trigger needs
	HACheckFired   = "fired"
	HACheckUnknown = "unknown" // the host running the check is not answering; never fires
)

// Policy sources: why a VM has its effective policy.
const (
	HASourceDirect  = "direct"
	HASourceTag     = "tag"
	HASourceDefault = "default"
)

// HAAllowedActions are the actions each trigger may take. Only host-down may start a VM on
// another host, because only then has Core proved the old host stopped (silence and dead disk
// leases); every other trigger leaves the VM where it runs or live-moves it.
var HAAllowedActions = map[string][]string{
	HATriggerHostDown:   {HAActionNotify, HAActionRestartElsewhere},
	HATriggerVMStopped:  {HAActionNotify, HAActionRestart},
	HATriggerGuestAgent: {HAActionNotify, HAActionRestart, HAActionMove},
	HATriggerPing:       {HAActionNotify, HAActionRestart, HAActionMove},
	HATriggerTCP:        {HAActionNotify, HAActionRestart, HAActionMove},
	HATriggerHTTP:       {HAActionNotify, HAActionRestart, HAActionMove},
	HATriggerDNS:        {HAActionNotify, HAActionRestart, HAActionMove},
}

var haID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
var haClock = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)

// ClusterHA is the cluster's whole HA setting.
type ClusterHA struct {
	// Enabled switches every automatic action on or off; checks and notifications need it too.
	Enabled bool `json:"enabled"`
	// Policies are in precedence order: a VM matched by tags takes the first matching policy.
	Policies []HAPolicy `json:"policies,omitempty"`
	// DefaultPolicyID covers VMs no policy names or tags. Empty leaves them uncovered.
	DefaultPolicyID string       `json:"default_policy_id,omitempty"`
	Balancing       *HABalancing `json:"balancing,omitempty"`
}

type HAPolicy struct {
	ID                  string                  `json:"id"`
	Name                string                  `json:"name"`
	ApplicationHardware []HAApplicationHardware `json:"application_hardware,omitempty"`
	// VMIDs assign VMs directly (sorted); Tags assign every VM with one of them (sorted).
	VMIDs     []string    `json:"vm_ids,omitempty"`
	Tags      []string    `json:"tags,omitempty"`
	Triggers  []HATrigger `json:"triggers,omitempty"`
	Return    HAReturn    `json:"return"`
	Placement HAPlacement `json:"placement"`
	Limits    HALimits    `json:"limits"`
	// ExcludeFromBalancing keeps balancing from moving this policy's VMs.
	ExcludeFromBalancing bool `json:"exclude_from_balancing,omitempty"`
}

type HATrigger struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	// Target is the address (ping), host:port (tcp), http(s) URL (http) or name (dns).
	Target        string `json:"target,omitempty"`
	ExpectStatus  int    `json:"expect_status,omitempty"`   // http; 0 accepts any 2xx or 3xx
	ExpectText    string `json:"expect_text,omitempty"`     // http; the body must contain it
	MaxResponseMS int    `json:"max_response_ms,omitempty"` // http; 0 is no limit
	SkipTLSVerify bool   `json:"skip_tls_verify,omitempty"` // http; for self-signed certificates
	// FromHostID runs a network check from that cluster host; empty runs it on the master.
	FromHostID      string   `json:"from_host_id,omitempty"`
	IntervalSeconds int      `json:"interval_seconds,omitempty"`
	TimeoutSeconds  int      `json:"timeout_seconds,omitempty"`
	Failures        int      `json:"failures,omitempty"` // failures in a row before it fires
	Action          HAAction `json:"action"`
}

type HAAction struct {
	Kind string `json:"kind"`
	// Ask holds the action as an approval in the console instead of doing it.
	Ask bool `json:"ask,omitempty"`
}

type HAReturn struct {
	Mode         string `json:"mode"`
	AfterMinutes int    `json:"after_minutes,omitempty"` // move-back and ask: minutes the host must be healthy
}

type HAPlacement struct {
	PreferredHostIDs []string `json:"preferred_host_ids,omitempty"`
	AvoidHostIDs     []string `json:"avoid_host_ids,omitempty"`
	// Spread keeps this policy's VMs on different hosts when Nex places them.
	Spread bool `json:"spread,omitempty"`
}

type HALimits struct {
	Priority          int `json:"priority,omitempty"` // 0-100; higher restarts first
	MaxActionsPerHour int `json:"max_actions_per_hour"`
	CooldownMinutes   int `json:"cooldown_minutes,omitempty"`
	// QuietHours turn automatic actions into notifications between Start and End.
	QuietHours *HAQuietHours `json:"quiet_hours,omitempty"`
}

type HAQuietHours struct {
	Start    string `json:"start"`     // HH:MM
	End      string `json:"end"`       // HH:MM; earlier than Start spans midnight
	TimeZone string `json:"time_zone"` // IANA name, such as Australia/Sydney
}

type HABalancing struct {
	Mode             string `json:"mode"`
	Metric           string `json:"metric"`
	ThresholdPercent int    `json:"threshold_percent"`
	SustainMinutes   int    `json:"sustain_minutes"`
}

func (v ClusterHA) Valid() error {
	if len(v.Policies) > 64 {
		return errors.New("a cluster allows at most 64 HA policies")
	}
	ids, direct := map[string]bool{}, map[string]string{}
	services := map[string]string{}
	for _, p := range v.Policies {
		if err := p.Valid(); err != nil {
			return fmt.Errorf("policy %q: %w", p.Name, err)
		}
		if ids[p.ID] {
			return fmt.Errorf("policy ID %q is repeated", p.ID)
		}
		ids[p.ID] = true
		for _, a := range p.ApplicationHardware {
			key := a.ApplicationID + "/" + a.Service
			if other, found := services[key]; found {
				return fmt.Errorf("application service %s is assigned to both %q and %q", key, other, p.Name)
			}
			services[key] = p.Name
		}
		for _, vm := range p.VMIDs {
			if other, taken := direct[vm]; taken {
				return fmt.Errorf("VM %s is assigned to both %q and %q", vm, other, p.Name)
			}
			direct[vm] = p.Name
		}
	}
	if v.DefaultPolicyID != "" && !ids[v.DefaultPolicyID] {
		return errors.New("the default policy is not one of the cluster's policies")
	}
	if v.Balancing != nil {
		return v.Balancing.Valid()
	}
	return nil
}

func (p HAPolicy) Valid() error {
	if !haID.MatchString(p.ID) {
		return errors.New("policy ID must be 1 to 63 lowercase letters, digits or hyphens")
	}
	if !ValidResourceName(p.Name) {
		return errors.New("policy name must be nonblank, at most 200 bytes, without slashes or control characters")
	}
	if err := validHAApplicationHardware(p.ApplicationHardware); err != nil {
		return err
	}
	if err := sortedUnique(p.VMIDs, 4096, func(s string) bool { return s != "" && len(s) <= 128 }); err != nil {
		return fmt.Errorf("VMs: %w", err)
	}
	if err := sortedUnique(p.Tags, 16, vmTag.MatchString); err != nil {
		return fmt.Errorf("tags: %w", err)
	}
	if len(p.Triggers) > 16 {
		return errors.New("a policy allows at most 16 triggers")
	}
	triggers, hostDown := map[string]bool{}, 0
	for _, t := range p.Triggers {
		if t.Kind == HATriggerHostDown {
			if hostDown++; hostDown > 1 {
				return errors.New("a policy allows only one host-down trigger")
			}
		}
		if err := t.Valid(); err != nil {
			return fmt.Errorf("trigger %q: %w", t.ID, err)
		}
		if triggers[t.ID] {
			return fmt.Errorf("trigger ID %q is repeated", t.ID)
		}
		triggers[t.ID] = true
	}
	if err := p.Return.Valid(); err != nil {
		return err
	}
	if err := p.Placement.Valid(); err != nil {
		return err
	}
	return p.Limits.Valid()
}

func (t HATrigger) Valid() error {
	if !haID.MatchString(t.ID) {
		return errors.New("trigger ID must be 1 to 63 lowercase letters, digits or hyphens")
	}
	allowed, known := HAAllowedActions[t.Kind]
	if !known {
		return errors.New("unknown trigger kind")
	}
	if !slices.Contains(allowed, t.Action.Kind) {
		return fmt.Errorf("a %s trigger can only %s", t.Kind, strings.Join(allowed, ", "))
	}
	network := t.Kind == HATriggerPing || t.Kind == HATriggerTCP || t.Kind == HATriggerHTTP || t.Kind == HATriggerDNS
	if t.Kind == HATriggerHostDown {
		// Host failure uses the master's own silence threshold and the disk lease proof.
		if t.Target != "" || t.FromHostID != "" || t.IntervalSeconds != 0 || t.TimeoutSeconds != 0 || t.Failures != 0 {
			return errors.New("a host-down trigger takes no target, host, interval, timeout or failure count")
		}
	} else {
		if t.IntervalSeconds < 10 || t.IntervalSeconds > 3600 {
			return errors.New("the check interval must be 10 to 3600 seconds")
		}
		if t.TimeoutSeconds < 1 || t.TimeoutSeconds > 60 || t.TimeoutSeconds >= t.IntervalSeconds {
			return errors.New("the check timeout must be 1 to 60 seconds and shorter than the interval")
		}
		if t.Failures < 1 || t.Failures > 10 {
			return errors.New("failures in a row must be 1 to 10")
		}
	}
	if !network && (t.Target != "" || t.FromHostID != "") {
		return errors.New("only network checks take a target or a host to run from")
	}
	if t.FromHostID != "" && (len(t.FromHostID) > 128 || strings.ContainsAny(t.FromHostID, "/ ")) {
		return errors.New("invalid host to run the check from")
	}
	if t.Kind != HATriggerHTTP && (t.ExpectStatus != 0 || t.ExpectText != "" || t.MaxResponseMS != 0 || t.SkipTLSVerify) {
		return errors.New("status, text, response time and TLS options apply only to website checks")
	}
	switch t.Kind {
	case HATriggerPing, HATriggerDNS:
		if !validHAHost(t.Target) {
			return errors.New("the target must be a host name or IP address")
		}
		// Ping is IPv4 only; an IPv6 literal could never be answered.
		if ip := net.ParseIP(strings.Trim(t.Target, "[]")); t.Kind == HATriggerPing && ip != nil && ip.To4() == nil {
			return errors.New("ping supports IPv4 addresses only")
		}
	case HATriggerTCP:
		host, port, err := net.SplitHostPort(t.Target)
		if n, perr := strconv.Atoi(port); err != nil || perr != nil || n < 1 || n > 65535 || !validHAHost(host) {
			return errors.New("the target must be host:port")
		}
	case HATriggerHTTP:
		u, err := url.Parse(t.Target)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || len(t.Target) > 2048 {
			return errors.New("the target must be an http or https URL")
		}
		if t.ExpectStatus != 0 && (t.ExpectStatus < 100 || t.ExpectStatus > 599) {
			return errors.New("the expected status must be 100 to 599")
		}
		if len(t.ExpectText) > 256 {
			return errors.New("the expected text allows at most 256 bytes")
		}
		if t.MaxResponseMS != 0 && (t.MaxResponseMS < 100 || t.MaxResponseMS > 60000) {
			return errors.New("the response time limit must be 100 to 60000 milliseconds")
		}
	}
	return nil
}

func validHAHost(h string) bool {
	if net.ParseIP(strings.Trim(h, "[]")) != nil {
		return true
	}
	return h != "" && len(h) <= 253 && !strings.ContainsAny(h, " /:@?#") && strings.Trim(h, ".-") != ""
}

func (r HAReturn) Valid() error {
	switch r.Mode {
	case HAReturnStay:
		if r.AfterMinutes != 0 {
			return errors.New("a return delay applies only when VMs move back or ask first")
		}
	case HAReturnMoveBack, HAReturnAsk:
		if r.AfterMinutes < 1 || r.AfterMinutes > 1440 {
			return errors.New("the return delay must be 1 to 1440 minutes")
		}
	default:
		return errors.New("return must be stay, move-back or ask")
	}
	return nil
}

func (p HAPlacement) Valid() error {
	host := func(s string) bool { return s != "" && len(s) <= 128 && !strings.ContainsAny(s, "/ ") }
	if err := sortedUnique(p.PreferredHostIDs, 64, host); err != nil {
		return fmt.Errorf("preferred hosts: %w", err)
	}
	if err := sortedUnique(p.AvoidHostIDs, 64, host); err != nil {
		return fmt.Errorf("hosts to avoid: %w", err)
	}
	for _, h := range p.PreferredHostIDs {
		if slices.Contains(p.AvoidHostIDs, h) {
			return errors.New("a host cannot be both preferred and avoided")
		}
	}
	return nil
}

func (l HALimits) Valid() error {
	if l.Priority < 0 || l.Priority > 100 {
		return errors.New("priority must be 0 to 100")
	}
	if l.MaxActionsPerHour < 1 || l.MaxActionsPerHour > 60 {
		return errors.New("actions per hour must be 1 to 60")
	}
	if l.CooldownMinutes < 0 || l.CooldownMinutes > 1440 {
		return errors.New("the cooldown must be 0 to 1440 minutes")
	}
	if q := l.QuietHours; q != nil {
		if !haClock.MatchString(q.Start) || !haClock.MatchString(q.End) || q.Start == q.End {
			return errors.New("quiet hours need different HH:MM start and end times")
		}
		if q.TimeZone == "" || len(q.TimeZone) > 64 || strings.ContainsAny(q.TimeZone, " \\") {
			return errors.New("quiet hours need a time zone name, such as Australia/Sydney")
		}
	}
	return nil
}

func (b HABalancing) Valid() error {
	switch b.Mode {
	case HABalanceOff, HABalanceSuggest, HABalanceAuto:
	default:
		return errors.New("balancing must be off, suggest or auto")
	}
	if b.Metric != HAMetricCPU && b.Metric != HAMetricMemory && b.Metric != HAMetricNetwork {
		return errors.New("balancing watches cpu, memory or network")
	}
	if b.ThresholdPercent < 50 || b.ThresholdPercent > 100 {
		return errors.New("the balancing threshold must be 50 to 100 percent")
	}
	if b.SustainMinutes < 1 || b.SustainMinutes > 1440 {
		return errors.New("a host must stay over the threshold for 1 to 1440 minutes")
	}
	return nil
}

func sortedUnique(values []string, max int, valid func(string) bool) error {
	if len(values) > max {
		return fmt.Errorf("at most %d allowed", max)
	}
	for i, v := range values {
		if !valid(v) || i > 0 && values[i-1] >= v {
			return errors.New("entries must be valid, sorted and unique")
		}
	}
	return nil
}

// ClusterHARequest replaces a cluster's HA setting on its master. Expected is the setting the
// administrator loaded (the zero value before HA was ever set); the master refuses the change when
// its setting is another, so two administrators do not overwrite each other.
type ClusterHARequest struct {
	ClusterID string    `json:"cluster_id"`
	HA        ClusterHA `json:"ha"`
	Expected  ClusterHA `json:"expected"`
}

func (v ClusterHARequest) Valid() error {
	if v.ClusterID == "" {
		return errors.New("cluster HA needs a cluster ID")
	}
	return v.HA.Valid()
}

// HAApproval is an action a policy holds for an operator ("ask first"), kept by the master.
type HAApproval struct {
	ID           string    `json:"id"`
	PolicyID     string    `json:"policy_id,omitempty"`  // empty for balancing
	TriggerID    string    `json:"trigger_id,omitempty"` // empty for returns and balancing
	VMID         string    `json:"vm_id"`
	Action       string    `json:"action"` // an HAAction kind, or "return"
	TargetHostID string    `json:"target_host_id,omitempty"`
	Reason       string    `json:"reason"`
	CreatedAt    time.Time `json:"created_at"`
}

// ClusterHAApprovalRequest approves or dismisses one held action on the master.
type ClusterHAApprovalRequest struct {
	ClusterID  string `json:"cluster_id"`
	ApprovalID string `json:"approval_id"`
	Approve    bool   `json:"approve"`
}

func (v ClusterHAApprovalRequest) Valid() error {
	if v.ClusterID == "" || v.ApprovalID == "" || len(v.ApprovalID) > 128 {
		return errors.New("an HA approval decision needs a cluster and an approval ID")
	}
	return nil
}

// HAVMStatus is, on the master, one VM's effective policy and its checks.
type HAVMStatus struct {
	VMID     string          `json:"vm_id"`
	PolicyID string          `json:"policy_id,omitempty"`
	Source   string          `json:"source,omitempty"` // direct, tag or default
	Checks   []HACheckStatus `json:"checks,omitempty"`
}

type HACheckStatus struct {
	TriggerID string    `json:"trigger_id"`
	State     string    `json:"state"`
	Failures  int       `json:"failures,omitempty"`
	Detail    string    `json:"detail,omitempty"`
	Since     time.Time `json:"since"`
}

// HAEvent is one thing HA did or held, newest first in the master's bounded history.
type HAEvent struct {
	At        time.Time `json:"at"`
	VMID      string    `json:"vm_id"`
	PolicyID  string    `json:"policy_id,omitempty"`
	TriggerID string    `json:"trigger_id,omitempty"`
	Action    string    `json:"action"`
	Result    string    `json:"result"` // done, started (a move still going on), needs_attention, failed, notified, held, dismissed or refused
	HostID    string    `json:"host_id,omitempty"`
	Detail    string    `json:"detail,omitempty"`
}

// Peer probe: the master asks a host to run one check and answer. A host runs only what is
// asked; the master owns every schedule, count and decision.
const (
	HAProbePing      = "ping"
	HAProbeTCP       = "tcp"
	HAProbeHTTP      = "http"
	HAProbeDNS       = "dns"
	HAProbeVM        = "vm"         // the VM's state and whether its guest agent answers
	HAProbeHostUsage = "host-usage" // this host's CPU, memory and network use
)

type HAProbeRequest struct {
	Kind           string `json:"kind"`
	Target         string `json:"target,omitempty"`
	ExpectStatus   int    `json:"expect_status,omitempty"`
	ExpectText     string `json:"expect_text,omitempty"`
	MaxResponseMS  int    `json:"max_response_ms,omitempty"`
	SkipTLSVerify  bool   `json:"skip_tls_verify,omitempty"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
	VMID           string `json:"vm_id,omitempty"`
	// vm: the sanlock resource keys the running VM must hold among its live <lease> elements.
	LeaseKeys []string `json:"lease_keys,omitempty"`
}

type HAProbeResult struct {
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
	// vm: the domain state ("running", "shut off", "crashed", ...) and its stop reason.
	VMState    string `json:"vm_state,omitempty"`
	VMReason   string `json:"vm_reason,omitempty"`
	AgentOK    bool   `json:"agent_ok,omitempty"`
	LeasesHeld bool   `json:"leases_held,omitempty"` // the running VM holds every requested lease; true when none was asked
	ResponseMS int    `json:"response_ms,omitempty"`
	// host-usage, percent of capacity.
	CPUPercent     float64 `json:"cpu_percent,omitempty"`
	MemoryPercent  float64 `json:"memory_percent,omitempty"`
	NetworkPercent float64 `json:"network_percent,omitempty"`
}

// HAVMActionRequest asks the VM's own host to restart it in place.
const (
	HAVMReset = "reset" // hard reset of a running VM
	HAVMStart = "start" // start a stopped VM
)

type HAVMActionRequest struct {
	VMID   string `json:"vm_id"`
	Action string `json:"action"`
}
