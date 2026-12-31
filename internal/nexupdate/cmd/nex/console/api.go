// SPDX-License-Identifier: AGPL-3.0-only

// Package console is the Nex host console: a full-screen text client of Nex Core's host-local API
// on the root-only unix socket. It keeps no state of its own; Core does the work.
package console

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"
)

const defaultSocket = "/run/nex/core-local.sock"

const apiRoot = "/api/local/v1"

// ErrUnreachable means the socket could not be reached: Nex Core is not running.
var ErrUnreachable = errors.New("Nex Core is not running")

// APIError is a refusal from Core: its own `error` sentence plus the few structured fields the
// console acts on.
type APIError struct {
	Status            int
	Message           string
	RetryAfter        int // seconds, on a rate-limited unlock
	RunningVMs        int // VMs that blocked a host power request
	PendingHostPower  *HostPower
	ConfirmDisconnect bool
}

func (e *APIError) Error() string { return e.Message }

// Host is GET /host.
type Host struct {
	Hostname        string     `json:"hostname"`
	Version         string     `json:"version"`
	UptimeSeconds   int64      `json:"uptime_seconds"`
	CPUModel        string     `json:"cpu_model"`
	CPUCount        int        `json:"cpu_count"`
	MemoryTotal     uint64     `json:"memory_total_bytes"`
	MemoryAvailable uint64     `json:"memory_available_bytes"`
	Disk            Disk       `json:"disk"`
	Management      Management `json:"management"`
	WebURL          string     `json:"web_url"`
	Controller      Controller `json:"controller_status"`
	Checks          []Check    `json:"checks"`
}

type Disk struct {
	Total uint64 `json:"total_bytes"`
	Free  uint64 `json:"free_bytes"`
}

type Management struct {
	Mode    string   `json:"mode"`
	Address string   `json:"address"`
	Gateway string   `json:"gateway"`
	DNS     []string `json:"dns"`
	Stage   string   `json:"stage"`
}

type Controller struct {
	State        string     `json:"state"` // connected, disconnected or not_enrolled
	LastReportAt *time.Time `json:"last_report_at"`
}

type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// VM is one entry of GET /vms.
type VM struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	State          string `json:"state"`
	Managed        bool   `json:"managed"` // the Controller appliance
	ClusterManaged bool   `json:"cluster_managed"`
	PowerAllowed   bool   `json:"power_allowed"`
	BlockedReason  string `json:"blocked_reason"`
}

type BulkPowerItem struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	OperationID string `json:"operation_id"`
	Appliance   bool   `json:"appliance"`
	Status      string `json:"status"`
	Error       string `json:"error,omitempty"`
}

type BulkPower struct {
	RequestID string          `json:"request_id"`
	Action    string          `json:"action"`
	Status    string          `json:"status"`
	CreatedAt time.Time       `json:"created_at"`
	Error     string          `json:"error,omitempty"`
	Items     []BulkPowerItem `json:"items"`
}

type BulkPowerRequest struct {
	RequestID string   `json:"request_id"`
	Action    string   `json:"action"`
	VMIDs     []string `json:"vm_ids"`
}

// Operation is an operation record from any of Core's three operation routes; each fills the
// fields its route has.
type Operation struct {
	ID          string          `json:"id"`
	OperationID string          `json:"operation_id"`
	Status      string          `json:"status"`
	Stage       string          `json:"stage"`
	Phase       string          `json:"phase"`
	Error       json.RawMessage `json:"error"`
	FinishedAt  *time.Time      `json:"finished_at"`
}

// Failure is the operation's error sentence, whether Core sent a string or a {code, message}.
func (o Operation) Failure() string {
	var s string
	if json.Unmarshal(o.Error, &s) == nil {
		return s
	}
	var e struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(o.Error, &e) == nil {
		return e.Message
	}
	return ""
}

type ClusterMember struct {
	HostID   string `json:"host_id"`
	Hostname string `json:"hostname"`
	Status   string `json:"status"`
}

type ClusterProgress struct {
	OperationID string `json:"operation_id"`
	Action      string `json:"action"`
	Stage       string `json:"stage"`
	Status      string `json:"status"`
	Error       string `json:"error,omitempty"`
}

// ClusterStatus is GET /cluster.
type ClusterStatus struct {
	HostID            string           `json:"host_id"`
	ClusterID         string           `json:"cluster_id"`
	ClusterName       string           `json:"cluster_name"`
	MasterHostID      string           `json:"master_host_id"`
	Members           []ClusterMember  `json:"members"`
	Transfer          *ClusterProgress `json:"transfer"`
	Promotion         *ClusterProgress `json:"promotion"`
	Join              *ClusterProgress `json:"join"`
	JoinRetainedBonds bool             `json:"join_retained_bonds"`
}

// ClusterVerdict is the promotion preflight.
type ClusterVerdict struct {
	ReadyToFence bool     `json:"ready_to_fence"`
	FenceHostIDs []string `json:"fence_host_ids"`
	Blocking     []string `json:"blocking"`
}

// ClusterOffer is what the master prints for a joining host; the same JSON `nex cluster add` encodes.
type ClusterOffer struct {
	MasterURL    string    `json:"master_url"`
	ClusterCAPEM string    `json:"cluster_ca_pem"`
	Invitation   string    `json:"invitation"`
	ExpiresAt    time.Time `json:"expires_at"`
}

type Slot struct {
	Role     string `json:"role"` // booted, previous, staged, armed
	Label    string `json:"label"`
	Sequence int    `json:"sequence"`
}

type Available struct {
	Label string `json:"label"`
}

type UpdateError struct {
	Message string `json:"message"`
}

// UpdateStatus is GET /updates.
type UpdateStatus struct {
	Slots     []Slot       `json:"slots"`
	Channel   string       `json:"channel"`
	BaseURL   string       `json:"base_url"`
	Available *Available   `json:"available"`
	Phase     string       `json:"phase"`
	CheckedAt *time.Time   `json:"checked_at"`
	Failure   *UpdateError `json:"failure"`
}

// UpdateAction is the body of apply, activate and rollback.
type UpdateAction struct {
	RequestID        string `json:"request_id"`
	Activate         string `json:"activate,omitempty"`
	RunningVMs       string `json:"running_vms,omitempty"`
	ExpectedSequence int    `json:"expected_sequence,omitempty"`
}

type NICSpec struct {
	Name        string `json:"name"`
	MAC         string `json:"mac"`
	IPv6Address string `json:"ipv6_address,omitempty"`
	Mode        string `json:"mode"`
	Address     string `json:"address,omitempty"`
	Gateway     string `json:"gateway,omitempty"`
	Management  bool   `json:"management,omitempty"`
}

type NetSpec struct {
	Interfaces []NICSpec `json:"interfaces"`
	DNS        []string  `json:"dns"`
}

// NetStatus is GET and POST /management-network.
type NetStatus struct {
	Stage            string   `json:"stage"`
	OperationID      string   `json:"operation_id"`
	Spec             *NetSpec `json:"spec"`
	Current          *NetSpec `json:"current"`
	WindowSeconds    int      `json:"window_seconds"`
	SecondsRemaining int      `json:"seconds_remaining"`
	LastError        string   `json:"last_error"`
	NICs             []NetNIC `json:"nics"` // the cards management can move to
}

type NetNIC struct {
	Name  string `json:"name"`
	MAC   string `json:"mac"`
	State string `json:"state"`
}

// NetChange is the spec the operator edits; Core renders it into the management NIC. An empty
// Interface keeps the current card.
type NetChange struct {
	Interface string   `json:"interface,omitempty"`
	Mode      string   `json:"mode"`
	Address   string   `json:"address,omitempty"`
	Gateway   string   `json:"gateway,omitempty"`
	DNS       []string `json:"dns"`
}

// NetRequest is one step of a management network change; every step of one change repeats RequestID.
// Apply, confirm and cancel name the staged change in ChangeID, and apply names this host in
// Confirmation.
type NetRequest struct {
	RequestID     string     `json:"request_id"`
	Action        string     `json:"action"` // stage, apply, confirm or cancel
	ChangeID      string     `json:"change_id,omitempty"`
	Spec          *NetChange `json:"spec,omitempty"`
	WindowSeconds int        `json:"window_seconds,omitempty"`
	Confirmation  string     `json:"confirmation,omitempty"`
}

type HostPower struct {
	RequestID  string `json:"request_id"`
	Action     string `json:"action"`      // reboot or poweroff
	RunningVMs string `json:"running_vms"` // refuse or shutdown
}

type SSHState struct {
	Enabled bool `json:"enabled"`
	Active  bool `json:"active"`
}

// API is Nex Core's host-local API as the console uses it. Client speaks it over the root socket;
// tests substitute a fake.
type API interface {
	Host(ctx context.Context) (Host, error)
	VMs(ctx context.Context) ([]VM, error)
	BulkPower(ctx context.Context, req BulkPowerRequest) (BulkPower, error)
	BulkPowerHistory(ctx context.Context) ([]BulkPower, error)
	BulkPowerStatus(ctx context.Context, id string) (BulkPower, error)
	// ApplianceAction is POST /vms/{id}/actions: start, shutdown or force-stop of the Controller appliance.
	ApplianceAction(ctx context.Context, vmID, requestID, action string) (Operation, error)
	Deployment(ctx context.Context, id string) (Operation, error)
	// ClusterVMPower is POST /cluster/vms/{id}/power for a VM Core runs for the cluster.
	ClusterVMPower(ctx context.Context, vmID, requestID, action string) (Operation, error)
	Cluster(ctx context.Context) (ClusterStatus, error)
	ClusterPreflight(ctx context.Context) (ClusterVerdict, error)
	ClusterInvite(ctx context.Context, memberHostID string) (ClusterOffer, error)
	// ClusterSubmit queues a journalled cluster command (join, eject, master, promote).
	ClusterSubmit(ctx context.Context, route string, body any) (Operation, error)
	ClusterOperation(ctx context.Context, id string) (Operation, error)
	Updates(ctx context.Context) (UpdateStatus, error)
	UpdateCheck(ctx context.Context) (UpdateStatus, error)
	// UpdateStep is POST /updates/{apply,activate,rollback}.
	UpdateStep(ctx context.Context, step string, body UpdateAction) (Operation, error)
	UpdateOperation(ctx context.Context, id string) (Operation, error)
	UpdateChannel(ctx context.Context, channel, baseURL string) error
	NetworkStatus(ctx context.Context) (NetStatus, error)
	NetworkStep(ctx context.Context, req NetRequest) (NetStatus, error)
	SetHostname(ctx context.Context, name string) error
	HostPower(ctx context.Context, req HostPower) error
	ChangePassword(ctx context.Context, current, next string) error
	SSH(ctx context.Context) (SSHState, error)
	SetSSH(ctx context.Context, enabled, viaSSH, confirmDisconnect bool) (SSHState, error)
	Logs(ctx context.Context, unit string, lines int) ([]string, error)
	Unlock(ctx context.Context, password string) error
}

// Client is the root-socket implementation of API.
type Client struct {
	http   *http.Client
	socket string
}

// NewClient talks to socket, or to NEX_CORE_SOCKET, or to Core's default socket.
func NewClient(socket string) *Client {
	if socket == "" {
		socket = os.Getenv("NEX_CORE_SOCKET")
	}
	if socket == "" {
		socket = defaultSocket
	}
	return &Client{socket: socket, http: &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
	}}}
}

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://nex-core"+apiRoot+path, r)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		return refusal(resp.StatusCode, resp.Status, data)
	}
	if out == nil || len(data) == 0 {
		return nil
	}
	return json.Unmarshal(data, out)
}

// refusal reads Core's error body.
func refusal(status int, text string, data []byte) *APIError {
	var e struct {
		Error             string          `json:"error"`
		RetryAfter        int             `json:"retry_after_seconds"`
		RunningVMs        json.RawMessage `json:"running_vms"`
		PendingHostPower  *HostPower      `json:"pending_request"`
		ConfirmDisconnect bool            `json:"confirm_disconnect_required"`
	}
	_ = json.Unmarshal(data, &e)
	if e.Error == "" {
		e.Error = text
	}
	out := &APIError{Status: status, Message: e.Error, RetryAfter: e.RetryAfter, ConfirmDisconnect: e.ConfirmDisconnect,
		PendingHostPower: e.PendingHostPower}
	var count int
	var list []json.RawMessage
	if json.Unmarshal(e.RunningVMs, &count) == nil {
		out.RunningVMs = count
	} else if json.Unmarshal(e.RunningVMs, &list) == nil {
		out.RunningVMs = len(list)
	}
	return out
}

func get[T any](ctx context.Context, c *Client, path string) (v T, err error) {
	err = c.do(ctx, http.MethodGet, path, nil, &v)
	return v, err
}

func post[T any](ctx context.Context, c *Client, path string, body any) (v T, err error) {
	err = c.do(ctx, http.MethodPost, path, body, &v)
	return v, err
}

func (c *Client) Host(ctx context.Context) (Host, error) { return get[Host](ctx, c, "/host") }
func (c *Client) VMs(ctx context.Context) ([]VM, error)  { return get[[]VM](ctx, c, "/vms") }
func (c *Client) BulkPower(ctx context.Context, req BulkPowerRequest) (BulkPower, error) {
	return post[BulkPower](ctx, c, "/vms/power-all", req)
}
func (c *Client) BulkPowerHistory(ctx context.Context) ([]BulkPower, error) {
	return get[[]BulkPower](ctx, c, "/vms/power-all")
}
func (c *Client) BulkPowerStatus(ctx context.Context, id string) (BulkPower, error) {
	return get[BulkPower](ctx, c, "/vms/power-all/"+url.PathEscape(id)+"/status")
}
func (c *Client) Cluster(ctx context.Context) (ClusterStatus, error) {
	return get[ClusterStatus](ctx, c, "/cluster")
}

func (c *Client) ApplianceAction(ctx context.Context, vmID, requestID, action string) (Operation, error) {
	return post[Operation](ctx, c, "/vms/"+url.PathEscape(vmID)+"/actions", map[string]string{"request_id": requestID, "action": action})
}

func (c *Client) Deployment(ctx context.Context, id string) (Operation, error) {
	return get[Operation](ctx, c, "/deployments/"+url.PathEscape(id))
}

func (c *Client) ClusterVMPower(ctx context.Context, vmID, requestID, action string) (Operation, error) {
	return post[Operation](ctx, c, "/cluster/vms/"+url.PathEscape(vmID)+"/power", map[string]string{"request_id": requestID, "action": action})
}

func (c *Client) ClusterPreflight(ctx context.Context) (ClusterVerdict, error) {
	return post[ClusterVerdict](ctx, c, "/cluster/promotion-preflight", struct{}{})
}

func (c *Client) ClusterInvite(ctx context.Context, memberHostID string) (ClusterOffer, error) {
	return post[ClusterOffer](ctx, c, "/cluster/invitations", map[string]string{"member_host_id": memberHostID})
}

func (c *Client) ClusterSubmit(ctx context.Context, route string, body any) (Operation, error) {
	return post[Operation](ctx, c, route, body)
}

func (c *Client) ClusterOperation(ctx context.Context, id string) (Operation, error) {
	return get[Operation](ctx, c, "/cluster/operations/"+url.PathEscape(id))
}

func (c *Client) Updates(ctx context.Context) (UpdateStatus, error) {
	return get[UpdateStatus](ctx, c, "/updates")
}

func (c *Client) UpdateCheck(ctx context.Context) (UpdateStatus, error) {
	return post[UpdateStatus](ctx, c, "/updates/check", struct{}{})
}

func (c *Client) UpdateStep(ctx context.Context, step string, body UpdateAction) (Operation, error) {
	return post[Operation](ctx, c, "/updates/"+step, body)
}

func (c *Client) UpdateOperation(ctx context.Context, id string) (Operation, error) {
	return get[Operation](ctx, c, "/updates/operations/"+url.PathEscape(id))
}

func (c *Client) UpdateChannel(ctx context.Context, channel, baseURL string) error {
	return c.do(ctx, http.MethodPut, "/updates/settings", map[string]string{"channel": channel, "base_url": baseURL}, nil)
}

func (c *Client) NetworkStatus(ctx context.Context) (NetStatus, error) {
	return get[NetStatus](ctx, c, "/management-network")
}

func (c *Client) NetworkStep(ctx context.Context, req NetRequest) (NetStatus, error) {
	return post[NetStatus](ctx, c, "/management-network", req)
}

func (c *Client) SetHostname(ctx context.Context, name string) error {
	return c.do(ctx, http.MethodPut, "/hostname", map[string]string{"name": name}, nil)
}

func (c *Client) HostPower(ctx context.Context, req HostPower) error {
	return c.do(ctx, http.MethodPost, "/host/power", req, nil)
}

func (c *Client) ChangePassword(ctx context.Context, current, next string) error {
	return c.do(ctx, http.MethodPost, "/root-password", map[string]string{"current_password": current, "new_password": next}, nil)
}

func (c *Client) SSH(ctx context.Context) (SSHState, error) { return get[SSHState](ctx, c, "/ssh") }

func (c *Client) SetSSH(ctx context.Context, enabled, viaSSH, confirmDisconnect bool) (SSHState, error) {
	var s SSHState
	err := c.do(ctx, http.MethodPut, "/ssh", map[string]bool{"enabled": enabled, "via_ssh": viaSSH, "confirm_disconnect": confirmDisconnect}, &s)
	return s, err
}

func (c *Client) Logs(ctx context.Context, unit string, lines int) ([]string, error) {
	v, err := get[struct {
		Lines []string `json:"lines"`
	}](ctx, c, fmt.Sprintf("/logs?unit=%s&lines=%d", url.QueryEscape(unit), lines))
	return v.Lines, err
}

func (c *Client) Unlock(ctx context.Context, password string) error {
	return c.do(ctx, http.MethodPost, "/console/unlock", map[string]string{"password": password}, nil)
}
