// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"crypto/x509"
	"errors"
	"net/url"
	"time"
	"unicode"
)

// ControllerHandoverCommandKind is the command a replacement Controller sends to a cluster master
// to converge the cluster's members onto it. The master supplies its own Controller URL and CA, so
// the command carries only one narrow, single-use enrollment token per member.
const ControllerHandoverCommandKind = "cluster-controller-handover"

// ControllerHandoverMember is the enrollment token the Controller minted for one member. It is
// bound to that member's host ID on the Controller and valid only until ExpiresAt.
type ControllerHandoverMember struct {
	HostID    string    `json:"host_id"`
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

// ControllerHandoverRequest is the Controller to master command payload.
type ControllerHandoverRequest struct {
	RequestID    string                     `json:"request_id"`
	ClusterID    string                     `json:"cluster_id"`
	MasterHostID string                     `json:"master_host_id"`
	Members      []ControllerHandoverMember `json:"members"`
}

// ControllerHandoverDelivery is what the master sends one member over the authenticated cluster
// peer channel: the Controller the master itself is enrolled with, and that member's token.
type ControllerHandoverDelivery struct {
	RequestID       string    `json:"request_id"`
	ClusterID       string    `json:"cluster_id"`
	HostID          string    `json:"host_id"`
	ControllerURL   string    `json:"controller_url"`
	ControllerCAPEM string    `json:"controller_ca_pem"`
	ServerName      string    `json:"server_name,omitempty"`
	Token           string    `json:"token"`
	ExpiresAt       time.Time `json:"expires_at"`
}

func validHandoverToken(token string) bool {
	if token == "" || len(token) > 256 {
		return false
	}
	for _, r := range token {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func (r ControllerHandoverRequest) Valid() error {
	if err := requireNonEmptyBoundedID(r.RequestID, "a Controller handover requires a request ID"); err != nil {
		return err
	}
	if err := requireNonEmptyBoundedID(r.ClusterID, "a Controller handover requires the cluster"); err != nil {
		return err
	}
	if err := requireNonEmptyBoundedID(r.MasterHostID, "a Controller handover requires the cluster master"); err != nil {
		return err
	}
	if len(r.Members) == 0 || len(r.Members) > 256 {
		return errors.New("a Controller handover names 1 to 256 members")
	}
	seen := map[string]bool{}
	for _, m := range r.Members {
		if err := requireNonEmptyBoundedID(m.HostID, "a Controller handover member needs a host ID"); err != nil {
			return err
		}
		if seen[m.HostID] || m.HostID == r.MasterHostID || !validHandoverToken(m.Token) || m.ExpiresAt.IsZero() {
			return errors.New("invalid Controller handover member")
		}
		seen[m.HostID] = true
	}
	return nil
}

func (d ControllerHandoverDelivery) Valid() error {
	for _, id := range []string{d.RequestID, d.ClusterID, d.HostID} {
		if err := requireNonEmptyBoundedID(id, "a Controller handover delivery needs request, cluster and host IDs"); err != nil {
			return err
		}
	}
	u, err := url.Parse(d.ControllerURL)
	if err != nil || len(d.ControllerURL) > 512 || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return errors.New("the Controller URL must be an HTTPS origin")
	}
	if len(d.ControllerCAPEM) > 16384 || !x509.NewCertPool().AppendCertsFromPEM([]byte(d.ControllerCAPEM)) {
		return errors.New("the Controller CA must hold at least one certificate")
	}
	if len(d.ServerName) > 253 || !validHandoverToken(d.Token) || d.ExpiresAt.IsZero() {
		return errors.New("invalid Controller handover credential")
	}
	return nil
}
