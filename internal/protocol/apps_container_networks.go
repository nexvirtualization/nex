// SPDX-License-Identifier: AGPL-3.0-only
package protocol

// AppContainerNetwork is a host-local observation, never a service VIP or host address.
// An absent AppCopy.Network means observation is unavailable. Error makes even an empty
// Addresses list unknown; an empty list without Error is a successful observation.
type AppContainerNetwork struct {
	PrimaryAddress string                `json:"primary_address,omitempty"`
	DefaultGateway string                `json:"default_gateway,omitempty"`
	GatewayError   string                `json:"gateway_error,omitempty"`
	ContainerID    string                `json:"container_id,omitempty"`
	Addresses      []AppContainerAddress `json:"addresses"`
	Error          string                `json:"error,omitempty"`
}

// WithoutRoute is n without its primary address and default gateway observation.
func (n AppContainerNetwork) WithoutRoute() AppContainerNetwork {
	n.PrimaryAddress, n.DefaultGateway, n.GatewayError = "", "", ""
	return n
}

type AppContainerAddress struct {
	Network string `json:"network"`
	Address string `json:"address"`
}
