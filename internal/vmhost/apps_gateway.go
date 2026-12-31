// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
)

var appGatewayRun = run
var appSandboxPath = regexp.MustCompile(`^/(var/)?run/docker/netns/[a-f0-9]{12,64}$`)

// Use the host's tools in Docker's network namespace; container images need no diagnostic tools.
func appContainerGateway(ctx context.Context, sandbox string) (string, string, error) {
	if !appSandboxPath.MatchString(sandbox) {
		return "", "", errors.New("The container's network namespace is unavailable.")
	}
	routes, err := appGatewayRun(ctx, "nsenter", "--net="+sandbox, "--", "ip", "-j", "-4", "route", "show", "default")
	if err != nil || len(routes) > 64*1024 {
		return "", "", errors.New("Could not read the container's default route.")
	}
	addresses, err := appGatewayRun(ctx, "nsenter", "--net="+sandbox, "--", "ip", "-j", "-4", "address", "show")
	if err != nil || len(addresses) > 64*1024 {
		return "", "", errors.New("Could not read the container's route address.")
	}
	return appGatewayAddress(routes, addresses)
}

func appGatewayAddress(routes, addresses []byte) (string, string, error) {
	var defaults []struct {
		Dst, Gateway, Dev, Prefsrc, Type string
	}
	invalid := func() (string, string, error) {
		return "", "", errors.New("The container's default route is incomplete or ambiguous.")
	}
	if json.Unmarshal(routes, &defaults) != nil || defaults == nil {
		return invalid()
	}
	if len(defaults) == 0 {
		return "", "", nil
	}
	if len(defaults) != 1 {
		return invalid()
	}
	route := defaults[0]
	gw, err := netip.ParseAddr(route.Gateway)
	if err != nil || !gw.Is4() || !gw.IsGlobalUnicast() || route.Dst != "default" || route.Dev == "" || (route.Type != "" && route.Type != "unicast") {
		return invalid()
	}
	var links []struct {
		Ifname string
		Info   []struct {
			Family, Local, Scope string
			Tentative            bool
		} `json:"addr_info"`
	}
	if json.Unmarshal(addresses, &links) != nil || links == nil || len(links) > 64 {
		return invalid()
	}
	primary := ""
	for _, link := range links {
		if link.Ifname != route.Dev {
			continue
		}
		for _, address := range link.Info {
			if address.Family != "inet" || address.Scope != "global" || address.Tentative {
				continue
			}
			ip, err := netip.ParseAddr(address.Local)
			if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() {
				return invalid()
			}
			if route.Prefsrc != "" && route.Prefsrc != ip.String() {
				continue
			}
			if primary != "" {
				return invalid()
			}
			primary = ip.String()
		}
	}
	if primary == "" {
		return invalid()
	}
	return primary, gw.String(), nil
}
