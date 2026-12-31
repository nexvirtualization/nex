// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

// nex-lan, the address allocator Docker asks for the address of an application network attachment.
// Docker's own allocator keeps one record per address range, so two attachments in one range, on
// one host, would clash over the gateway it reserves. Core already chose every address, so this
// one only hands back what the address settings name: the range Docker asks for is the single
// address (/32) the attachment has, and the gateway is the one Core chose. It keeps nothing.
//
// It speaks Docker's plugin protocol (IpamDriver) over a unix socket where Docker looks for
// plugins; nex-agent serves it on every host before Docker starts.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// AppsIPAMDriver is the allocator's name, which config-only networks give as their IPAM driver.
const AppsIPAMDriver = "nex-lan"

// AppsIPAMSocket is where Docker finds it.
var AppsIPAMSocket = "/run/docker/plugins/" + AppsIPAMDriver + ".sock"

// gatewayRequest is the option Docker sets when it asks for a network's gateway address.
const gatewayRequest = "com.docker.network.gateway"

// ServeAppsIPAM starts serving the allocator until ctx ends. The socket is in place when it
// returns, so Docker started afterwards finds it.
func ServeAppsIPAM(ctx context.Context) error {
	if err := os.MkdirAll(filepath.Dir(AppsIPAMSocket), 0755); err != nil {
		return err
	}
	_ = os.Remove(AppsIPAMSocket) // left by a process that did not stop cleanly
	listener, err := net.Listen("unix", AppsIPAMSocket)
	if err != nil {
		return err
	}
	if err = os.Chmod(AppsIPAMSocket, 0600); err != nil {
		listener.Close()
		return err
	}
	server := &http.Server{Handler: appsIPAMHandler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		_ = server.Close()
	}()
	go func() { _ = server.Serve(listener) }()
	return nil
}

// appsIPAMPool is a pool ID: the subnet and the attachment's one address.
type appsIPAMPool struct {
	subnet  netip.Prefix
	address netip.Addr
}

func (p appsIPAMPool) id() string { return p.subnet.String() + "|" + p.address.String() }

func parseIPAMPool(id string) (appsIPAMPool, error) {
	subnet, address, ok := strings.Cut(id, "|")
	var p appsIPAMPool
	var err, err2 error
	p.subnet, err = netip.ParsePrefix(subnet)
	p.address, err2 = netip.ParseAddr(address)
	if !ok || err != nil || err2 != nil || !p.subnet.Contains(p.address) {
		return p, errors.New("unknown address pool " + id)
	}
	return p, nil
}

// ipamReply answers in Docker's plugin content type: the answer, or {"Err": ...}.
func ipamReply(w http.ResponseWriter, out any, err error) {
	w.Header().Set("Content-Type", "application/vnd.docker.plugins.v1.2+json")
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		out = map[string]string{"Err": err.Error()}
	}
	_ = json.NewEncoder(w).Encode(out)
}

// ipamHandle serves one call, decoding its body, if any, into a fresh T.
func ipamHandle[T any](mux *http.ServeMux, path string, answer func(T) (any, error)) {
	mux.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) {
		var body T
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			ipamReply(w, nil, errors.New("invalid request"))
			return
		}
		out, err := answer(body)
		ipamReply(w, out, err)
	})
}

type ipamPoolRequest struct {
	Pool, SubPool string
	V6            bool
}

type ipamAddressRequest struct {
	PoolID, Address string
	Options         map[string]string
}

func appsIPAMHandler() http.Handler {
	mux := http.NewServeMux()
	ipamHandle(mux, "/Plugin.Activate", func(struct{}) (any, error) {
		return map[string][]string{"Implements": {"IpamDriver"}}, nil
	})
	ipamHandle(mux, "/IpamDriver.GetCapabilities", func(struct{}) (any, error) {
		return map[string]bool{"RequiresMACAddress": false, "RequiresRequestReplay": false}, nil
	})
	ipamHandle(mux, "/IpamDriver.GetDefaultAddressSpaces", func(struct{}) (any, error) {
		return map[string]string{"LocalDefaultAddressSpace": AppsIPAMDriver, "GlobalDefaultAddressSpace": AppsIPAMDriver}, nil
	})
	// Pools are a pure function of the request; Docker may ask twice or release once.
	ipamHandle(mux, "/IpamDriver.ReleasePool", func(struct{}) (any, error) { return struct{}{}, nil })
	ipamHandle(mux, "/IpamDriver.ReleaseAddress", func(struct{}) (any, error) { return struct{}{}, nil })
	ipamHandle(mux, "/IpamDriver.RequestPool", func(pool ipamPoolRequest) (any, error) {
		subnet, err := netip.ParsePrefix(pool.Pool)
		if pool.V6 || err != nil || !subnet.Addr().Is4() || subnet != subnet.Masked() {
			return nil, errors.New("nex-lan gives the IPv4 addresses Nex chose; the network needs an IPv4 subnet")
		}
		one, err := netip.ParsePrefix(pool.SubPool)
		if err != nil || one.Bits() != 32 || !subnet.Contains(one.Addr()) {
			return nil, errors.New("nex-lan needs the address range to be the attachment's one address (/32) inside the subnet")
		}
		p := appsIPAMPool{subnet: subnet, address: one.Addr()}
		return map[string]any{"PoolID": p.id(), "Pool": subnet.String(), "Data": map[string]string{}}, nil
	})
	ipamHandle(mux, "/IpamDriver.RequestAddress", func(req ipamAddressRequest) (any, error) {
		p, err := parseIPAMPool(req.PoolID)
		if err != nil {
			return nil, err
		}
		answer := func(a netip.Addr) (any, error) {
			return map[string]any{"Address": netip.PrefixFrom(a, p.subnet.Bits()).String(), "Data": map[string]string{}}, nil
		}
		if req.Options["RequestAddressType"] == gatewayRequest {
			if req.Address == "" {
				// The attachment has no gateway. Docker still asks for one; the network's own address
				// is never a host's, and the network is internal, so no route uses it.
				return answer(p.subnet.Addr())
			}
			gw, err := netip.ParseAddr(req.Address)
			if err != nil || !p.subnet.Contains(gw) || gw == p.address {
				return nil, errors.New("the gateway is not another address in the subnet")
			}
			return answer(gw)
		}
		if req.Address != "" && req.Address != p.address.String() {
			return nil, errors.New("this attachment's address is " + p.address.String())
		}
		return answer(p.address)
	})
	return mux
}
