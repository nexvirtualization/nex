// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/localcore"
	"github.com/nexvirtualization/nex/internal/nexupdate"
	"github.com/nexvirtualization/nex/internal/vmhost"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "private-network-restore" {
		flags := flag.NewFlagSet("private-network-restore", flag.ExitOnError)
		dir := flags.String("state-dir", vmhost.AgentStateDir, "private agent identity and journal directory")
		flags.Parse(os.Args[2:])
		if flags.NArg() != 0 {
			log.Fatal("private-network-restore accepts no positional arguments")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if err := agent.RestorePrivateNetworksAtBoot(ctx, *dir); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "layers" {
		if err := runLayers(os.Args[2:], os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "storage-guard" {
		flags := flag.NewFlagSet("storage-guard", flag.ExitOnError)
		dir := flags.String("state-dir", vmhost.AgentStateDir, "private agent identity and journal directory")
		started := flags.String("started-domain", "", "record the native writer from the libvirt started hook")
		flags.Parse(os.Args[2:])
		if flags.NArg() != 0 {
			log.Fatal("storage-guard accepts no positional arguments")
		}
		if *started != "" {
			if err := vmhost.ObserveStorageGuardStarted(*dir, *started, os.Stdin); err != nil {
				log.Print(err)
			}
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := vmhost.StorageGuard(ctx, *dir, os.Stdin); err != nil {
			log.Fatal(err)
		}
		return
	}
	var cfg localcore.Config
	var listen, cert, key, recoveryFile, rootSocket string
	flag.StringVar(&cfg.DataDir, "data-dir", "/var/lib/nex/core-local", "private local service state")
	flag.StringVar(&cfg.AgentStateDir, "agent-state-dir", vmhost.AgentStateDir, "private agent identity; stop standalone agent service")
	flag.StringVar(&listen, "listen", ":9443", "HTTPS listen address")
	flag.StringVar(&agent.ClusterPeerListen, "cluster-peer-listen", agent.ClusterPeerListen, "Core-to-Core cluster peer HTTPS listen address, also the origin this host hands a joining member")
	flag.StringVar(&cert, "tls-cert", "", "TLS certificate file")
	flag.StringVar(&key, "tls-key", "", "TLS key file")
	flag.StringVar(&rootSocket, "root-socket", "/run/nex/core-local.sock", "root-only Unix socket for the host console nex cluster commands; empty disables it")
	flag.StringVar(&cfg.DocsPath, "docs-dir", "docs/api", "generated API reference directory")
	flag.StringVar(&cfg.UIPath, "ui-dir", "web/local-dist", "host local web assets")
	flag.StringVar(&cfg.SourcePath, "source-archive", "dist/nex-source.tar.gz", "matching AGPL source archive")
	flag.StringVar(&cfg.Engine.StorageDir, "storage-dir", "", "existing selected local VM storage")
	flag.StringVar(&cfg.Engine.Bridge, "bridge", "", "existing selected guest bridge")
	flag.StringVar(&cfg.Engine.ImagePath, "image", "", "preprovisioned signed appliance image")
	flag.StringVar(&cfg.Engine.ManifestPath, "manifest", "", "appliance manifest")
	flag.StringVar(&cfg.Engine.SignaturePath, "signature", "", "manifest detached signature")
	flag.StringVar(&cfg.Engine.PublicKeyPath, "trusted-key", "", "independently trusted appliance signing key")
	flag.StringVar(&cfg.Engine.SystemImage, "controller-system-image", "", "Controller system image (a vm-image release component staged under /var/lib/nex/payload): deploys the two-disk read-only profile instead of the single-disk appliance")
	flag.StringVar(&cfg.Engine.SystemImageSHA256, "controller-system-image-sha256", "", "SHA-256 of the Controller system image pinned in Core's verified root or selected from a signed release manifest")
	flag.StringVar(&cfg.Engine.VirshURI, "libvirt-uri", "qemu:///system", "local libvirt connection")
	flag.StringVar(&recoveryFile, "prepare-recovery-file", "", "root-only private JSON request: prepare empty replacement without enrollment")
	flag.Parse()
	// Replacing a running host's binary bypasses the boot guard.
	// Never start Core with empty state alongside the old state.
	if nexupdate.HasPreLayoutState("/") {
		log.Fatal("this host's state is in /var/lib/nex-core-agent, from an earlier Nex Core layout; reinstall the host")
	}
	cfg.Engine.StateDir = cfg.DataDir + "/vmhost"
	cfg.ListenAddr = listen
	if recoveryFile != "" {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		op, err := localcore.PrepareRecovery(ctx, cfg, recoveryFile)
		if err != nil {
			log.Fatal(err)
		}
		if err = json.NewEncoder(os.Stdout).Encode(op); err != nil {
			log.Fatal(err)
		}
		return
	}
	if cert == "" || key == "" {
		log.Fatal("TLS certificate and key required")
	}
	if _, err := os.Stat(cfg.SourcePath); err != nil {
		log.Fatal("matching source archive required")
	}
	cfg.Engine.StateDir = cfg.DataDir + "/vmhost"
	// The embedded agent reports the appliance engine's deployments from this journal.
	agent.ApplianceJournalDir = cfg.Engine.StateDir
	s, err := localcore.Open(cfg)
	if err != nil {
		log.Fatal(err)
	}
	defer s.Close()
	if err = s.Resume(); err != nil {
		log.Fatal("cannot resume agent identity: ", err)
	}
	server := &http.Server{Addr: listen, Handler: s.Handler(), TLSConfig: s.TLSConfig(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16384}
	peerServer := &http.Server{Addr: agent.ClusterPeerListen, Handler: s.ClusterPeerHandler(), TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return s.ClusterPeerTLSConfig() }}, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16384}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(ctx)
		_ = peerServer.Shutdown(ctx)
	}()
	go func() {
		if err := peerServer.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
			log.Printf("Nex Core cluster peer: %v", err)
		}
	}()
	if rootSocket != "" {
		go func() {
			if err := s.ServeRootSocket(ctx, rootSocket); err != nil {
				log.Printf("Nex Core root socket: %v", err)
			}
		}()
	}
	log.Printf("Nex Core local UI listening on %s", listen)
	if err = server.ListenAndServeTLS(cert, key); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
