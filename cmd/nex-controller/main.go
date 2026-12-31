// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"flag"
	"github.com/nexvirtualization/nex/internal/controller"
	"github.com/nexvirtualization/nex/internal/controllerbundle"
	"github.com/nexvirtualization/nex/internal/controllerbundle/updatehelper"
	"github.com/nexvirtualization/nex/internal/version"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

const clusterRelayWriteTimeout = 90 * time.Second

// applyInstallConfig puts the Controller in bundle mode: method, channel and listen address come from the
// root-owned install.conf, which the bundle unit passes with -install-config. It never infers the mode.
func applyInstallConfig(path string, cfg *controller.Config, listen *string) error {
	conf, err := controllerbundle.ReadInstallConfig(path)
	if err != nil {
		return err
	}
	cfg.Bundle, *listen = &conf, conf.Listen
	return nil
}

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "backup" || os.Args[1] == "restore") {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		if _, err := runRecovery(ctx, os.Args[1:], os.Stdout); err != nil && err != flag.ErrHelp {
			log.Fatal("offline recovery: ", err)
		}
		return
	}
	if len(os.Args) > 1 && (os.Args[1] == "update-helper" || os.Args[1] == "update-recover-before-start") {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		h := updatehelper.New()
		var err error
		if os.Args[1] == "update-helper" {
			err = h.Process(ctx)
		} else {
			err = h.RecoverBeforeStart(ctx)
		}
		if err != nil {
			log.Fatal(os.Args[1], ": ", err)
		}
		return
	}
	var cfg controller.Config
	var listen, cert, key, passwordFile, installConfig string
	flag.StringVar(&cfg.DataDir, "data-dir", "/var/lib/nex-controller", "private controller state directory")
	flag.StringVar(&listen, "listen", ":8443", "HTTPS listen address")
	flag.StringVar(&cert, "tls-cert", "", "server TLS certificate PEM")
	flag.StringVar(&key, "tls-key", "", "server TLS private key PEM")
	flag.StringVar(&cfg.Username, "admin-username", "root", "first administrator username")
	flag.StringVar(&passwordFile, "admin-password-file", "", "first administrator password file (nonempty; maximum 1024 UTF-8 bytes; no NUL or line breaks)")
	flag.StringVar(&cfg.UIPath, "ui-dir", "web/dist", "built web UI directory")
	flag.StringVar(&cfg.DocsPath, "docs-dir", "docs/api", "generated API reference directory")
	flag.StringVar(&cfg.SourcePath, "source-archive", "dist/nex-source.tar.gz", "matching source archive served at /source")
	flag.DurationVar(&cfg.StaleAfter, "stale-after", 30*time.Second, "management connection freshness window")
	flag.DurationVar(&cfg.AlertDebounce, "alert-debounce", 5*time.Second, "duration a health transition must persist before audit alert")
	flag.StringVar(&installConfig, "install-config", "", "install.conf of a Controller installed from the bundle; selects bundle mode")
	flag.Parse()
	if installConfig != "" {
		if err := applyInstallConfig(installConfig, &cfg, &listen); err != nil {
			log.Fatal("-install-config: ", err)
		}
	}
	if cert == "" || key == "" {
		log.Fatal("-tls-cert and -tls-key required")
	}
	if _, err := os.Stat(cfg.SourcePath); err != nil {
		log.Fatal("matching -source-archive required: ", err)
	}
	if b, err := os.ReadFile(cert); err != nil {
		log.Fatal("cannot read -tls-cert: ", err)
	} else {
		cfg.ServerCertPEM = string(b)
	}
	if passwordFile != "" {
		b, err := os.ReadFile(passwordFile)
		if err != nil {
			log.Fatal(err)
		}
		cfg.Password = strings.TrimRight(string(b), "\r\n")
	}
	c, err := controller.Open(cfg)
	if err != nil {
		log.Fatal(err)
	}
	defer c.Close()
	// Opening the Core channel may take 20 seconds, then an operations checkpoint
	// may take one minute. Leave time for the response to cross TLS.
	server := &http.Server{Addr: listen, Handler: c.Handler(), TLSConfig: c.TLSConfig(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: clusterRelayWriteTimeout, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16384}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		server.Shutdown(shutdown)
	}()
	log.Printf("Nex Controller %s listening on %s", version.Version, listen)
	if err = server.ListenAndServeTLS(cert, key); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
