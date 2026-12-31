// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/nexvirtualization/nex/internal/controller"
)

func TestInstallConfigSelectsBundleMode(t *testing.T) {
	write := func(text string) string {
		path := filepath.Join(t.TempDir(), "install.conf")
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	var cfg controller.Config
	listen := ":8443"
	good := write("# written by the installer\nmethod=bundle\nchannel=dev\nupdates_url=https://updates.example.test\nlisten=:9443\n")
	if err := applyInstallConfig(good, &cfg, &listen); err != nil {
		t.Fatal(err)
	}
	if cfg.Bundle == nil || cfg.Bundle.Channel != "dev" || cfg.Bundle.UpdatesURL != "https://updates.example.test" || listen != ":9443" {
		t.Fatalf("bundle mode not applied: %+v listen=%s", cfg.Bundle, listen)
	}

	for name, path := range map[string]string{
		"missing":      filepath.Join(t.TempDir(), "absent.conf"),
		"other method": write("method=appliance\nchannel=stable\nlisten=:8443\n"),
		"no method":    write("channel=stable\nlisten=:8443\n"),
		"bad channel":  write("method=bundle\nchannel=nightly\nlisten=:8443\n"),
		"bad listen":   write("method=bundle\nchannel=stable\nlisten=8443\n"),
	} {
		var other controller.Config
		keep := ":8443"
		if err := applyInstallConfig(path, &other, &keep); err == nil || other.Bundle != nil || keep != ":8443" {
			t.Errorf("%s: err=%v bundle=%v listen=%s", name, err, other.Bundle, keep)
		}
	}
}
