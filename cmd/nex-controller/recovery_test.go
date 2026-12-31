// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/controller"
	"github.com/nexvirtualization/nex/internal/controllerrecovery"
)

func TestRecoveryCLIDispatchAndHelp(t *testing.T) {
	for _, arguments := range [][]string{nil, {"-listen", ":8443"}, {"update-helper"}, {"update-recover-before-start"}} {
		var output bytes.Buffer
		handled, err := runRecovery(context.Background(), arguments, &output)
		if handled || err != nil || output.Len() != 0 {
			t.Fatalf("normal startup intercepted: %v %v %v", arguments, handled, err)
		}
	}
	for _, command := range []string{"backup", "restore"} {
		var output bytes.Buffer
		handled, err := runRecovery(context.Background(), []string{command, "-help"}, &output)
		if !handled || !errors.Is(err, flag.ErrHelp) || !strings.Contains(output.String(), "update-dir") {
			t.Fatalf("missing offline command help: %v %v %s", handled, err, output.String())
		}
	}
}

func TestRecoveryCLIRefusesMissingConfirmationAndInvalidArguments(t *testing.T) {
	for _, arguments := range [][]string{
		{"restore"},
		{"backup"},
		{"backup", "unexpected"},
		{"restore", "-unknown"},
		{"restore", "-confirm-old-controller-stopped-and-excluded", "-recovery-admin", "../invalid"},
	} {
		var output bytes.Buffer
		handled, err := runRecovery(context.Background(), arguments, &output)
		if !handled || err == nil || strings.Contains(output.String(), "complete;") {
			t.Fatalf("unsafe CLI accepted: %v %v %v", arguments, handled, err)
		}
	}
}

func TestRecoveryCLIExecutableIdentityUsesRunningBinary(t *testing.T) {
	first, err := controllerrecovery.ExecutableBuild("recovery-test")
	if err != nil {
		t.Fatal(err)
	}
	second, err := controllerrecovery.ExecutableBuild("recovery-test")
	if err != nil || first != second || len(first.SHA256) != 64 || first.Version != "recovery-test" {
		t.Fatal("executable identity is not stable")
	}
}

func TestRecoveryCLIBackupAndRestore(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(root, "source")
	instance, err := controller.Open(controller.Config{DataDir: data, Username: "original", Password: "original-test-password"})
	if err != nil {
		t.Fatal(err)
	}
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}
	ca, err := tls.LoadX509KeyPair(filepath.Join(data, "host-ca.pem"), filepath.Join(data, "host-ca-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(ca.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"controller.example.test"}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, certificate, certificate.PublicKey, ca.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	certPath, configPath, passwordPath := filepath.Join(root, "tls.crt"), filepath.Join(root, "configuration"), filepath.Join(root, "password")
	for path, contents := range map[string][]byte{
		certPath:   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		configPath: []byte("listen=:8443\n"), passwordPath: []byte("new-recovery-test-password"),
	} {
		if err := os.WriteFile(path, contents, 0600); err != nil {
			t.Fatal(err)
		}
	}
	backup, target, update := filepath.Join(root, "backup"), filepath.Join(root, "target"), filepath.Join(root, "no-bundle-updater")
	commands := [][]string{
		{"backup", "-data-dir", data, "-destination", backup, "-tls-cert", certPath, "-tls-key", filepath.Join(data, "host-ca-key.pem"), "-config", configPath, "-update-dir", update},
		{"restore", "-backup", backup, "-target", target, "-recovery-admin", "recovered", "-recovery-password-file", passwordPath, "-confirm-old-controller-stopped-and-excluded", "-update-dir", update},
	}
	for _, arguments := range commands {
		var output bytes.Buffer
		handled, err := runRecovery(context.Background(), arguments, &output)
		if !handled || err != nil || !strings.Contains(output.String(), "complete;") {
			t.Fatalf("%s: %v %s", arguments[0], err, output.String())
		}
	}
	restored, err := controller.Open(controller.Config{DataDir: target})
	if err != nil {
		t.Fatal(err)
	}
	if err := restored.Close(); err != nil {
		t.Fatal(err)
	}
}
