// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"os"
	"strings"
	"testing"
)

// The committed art is exactly what the generator makes from the brand masters.
func TestLogoArtIsUpToDate(t *testing.T) {
	want, err := generate("../../../../../../docs/brand/logo/png")
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile("../logo_art.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.ReplaceAll(string(got), "\r\n", "\n") != want {
		t.Fatal("logo_art.go is stale: run go generate in internal/nexupdate/cmd/nex/console")
	}
}
