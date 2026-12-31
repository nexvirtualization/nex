// SPDX-License-Identifier: AGPL-3.0-only
package apps

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func secretPackage(t *testing.T, generate string) (Package, error) {
	t.Helper()
	return Parse(`x-nex:
  name: Example
  summary: Fixture
  category: tools
  options:
    KEY:
      label: Signing key
      type: password
` + generate + `
services:
  app:
    image: example:latest
    environment:
      KEY: ${KEY}
`)
}

func TestSecretFormatParsedWithDefaults(t *testing.T) {
	for generate, want := range map[string]protocol.AppSecretFormat{
		"      generate: {format: hex}":                                  {Format: "hex", Length: 64},
		"      generate: {format: alnum, length: 32, max_length: 32}":    {Format: "alnum", Length: 32, MinLength: 32, MaxLength: 32},
		"      generate: {format: password, length: 20, min_length: 12}": {Format: "password", Length: 20, MinLength: 12},
		"      generate: {format: base64, bytes: 32, prefix: 'base64:'}": {Format: "base64", Bytes: 32, Prefix: "base64:"},
		"      generate: {format: base64url}":                            {Format: "base64url", Bytes: 32},
		"      generate: {format: uuid}":                                 {Format: "uuid"},
	} {
		p, err := secretPackage(t, generate)
		if err != nil {
			t.Fatalf("%s: %v", generate, err)
		}
		if got := p.Fields[0].Generate; got == nil || *got != want {
			t.Errorf("%s: got %+v, want %+v", generate, got, want)
		}
	}
	p, err := secretPackage(t, "")
	if err != nil || p.Fields[0].Generate != nil {
		t.Fatalf("no generate: %v %+v", err, p.Fields)
	}
}

func TestSecretFormatRefusals(t *testing.T) {
	for _, generate := range []string{
		"      generate: {format: words}",
		"      generate: {format: hex, bytes: 32}",
		"      generate: {format: hex, min_length: 10}",
		"      generate: {format: base64, length: 44}",
		"      generate: {format: base64, bytes: 8}",
		"      generate: {format: alnum, length: 4}",
		"      generate: {format: alnum, length: 20, min_length: 30}",
		"      generate: {format: alnum, length: 20, max_length: 10}",
		"      generate: {format: uuid, length: 36}",
		"      generate: {format: hex, prefix: 'two words'}",
		"      generate: {format: alnum, length: 20, max_length: 600}",
	} {
		if _, err := secretPackage(t, generate); err == nil || !strings.Contains(err.Error(), "generate") {
			t.Errorf("%s: accepted (%v)", generate, err)
		}
	}
	_, err := Parse(`x-nex:
  name: Example
  summary: Fixture
  category: tools
  options:
    NAME: {label: Name, generate: {format: hex}}
services:
  app:
    image: example:latest
    environment:
      NAME: ${NAME}
`)
	if err == nil || !strings.Contains(err.Error(), "type: password") {
		t.Fatalf("generate on a text option: %v", err)
	}
	// A default the package gives must fit its own form, or its install would be refused.
	withDefault := func(def string) error {
		_, err := Parse(strings.Replace(`x-nex:
  name: Example
  summary: Fixture
  category: tools
  options:
    KEY: {label: Key, type: password, generate: {format: hex, length: 8}}
services:
  app:
    image: example:latest
    environment:
      KEY: ${KEY:-DEFAULT}
`, "DEFAULT", def, 1))
		return err
	}
	if err := withDefault("changeme"); err == nil || !strings.Contains(err.Error(), "its default is not exactly 8 hexadecimal digits") {
		t.Fatalf("default in the wrong form: %v", err)
	}
	if err := withDefault("0123abcd"); err != nil {
		t.Fatalf("default in the right form: %v", err)
	}
}

func TestSecretFits(t *testing.T) {
	raw, err := os.ReadFile("testdata/secret_formats.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Format      protocol.AppSecretFormat `json:"format"`
		Description string                   `json:"description"`
		Good        []string                 `json:"good"`
		Bad         []string                 `json:"bad"`
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) == 0 {
		t.Fatal("shared secret format table is empty")
	}
	for _, c := range cases {
		if got := SecretDescription(c.Format); got != c.Description {
			t.Errorf("%+v description: got %q, want %q", c.Format, got, c.Description)
		}
		for _, v := range c.Good {
			if !SecretFits(c.Format, v) {
				t.Errorf("%+v refused %q", c.Format, v)
			}
		}
		for _, v := range c.Bad {
			if SecretFits(c.Format, v) {
				t.Errorf("%+v accepted %q", c.Format, v)
			}
		}
	}
}

func TestSecretProblemsOnlyForNewOrChangedAnswers(t *testing.T) {
	p, err := secretPackage(t, "      generate: {format: hex, length: 16}")
	if err != nil {
		t.Fatal(err)
	}
	if got := SecretProblems(p, map[string]string{"KEY": "0123456789abcdef"}, nil); len(got) != 0 {
		t.Fatalf("valid answer: %v", got)
	}
	got := SecretProblems(p, map[string]string{"KEY": "shortpassword"}, nil)
	if len(got) != 1 || got[0] != "Signing key must be exactly 16 hexadecimal digits; use Generate." {
		t.Fatalf("new answer: %v", got)
	}
	// An install made before the package asked for hex keeps its recorded value.
	if got := SecretProblems(p, map[string]string{"KEY": "shortpassword"}, map[string]string{"KEY": "shortpassword"}); len(got) != 0 {
		t.Fatalf("recorded answer: %v", got)
	}
	if got := SecretProblems(p, map[string]string{"KEY": "changedpassword"}, map[string]string{"KEY": "shortpassword"}); len(got) != 1 {
		t.Fatalf("changed answer: %v", got)
	}
	if got := SecretProblems(p, map[string]string{}, nil); len(got) != 0 {
		t.Fatalf("missing answer is Check's problem: %v", got)
	}
}
