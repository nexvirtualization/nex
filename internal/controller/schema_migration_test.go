// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"database/sql"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFreshControllerSchemaReopens(t *testing.T) {
	cfg := Config{DataDir: filepath.Join(t.TempDir(), "data"), Username: "operator", Password: "example-password"}
	c, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = c.Close(); err != nil {
		t.Fatal(err)
	}
	c, err = Open(Config{DataDir: cfg.DataDir})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	w := httptest.NewRecorder()
	c.hosts(w, httptest.NewRequest("GET", "/api/v1/hosts", nil), "operator", "")
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != "[]" {
		t.Fatalf("hosts: %d %s", w.Code, w.Body.String())
	}
}

func TestSchemaReopenIdempotent(t *testing.T) {
	cfg := Config{DataDir: filepath.Join(t.TempDir(), "data"), Username: "operator", Password: "example-password"}
	state := func() string {
		c, err := Open(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		var out strings.Builder
		for _, query := range []string{
			"SELECT version FROM schema_version",
			"SELECT username||role||disabled||full_access FROM account_access ORDER BY username",
			"SELECT username||scope_kind||scope_id||permission FROM account_grants ORDER BY 1",
			"SELECT name||coalesce(sql,'') FROM sqlite_master ORDER BY name",
		} {
			rows, err := c.db.Query(query)
			if err != nil {
				t.Fatal(err)
			}
			for rows.Next() {
				var row string
				if err := rows.Scan(&row); err != nil {
					t.Fatal(err)
				}
				out.WriteString(row + "\n")
			}
			rows.Close()
		}
		return out.String()
	}
	if first, second := state(), state(); first != second {
		t.Fatalf("reopen changed the database:\n%s\n---\n%s", first, second)
	}
}

func TestFutureSchemaRefusalPreservesIdentityAndData(t *testing.T) {
	config := Config{DataDir: filepath.Join(t.TempDir(), "data"), Username: "operator", Password: "example-password"}
	controller, err := Open(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := controller.db.Exec("UPDATE schema_version SET version=999"); err != nil {
		controller.Close()
		t.Fatal(err)
	}
	if err := controller.Close(); err != nil {
		t.Fatal(err)
	}
	identity, err := os.ReadFile(filepath.Join(config.DataDir, "host-ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if reopened, err := Open(config); err == nil {
		reopened.Close()
		t.Fatal("future schema was accepted")
	} else if !strings.Contains(err.Error(), "unsupported database schema version") {
		t.Fatal(err)
	}
	database, err := sql.Open("sqlite3", filepath.Join(config.DataDir, "controller.db")+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	var schema, administrators int
	if err := database.QueryRow("SELECT version FROM schema_version").Scan(&schema); err != nil || schema != 999 {
		t.Fatalf("future schema was changed: %d, %v", schema, err)
	}
	if err := database.QueryRow("SELECT count(*) FROM admins WHERE username='operator'").Scan(&administrators); err != nil || administrators != 1 {
		t.Fatalf("administrator was changed: %d, %v", administrators, err)
	}
	retained, err := os.ReadFile(filepath.Join(config.DataDir, "host-ca.pem"))
	if err != nil || string(retained) != string(identity) {
		t.Fatal("future schema refusal changed identity")
	}
}

func TestPartialIdentityDoesNotGenerateReplacement(t *testing.T) {
	for _, missing := range []string{"host-ca.pem", "host-ca-key.pem"} {
		t.Run(missing, func(t *testing.T) {
			config := Config{DataDir: filepath.Join(t.TempDir(), "data"), Username: "operator", Password: "example-password"}
			controller, err := Open(config)
			if err != nil {
				t.Fatal(err)
			}
			if err := controller.Close(); err != nil {
				t.Fatal(err)
			}
			retained := "host-ca.pem"
			if missing == retained {
				retained = "host-ca-key.pem"
			}
			original, err := os.ReadFile(filepath.Join(config.DataDir, retained))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(config.DataDir, missing)); err != nil {
				t.Fatal(err)
			}
			if controller, err := Open(config); err == nil {
				controller.Close()
				t.Fatal("partial identity opened successfully")
			}
			after, err := os.ReadFile(filepath.Join(config.DataDir, retained))
			if err != nil || string(after) != string(original) {
				t.Fatal("partial identity refusal changed retained identity")
			}
			if _, err := os.Lstat(filepath.Join(config.DataDir, missing)); !os.IsNotExist(err) {
				t.Fatalf("partial identity refusal created replacement: %v", err)
			}
		})
	}
}
