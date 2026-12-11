// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zalando/go-keyring"

	"github.com/Privasys/cli/internal/config"
)

// createPlatform answers POST /apps and keeps the bodies it was sent.
func createPlatform(t *testing.T, refuse bool) *[]map[string]interface{} {
	t.Helper()
	keyring.MockInit()
	var bodies []map[string]interface{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/apps" {
			http.NotFound(w, r)
			return
		}
		var body map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		bodies = append(bodies, body)
		if refuse {
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error":"exportable app keys are not available yet"}`))
			return
		}
		body["id"] = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
		_ = json.NewEncoder(w).Encode(body)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("PRIVASYS_CONFIG_DIR", t.TempDir())
	t.Setenv("PRIVASYS_ENDPOINT", srv.URL)
	t.Setenv("PRIVASYS_AUDIENCE", config.DefaultAudience)
	t.Setenv("PRIVASYS_ISSUER", srv.URL)
	t.Setenv("PRIVASYS_ACCESS_TOKEN", "e30."+base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"u1"}`))+".s")
	return &bodies
}

func runCreate(args ...string) error {
	root := NewRoot()
	root.SetArgs(append([]string{"apps", "create", "--name", "x", "--source", "package", "--quiet", "--format", "json"}, args...))
	root.SetOut(&bytes.Buffer{})
	root.SetErr(&bytes.Buffer{})
	return root.Execute()
}

func TestCreateIsNotExportableByDefault(t *testing.T) {
	bodies := createPlatform(t, false)
	if err := runCreate(); err != nil {
		t.Fatal(err)
	}
	if err := runCreate("--key-provider", "byok"); err != nil {
		t.Fatal(err)
	}
	for _, b := range *bodies {
		if _, sent := b["vault_key_exportable"]; sent {
			t.Fatalf("sent %v without --exportable", b)
		}
	}
}

func TestCreateExportable(t *testing.T) {
	bodies := createPlatform(t, false)
	for _, kp := range []string{"", "enclave_generated", "byok"} {
		args := []string{"--exportable"}
		if kp != "" {
			args = append(args, "--key-provider", kp)
		}
		if err := runCreate(args...); err != nil {
			t.Fatalf("%q: %v", kp, err)
		}
	}
	for _, b := range *bodies {
		if b["vault_key_exportable"] != true {
			t.Fatalf("sent %v", b)
		}
	}
	n := len(*bodies)
	if err := runCreate("--exportable", "--key-provider", "vault"); err == nil || !strings.Contains(err.Error(), "--exportable is for") {
		t.Fatalf("vault: %v", err)
	}
	if len(*bodies) != n {
		t.Fatal("a refused --exportable reached the platform")
	}
}

func TestCreateExportableShowsTheRefusal(t *testing.T) {
	createPlatform(t, true)
	err := runCreate("--exportable")
	if err == nil || !strings.Contains(err.Error(), "the platform refused an exportable key") || !strings.Contains(err.Error(), "not available yet") {
		t.Fatalf("got %v", err)
	}
}
