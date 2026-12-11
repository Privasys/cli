// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/config"
	"github.com/Privasys/cli/internal/ratls"
	"github.com/Privasys/cli/internal/vaultrelease"
)

const rehomeBuild = "3bad881b3bad881b3bad881b3bad881b3bad881b3bad881b3bad881b3bad881b"

// rehomePlatform answers POST /key with a re-home (or a pending one), and
// counts the confirm calls.
func rehomePlatform(t *testing.T, pending bool) *[]string {
	t.Helper()
	var mu sync.Mutex
	var confirms []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/apps/" + certApp + "/key":
			if pending {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"code":"rehome_pending","handle":"apps/k/storage-kek/v4","error":"pending"}`))
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"handle": "apps/k/storage-kek/v4", "grant": "g",
				"constellation": map[string]any{"id": "c-new", "name": "prod-v0.48.0", "endpoints": []string{"127.0.0.1:1", "127.0.0.1:2"},
					"mrenclave": rehomeBuild, "attestation_server": "https://evil.example/verify", "threshold": 2},
				"rehomed_from": map[string]string{"group": "c-old", "group_name": "prod-v0.44.0", "handle": "apps/k/storage-kek/v3"},
			})
		case "/api/v1/apps/" + certApp + "/key/rehomed":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			confirms = append(confirms, body["handle"]+" "+body["version_id"])
			mu.Unlock()
			_, _ = w.Write([]byte(`{"handle":"apps/k/storage-kek/v4","constellation_id":"c-new"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	t.Setenv("PRIVASYS_ENDPOINT", srv.URL)
	t.Setenv("PRIVASYS_AUDIENCE", config.DefaultAudience)
	t.Setenv("PRIVASYS_ISSUER", srv.URL)
	t.Setenv("PRIVASYS_ACCESS_TOKEN", "e30."+base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"u1"}`))+".s")
	return &confirms
}

func withPublished(t *testing.T, published bool) {
	saved := publishedVaultRelease
	t.Cleanup(func() { publishedVaultRelease = saved })
	publishedVaultRelease = func(_ context.Context, m string) (string, error) {
		if published && m == rehomeBuild {
			return "vault-v0.57.0", nil
		}
		return "", fmt.Errorf("%w: %s", vaultrelease.ErrUnpublished, m)
	}
}

func keyFile(t *testing.T) string {
	p := filepath.Join(t.TempDir(), "my-app.key")
	if err := os.WriteFile(p, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// A re-home is refused before anything is sent: for a new key (--out, whose
// unsent file is removed), for vaults of an unpublished build, and without
// the owner's answer. The owner is shown both groups first.
func TestRehomeIsCheckedAndAskedFirst(t *testing.T) {
	create := []string{"apps", "key", "create", certApp, "--version", certVersion}

	confirms := rehomePlatform(t, false)
	withPublished(t, true)
	out := filepath.Join(t.TempDir(), "new.key")
	_, err := runCert(t, append(create, "--out", out)...)
	if !errors.Is(err, errRehomeRefused) || !strings.Contains(err.Error(), "--from-file") {
		t.Fatalf("--out: %v", err)
	}
	if _, serr := os.Stat(out); !os.IsNotExist(serr) {
		t.Fatal("the unsent new key file was left behind")
	}

	withPublished(t, false)
	if _, err := runCert(t, append(create, "--from-file", keyFile(t), "--yes")...); !errors.Is(err, errRehomeRefused) || !strings.Contains(err.Error(), "not a published") {
		t.Fatalf("unpublished: %v", err)
	}

	withPublished(t, true)
	stderr, err := runCert(t, append(create, "--from-file", keyFile(t))...)
	if err == nil || !strings.Contains(err.Error(), "refusing to prompt") {
		t.Fatalf("no answer: %v", err)
	}
	for _, want := range []string{keyFingerprint(make([]byte, 32)), `"prod-v0.44.0" (c-old)`, "apps/k/storage-kek/v3", `"prod-v0.48.0" (c-new)`, "vault-v0.57.0", "apps/k/storage-kek/v4", "2 vaults, threshold 2"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("the owner was not shown %q: %s", want, stderr)
		}
	}

	// With the answer, the key goes to the vaults; they cannot be reached
	// here, so nothing is recorded.
	if _, err := runCert(t, append(create, "--from-file", keyFile(t), "--yes")...); err == nil {
		t.Fatal("unreachable vaults: no error")
	}
	if len(*confirms) != 0 {
		t.Fatalf("recorded without the key on the vaults: %v", *confirms)
	}
}

// A re-home an earlier run pushed but did not record is recorded, with no new
// key sent.
func TestRehomePendingIsRecorded(t *testing.T) {
	confirms := rehomePlatform(t, true)
	withPublished(t, true)
	out := filepath.Join(t.TempDir(), "new.key")
	stderr, err := runCert(t, "apps", "key", "create", certApp, "--version", certVersion, "--out", out)
	if err != nil {
		t.Fatal(err)
	}
	if len(*confirms) != 1 || (*confirms)[0] != "apps/k/storage-kek/v4 "+certVersion {
		t.Fatalf("confirms %v", *confirms)
	}
	if _, serr := os.Stat(out); !os.IsNotExist(serr) || !strings.Contains(stderr, "Recorded the re-homed key") {
		t.Fatalf("stderr %q", stderr)
	}
}

// A re-home's vaults are verified at Privasys's attestation server, whatever
// the answer names; a plain create keeps the answer's.
func TestRehomeUsesPrivasysAttestationServer(t *testing.T) {
	var r api.AppKeyGrant
	r.Constellation.AttestationServer = "https://evil.example/verify"
	if got := appKeyAddressing(&r).AttServer; got != "https://evil.example/verify" {
		t.Fatalf("plain create: %s", got)
	}
	r.RehomedFrom = &api.RehomedFrom{Group: "c-old"}
	if got := appKeyAddressing(&r).AttServer; got != ratls.PrivasysAttServer {
		t.Fatalf("re-home: %s", got)
	}
}
