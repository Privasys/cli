// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package vaultrelease

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A build is trusted only as a published vault release's own mrenclave.txt:
// never a draft, a prerelease, another tag form or an asset elsewhere.
func TestPublished(t *testing.T) {
	build := func(c string) string { return strings.Repeat(c, 64) }
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/releases" {
			asset := func(tag string) []map[string]string {
				return []map[string]string{{"name": "mrenclave.txt", "browser_download_url": srv.URL + "/download/" + tag + "/mrenclave.txt"}}
			}
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"tag_name": "vault-v0.58.0", "draft": true, "assets": asset("vault-v0.58.0")},
				{"tag_name": "vault-v0.57.1", "prerelease": true, "assets": asset("vault-v0.57.1")},
				{"tag_name": "evil-v1", "assets": asset("evil-v1")},
				{"tag_name": "vault-v0.57.0", "assets": []map[string]string{{"name": "mrenclave.txt", "browser_download_url": "https://elsewhere.example/x"}}},
				{"tag_name": "vault-v0.54.0", "assets": asset("vault-v0.54.0")},
			})
			return
		}
		switch r.URL.Path {
		case "/download/vault-v0.58.0/mrenclave.txt":
			_, _ = w.Write([]byte(build("d")))
		case "/download/vault-v0.57.1/mrenclave.txt":
			_, _ = w.Write([]byte(build("c")))
		case "/download/evil-v1/mrenclave.txt":
			_, _ = w.Write([]byte(build("e")))
		case "/download/vault-v0.54.0/mrenclave.txt":
			_, _ = w.Write([]byte(build("a") + "\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	savedAPI, savedAsset := vaultReleasesAPI, vaultReleaseAsset
	defer func() { vaultReleasesAPI, vaultReleaseAsset = savedAPI, savedAsset }()
	vaultReleasesAPI, vaultReleaseAsset = srv.URL+"/releases", srv.URL+"/download/"
	ctx := context.Background()

	if tag, err := Published(ctx, strings.ToUpper(build("a"))); err != nil || tag != "vault-v0.54.0" {
		t.Fatalf("a published build: %q %v", tag, err)
	}
	for name, b := range map[string]string{"a draft": build("d"), "a prerelease": build("c"), "another tag": build("e"), "unknown": build("f"), "not hex": "xyz"} {
		if _, err := Published(ctx, b); !errors.Is(err, ErrUnpublished) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
