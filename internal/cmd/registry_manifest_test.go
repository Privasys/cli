// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/oci"
)

func TestApproveImageHost(t *testing.T) {
	cmd := &cobra.Command{}
	env := &Env{NoInput: true}
	cases := []struct {
		image, host, wantErr string
	}{
		{"ghcr.io/org/app:v1", "ghcr.io", ""},
		{"ghcr.io/org/app:v1", "GHCR.io", ""},
		{"docker.io/org/app:v1", "docker.io", ""},
		{"org/app:v1", "docker.io", ""},
		{"evil.example/org/app:v1", "ghcr.io", "not sent"},
		{"ghcr.io.evil.example/org/app", "ghcr.io", "not sent"},
		// Nobody to ask: it names the host and sends nothing.
		{"ghcr.io/org/app:v1", "", "--image-host ghcr.io"},
	}
	for _, c := range cases {
		err := approveImageHost(cmd, env, c.image, c.host)
		switch {
		case c.wantErr == "" && err != nil:
			t.Errorf("%s with %q: %v", c.image, c.host, err)
		case c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)):
			t.Errorf("%s with %q: want %q, got %v", c.image, c.host, c.wantErr, err)
		}
	}
}

// fakeManifestPlatform is a control plane holding one package app created from
// an old image, with its versions; it records what the CLI posts.
type fakeManifestPlatform struct {
	app      map[string]any
	versions []map[string]any
	posted   map[string]map[string]any // version id -> body
	patched  bool
	status   int // the record route's answer, 0 = 200
}

func (f *fakeManifestPlatform) serve(t *testing.T) *api.Client {
	f.posted = map[string]map[string]any{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPatch:
			f.patched = true
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/manifest"):
			parts := strings.Split(r.URL.Path, "/")
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if f.status != 0 {
				w.WriteHeader(f.status)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "no"})
				return
			}
			f.posted[parts[len(parts)-2]] = body
			_ = json.NewEncoder(w).Encode(map[string]any{"manifest_source": "cli", "source_ref": body["source_ref"], "recorded_by": "owner"})
		case strings.HasSuffix(r.URL.Path, "/versions"):
			_ = json.NewEncoder(w).Encode(map[string]any{"versions": f.versions})
		default:
			_ = json.NewEncoder(w).Encode(f.app)
		}
	}))
	t.Cleanup(srv.Close)
	return api.New(srv.URL, "tok")
}

// fakeRegistry serves one single-platform image whose config carries label,
// and counts what is asked of it.
func fakeRegistry(t *testing.T, label string) (host, digest string, hits *[]string) {
	cfg, _ := json.Marshal(map[string]any{"config": map[string]any{"Labels": map[string]string{manifestLabel: label}}})
	man, _ := json.Marshal(map[string]any{"mediaType": "application/vnd.oci.image.manifest.v1+json", "config": map[string]string{"digest": digestHex(cfg)}})
	digest = digestHex(man)
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.Path)
		switch r.URL.Path {
		case "/v2/org/app/manifests/" + digest:
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			_, _ = w.Write(man)
		case "/v2/org/app/blobs/" + digestHex(cfg):
			_, _ = w.Write(cfg)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://"), digest, &seen
}

// httpRegistry talks to the test registries, which serve plain http.
var httpRegistry = func() *oci.Client {
	c := oci.NewClient()
	c.Scheme = "http"
	return c
}()

func digestHex(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// The manifest is read off the version's own pinned image, never the app's
// container_image (the image it was created with), and recorded on that
// version with the digest it was read at. Nothing is written app-wide.
func TestRecordManifestReadsTheVersionsOwnImage(t *testing.T) {
	host, digest, hits := fakeRegistry(t, `{"tools":[{"name":"a"}],"network":{"egress":[]}}`)
	f := &fakeManifestPlatform{
		app: map[string]any{"id": "app-1", "source_type": "package", "container_image": host + "/org/created@sha256:" + strings.Repeat("0", 64)},
		versions: []map[string]any{
			{"id": "v2", "semver": "v0.2.0", "version_number": 2, "container_image": host + "/org/app:v0.2.0", "measurement_set": map[string]any{"image_digest": digest}},
			{"id": "v1", "semver": "v0.1.0", "version_number": 1, "container_image": host + "/org/app@sha256:" + strings.Repeat("1", 64)},
		},
	}
	client := f.serve(t)
	cmd := &cobra.Command{}
	cmd.SetContext(context.Background())
	recorded, err := recordManifestFromImageWith(cmd, &Env{NoInput: true}, client, "app-1", manifestRecord{removeNetwork: true}, "", "ghp_secret", host, httpRegistry)
	if err != nil || !recorded {
		t.Fatalf("recorded %v: %v", recorded, err)
	}
	body := f.posted["v2"]
	if body == nil || body["source"] != "cli" || body["source_ref"] != digest || body["remove_network"] != true || len(f.posted) != 1 || f.patched {
		t.Fatalf("posted %v, patched %v", f.posted, f.patched)
	}
	if m, _ := json.Marshal(body["manifest"]); string(m) != `{"network":{"egress":[]},"tools":[{"name":"a"}]}` {
		t.Errorf("manifest %s", m)
	}
	for _, h := range *hits {
		if strings.Contains(h, "/org/created") || strings.Contains(h, "v0.2.0") {
			t.Errorf("registry asked for %s", h)
		}
	}
	// No --remove-network: the field is not sent.
	if _, err := recordManifestFromImageWith(cmd, &Env{NoInput: true, Quiet: true}, client, "app-1", manifestRecord{version: "v0.2.0"}, "", "ghp_secret", host, httpRegistry); err != nil {
		t.Fatal(err)
	}
	if _, sent := f.posted["v2"]["remove_network"]; sent {
		t.Error("remove_network sent unasked")
	}
	// The control plane's refusal (a source_ref that is not the version's, a
	// dropped network block) is the answer, not a fallback to the app-wide route.
	f.status = http.StatusConflict
	if _, err := recordManifestFromImageWith(cmd, &Env{NoInput: true}, client, "app-1", manifestRecord{}, "", "ghp_secret", host, httpRegistry); err == nil || f.patched {
		t.Errorf("409: %v, patched %v", err, f.patched)
	}
}

// When the control plane names another host, nothing is contacted with the
// credential and nothing is recorded.
func TestRecordManifestRefusesAnUnexpectedHost(t *testing.T) {
	host, digest, hits := fakeRegistry(t, `{"tools":[]}`)
	f := &fakeManifestPlatform{
		app:      map[string]any{"id": "app-1", "source_type": "package"},
		versions: []map[string]any{{"id": "v1", "version_number": 1, "container_image": host + "/org/app@" + digest}},
	}
	client := f.serve(t)
	cmd := &cobra.Command{}
	cmd.SetContext(context.Background())
	if _, err := recordManifestFromImageWith(cmd, &Env{NoInput: true}, client, "app-1", manifestRecord{}, "", "ghp_secret", "ghcr.io", httpRegistry); err == nil {
		t.Fatal("recorded from an image on an unexpected host")
	}
	if len(*hits) != 0 || len(f.posted) != 0 || f.patched {
		t.Errorf("registry asked %v, recorded %v", *hits, f.posted)
	}
}

// Only a package app's image holds a manifest to read: a built app's image is
// the platform's, and the owner's credential has no business going there.
func TestRecordManifestSkipsOtherSources(t *testing.T) {
	f := &fakeManifestPlatform{app: map[string]any{"id": "app-1", "source_type": "github"}}
	cmd := &cobra.Command{}
	cmd.SetContext(context.Background())
	recorded, err := recordManifestFromImage(cmd, &Env{NoInput: true}, f.serve(t), "app-1", manifestRecord{}, "", "ghp_secret", "")
	if recorded || err != nil {
		t.Errorf("recorded %v, err %v", recorded, err)
	}
}

func TestVersionPinnedImage(t *testing.T) {
	d1, d2 := "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64)
	for _, c := range []struct {
		v           map[string]any
		image, want string
	}{
		{map[string]any{"container_image": "ghcr.io/org/app:v1", "measurement_set": map[string]any{"image_digest": d1}}, "ghcr.io/org/app@" + d1, ""},
		{map[string]any{"container_image": "ghcr.io/org/app@" + d1}, "ghcr.io/org/app@" + d1, ""},
		{map[string]any{"container_image": "ghcr.io/org/app@" + d1, "measurement_set": map[string]any{"image_digest": d1}}, "ghcr.io/org/app@" + d1, ""},
		{map[string]any{"container_image": "ghcr.io/org/app@" + d1, "measurement_set": map[string]any{"image_digest": d2}}, "", "measured"},
		{map[string]any{"container_image": "ghcr.io/org/app:v1"}, "", "not pinned"},
		{map[string]any{}, "", "no container image"},
	} {
		image, digest, err := versionPinnedImage(c.v)
		switch {
		case c.want == "" && (err != nil || image != c.image || !strings.HasSuffix(image, "@"+digest)):
			t.Errorf("%v: %s %s %v", c.v, image, digest, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%v: want %q, got %v", c.v, c.want, err)
		}
	}
}

func TestPickVersion(t *testing.T) {
	vs := []map[string]any{
		{"id": "a", "semver": "v1.0.0", "version_number": float64(1)},
		{"id": "b", "semver": "v1.1.0", "version_number": float64(3)},
		{"id": "c", "semver": "v1.1.0", "version_number": float64(2)},
	}
	for ref, want := range map[string]string{"": "b", "a": "a", "v1.0.0": "a", "2": "c", "v1.1.0": "", "v9": ""} {
		v, err := pickVersion(vs, ref)
		got := ""
		if err == nil {
			got = v["id"].(string)
		}
		if got != want {
			t.Errorf("%q: %q, %v", ref, got, err)
		}
	}
}

func TestManifestStateAndNote(t *testing.T) {
	for _, c := range []struct {
		m           map[string]any
		state, note string
	}{
		{map[string]any{"source": "read"}, "read", ""},
		{map[string]any{"source": "cli"}, "from the CLI", ""},
		{map[string]any{"source": "unread"}, "not read", "privasys apps mcp drive --detect-with-token … --version v2"},
		{map[string]any{"source": "hand"}, "by hand", "by hand"},
		{map[string]any{"source": "cli", "network_dropped": true}, "from the CLI, network dropped", "--remove-network"},
		{nil, "", ""},
	} {
		if got := manifestState(c.m); got != c.state {
			t.Errorf("%v: state %q", c.m, got)
		}
		n := manifestNote(c.m, "drive", "v2")
		if (c.note == "") != (n == "") || !strings.Contains(n, c.note) {
			t.Errorf("%v: note %q", c.m, n)
		}
	}
}

// Only container versions are asked about, and a platform without the route
// is asked once.
func TestVersionManifests(t *testing.T) {
	for _, route := range []bool{true, false} {
		asked := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			asked++
			if !route {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"source": "unread"})
		}))
		vs := []map[string]any{{"id": "a", "app_type": "container"}, {"id": "b", "app_type": "wasm"}, {"id": "c", "app_type": "container"}}
		got := versionManifests(context.Background(), api.New(srv.URL, "tok"), "app-1", vs)
		srv.Close()
		if route && (asked != 2 || len(got) != 2 || got["b"] != nil) || !route && (asked != 1 || len(got) != 0) {
			t.Errorf("route %v: asked %d, got %v", route, asked, got)
		}
	}
}
