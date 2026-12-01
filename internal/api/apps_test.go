// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package api

import (
	"context"
	"encoding/json"
	"mime"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testClient(t *testing.T, h http.HandlerFunc) (*Client, func()) {
	t.Helper()
	srv := httptest.NewServer(h)
	return New(srv.URL, "test-token"), srv.Close
}

func TestCreateApp(t *testing.T) {
	c, done := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/apps" {
			t.Fatalf("unexpected %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Error("missing bearer token")
		}
		var body map[string]interface{}
		json.NewDecoder(r.Body).Decode(&body)
		if body["name"] != "demo" || body["source_type"] != "github" {
			t.Errorf("bad body: %v", body)
		}
		json.NewEncoder(w).Encode(map[string]interface{}{"id": "app-1", "name": "demo", "status": "submitted"})
	})
	defer done()

	app, err := c.CreateApp(context.Background(), map[string]interface{}{"name": "demo", "source_type": "github"})
	if err != nil {
		t.Fatal(err)
	}
	if app["id"] != "app-1" {
		t.Fatalf("got %v", app)
	}
}

func TestVersionsAndDeploy(t *testing.T) {
	c, done := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/apps/app-1/versions":
			// bare array form
			json.NewEncoder(w).Encode([]map[string]interface{}{
				{"id": "v1", "version_number": 1, "status": "built"},
				{"id": "v2", "version_number": 2, "status": "built"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/apps/app-1/versions":
			var b map[string]string
			json.NewDecoder(r.Body).Decode(&b)
			if b["commit_url"] == "" {
				t.Error("missing commit_url")
			}
			json.NewEncoder(w).Encode(map[string]interface{}{"id": "v3", "status": "pending"})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/apps/app-1/versions/v2/deploy":
			var b map[string]string
			json.NewDecoder(r.Body).Decode(&b)
			if b["enclave_id"] != "enc-9" {
				t.Errorf("bad enclave_id: %v", b)
			}
			json.NewEncoder(w).Encode(map[string]interface{}{"id": "dep-1", "status": "starting"})
		default:
			t.Fatalf("unexpected %s %s", r.Method, r.URL.Path)
		}
	})
	defer done()
	ctx := context.Background()

	vs, err := c.ListVersions(ctx, "app-1")
	if err != nil || len(vs) != 2 {
		t.Fatalf("versions: %v %v", vs, err)
	}
	v, err := c.CreateVersion(ctx, "app-1", map[string]string{"commit_url": "https://github.com/x/y/commit/abc"})
	if err != nil || v["id"] != "v3" {
		t.Fatalf("createVersion: %v %v", v, err)
	}
	dep, err := c.DeployVersion(ctx, "app-1", "v2", "enc-9", "", "", "", "", 0)
	if err != nil || dep["id"] != "dep-1" {
		t.Fatalf("deploy: %v %v", dep, err)
	}
}

func TestSchemaUnwrap(t *testing.T) {
	c, done := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]interface{}{
			"status": "schema",
			"schema": map[string]interface{}{
				"name":      "demo",
				"functions": []map[string]interface{}{{"name": "hello", "params": []interface{}{}, "results": []interface{}{map[string]interface{}{"name": "s", "type": "string"}}}},
			},
		})
	})
	defer done()
	s, err := c.Schema(context.Background(), "app-1")
	if err != nil {
		t.Fatal(err)
	}
	if s["name"] != "demo" {
		t.Fatalf("schema not unwrapped: %v", s)
	}
}

// App function calls are direct over RA-TLS now (internal/ratls.Call); there
// is no control-plane RPC method to test here.

func writeWasm(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestUploadWasm(t *testing.T) {
	path := writeWasm(t, "app.wasm", []byte("\x00asm\x01\x00\x00\x00"))
	for _, c := range []struct {
		route, version string
		upload         func(*Client) (map[string]interface{}, error)
	}{
		{"/api/v1/apps/app-1/wasm", "", func(c *Client) (map[string]interface{}, error) {
			return c.UploadAppWasm(context.Background(), "app-1", path)
		}},
		{"/api/v1/apps/app-1/versions/wasm", "v1.2.3", func(c *Client) (map[string]interface{}, error) {
			return c.UploadVersionWasm(context.Background(), "app-1", path, "v1.2.3")
		}},
	} {
		cl, done := testClient(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.URL.Path != c.route {
				t.Fatalf("unexpected %s %s", r.Method, r.URL.Path)
			}
			mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if mt != "multipart/form-data" {
				t.Fatalf("not multipart: %s", r.Header.Get("Content-Type"))
			}
			if err := r.ParseMultipartForm(1 << 20); err != nil {
				t.Fatal(err)
			}
			f, hdr, err := r.FormFile("file")
			if err != nil {
				t.Fatalf("FormFile: %v", err)
			}
			defer f.Close()
			if hdr.Filename != "app.wasm" {
				t.Errorf("filename %q", hdr.Filename)
			}
			if got := r.FormValue("version"); got != c.version {
				t.Errorf("version %q, want %q", got, c.version)
			}
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(map[string]interface{}{"id": "v-1", "wasm_hash": "deadbeef", "status": "building"})
		})
		v, err := c.upload(cl)
		done()
		if err != nil {
			t.Fatal(err)
		}
		if v["wasm_hash"] != "deadbeef" {
			t.Fatalf("got %v", v)
		}
	}
}

// Only a .wasm is sent: a .cwasm, or a file that is not WebAssembly, is
// refused before anything reaches the platform.
func TestUploadWasmChecksTheFileFirst(t *testing.T) {
	cl, done := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("a refused file reached the platform: %s %s", r.Method, r.URL.Path)
	})
	defer done()
	for _, path := range []string{
		writeWasm(t, "app.cwasm", []byte("\x00asm\x01\x00\x00\x00")),
		writeWasm(t, "app.wasm", []byte("\x7fELF\x02\x01\x01\x00")),
		writeWasm(t, "app.wasm", []byte("\x00a")),
		filepath.Join(t.TempDir(), "missing.wasm"),
	} {
		if _, err := cl.UploadAppWasm(context.Background(), "app-1", path); err == nil {
			t.Errorf("%s was uploaded", path)
		}
		if _, err := cl.UploadVersionWasm(context.Background(), "app-1", path, ""); err == nil {
			t.Errorf("%s was uploaded as a version", path)
		}
	}
	if err := CheckWasmFile(writeWasm(t, "APP.WASM", []byte("\x00asm\x0d\x00\x01\x00"))); err != nil {
		t.Errorf("a component was refused: %v", err)
	}
}

func TestErrorStatus(t *testing.T) {
	c, done := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(`{"error":"nope"}`))
	})
	defer done()
	if _, err := c.ListVersions(context.Background(), "app-1"); err == nil || !strings.Contains(err.Error(), "not authorized") {
		t.Fatalf("expected auth error, got %v", err)
	}
}

// A release is sent as a tag, or as the release URL when it is one; without it
// the stage body is the enclave alone.
func TestStageProfileForRelease(t *testing.T) {
	cases := map[string]map[string]string{
		"":                 {"enclave_id": "enc-1"},
		"tdx-v0.2.112":     {"enclave_id": "enc-1", "os_release_tag": "tdx-v0.2.112"},
		"https://x/rel/v1": {"enclave_id": "enc-1", "os_release_url": "https://x/rel/v1"},
	}
	for release, want := range cases {
		c, done := testClient(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.URL.Path != "/api/v1/apps/app-1/versions/ver-1/stage" {
				t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			}
			var body map[string]string
			json.NewDecoder(r.Body).Decode(&body)
			if len(body) != len(want) {
				t.Errorf("release %q: body %v, want %v", release, body, want)
			}
			for k, v := range want {
				if body[k] != v {
					t.Errorf("release %q: %s = %q, want %q", release, k, body[k], v)
				}
			}
			json.NewEncoder(w).Encode(map[string]interface{}{"staged": 3})
		})
		if _, err := c.StageProfileForRelease(context.Background(), "app-1", "ver-1", "enc-1", release); err != nil {
			t.Error(err)
		}
		done()
	}
}
