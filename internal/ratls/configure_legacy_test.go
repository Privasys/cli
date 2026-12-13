// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package ratls

import (
	"encoding/json"
	"testing"
)

func manifestApp(t *testing.T, mcp string) map[string]interface{} {
	t.Helper()
	var m map[string]interface{}
	if err := json.Unmarshal([]byte(mcp), &m); err != nil {
		t.Fatal(err)
	}
	return map[string]interface{}{"container_mcp": m}
}

// The CLI finds the configure endpoint in the control plane's order
// (configAPIFromManifest): the configure section, then a role:config tool,
// then a config_api block. The runtime gates the same route with the owner's
// platform token, so the CLI must send it there.
func TestConfigureEndpointLegacyForms(t *testing.T) {
	cases := []struct {
		name, mcp, want string
	}{
		{"configure section", `{"configure":{"endpoint":"/setup"},"tools":[{"name":"c","role":"config","endpoint":"/tool"}],"config_api":{"path":"/api"}}`, "/setup"},
		{"role:config tool", `{"tools":[{"name":"x","endpoint":"/x"},{"name":"configure","role":"config","endpoint":"/tool"}],"config_api":{"path":"/api"}}`, "/tool"},
		{"config_api", `{"tools":[{"name":"x","endpoint":"/x"}],"config_api":{"method":"POST","path":"/api"}}`, "/api"},
		{"empty configure section falls through", `{"configure":{"readiness_path":"/ready"},"config_api":{"path":"/api"}}`, "/api"},
		{"role:config tool without endpoint", `{"tools":[{"name":"c","role":"config"}],"config_api":{"path":"/api"}}`, "/api"},
		{"other role", `{"tools":[{"name":"c","role":"inference","endpoint":"/c"}]}`, ""},
		{"none", `{"tools":[{"name":"x","endpoint":"/x"}]}`, ""},
	}
	for _, c := range cases {
		if got := ConfigureEndpoint(manifestApp(t, c.mcp)); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

// The reported app: a role:config tool and a config_api block, no configure
// section. Its configure route takes the platform token; its other tools do
// not, and nor does an empty POST to configure go through unasked.
func TestMailConnectorShapeGetsThePlatformToken(t *testing.T) {
	app := manifestApp(t, `{"config_api":{"method":"POST","path":"/configure"},"readiness_path":"/readiness",
		"tools":[{"name":"configure","role":"config","endpoint":"/configure"},{"name":"search","endpoint":"/tools/search"}]}`)
	for _, p := range []string{"/configure", "configure", "/configure/", "/configure?x=1"} {
		if !PlatformTokenGated(app, "POST", p) {
			t.Errorf("%q: the configure route does not get the platform token", p)
		}
	}
	if PlatformTokenGated(app, "", "/tools/search") {
		t.Error("an unguarded tool gets the platform token")
	}
	if _, err := CallMethod("", nil, "/configure", ConfigureEndpoint(app)); err == nil {
		t.Error("an empty POST to the legacy configure route is not refused")
	}
}

// The configure token is gated on method and path, as the runtime's gate
// matches them: any POST (a POST body can carry a method override), else the
// declared method, HEAD counting as GET. A GET to a path declared for POST
// carries no token; a guarded tool route keeps every method.
func TestConfigureTokenFollowsTheMethod(t *testing.T) {
	post := manifestApp(t, `{"configure":{"endpoint":"/configure"}}`)
	put := manifestApp(t, `{"config_api":{"method":"put","path":"/settings"}}`)
	get := manifestApp(t, `{"config_api":{"method":"GET","path":"/settings"}}`)
	bare := manifestApp(t, `{"config_api":{"path":"/settings"}}`)
	guarded := manifestApp(t, `{"configure":{"endpoint":"/configure"},
		"tools":[{"name":"own","endpoint":"/configure","x-privasys":{"auth":"owner"}}]}`)
	cases := []struct {
		name         string
		app          map[string]interface{}
		method, path string
		want         bool
	}{
		{"POST to POST", post, "POST", "/configure", true},
		{"default to POST", post, "", "/configure", true},
		{"lower-case post", post, "post", "/configure", true},
		{"GET to POST", post, "GET", "/configure", false},
		{"HEAD to POST", post, "HEAD", "/configure", false},
		{"PUT to POST", post, "PUT", "/configure", false},
		{"DELETE to POST", post, "DELETE", "/configure", false},
		{"PUT to PUT", put, "PUT", "/settings", true},
		{"POST to PUT", put, "POST", "/settings", true},
		{"GET to PUT", put, "GET", "/settings", false},
		{"GET to GET", get, "GET", "/settings", true},
		{"HEAD to GET", get, "HEAD", "/settings", true},
		{"PATCH to GET", get, "PATCH", "/settings", false},
		{"no method declared is POST", bare, "GET", "/settings", false},
		{"no method declared, POST", bare, "POST", "/settings", true},
		{"GET to a guarded tool on the path", guarded, "GET", "/configure", true},
		{"another path", post, "POST", "/other", false},
	}
	for _, c := range cases {
		if got := PlatformTokenGated(c.app, c.method, c.path); got != c.want {
			t.Errorf("%s: gated %v, want %v", c.name, got, c.want)
		}
	}
	if m, p := ConfigureRoute(put); m != "PUT" || p != "/settings" {
		t.Errorf("config_api route = %s %s", m, p)
	}
}
