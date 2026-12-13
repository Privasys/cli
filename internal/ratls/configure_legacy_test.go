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
		if !PlatformTokenGated(app, p) {
			t.Errorf("%q: the configure route does not get the platform token", p)
		}
	}
	if PlatformTokenGated(app, "/tools/search") {
		t.Error("an unguarded tool gets the platform token")
	}
	if _, err := CallMethod("", nil, "/configure", ConfigureEndpoint(app)); err == nil {
		t.Error("an empty POST to the legacy configure route is not refused")
	}
}
