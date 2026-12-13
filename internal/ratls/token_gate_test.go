// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package ratls

import (
	"encoding/json"
	"testing"
)

// The platform token goes only to a route the runtime verifies it on: the
// configure endpoint, a guarded route or a caller-paid priced one.
func TestPlatformTokenGoesOnlyToRuntimeGatedRoutes(t *testing.T) {
	var app map[string]interface{}
	if err := json.Unmarshal([]byte(`{"container_mcp":{
		"configure":{"endpoint":"/v1/config"},
		"tools":[
			{"name":"chat","endpoint":"/v1/chat/completions"},
			{"name":"pub","endpoint":"/v1/pub","x-privasys":{"auth":"public"}},
			{"name":"me","endpoint":"/v1/me","x-privasys":{"auth":"authenticated"}},
			{"name":"own","endpoint":"/v1/own","x-privasys":{"auth":"owner"}},
			{"name":"ops","endpoint":"/v1/ops","x-privasys":{"auth":"role(ops, admin)"}},
			{"name":"paid","endpoint":"/v1/paid","x-privasys":{"price":{"credits":3}}},
			{"name":"sponsored","endpoint":"/v1/sponsored","x-privasys":{"price":{"credits":3,"payer":"sponsor"}}},
			{"name":"legacy","endpoint":"/v1/legacy","x_privasys":{"auth":"owner"}}
		]}}`), &app); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]bool{
		"/v1/config":           true,
		"/v1/me":               true,
		"/v1/own":              true,
		"/v1/ops":              true,
		"/v1/paid":             true,
		"/v1/legacy":           true,
		"/v1/chat/completions": false,
		"/v1/pub":              false,
		"/v1/sponsored":        false,
		"/v1/unknown":          false,
	} {
		if got := PlatformTokenGated(app, "", path); got != want {
			t.Errorf("%s: gated %v, want %v", path, got, want)
		}
	}
	if PlatformTokenGated(map[string]interface{}{}, "", "/anything") {
		t.Error("an app without a manifest got the platform token")
	}
}
