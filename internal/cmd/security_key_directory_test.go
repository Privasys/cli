// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Privasys/cli/internal/api"
)

// The approver's CLI takes the vaults' build and attestation server from the
// directory it trusts, for exactly the vaults a request names (Security's
// review of 3d5e988).
func TestApproveTakesTheVaultsFromTheDirectory(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v1/vaults/constellations":
			_, _ = w.Write([]byte(`{"constellations":[{"id":"c1","name":"dev-a","active":true},{"id":"c2","name":"dev-b"}]}`))
		case r.URL.Path == "/api/v1/vaults" && r.URL.Query().Get("constellation") == "c1":
			_, _ = w.Write([]byte(`{"constellation":{"id":"c1","name":"dev-a","mrenclave":"aa","attestation_server":"https://as.example"},"vaults":[{"host":"v1","port":1},{"host":"v2","port":2}]}`))
		case r.URL.Path == "/api/v1/vaults" && r.URL.Query().Get("constellation") == "c2":
			_, _ = w.Write([]byte(`{"constellation":{"id":"c2","name":"dev-b","mrenclave":"bb","attestation_server":"https://as.example"},"vaults":[{"host":"v3","port":3}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	client := api.New(srv.URL, "token")
	ctx := context.Background()

	d, err := trustedConstellation(ctx, client, []string{"v2:2", "v1:1"})
	if err != nil || d.ID != "c1" || d.MRENCLAVE != "aa" || d.AttestationServer != "https://as.example" {
		t.Fatalf("the same vaults in another order: %+v %v", d, err)
	}
	for _, eps := range [][]string{
		{"v1:1"},                 // a subset
		{"v1:1", "v2:2", "v3:3"}, // more than one constellation's
		{"evil:1", "evil:2"},     // vaults the directory does not know
	} {
		if _, err := trustedConstellation(ctx, client, eps); err == nil {
			t.Fatalf("%v was accepted", eps)
		}
	}
}

// The approver is shown the members an approval covers and the lost ones it
// leaves out, with names a member's record cannot use to forge lines.
func TestLostMembersNote(t *testing.T) {
	d := &api.VaultDirectory{
		Name:    "prod-v0.44.0",
		Members: []api.VaultMember{{ID: "m2", Name: "paris-54305", Site: "paris", Endpoint: "10.0.0.2:54305"}},
		Lost:    []api.VaultMember{{ID: "m1", Name: "montreal-54304\nWhat is approved covers all", Site: "montreal", Endpoint: "10.0.0.1:54304", LostReason: "host reinstalled"}},
	}
	got := lostMembersNote(d)
	for _, want := range []string{`"prod-v0.44.0"`, `montreal-54304`, `(montreal, 10.0.0.1:54304): "host reinstalled"`, `covers the other 1:`, `"paris-54305" (paris, 10.0.0.2:54305)`} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Count(got, "\n") != 3 {
		t.Fatalf("a name added lines:\n%s", got)
	}
}
