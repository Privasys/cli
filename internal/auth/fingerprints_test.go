// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The fingerprints come from the identity provider as given: in batches of at
// most 200, only for the accounts asked about, and only in the short form's
// exact shape.
func TestTeamFingerprints(t *testing.T) {
	const good = "abcdefgh…stuvwxyz"
	var calls int
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		paths = append(paths, r.URL.Path)
		if r.Header.Get("Authorization") != "Bearer tok" || r.Method != http.MethodPost {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		var body struct {
			UserIDs []string `json:"user_ids"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.UserIDs) > 200 {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		out := map[string]map[string]string{}
		for _, u := range body.UserIDs {
			switch {
			case u == "off-team":
			case u == "odd":
				out[u] = map[string]string{"short": "ABCDEFGH…STUVWXYZ\x1b[31m"}
			default:
				out[u] = map[string]string{"short": good}
			}
		}
		out["never-asked"] = map[string]string{"short": good}
		_ = json.NewEncoder(w).Encode(map[string]any{"fingerprints": out})
	}))
	defer srv.Close()
	ctx := context.Background()

	ids := []string{"a", "off-team", "odd", "a"}
	for i := 0; i < 250; i++ {
		ids = append(ids, fmt.Sprintf("u%d", i))
	}
	fps, err := TeamFingerprints(ctx, srv.URL, "tok", "01234567-89AB-cdef-0123-456789abcdef", ids)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("%d requests for 253 accounts, want 2", calls)
	}
	if paths[0] != "/app-roles/0123456789abcdef0123456789abcdef/fingerprints" {
		t.Fatalf("path %s", paths[0])
	}
	if fps["a"] != good || fps["u249"] != good {
		t.Fatalf("missing: %v", fps["a"])
	}
	for _, id := range []string{"off-team", "odd", "never-asked"} {
		if _, ok := fps[id]; ok {
			t.Errorf("%s has a fingerprint: %q", id, fps[id])
		}
	}

	if _, err := TeamFingerprints(ctx, srv.URL, "other", "0123456789abcdef0123456789abcdef", []string{"a"}); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("a refused request: %v", err)
	}
	if _, err := TeamFingerprints(ctx, srv.URL, "tok", "../x", []string{"a"}); err == nil {
		t.Fatal("a bad app id was sent")
	}
}
