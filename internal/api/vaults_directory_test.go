// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

type dirVault struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Site       string `json:"site"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Enabled    bool   `json:"enabled"`
	Status     string `json:"status"`
	LostAt     string `json:"lost_at,omitempty"`
	LostReason string `json:"lost_reason,omitempty"`
}

func dirServer(t *testing.T, threshold *int, vaults []dirVault) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/vaults" {
			http.NotFound(w, r)
			return
		}
		con := map[string]any{"id": "c1", "name": "prod-v0.44.0", "mrenclave": "aa", "attestation_server": "https://as.example", "active": false}
		if threshold != nil {
			con["threshold"] = *threshold
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"constellation": con, "vaults": vaults})
	}))
	t.Cleanup(srv.Close)
	return New(srv.URL, "token")
}

const lostAt = "2026-12-07T10:00:00Z"

// A member the directory marks lost is left out; a disabled member that is
// alive and an unreachable one stay in: only lost_at decides.
func TestVaultDirectoryLeavesOutOnlyLostMembers(t *testing.T) {
	c := dirServer(t, nil, []dirVault{
		{ID: "m1", Name: "montreal-54304", Site: "montreal", Host: "10.0.0.1", Port: 54304, Status: "unreachable", LostAt: lostAt, LostReason: "host reinstalled"},
		{ID: "m2", Name: "paris-54304", Site: "paris", Host: "10.0.0.2", Port: 54304, Enabled: false, Status: "healthy"},
		{ID: "m3", Name: "london-54304", Site: "london", Host: "10.0.0.3", Port: 54304, Enabled: true, Status: "unreachable"},
		{ID: "m4", Name: "frankfurt-54304", Site: "frankfurt", Host: "10.0.0.4", Port: 54304, Enabled: true, Status: "healthy"},
	})
	var told []*VaultDirectory
	c.OnLostMembers(func(d *VaultDirectory) { told = append(told, d) })

	d, err := c.VaultDirectoryAt(context.Background(), "c1")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"10.0.0.2:54304", "10.0.0.3:54304", "10.0.0.4:54304"}
	if !reflect.DeepEqual(d.Endpoints, want) {
		t.Fatalf("endpoints %v, want %v", d.Endpoints, want)
	}
	if len(d.Lost) != 1 || d.Lost[0].Name != "montreal-54304" || d.Lost[0].LostReason != "host reinstalled" {
		t.Fatalf("lost %+v", d.Lost)
	}
	if len(d.Members) != 3 || d.Threshold != 2 {
		t.Fatalf("members %d threshold %d", len(d.Members), d.Threshold)
	}
	// Told once per group, however often the group is read.
	if _, err := c.VaultDirectoryAt(context.Background(), "c1"); err != nil {
		t.Fatal(err)
	}
	if len(told) != 1 {
		t.Fatalf("told %d times, want once", len(told))
	}
}

// With no member lost nothing changes, and nobody is told anything.
func TestVaultDirectoryWithoutLostMembers(t *testing.T) {
	c := dirServer(t, nil, []dirVault{
		{ID: "m1", Host: "10.0.0.1", Port: 1},
		{ID: "m2", Host: "10.0.0.2", Port: 2},
	})
	c.OnLostMembers(func(*VaultDirectory) { t.Fatal("told without a lost member") })
	d, err := c.VaultDirectoryAt(context.Background(), "c1")
	if err != nil || len(d.Endpoints) != 2 || len(d.Lost) != 0 {
		t.Fatalf("%+v %v", d, err)
	}
}

// Past its lost members a group must keep max(threshold, 2) members and a
// majority, counted as distinct member ids, or the directory read is refused.
func TestVaultDirectoryRefusesTooFewLiveMembers(t *testing.T) {
	three, four := 3, 4
	member := func(id string, lost bool) dirVault {
		v := dirVault{ID: id, Host: "h-" + id, Port: 1}
		if lost {
			v.LostAt = lostAt
		}
		return v
	}
	cases := []struct {
		name      string
		threshold *int
		vaults    []dirVault
		ok        bool
	}{
		{"3 of 4, threshold 2", nil, []dirVault{member("a", true), member("b", false), member("c", false), member("d", false)}, true},
		{"2 of 3, threshold 2", nil, []dirVault{member("a", true), member("b", false), member("c", false)}, true},
		{"1 of 2: under 2", nil, []dirVault{member("a", true), member("b", false)}, false},
		{"1 of 3: under 2", nil, []dirVault{member("a", true), member("b", true), member("c", false)}, false},
		{"2 of 4: no majority", nil, []dirVault{member("a", true), member("b", true), member("c", false), member("d", false)}, false},
		{"3 of 4, threshold 3", &three, []dirVault{member("a", true), member("b", false), member("c", false), member("d", false)}, true},
		{"3 of 4, threshold 4", &four, []dirVault{member("a", true), member("b", false), member("c", false), member("d", false)}, false},
		// The same member listed twice counts once.
		{"a duplicate live member counts once", nil, []dirVault{member("a", true), member("b", false), member("b", false)}, false},
	}
	for _, tc := range cases {
		c := dirServer(t, tc.threshold, tc.vaults)
		c.OnLostMembers(func(*VaultDirectory) {
			if !tc.ok {
				t.Errorf("%s: told about a group that is refused", tc.name)
			}
		})
		_, err := c.VaultDirectoryAt(context.Background(), "c1")
		if tc.ok && err != nil {
			t.Errorf("%s: refused: %v", tc.name, err)
		}
		if !tc.ok && !errors.Is(err, ErrTooFewLiveMembers) {
			t.Errorf("%s: got %v, want ErrTooFewLiveMembers", tc.name, err)
		}
	}
}

// The directory carries the group's signed statements as their exact bytes,
// and each lost member's date. VaultDirectoryAt never counts a mark: only the
// source read leaves the count to its caller.
func TestVaultSourceDirectoryCarriesMarks(t *testing.T) {
	stmt := []byte(`{"v":1,"type":"privasys-member-destroyed"}`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"constellation": map[string]any{"id": "c1", "name": "g", "mrenclave": "aa"},
			"vaults": []dirVault{
				{ID: "a", Host: "10.0.0.1", Port: 1, LostAt: "2026-12-07T10:00:00.123Z"},
				{ID: "b", Host: "10.0.0.2", Port: 1, LostAt: lostAt},
				{ID: "c", Host: "10.0.0.3", Port: 1},
				{ID: "d", Host: "10.0.0.4", Port: 1},
			},
			"destroyed_marks": []map[string]any{{"statement": stmt, "approval_token": "t.o.k"}},
		})
	}))
	defer srv.Close()
	c := New(srv.URL, "token")
	ctx := context.Background()
	if _, err := c.VaultDirectoryAt(ctx, "c1"); !errors.Is(err, ErrTooFewLiveMembers) {
		t.Fatalf("VaultDirectoryAt counted marks: %v", err)
	}
	d, err := c.VaultSourceDirectoryAt(ctx, "c1")
	if err != nil {
		t.Fatal(err)
	}
	if len(d.DestroyedMarks) != 1 || string(d.DestroyedMarks[0].Statement) != string(stmt) || d.DestroyedMarks[0].ApprovalToken != "t.o.k" {
		t.Fatalf("marks %+v", d.DestroyedMarks)
	}
	if len(d.Lost) != 2 || d.Lost[0].LostAt.UnixMilli() != 1796637600123 {
		t.Fatalf("lost %+v", d.Lost)
	}
	if err := d.CheckLiveMembers(nil); !errors.Is(err, ErrTooFewLiveMembers) {
		t.Fatalf("2 of 4: %v", err)
	}
	if err := d.CheckLiveMembers(map[string]bool{"10.0.0.1:1": true, "10.0.0.2:1": true}); err != nil {
		t.Fatalf("2 of 2 with 2 destroyed: %v", err)
	}
}
