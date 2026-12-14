// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/cli/internal/api"
)

// retiredDir is a two-member group being retired: London and Roubaix, both
// lost.
func retiredDir(deprecated, active bool) *api.VaultDirectory {
	return &api.VaultDirectory{ID: tGroup, Name: "prod-v0.44.0", Threshold: 2, Deprecated: deprecated, Active: active,
		Lost: []api.VaultMember{
			{ID: "c", Name: "london", Endpoint: "10.0.0.3:54304", LostAt: tLostAt},
			{ID: "d", Name: "roubaix", Endpoint: "10.0.0.4:54304", LostAt: tLostAt},
		}}
}

func remainingOf(t *testing.T, b []byte) []string {
	t.Helper()
	var st struct {
		Remaining []struct{ Endpoint string } `json:"remaining"`
	}
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), `"remaining":null`) {
		t.Error("remaining is null, not a list")
	}
	var out []string
	for _, r := range st.Remaining {
		out = append(out, r.Endpoint)
	}
	return out
}

// The control plane's three cases: a group still in use with no live member
// is refused; in a retired group, London's statement keeps Roubaix (lost, not
// yet stated destroyed), and Roubaix's, once London is, keeps no member.
func TestDraftDestroyedRetiredGroup(t *testing.T) {
	at := time.Unix(tLostAt.Unix()+3600, 0)
	for _, d := range []*api.VaultDirectory{retiredDir(false, false), retiredDir(true, true), retiredDir(false, true)} {
		if _, err := DraftDestroyedStatement(d, DraftDestroyed{Endpoint: "10.0.0.3:54304", Evidence: "x", Now: at}); err == nil ||
			!strings.Contains(err.Error(), "no member left that is not lost") {
			t.Errorf("deprecated %v active %v: %v", d.Deprecated, d.Active, err)
		}
	}
	b, err := DraftDestroyedStatement(retiredDir(true, false), DraftDestroyed{Endpoint: "10.0.0.3:54304", Evidence: "x", Now: at})
	if err != nil {
		t.Fatal(err)
	}
	if got := remainingOf(t, b); len(got) != 1 || got[0] != "10.0.0.4:54304" || StatementKeepsNone(b) {
		t.Errorf("London keeps %v", got)
	}
	b, err = DraftDestroyedStatement(retiredDir(true, false), DraftDestroyed{Endpoint: "10.0.0.4:54304", Evidence: "x", Now: at,
		Destroyed: map[string]bool{"10.0.0.3:54304": true}})
	if err != nil {
		t.Fatal(err)
	}
	if got := remainingOf(t, b); len(got) != 0 || !StatementKeepsNone(b) {
		t.Errorf("Roubaix keeps %v", got)
	}
	// A live member still counts as kept in a retired group, and a live
	// member is still never the one stated destroyed.
	d := retiredDir(true, false)
	d.Members = []api.VaultMember{{ID: "e", Name: "paris", Endpoint: "10.0.0.1:54304"}}
	if b, err := DraftDestroyedStatement(d, DraftDestroyed{Endpoint: "10.0.0.4:54304", Evidence: "x", Now: at}); err != nil || len(remainingOf(t, b)) != 2 {
		t.Errorf("with a live member: %v", err)
	}
	if _, err := DraftDestroyedStatement(d, DraftDestroyed{Endpoint: "10.0.0.1:54304", Evidence: "x", Now: at}); err == nil {
		t.Error("a live member was stated destroyed")
	}
}

// The count accepts a lost member among those kept, or none kept, only on a
// retired group.
func TestDestroyedMarkRetiredGroup(t *testing.T) {
	s := newSigner(t)
	at := tLostAt.Unix() + 3600
	base := func() stmt { return statement("10.0.0.1:54304", "paris-54304", at) }
	with := func(k string, v interface{}) stmt { st := base(); st[k] = v; return st }
	marks := map[string]DestroyedMark{
		"no remaining":         s.mark(t, with("remaining", []map[string]string{}), nil),
		"a lost one remaining": s.mark(t, with("remaining", []map[string]string{{"name": "lon-54304", "endpoint": "10.0.0.3:54304"}, {"name": "montreal-54304", "endpoint": "10.0.0.2:54304"}}), nil),
	}
	for name, m := range marks {
		c := check(s)
		if got, _ := VerifyDestroyedMarks([]DestroyedMark{m}, c); len(got) != 0 {
			t.Errorf("%s: counted on a group in use", name)
		}
		c.Retired = true
		if got, refused := VerifyDestroyedMarks([]DestroyedMark{m}, c); len(got) != 1 {
			t.Errorf("%s: not counted on a retired group: %v", name, refused)
		}
	}
	// Every other remaining check holds on a retired group too.
	for name, m := range map[string]DestroyedMark{
		"itself remaining":   s.mark(t, with("remaining", []map[string]string{{"name": "x", "endpoint": "10.0.0.1:54304"}}), nil),
		"remaining twice":    s.mark(t, with("remaining", []map[string]string{{"name": "x", "endpoint": "10.0.0.3:54304"}, {"name": "y", "endpoint": "10.0.0.3:54304"}}), nil),
		"remaining outsider": s.mark(t, with("remaining", []map[string]string{{"name": "x", "endpoint": "10.9.9.9:1"}}), nil),
	} {
		c := check(s)
		c.Retired = true
		if got, _ := VerifyDestroyedMarks([]DestroyedMark{m}, c); len(got) != 0 {
			t.Errorf("%s: counted on a retired group", name)
		}
	}
}
