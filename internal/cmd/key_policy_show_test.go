// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/secrets"
)

const (
	armedPolicy = `{"principals":{"tees":[{"Tee":{"measurements":[],"attestation_servers":[{"url":"https://as.example/verify"}],"acceptable_tcb_statuses":["ConfigurationAndSWHardeningNeeded"]}}]}}`
	openPolicy  = `{"principals":{"tees":[{"Tee":{"measurements":[],"attestation_servers":[{"url":"https://as.example/verify"}]}}]}}`
)

func testHome(active bool, members ...secrets.MemberPolicy) *keyHome {
	return &keyHome{dir: &api.VaultDirectory{Name: "con-1"}, active: active, members: members}
}

func TestKeyPolicyShowTellsPoliciesApart(t *testing.T) {
	a := secrets.MemberPolicy{Endpoint: "a", Raw: json.RawMessage(armedPolicy), Version: 2, PD: "p1"}
	b, c := a, a
	b.Endpoint = "b"
	c.Endpoint, c.Raw, c.Version, c.PD = "c", json.RawMessage(openPolicy), 1, "p2"

	rows := keyPolicyRows(testHome(true, a, b, c))
	if len(rows) != 2 {
		t.Fatalf("one row per build of each distinct policy, got %v", rows)
	}
	if rows[0][0] != "con-1" || rows[0][1] != "a, b" || !strings.Contains(rows[0][4], "https://as.example/verify") || !strings.Contains(rows[0][4], "ConfigurationAndSWHardeningNeeded") {
		t.Errorf("the policy two vaults hold: %q", rows[0])
	}
	if rows[1][1] != "c" || !strings.Contains(rows[1][4], "no TCB status check") {
		t.Errorf("the vault holding another policy: %q", rows[1])
	}
	if same := keyPolicyRows(testHome(true, a, b)); len(same) != 1 || same[0][1] != "all 2" {
		t.Errorf("vaults that agree: %q", same)
	}

	// The same policy at another version is a disagreement too.
	d := b
	d.Version = 3
	if rows := keyPolicyRows(testHome(true, a, d)); len(rows) != 2 || rows[0][2] != "v2" || rows[1][2] != "v3" {
		t.Errorf("one policy at two versions: %q", rows)
	}
	if keyPolicyView("h", testHome(true, a, d))["same_policy"] != false {
		t.Error("one policy at two versions reported as the same")
	}

	out, err := json.Marshal(keyPolicyView("h", testHome(false, a, b)))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"same_policy":true`, `"active":false`, `"not_read":[]`, `"policy":{"principals"`} {
		if !strings.Contains(string(out), want) {
			t.Errorf("json lacks %s: %s", want, out)
		}
	}
}

// The active constellation fails on one vault and an older one answers: the
// old copy is shown as such, with the reason.
func TestKeyPolicyShowNamesTheOldCopy(t *testing.T) {
	cons := []api.LiveConstellation{{Name: "new", Active: true}, {Name: "old"}}
	old := func() *keyHome {
		return &keyHome{dir: &api.VaultDirectory{Name: "old"}, members: []secrets.MemberPolicy{{Endpoint: "a", Raw: json.RawMessage(armedPolicy), Version: 1, PD: "p"}}}
	}
	home, err := pickKeyHome("h", cons, func(c api.LiveConstellation) (*keyHome, error) {
		if c.Active {
			return nil, errors.New("read the policy on 192.0.2.1:1: timeout")
		}
		return old(), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := home.mayChange(); err == nil || !strings.Contains(err.Error(), "nothing was changed") || !strings.Contains(err.Error(), "timeout") {
		t.Errorf("a change went to the old copy: %v", err)
	}
	var warned strings.Builder
	warnKeyHome(&warned, home)
	for _, want := range []string{"new: read the policy on 192.0.2.1:1: timeout", "copy on old, which is NOT the active"} {
		if !strings.Contains(warned.String(), want) {
			t.Errorf("the warning lacks %q: %s", want, warned.String())
		}
	}
	if rows := keyPolicyRows(home); rows[0][0] != "old (NOT active)" {
		t.Errorf("the table does not say whose copy it is: %q", rows[0])
	}

	// A key that is simply not on the active one raises no reason.
	home, err = pickKeyHome("h", cons, func(c api.LiveConstellation) (*keyHome, error) {
		if c.Active {
			return nil, fmt.Errorf("none of its vaults holds the key: %w", secrets.ErrKeyNotFound)
		}
		return old(), nil
	})
	if err != nil || len(home.skipped) != 0 || home.active || home.mayChange() != nil {
		t.Errorf("a key only on the old one: %+v %v", home, err)
	}
}

func TestAcceptedBuildsNeverCallsTheUnreadableNone(t *testing.T) {
	for policy, want := range map[string]string{
		`{"principals":{"tees":[]}}`:             "no build",
		`not json`:                               "the policy's builds cannot be read",
		`{}`:                                     "the policy's builds cannot be read",
		`{"principals":{"tees":[{"Other":{}}]}}`: "a build that cannot be read",
	} {
		if got := acceptedBuilds(json.RawMessage(policy)); len(got) != 1 || got[0] != want {
			t.Errorf("%s: %q, want %q", policy, got, want)
		}
	}
}
