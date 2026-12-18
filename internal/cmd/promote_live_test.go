// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"testing"

	"github.com/spf13/cobra"

	"github.com/Privasys/enclave-vaults-client/go/vault"

	"github.com/Privasys/cli/internal/secrets"
)

// The TEE keys follow a release promoted without them only when no member of
// the data key holds the id staged; a member that does keeps the ordinary
// promote.
func TestNoneStaged(t *testing.T) {
	st := func(ids ...uint32) secrets.TeeKeyState {
		var p []vault.PendingProfile
		for _, id := range ids {
			p = append(p, vault.PendingProfile{ID: id})
		}
		return secrets.TeeKeyState{Pending: p}
	}
	for name, c := range map[string]struct {
		states []secrets.TeeKeyState
		want   bool
	}{
		"nothing staged":       {[]secrets.TeeKeyState{st(), st()}, true},
		"other ids staged":     {[]secrets.TeeKeyState{st(1), st(2)}, true},
		"staged on one member": {[]secrets.TeeKeyState{st(), st(3)}, false},
		"staged on all":        {[]secrets.TeeKeyState{st(3), st(3)}, false},
		"no members":           {nil, false},
	} {
		if got := noneStaged(c.states, 3); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// The owner is told each TEE key's own staged id on each member.
func TestStagedIDs(t *testing.T) {
	want := vault.AttestationProfile{Name: "new"}
	other := vault.AttestationProfile{Name: "old"}
	got := stagedIDs(want, []secrets.TeeKeyState{
		{Endpoint: "a", Pending: []vault.PendingProfile{{ID: 3, Profile: want}}},
		{Endpoint: "b", Pending: []vault.PendingProfile{{ID: 1, Profile: other}, {ID: 5, Profile: want}}},
	})
	if got != "#3 on a, #5 on b" {
		t.Errorf("%q", got)
	}
}

// Every command that promotes takes --one-by-one, which an expired batch
// tells the owner to use.
func TestPromoteCommandsTakeOneByOne(t *testing.T) {
	for _, c := range []*cobra.Command{newVersionsPromoteCmd(), newAppsUpgradeCmd(), newAppsUpdateCmd()} {
		if err := c.ParseFlags([]string{"--one-by-one"}); err != nil || !oneByOne(c) {
			t.Errorf("%s: %v", c.Name(), err)
		}
	}
}
