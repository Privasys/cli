// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"bytes"
	"strings"
	"testing"
)

// A private deployment's vault release settings are checked when saved, and
// refused on the two Privasys platforms, whose sources are fixed.
func TestVaultReleaseSettings(t *testing.T) {
	t.Setenv("PRIVASYS_CONFIG_DIR", t.TempDir())
	for _, k := range []string{"PRIVASYS_ENDPOINT", "PRIVASYS_ISSUER"} {
		t.Setenv(k, "")
	}
	run := func(args ...string) error {
		root := NewRoot()
		root.SetArgs(args)
		root.SetOut(&bytes.Buffer{})
		root.SetErr(&bytes.Buffer{})
		_, err := root.ExecuteC()
		return err
	}
	if err := run("config", "set", "vault-release-source", "github.com/acme/vaults"); err == nil || !strings.Contains(err.Error(), "private deployment") {
		t.Fatalf("on production: %v", err)
	}
	if err := run("config", "set", "endpoint", "https://api.example.com"); err != nil {
		t.Fatal(err)
	}
	if err := run("config", "set", "vault-release-source", "github.com/acme/vaults"); err != nil {
		t.Fatalf("a private source: %v", err)
	}
	for k, v := range map[string]string{
		"vault-release-source": "https://github.com/acme/vaults",
		"vault-release-asset":  "release-statement.json",
		"vault-release-keys":   "ed25519:AAAA",
	} {
		if err := run("config", "set", k, v); err == nil {
			t.Errorf("%s %s: accepted", k, v)
		}
	}
}
