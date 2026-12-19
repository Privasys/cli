// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"strings"
	"testing"

	"github.com/Privasys/cli/internal/ratls"
)

func TestRetireMeasurementTakesProfileDigest(t *testing.T) {
	c := newAppsRetireMeasurementCmd()
	if c.Flags().Lookup("profile-digest") == nil {
		t.Fatal("no --profile-digest")
	}
	// Without a workload digest or --profile-digest, nothing is asked.
	c.SetArgs([]string{"app"})
	c.SilenceUsage, c.SilenceErrors = true, true
	if err := c.Execute(); err == nil || !strings.Contains(err.Error(), "--profile-digest") {
		t.Fatalf("got %v", err)
	}
	c = newAppsRetireMeasurementCmd()
	c.SilenceUsage, c.SilenceErrors = true, true
	c.SetArgs([]string{"app", "--profile-digest", "xyz"})
	if err := c.Execute(); err == nil || !strings.Contains(err.Error(), "64 hex") {
		t.Fatalf("got %v", err)
	}
}

func TestEgressCell(t *testing.T) {
	if got := egressCell(map[string]interface{}{}); got != "" {
		t.Fatalf("absent: %q", got)
	}
	if got := egressCell(map[string]interface{}{"egress": ""}); got != "none" {
		t.Fatalf("none: %q", got)
	}
	if got := egressCell(map[string]interface{}{"egress": "proxy-only sha256:ab\x1b[2J"}); strings.ContainsRune(got, 0x1b) {
		t.Fatalf("escape kept: %q", got)
	}
}

func TestOIDTableShowsNetworkRulesAsText(t *testing.T) {
	r := &ratls.Result{CustomOIDs: []ratls.OID{{OID: ratls.OIDNetworkEgress, Label: "Network rules (egress)", ValueHex: "70726f78792d6f6e6c79"}}}
	tb := oidTable(r)
	if tb.Rows[0][2] != `"proxy-only"` {
		t.Fatalf("got %q", tb.Rows[0][2])
	}
}
