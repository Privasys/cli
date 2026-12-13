// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"testing"

	"github.com/Privasys/cli/internal/ratls"
)

// attest shows the negotiated key-exchange group when the connection had one.
func TestAttestShowsTheKeyExchangeGroup(t *testing.T) {
	row := func(r *ratls.Result) string {
		for _, row := range directTable(r).Rows {
			if row[0] == "key exchange" {
				return row[1]
			}
		}
		return ""
	}
	if got := row(&ratls.Result{KeyExchangeGroup: "X25519MLKEM768"}); got != "X25519MLKEM768" {
		t.Fatalf("row %q", got)
	}
	if got := row(&ratls.Result{}); got != "" {
		t.Fatalf("a row without a group: %q", got)
	}
}

// attest says when the app declares a development build (OID 5.4.11), and
// says nothing about the build otherwise.
func TestAttestShowsADevelopmentBuild(t *testing.T) {
	row := func(r *ratls.Result) string {
		for _, row := range directTable(r).Rows {
			if row[0] == "build" {
				return row[1]
			}
		}
		return ""
	}
	if got := row(&ratls.Result{DevBuild: true}); got != "development (OID 5.4.11): never pin, not production" {
		t.Fatalf("row %q", got)
	}
	if got := row(&ratls.Result{}); got != "" {
		t.Fatalf("a build row without 5.4.11: %q", got)
	}
}
