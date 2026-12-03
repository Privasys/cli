// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	cliratls "github.com/Privasys/cli/internal/ratls"
)

// A vault connection sends the caller's attestation-server token to the
// Privasys server only, whoever named another (a flag, the vault directory).
func TestVaultPolicySendsTheTokenToPrivasysOnly(t *testing.T) {
	mre := strings.Repeat("ab", 32)
	if p, err := verifyPolicy(mre, DefaultAttServer, "tok"); err != nil || p.QuoteVerification.Token != "tok" {
		t.Errorf("default server: %+v, %v", p, err)
	}
	if p, err := verifyPolicy(mre, "https://as.example.com/verify", "tok"); err != nil || p.QuoteVerification.Token != "" || p.QuoteVerification.Endpoint != "https://as.example.com/verify" {
		t.Errorf("another server: %+v, %v", p, err)
	}
	for _, c := range [][2]string{{"", "tok"}, {"http://as.example.com/verify", "tok"}, {DefaultAttServer, ""}} {
		if _, err := verifyPolicy(mre, c[0], c[1]); !errors.Is(err, cliratls.ErrRefused) {
			t.Errorf("%q with token %q: %v", c[0], c[1], err)
		}
	}
}

// The rule holds because there is one place: no other file of the package
// builds a quote-verification configuration.
func TestOnePlaceConfiguresQuoteVerification(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) < 10 {
		t.Fatal(files, err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(src), "QuoteVerificationConfig{") {
			t.Errorf("%s builds its own QuoteVerificationConfig: use verifyPolicy", f)
		}
	}
}
