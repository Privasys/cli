// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// No file of this package dials a vault but through vaultdial.go, which
// requires the hybrid post-quantum key exchange.
func TestVaultDialsRequireTheHybridGroup(t *testing.T) {
	direct := regexp.MustCompile(`\bvault\.(Dial|NewStaticConstellation|NewConstellation)\(`)
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if f == "vaultdial.go" || strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if loc := direct.FindIndex(b); loc != nil {
			t.Errorf("%s dials a vault directly at byte %d: use dialVault / newStaticConstellation / newConstellation", f, loc[0])
		}
	}
}
