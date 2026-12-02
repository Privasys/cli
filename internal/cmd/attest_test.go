// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"errors"
	"strings"
	"testing"

	"github.com/Privasys/cli/internal/ratls"
)

// `apps attest` and `attest` are the same command, with one measurement flag.
func TestAttestIsUnderAppsToo(t *testing.T) {
	root := NewRoot()
	for _, path := range [][]string{{"attest"}, {"apps", "attest"}} {
		c, _, err := root.Find(path)
		if err != nil || c.Name() != "attest" {
			t.Fatalf("%v: %v", path, err)
		}
		if c.Flags().Lookup("mr") == nil || c.Flags().Lookup("mrtd") != nil || c.Flags().Lookup("mrenclave") != nil {
			t.Errorf("%v: flags", path)
		}
	}
}

// A script whose variable is unset passes an empty --mr: refused before
// anything is looked up, never "verified" without it.
func TestAttestRefusesABadMR(t *testing.T) {
	t.Setenv("PRIVASYS_CONFIG_DIR", t.TempDir())
	for _, mr := range []string{"", " ", "sgx:zz", "tdx:" + strings.Repeat("11", 48)} {
		root := NewRoot()
		root.SetArgs([]string{"apps", "attest", "my-app", "--host", "192.0.2.1", "--mr", mr})
		if err := root.Execute(); !errors.Is(err, ratls.ErrRefused) || !strings.Contains(err.Error(), "--mr") {
			t.Errorf("--mr %q: %v", mr, err)
		}
	}
}

func TestMeasurementRows(t *testing.T) {
	if measurementRows(nil) != nil {
		t.Error("no measurement gave rows")
	}
	m := &ratls.MeasurementInfo{MR: "tdx:a:b:c", MRTD: "a", RTMR1: "b", RTMR2: "c", Verified: true}
	rows := measurementRows(m)
	if len(rows) != 4 || rows[3][0] != "mr" || rows[3][1] != "tdx:a:b:c" {
		t.Errorf("rows = %v", rows)
	}
	m.Verified = false
	for _, r := range measurementRows(m) {
		if !strings.HasSuffix(r[1], " [unverified]") {
			t.Errorf("an unverified %s is not marked: %q", r[0], r[1])
		}
	}
}
