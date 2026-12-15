// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"fmt"
	"strings"
	"testing"
)

func TestNormaliseMetricsReaders(t *testing.T) {
	got, err := normaliseMetricsReaders([]string{" sub-1 ", "sub-2", "sub-1", ""})
	if err != nil || strings.Join(got, ",") != "sub-1,sub-2" {
		t.Fatalf("%v, %v", got, err)
	}
	for _, bad := range [][]string{{"a b"}, {"x\x1b[31m"}, {strings.Repeat("s", 257)}, {""}} {
		if _, err := normaliseMetricsReaders(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	many := make([]string, maxMetricsReaders+1)
	for i := range many {
		many[i] = fmt.Sprintf("sub-%d", i)
	}
	if _, err := normaliseMetricsReaders(many); err == nil {
		t.Error("more than the cap accepted")
	}
}

// Until every runtime reads the member, no change may write it.
func TestMetricsReadersWaitForTheRuntimes(t *testing.T) {
	if metricsReadersLive {
		t.Skip("live")
	}
	for _, c := range []policyChange{{MetricsReaders: []string{"sub-1"}}, {ClearMetricsReaders: true}} {
		if err := c.check(); err != errMetricsReadersNotLive {
			t.Errorf("%+v: %v", c, err)
		}
	}
	if err := (policyChange{}).check(); err != nil {
		t.Error(err)
	}
}

func TestPolicySummaryMetricsReaders(t *testing.T) {
	if s := policySummary(map[string]any{"metrics_readers": []string{"sub-1", "sub-2"}}); !strings.Contains(s, "Usage dashboard readers, besides the owners: sub-1, sub-2") {
		t.Errorf("summary = %q", s)
	}
	if s := policySummary(map[string]any{"metrics_readers": []string{}}); !strings.Contains(s, "Only the owners can read the usage dashboard") {
		t.Errorf("summary = %q", s)
	}
}
