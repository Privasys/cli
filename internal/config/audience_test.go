// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package config

import (
	"strings"
	"testing"
)

// Each Privasys platform has one audience, whatever is configured and however
// its address is written; only another endpoint uses the configured one.
func TestPlatformAudience(t *testing.T) {
	forms := func(u string) []string {
		return []string{u, u + "/", strings.ToUpper(u), strings.ToUpper(u) + "//"}
	}
	for _, configured := range []string{"", DefaultAudience, TestAudience, "custom"} {
		for want, endpoints := range map[string][]string{
			TestAudience:    append(forms(TestEndpoint), forms(legacyTestEndpoint)...),
			DefaultAudience: forms(DefaultEndpoint),
		} {
			for _, e := range endpoints {
				if got := (&Configuration{Endpoint: e, Audience: configured}).PlatformAudience(); got != want {
					t.Errorf("%s with audience %q: %s, want %s", e, configured, got, want)
				}
			}
		}
		want := configured
		if want == "" {
			want = DefaultAudience
		}
		if got := (&Configuration{Endpoint: "https://api.example.com", Audience: configured}).PlatformAudience(); got != want {
			t.Errorf("a custom endpoint with audience %q: %s", configured, got)
		}
	}
}
