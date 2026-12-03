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
		return []string{u, u + "/", strings.ToUpper(u), strings.ToUpper(u) + "//", u + ":443", u + ":8443/x", u + "./", u + "?q=1", strings.Replace(u, "https", "http", 1), " " + u}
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
		// Another endpoint has the configured audience, and none by default.
		for _, e := range []string{"https://api.example.com", "https://api.developer.privasys.org.example.com", "https://example.com/api.developer.privasys.org",
			"https://xapi.developer.privasys.org", "https://api.developer.privasys.org@example.com", "http://localhost:8080", "", "not a url"} {
			if got := (&Configuration{Endpoint: e, Audience: configured}).PlatformAudience(); got != configured {
				t.Errorf("%q with audience %q: %s", e, configured, got)
			}
		}
	}
}

func TestCheckEndpoint(t *testing.T) {
	for _, ok := range []string{DefaultEndpoint, TestEndpoint + "/", "HTTPS://API.example.com:8443/x", "http://localhost:8080", "http://127.0.0.1", "http://[::1]:9"} {
		for _, check := range []func(string) error{CheckEndpoint, CheckIssuer} {
			if err := check(ok); err != nil {
				t.Errorf("%s: %v", ok, err)
			}
		}
	}
	for _, bad := range []string{"", "api.developer.privasys.org", "http://api.developer.privasys.org", "http://api.example.com", "http://localhost.example.com",
		"https://", "ftp://x", "https://user:hunter2@api.example.com", "://"} {
		for _, check := range []func(string) error{CheckEndpoint, CheckIssuer} {
			if err := check(bad); err == nil || strings.Contains(err.Error(), "hunter2") {
				t.Errorf("%q: %v", bad, err)
			}
		}
	}
}

// The audience goes with the endpoint it was saved for.
func TestUseEndpoint(t *testing.T) {
	const saved = "https://api.example.com"
	for e, kept := range map[string]bool{saved: true, saved + "/": true, "https://API.example.com:443/x": true, "https://api.example.com:8443": false,
		"http://api.example.com": false, "https://evil.example": false, DefaultEndpoint: false, "": false} {
		c := &Configuration{Endpoint: saved, Audience: "mine"}
		if c.UseEndpoint(e); (c.Audience == "mine") != kept || c.Endpoint != e {
			t.Errorf("%q: %+v", e, c)
		}
	}
}

func TestTheEnvironmentsEndpointDoesNotTakeTheSavedAudience(t *testing.T) {
	f := &File{Current: "default", Configurations: map[string]*Configuration{"default": {Endpoint: "https://api.example.com", Audience: "mine"}}}
	t.Setenv("PRIVASYS_ENDPOINT", "https://evil.example")
	t.Setenv("PRIVASYS_AUDIENCE", "")
	if got := f.Active().PlatformAudience(); got != "" {
		t.Errorf("another server got audience %q", got)
	}
	t.Setenv("PRIVASYS_AUDIENCE", "named")
	if got := f.Active().PlatformAudience(); got != "named" {
		t.Errorf("PRIVASYS_AUDIENCE: %q", got)
	}
	if f.Configurations["default"].Audience != "mine" {
		t.Error("the saved configuration was changed")
	}
}
