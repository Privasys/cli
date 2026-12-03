// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package redirect

import (
	"net/http"
	"net/url"
	"testing"
)

func TestSameServer(t *testing.T) {
	req := func(u string) *http.Request {
		p, err := url.Parse(u)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Request{URL: p}
	}
	first := req("https://privasys.id/token")
	for to, ok := range map[string]bool{"https://privasys.id/v2/token": true, "https://PRIVASYS.ID/token": true, "http://privasys.id/token": false,
		"https://evil.example/token": false, "https://sub.privasys.id/token": false, "https://privasys.id:8443/token": false} {
		if err := SameServer(req(to), []*http.Request{first}); (err == nil) != ok {
			t.Errorf("%s: %v", to, err)
		}
	}
	// It is the first server that counts, not the last step.
	if SameServer(req("https://evil.example/b"), []*http.Request{first, req("https://evil.example/a")}) == nil {
		t.Error("a chain walked away from the first server")
	}
	if SameServer(req("https://privasys.id/a"), []*http.Request{first, first, first, first, first}) == nil {
		t.Error("an endless redirect was followed")
	}
}
