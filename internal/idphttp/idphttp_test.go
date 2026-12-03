// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package idphttp

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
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
	from := []*http.Request{req("https://privasys.id/token")}
	for to, ok := range map[string]bool{"https://privasys.id/v2/token": true, "https://PRIVASYS.ID/token": true, "http://privasys.id/token": false,
		"https://evil.example/token": false, "https://sub.privasys.id/token": false, "https://privasys.id:8443/token": false} {
		if err := sameServer(req(to), from); (err == nil) != ok {
			t.Errorf("%s: %v", to, err)
		}
	}
	if sameServer(req("https://privasys.id/a"), make5(from[0])) == nil {
		t.Error("an endless redirect was followed")
	}
}

func make5(r *http.Request) []*http.Request { return []*http.Request{r, r, r, r, r} }

// Every request of these two packages goes to the identity provider, so none
// uses another client.
func TestTheIdentityProviderHasOneClient(t *testing.T) {
	n := 0
	for _, dir := range []string{"../auth", "../secrets"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil || len(files) < 5 {
			t.Fatal(dir, files, err)
		}
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			src, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			n += strings.Count(string(src), "idphttp.Client")
			for _, other := range []string{"http.DefaultClient", "http.Client{", "http.Get(", "http.Post(", "http.PostForm("} {
				if strings.Contains(string(src), other) {
					t.Errorf("%s uses %s: use idphttp.Client", f, strings.TrimSuffix(other, "("))
				}
			}
		}
	}
	if n < 8 {
		t.Errorf("only %d uses of idphttp.Client", n)
	}
}
