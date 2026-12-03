// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package idphttp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Every request of these two packages goes to the identity provider, so none
// uses another client.
func TestTheIdentityProviderHasOneClient(t *testing.T) {
	if Client.Timeout == 0 || Client.CheckRedirect == nil {
		t.Error("the client has no time limit, or follows any redirect")
	}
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
