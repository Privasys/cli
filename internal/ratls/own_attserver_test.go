// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package ratls

import "testing"

// An organisation's own server is the whole list, with its own token; a token
// from another provider never goes to Privasys's, and only over https (http
// on localhost).
func TestOwnQuoteVerification(t *testing.T) {
	qv, err := OwnQuoteVerification("https://attest.example.com/verify", "tok")
	if got := serverList(t, qv); err != nil || len(got) != 1 || got[0] != "https://attest.example.com/verify tok" {
		t.Fatalf("%v %v", got, err)
	}
	if qv, err := OwnQuoteVerification("http://localhost:8080/", ""); err != nil || qv.Base[0].Token != nil {
		t.Fatal("localhost over http, no token:", err)
	}
	for _, s := range []string{PrivasysAttServer, "https://as.privasys.org", "http://attest.example.com/", "https://u:p@attest.example.com/", "https://attest.example.com/?a=b", "ftp://x", ""} {
		if _, err := OwnQuoteVerification(s, "tok"); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}
