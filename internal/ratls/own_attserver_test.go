// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package ratls

import "testing"

// A token from another provider goes only to the server the caller named,
// never to Privasys's, and only over https (http on localhost).
func TestOwnQuoteVerification(t *testing.T) {
	qv, err := OwnQuoteVerification("https://attest.example.com/verify", "tok")
	if err != nil || qv.Token != "tok" || qv.Endpoint != "https://attest.example.com/verify" {
		t.Fatalf("%+v %v", qv, err)
	}
	if _, err := OwnQuoteVerification("http://localhost:8080/", "tok"); err != nil {
		t.Fatal("localhost over http:", err)
	}
	for _, s := range []string{PrivasysAttServer, "http://attest.example.com/", "https://u:p@attest.example.com/", "https://attest.example.com/?a=b", "ftp://x", ""} {
		if _, err := OwnQuoteVerification(s, "tok"); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}
