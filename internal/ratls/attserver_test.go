// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package ratls

import (
	"context"
	"errors"
	"testing"

	rc "enclave-os-mini/clients/go/ratls"
)

// serverList is qv's servers as "url token", in order.
func serverList(t *testing.T, qv rc.QuoteVerification) []string {
	t.Helper()
	var out []string
	for _, s := range append(append([]rc.AttestationServer{}, qv.Base...), qv.Extra...) {
		tok := ""
		if s.Token != nil {
			tok, _ = s.Token.Token(context.Background())
		}
		out = append(out, s.URL+" "+tok)
	}
	return out
}

// Privasys's server always verifies, with the caller's token; another server
// is added without it, and never replaces it.
func TestPrivasysAlwaysVerifiesAndOthersAreAdded(t *testing.T) {
	for _, same := range []string{"", PrivasysAttServer, "https://as.privasys.org", "https://AS.privasys.org/verify/", "https://as.privasys.org:443/other"} {
		qv, err := QuoteVerification(same, "tok")
		if got := serverList(t, qv); err != nil || len(got) != 1 || got[0] != PrivasysAttServer+" tok" {
			t.Errorf("%q: %v, %v", same, got, err)
		}
	}
	for _, other := range []string{"https://as.example.com/verify", "https://as.privasys.org.example.com/verify",
		"https://as.privasys.org:8443/verify", "http://localhost:8080/verify", "http://127.0.0.1/verify", "http://[::1]:9/verify"} {
		qv, err := QuoteVerification(other, "tok")
		got := serverList(t, qv)
		if err != nil || len(got) != 2 || got[0] != PrivasysAttServer+" tok" || got[1] != other+" " {
			t.Errorf("%s: %v, %v", other, got, err)
		}
	}
}

func TestQuoteVerificationRefusesAnUnsafeServer(t *testing.T) {
	for _, bad := range []string{"http://as.example.com/verify", "http://as.privasys.org/verify", "as.example.com", "ftp://x/y",
		"https://", "https://user:pw@as.example.com/verify", "http://localhost.example.com/verify", "file:///etc/passwd", "://"} {
		if qv, err := QuoteVerification(bad, "tok"); !errors.Is(err, ErrRefused) {
			t.Errorf("%q: %+v, %v", bad, qv, err)
		}
	}
	for _, s := range []string{PrivasysAttServer, "https://as.example.com/verify"} {
		if _, err := QuoteVerification(s, ""); !errors.Is(err, ErrNoQuoteVerification) {
			t.Errorf("no token, %s: %v", s, err)
		}
	}
}
