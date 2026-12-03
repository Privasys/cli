// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package ratls

import (
	"errors"
	"testing"
)

// The caller's attestation-server token goes to the Privasys server only.
func TestTheTokenGoesToThePrivasysServerOnly(t *testing.T) {
	if qv, err := QuoteVerification(PrivasysAttServer, "tok"); err != nil || qv.Token != "tok" || qv.Endpoint != PrivasysAttServer {
		t.Errorf("default server: %+v, %v", qv, err)
	}
	for _, other := range []string{"https://as.example.com/verify", "https://as.privasys.org.example.com/verify", "https://as.privasys.org/other",
		"https://as.privasys.org:8443/verify", "http://localhost:8080/verify", "http://127.0.0.1/verify", "http://[::1]:9/verify"} {
		if qv, err := QuoteVerification(other, "tok"); err != nil || qv.Token != "" || qv.Endpoint != other {
			t.Errorf("%s: %+v, %v", other, qv, err)
		}
	}
}

func TestQuoteVerificationRefusesAnUnsafeServer(t *testing.T) {
	for _, bad := range []string{"", "http://as.example.com/verify", "http://as.privasys.org/verify", "as.example.com", "ftp://x/y",
		"https://", "https://user:pw@as.example.com/verify", "http://localhost.example.com/verify", "file:///etc/passwd", "://"} {
		if qv, err := QuoteVerification(bad, "tok"); !errors.Is(err, ErrRefused) {
			t.Errorf("%q: %+v, %v", bad, qv, err)
		}
	}
	if _, err := QuoteVerification(PrivasysAttServer, ""); !errors.Is(err, ErrNoQuoteVerification) {
		t.Errorf("no token: %v", err)
	}
}
