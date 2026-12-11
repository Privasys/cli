// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package ratls

import (
	"net/url"
	"strings"

	rc "enclave-os-mini/clients/go/ratls"

	"github.com/Privasys/cli/internal/config"
)

// PrivasysAttServer is Privasys's attestation server. It verifies every quote
// the CLI checks on the Privasys platform; other servers are only added.
const PrivasysAttServer = rc.PrivasysAttestationServer

// QuoteVerification is how an enclave's quote is verified remotely. Every
// attested connection goes through it, to apps and to vaults, so these hold for
// all of them:
//   - Privasys's attestation server always verifies the quote, with the
//     caller's token for it; without a token nothing is sent;
//   - server, when it names another attestation server (--att-server, or a
//     vault group's own), is ADDED: it must confirm the quote too, and it
//     never replaces Privasys's;
//   - the token goes only to Privasys's server: another server gets none.
func QuoteVerification(server, token string) (rc.QuoteVerification, error) {
	if token == "" {
		return rc.QuoteVerification{}, ErrNoQuoteVerification
	}
	qv := rc.QuoteVerification{Base: rc.PrivasysServers(rc.StaticToken(token))}
	server = strings.TrimSpace(server)
	if server == "" || sameOrigin(server, PrivasysAttServer) {
		return qv, nil
	}
	if err := checkServer(server); err != nil {
		return rc.QuoteVerification{}, err
	}
	qv.AddExtra(rc.AttestationServer{URL: server})
	return qv, nil
}

// OwnQuoteVerification is a quote check at the caller's own attestation
// server (an organisation's, trusting its own identity provider), with the
// caller's token for it. It is the organisation's own deployment: its server
// is the base, and Privasys's is not asked (Bertrand, 2026-12-11). Privasys's
// server is reached with QuoteVerification, never with another provider's
// token.
func OwnQuoteVerification(server, token string) (rc.QuoteVerification, error) {
	if sameOrigin(server, PrivasysAttServer) {
		return rc.QuoteVerification{}, Refused("%s is Privasys's attestation server, which takes a Privasys sign-in: name your organisation's own", server)
	}
	if err := checkServer(server); err != nil {
		return rc.QuoteVerification{}, err
	}
	s := rc.AttestationServer{URL: server}
	if token != "" {
		s.Token = rc.StaticToken(token)
	}
	return rc.QuoteVerification{Base: []rc.AttestationServer{s}}, nil
}

// checkServer refuses anything but an https URL (http only on this machine,
// for someone running their own), with no user, query or fragment.
func checkServer(server string) error {
	u, err := url.Parse(server)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		!(u.Scheme == "https" || u.Scheme == "http" && config.Loopback(u.Hostname())) {
		return Refused("the attestation server must be an https URL (http only on localhost), not %q; nothing was sent", server)
	}
	return nil
}

// sameOrigin reports whether a and b have the same scheme, host and port: a
// second spelling of Privasys's server (no /verify, a trailing slash, another
// case) is Privasys's, asked once with the token, never added without it.
func sameOrigin(a, b string) bool {
	ua, ea := url.Parse(strings.TrimSpace(a))
	ub, eb := url.Parse(strings.TrimSpace(b))
	if ea != nil || eb != nil || ua.Host == "" {
		return false
	}
	port := func(u *url.URL) string {
		if p := u.Port(); p != "" {
			return p
		}
		if strings.EqualFold(u.Scheme, "http") {
			return "80"
		}
		return "443"
	}
	return strings.EqualFold(ua.Scheme, ub.Scheme) && strings.EqualFold(ua.Hostname(), ub.Hostname()) && port(ua) == port(ub)
}
