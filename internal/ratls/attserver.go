// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package ratls

import (
	"net"
	"net/url"

	rc "enclave-os-mini/clients/go/ratls"
)

// PrivasysAttServer is the attestation server every quote is verified with
// unless the caller names another.
const PrivasysAttServer = "https://as.privasys.org/verify"

// QuoteVerification is how an enclave's quote is verified remotely. Every
// attested connection goes through it, to apps and to vaults, so these hold for
// all of them:
//   - there is always a server, and it is reached over https (http only on
//     this machine, for someone running their own);
//   - the caller's token is for the Privasys server and goes nowhere else:
//     another server gets none.
func QuoteVerification(server, token string) (*rc.QuoteVerificationConfig, error) {
	if server == PrivasysAttServer {
		if token == "" {
			return nil, ErrNoQuoteVerification
		}
		return &rc.QuoteVerificationConfig{Endpoint: server, Token: token}, nil
	}
	if server == "" {
		return nil, Refused("no attestation server, so the enclave's quote cannot be verified; nothing was sent")
	}
	u, err := url.Parse(server)
	if err != nil || u.Host == "" || u.User != nil || !(u.Scheme == "https" || u.Scheme == "http" && loopback(u.Hostname())) {
		return nil, Refused("the attestation server must be an https URL (http only on localhost), not %q; nothing was sent", server)
	}
	return &rc.QuoteVerificationConfig{Endpoint: server}, nil
}

func loopback(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || ip != nil && ip.IsLoopback()
}
