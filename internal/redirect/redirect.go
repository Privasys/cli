// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package redirect is the one rule for following a redirect with a request
// that carries a token or a secret: stay on the server it was made to.
package redirect

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// SameServer is an http.Client's CheckRedirect. It refuses another server (a
// subdomain and another port included) and the same one over http. Go would
// send the body again there on a 307 or 308, and the Authorization header too
// for a subdomain or a change of scheme.
func SameServer(req *http.Request, via []*http.Request) error {
	first := via[0].URL
	if req.URL.Scheme != first.Scheme || !strings.EqualFold(req.URL.Host, first.Host) {
		return fmt.Errorf("%s://%s redirects to another server (%s://%s): refused, nothing was sent there",
			first.Scheme, first.Host, req.URL.Scheme, req.URL.Host)
	}
	if len(via) >= 5 {
		return errors.New(first.Host + " keeps redirecting")
	}
	return nil
}
