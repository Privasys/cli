// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package idphttp is the one HTTP client for the identity provider. Requests
// to it carry what signs the user in or approves in their name: refresh
// tokens, service-account assertions, access tokens.
package idphttp

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Client bounds a request and keeps it on the server it was made to. A refresh
// holds the lock on the stored sign-ins, so one that never ended would stop
// every other command; the limit is long, because a refresh given up after the
// provider answered costs the user a new sign-in.
var Client = &http.Client{Timeout: time.Minute, CheckRedirect: sameServer}

// sameServer refuses a redirect to another server, or to the same one over
// http: a 307 or 308 would have the body, sign-in included, sent again there.
func sameServer(req *http.Request, via []*http.Request) error {
	first := via[0].URL
	if req.URL.Scheme != first.Scheme || !strings.EqualFold(req.URL.Host, first.Host) {
		return fmt.Errorf("the sign-in server %s redirects to another one (%s://%s): refused", first.Host, req.URL.Scheme, req.URL.Host)
	}
	if len(via) >= 5 {
		return errors.New("the sign-in server keeps redirecting")
	}
	return nil
}
