// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package idphttp is the one HTTP client for the identity provider. Requests
// to it carry what signs the user in or approves in their name: refresh
// tokens, service-account assertions, access tokens.
package idphttp

import (
	"net/http"
	"time"

	"github.com/Privasys/cli/internal/redirect"
)

// Client bounds a request and keeps it on the server it was made to. A refresh
// holds the lock on the stored sign-ins, so one that never ended would stop
// every other command; the limit is long, because a refresh given up after the
// provider answered costs the user a new sign-in.
var Client = &http.Client{Timeout: time.Minute, CheckRedirect: redirect.SameServer}
