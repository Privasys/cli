// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package config

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// The two Privasys platforms are recognised by host name, however the address
// is written (upper case, a port, a path, a trailing dot): what a token is for
// must not depend on spelling.

// IsProduction reports whether the endpoint is the production platform.
func IsProduction(endpoint string) bool { return hostOf(endpoint) == hostOf(DefaultEndpoint) }

// IsTestEndpoint reports whether the endpoint is the Privasys test platform.
func IsTestEndpoint(endpoint string) bool {
	h := hostOf(endpoint)
	return h == hostOf(TestEndpoint) || h == hostOf(legacyTestEndpoint)
}

func hostOf(endpoint string) string {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
}

// sameOrigin reports whether two endpoints are the same server.
func sameOrigin(a, b string) bool {
	ua, erra := url.Parse(strings.TrimSpace(a))
	ub, errb := url.Parse(strings.TrimSpace(b))
	if erra != nil || errb != nil || hostOf(a) == "" {
		return false
	}
	return strings.EqualFold(ua.Scheme, ub.Scheme) && hostOf(a) == hostOf(b) && portOf(ua) == portOf(ub)
}

func portOf(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "http") {
		return "80"
	}
	return "443"
}

// Loopback reports whether host is this machine.
func Loopback(host string) bool {
	ip := net.ParseIP(host)
	return strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback()
}

// CheckEndpoint refuses an address a token must not be sent to: the platform
// is reached over https, and over http only on this machine.
func CheckEndpoint(endpoint string) error { return checkAddress("the platform's address", endpoint) }

// CheckIssuer is the same rule for the identity provider, which is sent what
// signs the user in: refresh tokens, service-account assertions and, for an
// approval, the user's access token.
func CheckIssuer(issuer string) error {
	return checkAddress("the sign-in server's address (issuer)", issuer)
}

func checkAddress(what, address string) error {
	u, err := url.Parse(strings.TrimSpace(address))
	if err != nil || u.Hostname() == "" || u.User != nil ||
		!(strings.EqualFold(u.Scheme, "https") || strings.EqualFold(u.Scheme, "http") && Loopback(u.Hostname())) {
		return fmt.Errorf("%s must be an https URL (http only on localhost), not %q", what, redacted(address))
	}
	return nil
}

// redacted is an address without the password it may hold.
func redacted(endpoint string) string {
	if u, err := url.Parse(endpoint); err == nil {
		return u.Redacted()
	}
	return "an address that cannot be read"
}

// PlatformAudience is the audience the platform at Endpoint accepts, "" when
// nobody said. A Privasys platform has exactly one: a configured audience
// cannot change it, so a token for one platform is never asked for and sent to
// the other, however the endpoint was chosen (a flag, the environment, the
// configuration). Another endpoint has the configured one, never a default: a
// mistyped or hostile address must not get a token for production.
func (c *Configuration) PlatformAudience() string {
	switch {
	case IsTestEndpoint(c.Endpoint):
		return TestAudience
	case IsProduction(c.Endpoint):
		return DefaultAudience
	}
	return c.Audience
}

// UseEndpoint points this run at another endpoint. The audience goes with the
// endpoint it was saved for, so it is kept only when that is the same server.
func (c *Configuration) UseEndpoint(endpoint string) {
	if !sameOrigin(c.Endpoint, endpoint) {
		c.Audience = ""
		// So is the vault release source: another server's vaults are not
		// trusted from this one's releases.
		c.VaultReleaseSource, c.VaultReleaseAsset, c.VaultReleaseKeys = "", "", nil
	}
	c.Endpoint = endpoint
}
