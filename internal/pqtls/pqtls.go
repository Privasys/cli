// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package pqtls makes the CLI's connections to Privasys hosts require the
// hybrid post-quantum key exchange (X25519MLKEM768). A connection to a
// listed host offers that group alone and is refused when it negotiates
// anything else. Every other host keeps Go's defaults, which offer the
// hybrid group first and accept a classical one: third parties (GitHub,
// image registries, Microsoft) are never refused for it.
//
// The host list is fixed in code, plus the platform endpoint and issuer the
// CLI is configured with. Adding a host is a code change. There is no flag to
// lower the requirement.
package pqtls

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/Privasys/cli/internal/config"
)

// Hosts are the Privasys hosts the CLI requires the hybrid group of: the
// control plane (production, test, and the test platform's earlier name),
// the identity provider and Privasys's attestation server. Static fronts
// (docs, www) are deliberately absent.
var Hosts = []string{
	"api.developer.privasys.org",
	"api.developer.test.privasys.org",
	"api-test.developer.privasys.org",
	"privasys.id",
	"as.privasys.org",
}

// ErrClassical is returned for a listed host that did not negotiate the
// hybrid group. It is terminal: nothing retries with a classical offer.
var ErrClassical = errors.New("did not negotiate post-quantum key exchange (X25519MLKEM768)")

var (
	mu       sync.RWMutex
	required = map[string]bool{}
)

func init() {
	for _, h := range Hosts {
		required[h] = true
	}
}

// RequireURL adds the host of a configured endpoint (the platform API or the
// issuer) to the hosts that must negotiate the hybrid group. A private
// deployment's endpoint is held to the same rule as Privasys's own. It must
// be https; plain http is accepted only on a loopback address, which never
// leaves the machine and is not listed.
func RequireURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return fmt.Errorf("%q is not a URL", raw)
	}
	switch {
	case strings.EqualFold(u.Scheme, "https"):
	case strings.EqualFold(u.Scheme, "http") && config.Loopback(u.Hostname()):
		return nil
	default:
		return fmt.Errorf("%s must be reached over https, which requires post-quantum key exchange; plain http is only for localhost", u.Hostname())
	}
	mu.Lock()
	required[strings.ToLower(u.Hostname())] = true
	mu.Unlock()
	return nil
}

// Required reports whether host must negotiate the hybrid group.
func Required(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	mu.RLock()
	defer mu.RUnlock()
	return required[h]
}

// Transport sends a request to a listed host through a transport whose TLS
// offers the hybrid group alone and checks it on every connection, and any
// other request through a transport with Go's defaults. Both check each
// connection's ServerName, so a connection is judged by the host it was
// made to, also after a redirect and through a proxy.
type Transport struct {
	require *http.Transport
	prefer  *http.Transport
}

// New wraps base, cloned twice so that neither copy changes the other.
func New(base *http.Transport) *Transport {
	req := base.Clone()
	if req.TLSClientConfig == nil {
		req.TLSClientConfig = &tls.Config{}
	}
	req.TLSClientConfig.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	req.TLSClientConfig.VerifyConnection = chain(req.TLSClientConfig.VerifyConnection, func(cs tls.ConnectionState) error {
		if cs.CurveID != tls.X25519MLKEM768 {
			return fmt.Errorf("%s %w: negotiated %s", cs.ServerName, ErrClassical, cs.CurveID)
		}
		return nil
	})
	pre := base.Clone()
	if pre.TLSClientConfig == nil {
		pre.TLSClientConfig = &tls.Config{}
	}
	// A listed host never goes out with the classical offer, whatever chose
	// the transport.
	pre.TLSClientConfig.VerifyConnection = chain(pre.TLSClientConfig.VerifyConnection, func(cs tls.ConnectionState) error {
		if Required(cs.ServerName) && cs.CurveID != tls.X25519MLKEM768 {
			return fmt.Errorf("%s %w: negotiated %s", cs.ServerName, ErrClassical, cs.CurveID)
		}
		return nil
	})
	return &Transport{require: req, prefer: pre}
}

func chain(first, then func(tls.ConnectionState) error) func(tls.ConnectionState) error {
	if first == nil {
		return then
	}
	return func(cs tls.ConnectionState) error {
		if err := first(cs); err != nil {
			return err
		}
		return then(cs)
	}
}

// RoundTrip picks the transport by the request's host, the name its TLS
// connection is made to.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL == nil || !Required(req.URL.Hostname()) {
		return t.prefer.RoundTrip(req)
	}
	// A listed host is reached over TLS only, also after a redirect.
	if !strings.EqualFold(req.URL.Scheme, "https") {
		return nil, fmt.Errorf("%s over %s: refusing, a Privasys host is reached only over TLS with post-quantum key exchange: %w", req.URL.Hostname(), req.URL.Scheme, ErrClassical)
	}
	resp, err := t.require.RoundTrip(req)
	if err != nil {
		return nil, explain(req.URL.Hostname(), err)
	}
	return resp, nil
}

// explain turns a refused handshake into the CLI's plain message. With the
// hybrid group offered alone, a handshake_failure alert means the server (or
// a proxy in the way) has no group in common.
func explain(host string, err error) error {
	if errors.Is(err, ErrClassical) || strings.Contains(err.Error(), "tls: handshake failure") {
		return fmt.Errorf("%s did not offer post-quantum key exchange (X25519MLKEM768); refusing. A TLS-intercepting proxy is the usual cause: let %s through without inspection: %w", host, host, joinClassical(err))
	}
	return err
}

func joinClassical(err error) error {
	if errors.Is(err, ErrClassical) {
		return err
	}
	return errors.Join(ErrClassical, err)
}

// CloseIdleConnections closes both transports' idle connections.
func (t *Transport) CloseIdleConnections() {
	t.require.CloseIdleConnections()
	t.prefer.CloseIdleConnections()
}
