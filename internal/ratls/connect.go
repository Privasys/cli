// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package ratls

import (
	"crypto/rand"
	"errors"
	"fmt"
	"time"

	rc "enclave-os-mini/clients/go/ratls"
)

// NewNonce returns a 32-byte random challenge nonce.
func NewNonce() []byte {
	b := make([]byte, 32)
	rand.Read(b)
	return b
}

// endpoint is where an attested connection goes.
type endpoint struct {
	host       string // address to dial
	port       int    // 0 = 443
	serverName string // SNI + Host header
	challenge  []byte // non-empty selects challenge mode (evidence bound to the connection)
	timeout    time.Duration
	// requireImageProfile refuses a leaf without the image profile (OID 1.2).
	requireImageProfile bool
	// devImages accepts the test platform: its machines' certificates and
	// their dev images. False accepts production's only.
	devImages bool
}

// options are the RA-TLS options of every direct command: the chain must reach
// the Privasys production anchors, or the test platform's too when the call is
// for it, and a challenge is bound to the connection.
func (e endpoint) options() *rc.Options {
	opts := &rc.Options{ServerName: e.serverName, Timeout: e.timeout,
		Attestation: rc.AttestationDeterministic, Trust: rc.TrustFleet,
		AcceptDevelopmentFleet: e.devImages,
		// Every enclave runtime offers the hybrid post-quantum group (checked
		// 2026-12-12, the GPU runtime included), so the CLI requires it.
		KeyExchange: rc.KeyExchangeRequireHybrid}
	if len(e.challenge) > 0 {
		opts.Attestation = rc.AttestationChallenge
		if len(e.challenge) == rc.ContextLen {
			// A 32-byte challenge becomes the context itself, so the evidence
			// commits to the value the caller chose.
			opts.Context = e.challenge
		}
	}
	return opts
}

// ErrTestPlatform is a server of the test platform reached by a command that
// is not for the test platform.
var ErrTestPlatform = Refused("this server is on the Privasys test platform, and this command is not: nothing was sent. For the test platform, run the command (or `privasys mcp`) with --test")

// Dial is rc.Connect, with the refusal of a test platform server said as
// ErrTestPlatform, which names the CLI's own way to choose that platform.
func Dial(host string, port int, opts *rc.Options) (*rc.Client, error) {
	client, err := rc.Connect(host, port, opts)
	if errors.Is(err, rc.ErrTestPlatform) {
		err = ErrTestPlatform
	}
	return client, err
}

// connect opens the connection and obtains the evidence after the handshake.
// Nothing is verified against a policy yet.
func connect(e endpoint) (*rc.Client, error) {
	if e.port == 0 {
		e.port = 443
	}
	client, err := Dial(e.host, e.port, e.options())
	if err != nil {
		return nil, fmt.Errorf("RA-TLS connect to %s (%s:%d): %w", e.serverName, e.host, e.port, err)
	}
	return client, nil
}

// connectVerified is connect for a connection that will carry something: it is
// returned only once the enclave satisfies the policy.
func connectVerified(e endpoint, policy *rc.VerificationPolicy) (*rc.Client, error) {
	client, err := connect(e)
	if err != nil {
		return nil, err
	}
	info, err := client.VerifyCertificate(policy)
	if err == nil {
		err = checkImageProfile(info.CustomOids, e.requireImageProfile, e.devImages)
	}
	if err != nil {
		client.Close()
		return nil, Refused("enclave attestation failed, refusing to send data: %w", err)
	}
	return client, nil
}
