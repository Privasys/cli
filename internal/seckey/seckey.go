// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package seckey talks to a security key directly, never through a browser,
// so that a key pinned in a vault key's rules can approve an operation the
// approver's own machine shows them (wire formats §15.4, §15.5).
//
// Every credential is registered to the relying party vault.ApprovalRPID
// ("privasys-vault:"), which is not a web domain: a browser can never ask the
// key to sign under it. To sign a text, the client hands the key the text as
// its client data with SHA-256 as the hash, so the key signs
// authenticator_data || SHA-256(text), which is what the vault verifies.
package seckey

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"github.com/Privasys/enclave-vaults-client/go/vault"
)

// Key is a security key the platform can reach.
type Key interface {
	// Register makes a new credential for the vaults' relying party, with
	// user verification, and returns its id and COSE public key.
	Register(userName string) (credentialID, coseKey []byte, err error)
	// Sign has the credential sign text, with user verification, and returns
	// the authenticator data and the signature over
	// authenticator_data || SHA-256(text).
	Sign(credentialID, text []byte) (authData, sig []byte, err error)
}

// ErrUnsupported is returned where this release cannot reach a security key.
var ErrUnsupported = errors.New("security keys are supported on Windows, Linux and macOS")

// Attested is the credential a registration's authenticator data carries.
type Attested struct {
	CredentialID []byte
	COSEKey      []byte
}

// ParseAttested reads the attested credential data of a registration's
// authenticator data: it must be for the vaults' relying party, with user
// presence and user verification, and carry a COSE key the vaults accept.
func ParseAttested(authData []byte) (Attested, error) {
	// rpIdHash(32) flags(1) signCount(4) aaguid(16) credIdLen(2) credId COSE ...
	if len(authData) < 55 {
		return Attested{}, errors.New("the registration's authenticator data is too short")
	}
	rp := sha256.Sum256([]byte(vault.ApprovalRPID))
	if string(authData[:32]) != string(rp[:]) {
		return Attested{}, errors.New("the registration is for another relying party")
	}
	flags := authData[32]
	if flags&0x01 == 0 || flags&0x04 == 0 {
		return Attested{}, errors.New("the registration was made without user presence and verification")
	}
	if flags&0x40 == 0 {
		return Attested{}, errors.New("the registration carries no credential")
	}
	n := int(binary.BigEndian.Uint16(authData[53:55]))
	if n == 0 || 55+n > len(authData) {
		return Attested{}, errors.New("the registration's credential id is malformed")
	}
	id := authData[55 : 55+n]
	rest := authData[55+n:]
	if _, used, err := vault.ParseCOSEKeyBytes(rest); err != nil {
		return Attested{}, err
	} else {
		return Attested{CredentialID: append([]byte(nil), id...), COSEKey: append([]byte(nil), rest[:used]...)}, nil
	}
}
