// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package seckey

import (
	"encoding/base64"
	"os"
	"strings"
	"testing"

	"github.com/Privasys/enclave-vaults-client/go/vault"
)

// TestRealKey runs against a security key plugged into this machine, only
// when PRIVASYS_REAL_KEY=1: it registers a credential (PIN and a touch),
// signs an approval text with it (PIN and a touch), and checks the signature
// with the vault client's own verifier. Run it from a terminal, which the
// PIN prompt needs:
//
//	PRIVASYS_REAL_KEY=1 go test -count=1 -v -run TestRealKey ./internal/seckey/
func TestRealKey(t *testing.T) {
	if os.Getenv("PRIVASYS_REAL_KEY") != "1" {
		t.Skip("set PRIVASYS_REAL_KEY=1 with a security key plugged in")
	}
	key, err := New()
	if err != nil {
		t.Fatal(err)
	}
	t.Log("registering: enter the PIN, then touch the key")
	id, coseKey, err := key.Register("privasys real-key test")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("registered credential %s", base64.RawURLEncoding.EncodeToString(id))
	text := "privasys-vault-approval/v2\n1\n" + strings.Repeat("1", 64) + "\ndelete\nusers/test/real-key\n-\n1\ncredential:" +
		base64.RawURLEncoding.EncodeToString(id) + "\n-\nAAAAAAAAAAAAAAAAAAAAAA\n1"
	t.Log("signing: enter the PIN, then touch the key")
	ad, sig, err := key.Sign(id, []byte(text))
	if err != nil {
		t.Fatal(err)
	}
	p := vault.CredentialPrincipal{CredentialID: base64.RawURLEncoding.EncodeToString(id), PublicKey: base64.RawURLEncoding.EncodeToString(coseKey)}
	a := vault.CredentialAssertion{AuthenticatorData: base64.RawURLEncoding.EncodeToString(ad), Signature: base64.RawURLEncoding.EncodeToString(sig)}
	if err := vault.VerifyCredentialAssertion(p, a, text); err != nil {
		t.Fatalf("the vault's check refuses the real key's signature: %v", err)
	}
	t.Log("the vault's check accepts the real key's signature")
}
