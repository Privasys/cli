// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package seckey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/Privasys/enclave-vaults-client/go/vault"
)

// cose is the COSE (ES256) form of a P-256 public key.
func cose(k *ecdsa.PublicKey) []byte {
	b := []byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}
	b = append(b, k.X.FillBytes(make([]byte, 32))...)
	b = append(b, 0x22, 0x58, 0x20)
	return append(b, k.Y.FillBytes(make([]byte, 32))...)
}

func registration(rp string, flags byte, id, key []byte, ext []byte) []byte {
	h := sha256.Sum256([]byte(rp))
	ad := append([]byte(nil), h[:]...)
	ad = append(ad, flags, 0, 0, 0, 1)
	ad = append(ad, make([]byte, 16)...) // aaguid
	ad = binary.BigEndian.AppendUint16(ad, uint16(len(id)))
	ad = append(ad, id...)
	ad = append(ad, key...)
	return append(ad, ext...)
}

func TestParseAttested(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	id := []byte("credential-id-1")
	// Extensions after the key (a CBOR map) must not be taken as part of it.
	ext := []byte{0xa1, 0x6b, 'c', 'r', 'e', 'd', 'P', 'r', 'o', 't', 'e', 'c', 't', 0x01}
	att, err := ParseAttested(registration(vault.ApprovalRPID, 0x45|0x80, id, cose(&k.PublicKey), ext))
	if err != nil {
		t.Fatal(err)
	}
	if string(att.CredentialID) != string(id) || string(att.COSEKey) != string(cose(&k.PublicKey)) {
		t.Fatal("wrong credential")
	}
	if _, err := vault.ParseCOSEKey(base64.RawURLEncoding.EncodeToString(att.COSEKey)); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		ad   []byte
		want string
	}{
		{registration("privasys.id", 0x45, id, cose(&k.PublicKey), nil), "relying party"},
		{registration(vault.ApprovalRPID, 0x41, id, cose(&k.PublicKey), nil), "verification"},
		{registration(vault.ApprovalRPID, 0x05, id, cose(&k.PublicKey), nil), "no credential"},
		{registration(vault.ApprovalRPID, 0x45, id, []byte{0xa0}, nil), "COSE"},
		{[]byte("short"), "too short"},
	} {
		if _, err := ParseAttested(c.ad); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("want %q, got %v", c.want, err)
		}
	}
}

// What a key returns from Sign is what the vault verifies: the same check, in
// the Go client, on a signature made as the key makes it.
func TestASignatureAsTheKeyMakesItVerifies(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	text := "privasys-vault-approval/v2\n1\n" + strings.Repeat("1", 64) + "\ndelete\nusers/s/k\n-\n1\ncredential:aWQ\n-\nAAAAAAAAAAAAAAAAAAAAAA\n1"
	rp := sha256.Sum256([]byte(vault.ApprovalRPID))
	ad := append(rp[:], 0x05, 0, 0, 0, 7)
	h := sha256.Sum256([]byte(text))
	digest := sha256.Sum256(append(append([]byte(nil), ad...), h[:]...))
	sig, _ := ecdsa.SignASN1(rand.Reader, k, digest[:])
	p := vault.CredentialPrincipal{CredentialID: "aWQ", PublicKey: base64.RawURLEncoding.EncodeToString(cose(&k.PublicKey))}
	a := vault.CredentialAssertion{AuthenticatorData: base64.RawURLEncoding.EncodeToString(ad), Signature: base64.RawURLEncoding.EncodeToString(sig)}
	if err := vault.VerifyCredentialAssertion(p, a, text); err != nil {
		t.Fatal(err)
	}
}
