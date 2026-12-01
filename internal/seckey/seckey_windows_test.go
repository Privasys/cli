// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

//go:build windows && (amd64 || arm64)

package seckey

import (
	"testing"
	"unsafe"
)

// The sizes and offsets webauthn.h gives these structs on 64-bit Windows
// (DWORD 4 bytes, pointers 8, natural alignment). A mismatch would make
// webauthn.dll read the wrong fields.
func TestStructLayoutsMatchWebAuthnH(t *testing.T) {
	sizes := []struct {
		name      string
		got, want uintptr
	}{
		{"WEBAUTHN_RP_ENTITY_INFORMATION", unsafe.Sizeof(rpEntity{}), 32},
		{"WEBAUTHN_USER_ENTITY_INFORMATION", unsafe.Sizeof(userEntity{}), 40},
		{"WEBAUTHN_CLIENT_DATA", unsafe.Sizeof(clientData{}), 24},
		{"WEBAUTHN_COSE_CREDENTIAL_PARAMETER", unsafe.Sizeof(coseParam{}), 24},
		{"WEBAUTHN_COSE_CREDENTIAL_PARAMETERS", unsafe.Sizeof(coseParams{}), 16},
		{"WEBAUTHN_CREDENTIAL", unsafe.Sizeof(credential{}), 24},
		{"WEBAUTHN_CREDENTIALS", unsafe.Sizeof(credentials{}), 16},
		{"WEBAUTHN_EXTENSIONS", unsafe.Sizeof(extensions{}), 16},
		{"WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS v1", unsafe.Sizeof(makeCredentialOptions{}), 64},
		{"WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS v1", unsafe.Sizeof(getAssertionOptions{}), 56},
		{"WEBAUTHN_CREDENTIAL_ATTESTATION v1 fields", unsafe.Sizeof(credentialAttestation{}), 96},
		{"WEBAUTHN_ASSERTION v1 fields", unsafe.Sizeof(assertion{}), 72},
	}
	for _, s := range sizes {
		if s.got != s.want {
			t.Errorf("%s: %d bytes, webauthn.h has %d", s.name, s.got, s.want)
		}
	}
	offsets := []struct {
		name      string
		got, want uintptr
	}{
		{"makeCredentialOptions.Extensions", unsafe.Offsetof(makeCredentialOptions{}.Extensions), 24},
		{"makeCredentialOptions.dwAuthenticatorAttachment", unsafe.Offsetof(makeCredentialOptions{}.dwAuthenticatorAttachment), 40},
		{"makeCredentialOptions.dwUserVerificationRequirement", unsafe.Offsetof(makeCredentialOptions{}.dwUserVerificationRequirement), 48},
		{"makeCredentialOptions.dwFlags", unsafe.Offsetof(makeCredentialOptions{}.dwFlags), 56},
		{"getAssertionOptions.dwUserVerificationRequirement", unsafe.Offsetof(getAssertionOptions{}.dwUserVerificationRequirement), 44},
		{"credentialAttestation.cbAuthenticatorData", unsafe.Offsetof(credentialAttestation{}.cbAuthenticatorData), 16},
		{"credentialAttestation.pbAuthenticatorData", unsafe.Offsetof(credentialAttestation{}.pbAuthenticatorData), 24},
		{"credentialAttestation.cbCredentialId", unsafe.Offsetof(credentialAttestation{}.cbCredentialId), 80},
		{"credentialAttestation.pbCredentialId", unsafe.Offsetof(credentialAttestation{}.pbCredentialId), 88},
		{"assertion.cbSignature", unsafe.Offsetof(assertion{}.cbSignature), 16},
		{"assertion.pbSignature", unsafe.Offsetof(assertion{}.pbSignature), 24},
		{"assertion.Credential", unsafe.Offsetof(assertion{}.Credential), 32},
	}
	for _, o := range offsets {
		if o.got != o.want {
			t.Errorf("%s at %d, webauthn.h has %d", o.name, o.got, o.want)
		}
	}
}
