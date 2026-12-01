// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

//go:build windows

package seckey

import (
	"crypto/rand"
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"github.com/Privasys/enclave-vaults-client/go/vault"
	"golang.org/x/sys/windows"
)

// The Windows WebAuthn API (webauthn.dll, Windows 10 1903 and later), called
// without cgo. Struct layouts follow Microsoft's webauthn.h; each versioned
// struct is used at its version 1, the oldest that has every field needed,
// and only those fields are declared. Outputs are read only up to their
// version 1 fields, which every later version keeps in place.

var (
	modWebAuthn                   = windows.NewLazySystemDLL("webauthn.dll")
	procGetApiVersionNumber       = modWebAuthn.NewProc("WebAuthNGetApiVersionNumber")
	procMakeCredential            = modWebAuthn.NewProc("WebAuthNAuthenticatorMakeCredential")
	procGetAssertion              = modWebAuthn.NewProc("WebAuthNAuthenticatorGetAssertion")
	procFreeCredentialAttestation = modWebAuthn.NewProc("WebAuthNFreeCredentialAttestation")
	procFreeAssertion             = modWebAuthn.NewProc("WebAuthNFreeAssertion")
	procGetErrorName              = modWebAuthn.NewProc("WebAuthNGetErrorName")
	modUser32                     = windows.NewLazySystemDLL("user32.dll")
	procGetForegroundWindow       = modUser32.NewProc("GetForegroundWindow")
)

const (
	userVerificationRequired  = 1 // WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED
	attachmentAny             = 0 // WEBAUTHN_AUTHENTICATOR_ATTACHMENT_ANY
	attestationConveyanceNone = 1 // WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE
	coseES256                 = -7
	coseEdDSA                 = -8
	timeoutMillis             = 120000
)

// WEBAUTHN_RP_ENTITY_INFORMATION, version 1.
type rpEntity struct {
	dwVersion uint32
	pwszId    *uint16
	pwszName  *uint16
	pwszIcon  *uint16
}

// WEBAUTHN_USER_ENTITY_INFORMATION, version 1.
type userEntity struct {
	dwVersion       uint32
	cbId            uint32
	pbId            *byte
	pwszName        *uint16
	pwszIcon        *uint16
	pwszDisplayName *uint16
}

// WEBAUTHN_CLIENT_DATA, version 1.
type clientData struct {
	dwVersion        uint32
	cbClientDataJSON uint32
	pbClientDataJSON *byte
	pwszHashAlgId    *uint16
}

// WEBAUTHN_COSE_CREDENTIAL_PARAMETER, version 1.
type coseParam struct {
	dwVersion          uint32
	pwszCredentialType *uint16
	lAlg               int32
}

// WEBAUTHN_COSE_CREDENTIAL_PARAMETERS.
type coseParams struct {
	cCredentialParameters uint32
	pCredentialParameters *coseParam
}

// WEBAUTHN_CREDENTIAL, version 1.
type credential struct {
	dwVersion          uint32
	cbId               uint32
	pbId               *byte
	pwszCredentialType *uint16
}

// WEBAUTHN_CREDENTIALS.
type credentials struct {
	cCredentials uint32
	pCredentials *credential
}

// WEBAUTHN_EXTENSIONS.
type extensions struct {
	cExtensions uint32
	pExtensions uintptr
}

// WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS, version 1.
type makeCredentialOptions struct {
	dwVersion                         uint32
	dwTimeoutMilliseconds             uint32
	CredentialList                    credentials
	Extensions                        extensions
	dwAuthenticatorAttachment         uint32
	bRequireResidentKey               int32
	dwUserVerificationRequirement     uint32
	dwAttestationConveyancePreference uint32
	dwFlags                           uint32
}

// WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS, version 1.
type getAssertionOptions struct {
	dwVersion                     uint32
	dwTimeoutMilliseconds         uint32
	CredentialList                credentials
	Extensions                    extensions
	dwAuthenticatorAttachment     uint32
	dwUserVerificationRequirement uint32
	dwFlags                       uint32
}

// WEBAUTHN_CREDENTIAL_ATTESTATION, its version 1 fields.
type credentialAttestation struct {
	dwVersion               uint32
	pwszFormatType          *uint16
	cbAuthenticatorData     uint32
	pbAuthenticatorData     *byte
	cbAttestation           uint32
	pbAttestation           *byte
	dwAttestationDecodeType uint32
	pvAttestationDecode     uintptr
	cbAttestationObject     uint32
	pbAttestationObject     *byte
	cbCredentialId          uint32
	pbCredentialId          *byte
}

// WEBAUTHN_ASSERTION, its version 1 fields.
type assertion struct {
	dwVersion           uint32
	cbAuthenticatorData uint32
	pbAuthenticatorData *byte
	cbSignature         uint32
	pbSignature         *byte
	Credential          credential
	cbUserId            uint32
	pbUserId            *byte
}

type winKey struct{}

// New returns access to security keys (and Windows Hello) through the
// Windows WebAuthn API.
func New() (Key, error) {
	if err := procGetApiVersionNumber.Find(); err != nil {
		return nil, errors.New("this Windows has no WebAuthn API (Windows 10 1903 or later is needed)")
	}
	v, _, _ := procGetApiVersionNumber.Call()
	if v < 1 {
		return nil, errors.New("the Windows WebAuthn API is too old")
	}
	return winKey{}, nil
}

func utf16(s string) *uint16 {
	p, err := windows.UTF16PtrFromString(s)
	if err != nil {
		panic(err) // constants only
	}
	return p
}

func window() uintptr {
	h, _, _ := procGetForegroundWindow.Call()
	return h
}

func hresultError(what string, hr uintptr) error {
	name := ""
	if procGetErrorName.Find() == nil {
		if p, _, _ := procGetErrorName.Call(hr); p != 0 {
			// A constant string owned by webauthn.dll.
			name = windows.UTF16PtrToString(*(**uint16)(unsafe.Pointer(&p)))
		}
	}
	if name != "" {
		return fmt.Errorf("%s: %s (0x%08x)", what, name, uint32(hr))
	}
	return fmt.Errorf("%s: 0x%08x", what, uint32(hr))
}

func bytesAt(p *byte, n uint32) []byte {
	if p == nil || n == 0 {
		return nil
	}
	return append([]byte(nil), unsafe.Slice(p, n)...)
}

func (winKey) Register(userName string) ([]byte, []byte, error) {
	if userName == "" {
		userName = "vault approver"
	}
	userID := make([]byte, 32)
	if _, err := rand.Read(userID); err != nil {
		return nil, nil, err
	}
	// Nothing is signed at registration that the vaults read; the client
	// data is a fixed text so it can never be mistaken for an approval.
	cd := []byte("privasys-vault-register/v1")
	rp := rpEntity{dwVersion: 1, pwszId: utf16(vault.ApprovalRPID), pwszName: utf16("Privasys vaults")}
	user := userEntity{dwVersion: 1, cbId: uint32(len(userID)), pbId: &userID[0],
		pwszName: utf16(userName), pwszDisplayName: utf16(userName)}
	params := []coseParam{
		{dwVersion: 1, pwszCredentialType: utf16("public-key"), lAlg: coseES256},
		{dwVersion: 1, pwszCredentialType: utf16("public-key"), lAlg: coseEdDSA},
	}
	cp := coseParams{cCredentialParameters: uint32(len(params)), pCredentialParameters: &params[0]}
	client := clientData{dwVersion: 1, cbClientDataJSON: uint32(len(cd)), pbClientDataJSON: &cd[0], pwszHashAlgId: utf16("SHA-256")}
	opts := makeCredentialOptions{
		dwVersion:                         1,
		dwTimeoutMilliseconds:             timeoutMillis,
		dwAuthenticatorAttachment:         attachmentAny,
		dwUserVerificationRequirement:     userVerificationRequired,
		dwAttestationConveyancePreference: attestationConveyanceNone,
	}
	var out *credentialAttestation
	hr, _, _ := procMakeCredential.Call(window(),
		uintptr(unsafe.Pointer(&rp)), uintptr(unsafe.Pointer(&user)), uintptr(unsafe.Pointer(&cp)),
		uintptr(unsafe.Pointer(&client)), uintptr(unsafe.Pointer(&opts)), uintptr(unsafe.Pointer(&out)))
	runtime.KeepAlive(rp)
	runtime.KeepAlive(user)
	runtime.KeepAlive(userID)
	runtime.KeepAlive(params)
	runtime.KeepAlive(cp)
	runtime.KeepAlive(cd)
	runtime.KeepAlive(client)
	runtime.KeepAlive(opts)
	if hr != 0 {
		return nil, nil, hresultError("register the security key", hr)
	}
	if out == nil {
		return nil, nil, errors.New("register the security key: no answer")
	}
	defer procFreeCredentialAttestation.Call(uintptr(unsafe.Pointer(out)))
	ad := bytesAt(out.pbAuthenticatorData, out.cbAuthenticatorData)
	id := bytesAt(out.pbCredentialId, out.cbCredentialId)
	att, err := ParseAttested(ad)
	if err != nil {
		return nil, nil, err
	}
	if string(att.CredentialID) != string(id) {
		return nil, nil, errors.New("register the security key: the credential ids disagree")
	}
	return att.CredentialID, att.COSEKey, nil
}

func (winKey) Sign(credentialID, text []byte) ([]byte, []byte, error) {
	if len(credentialID) == 0 || len(text) == 0 {
		return nil, nil, errors.New("sign: a credential id and a text are needed")
	}
	cid := append([]byte(nil), credentialID...)
	txt := append([]byte(nil), text...)
	cred := credential{dwVersion: 1, cbId: uint32(len(cid)), pbId: &cid[0], pwszCredentialType: utf16("public-key")}
	client := clientData{dwVersion: 1, cbClientDataJSON: uint32(len(txt)), pbClientDataJSON: &txt[0], pwszHashAlgId: utf16("SHA-256")}
	opts := getAssertionOptions{
		dwVersion:                     1,
		dwTimeoutMilliseconds:         timeoutMillis,
		CredentialList:                credentials{cCredentials: 1, pCredentials: &cred},
		dwAuthenticatorAttachment:     attachmentAny,
		dwUserVerificationRequirement: userVerificationRequired,
	}
	rpID := utf16(vault.ApprovalRPID)
	var out *assertion
	hr, _, _ := procGetAssertion.Call(window(), uintptr(unsafe.Pointer(rpID)),
		uintptr(unsafe.Pointer(&client)), uintptr(unsafe.Pointer(&opts)), uintptr(unsafe.Pointer(&out)))
	runtime.KeepAlive(rpID)
	runtime.KeepAlive(cid)
	runtime.KeepAlive(txt)
	runtime.KeepAlive(cred)
	runtime.KeepAlive(client)
	runtime.KeepAlive(opts)
	if hr != 0 {
		return nil, nil, hresultError("sign with the security key", hr)
	}
	if out == nil {
		return nil, nil, errors.New("sign with the security key: no answer")
	}
	defer procFreeAssertion.Call(uintptr(unsafe.Pointer(out)))
	ad := bytesAt(out.pbAuthenticatorData, out.cbAuthenticatorData)
	sig := bytesAt(out.pbSignature, out.cbSignature)
	if got := bytesAt(out.Credential.pbId, out.Credential.cbId); got != nil && string(got) != string(cid) {
		return nil, nil, errors.New("sign with the security key: another credential answered")
	}
	if len(ad) < 37 || len(sig) == 0 {
		return nil, nil, errors.New("sign with the security key: an incomplete answer")
	}
	return ad, sig, nil
}
