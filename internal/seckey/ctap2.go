// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package seckey

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/Privasys/enclave-vaults-client/go/vault"
	"github.com/fxamacker/cbor/v2"
)

// CTAP2 (FIDO CTAP 2.1) spoken straight to a key over HID, with PIN/UV auth
// protocols 1 and 2, for platforms without a usable WebAuthn API. The client
// data hash is SHA-256 of the text, exactly as webauthn.dll computes it on
// Windows, so the key signs authenticator_data || SHA-256(text) either way.

const (
	cmdMakeCredential = 0x01
	cmdGetAssertion   = 0x02
	cmdGetInfo        = 0x04
	cmdClientPIN      = 0x06

	pinGetRetries        = 0x01
	pinGetKeyAgreement   = 0x02
	pinGetToken          = 0x05
	pinGetTokenWithPerms = 0x09

	permMakeCredential = 0x01
	permGetAssertion   = 0x02

	algES256 = -7
	algEdDSA = -8

	userActionTimeout = 2 * time.Minute
	quickTimeout      = 10 * time.Second
)

// ctapError names the CTAP2 status codes a user can act on.
func ctapError(what string, status byte) error {
	var msg string
	switch status {
	case 0x2E:
		msg = "this security key does not hold the credential (is it the key you registered?)"
	case 0x27:
		msg = "the security key refused (operation denied)"
	case 0x2F:
		msg = "no touch on the security key in time"
	case 0x31:
		msg = "wrong PIN"
	case 0x32:
		msg = "the security key's PIN is blocked: reset the key with its manufacturer's tool"
	case 0x34:
		msg = "too many wrong PINs: unplug the security key, plug it back in and try again"
	case 0x35:
		msg = "the security key has no PIN: set one with its manufacturer's tool, since the vaults require user verification"
	case 0x36:
		msg = "the security key's PIN is too short"
	case 0x2D:
		msg = "the security key was asked to cancel"
	case 0x3A:
		msg = "the security key's PIN must be changed before it can be used"
	default:
		msg = fmt.Sprintf("CTAP2 error 0x%02x", status)
	}
	return fmt.Errorf("%s: %s", what, msg)
}

var (
	encMode, _ = cbor.CTAP2EncOptions().EncMode()
	decMode, _ = cbor.DecOptions{DupMapKey: cbor.DupMapKeyEnforcedAPF}.DecMode()
)

// call sends a CTAP2 command with a CBOR map of parameters (nil: none) and
// decodes the answer into out (nil: ignore it).
func (c *channel) call(what string, command byte, params any, out any, timeout time.Duration, onTouch func()) error {
	var body []byte
	if params != nil {
		b, err := encMode.Marshal(params)
		if err != nil {
			return err
		}
		body = b
	}
	status, data, err := c.cbor(command, body, timeout, onTouch)
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	if status != 0 {
		return ctapError(what, status)
	}
	if out != nil {
		if err := decMode.Unmarshal(data, out); err != nil {
			return fmt.Errorf("%s: an unreadable answer: %w", what, err)
		}
	}
	return nil
}

type deviceInfo struct {
	Versions     []string        `cbor:"1,keyasint"`
	Options      map[string]bool `cbor:"4,keyasint"`
	PinProtocols []uint64        `cbor:"6,keyasint"`
}

func (c *channel) info() (deviceInfo, error) {
	var di deviceInfo
	err := c.call("read the security key's capabilities", cmdGetInfo, nil, &di, quickTimeout, nil)
	return di, err
}

// coseEC2 is a P-256 key agreement key as CTAP2 carries it.
type coseEC2 struct {
	Kty int    `cbor:"1,keyasint"`
	Alg int    `cbor:"3,keyasint"`
	Crv int    `cbor:"-1,keyasint"`
	X   []byte `cbor:"-2,keyasint"`
	Y   []byte `cbor:"-3,keyasint"`
}

// pinProtocol is a PIN/UV auth protocol (CTAP 2.1 §6.5.6, §6.5.7).
type pinProtocol struct {
	version uint64
	shared  []byte // v1: SHA-256(Z); v2: HMAC key || AES key
}

func newPinProtocol(version uint64, platform *ecdh.PrivateKey, peer coseEC2) (*pinProtocol, error) {
	if peer.Kty != 2 || peer.Crv != 1 || len(peer.X) != 32 || len(peer.Y) != 32 {
		return nil, errors.New("the security key sent an unusable key agreement key")
	}
	pub, err := ecdh.P256().NewPublicKey(append(append([]byte{4}, peer.X...), peer.Y...))
	if err != nil {
		return nil, fmt.Errorf("the security key sent an invalid key agreement key: %w", err)
	}
	z, err := platform.ECDH(pub)
	if err != nil {
		return nil, err
	}
	p := &pinProtocol{version: version}
	switch version {
	case 1:
		h := sha256.Sum256(z)
		p.shared = h[:]
	case 2:
		salt := make([]byte, 32)
		hk, err := hkdf.Key(sha256.New, z, salt, "CTAP2 HMAC key", 32)
		if err != nil {
			return nil, err
		}
		ak, err := hkdf.Key(sha256.New, z, salt, "CTAP2 AES key", 32)
		if err != nil {
			return nil, err
		}
		p.shared = append(hk, ak...)
	default:
		return nil, fmt.Errorf("PIN protocol %d is not supported", version)
	}
	return p, nil
}

func (p *pinProtocol) aesKey() []byte {
	if p.version == 2 {
		return p.shared[32:]
	}
	return p.shared
}

func (p *pinProtocol) encrypt(plain []byte) ([]byte, error) {
	if len(plain)%aes.BlockSize != 0 {
		return nil, errors.New("encrypt: not a whole number of blocks")
	}
	block, err := aes.NewCipher(p.aesKey())
	if err != nil {
		return nil, err
	}
	iv := make([]byte, aes.BlockSize)
	if p.version == 2 {
		if _, err := rand.Read(iv); err != nil {
			return nil, err
		}
	}
	out := make([]byte, len(plain))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, plain)
	if p.version == 2 {
		return append(iv, out...), nil
	}
	return out, nil
}

func (p *pinProtocol) decrypt(ct []byte) ([]byte, error) {
	iv := make([]byte, aes.BlockSize)
	if p.version == 2 {
		if len(ct) < aes.BlockSize {
			return nil, errors.New("decrypt: too short")
		}
		iv, ct = ct[:aes.BlockSize], ct[aes.BlockSize:]
	}
	if len(ct) == 0 || len(ct)%aes.BlockSize != 0 {
		return nil, errors.New("decrypt: not a whole number of blocks")
	}
	block, err := aes.NewCipher(p.aesKey())
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, ct)
	return out, nil
}

// authenticate is the protocol's MAC with a pinUvAuthToken as the key.
func authenticate(version uint64, token, msg []byte) []byte {
	m := hmac.New(sha256.New, token)
	m.Write(msg)
	sum := m.Sum(nil)
	if version == 1 {
		return sum[:16]
	}
	return sum
}

// verification is how a command proves user verification to the key: a
// pinUvAuthToken, or the key's own built-in UV.
type verification struct {
	protocol uint64
	token    []byte // nil: built-in UV through the "uv" option
}

// verify gets user verification for the given permissions: the PIN when
// the key has one, else the key's own built-in verification.
func (c *channel) verify(di deviceInfo, perms uint64, askPIN func(retries int) (string, error)) (verification, error) {
	if !di.Options["clientPin"] {
		if di.Options["uv"] {
			return verification{}, nil
		}
		return verification{}, ctapError("verify you", 0x35)
	}
	version := uint64(0)
	for _, v := range di.PinProtocols {
		if v == 2 || (v == 1 && version == 0) {
			version = v
		}
	}
	if version == 0 {
		version = 1 // CTAP 2.0 keys that list nothing speak protocol 1
	}
	var ka struct {
		Key coseEC2 `cbor:"1,keyasint"`
	}
	if err := c.call("start the PIN exchange", cmdClientPIN, map[int]any{1: version, 2: pinGetKeyAgreement}, &ka, quickTimeout, nil); err != nil {
		return verification{}, err
	}
	platform, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return verification{}, err
	}
	proto, err := newPinProtocol(version, platform, ka.Key)
	if err != nil {
		return verification{}, err
	}
	var r struct {
		Retries int `cbor:"3,keyasint"`
	}
	_ = c.call("read the PIN retries", cmdClientPIN, map[int]any{1: version, 2: pinGetRetries}, &r, quickTimeout, nil)
	pin, err := askPIN(r.Retries)
	if err != nil {
		return verification{}, err
	}
	if len(pin) < 4 || len(pin) > 63 {
		return verification{}, errors.New("a security key PIN has 4 to 63 characters")
	}
	ph := sha256.Sum256([]byte(pin))
	pinHashEnc, err := proto.encrypt(ph[:16])
	if err != nil {
		return verification{}, err
	}
	pub := platform.PublicKey().Bytes() // 0x04 || X || Y
	params := map[int]any{
		1: version,
		2: pinGetToken,
		3: map[int]any{1: 2, 3: -25, -1: 1, -2: pub[1:33], -3: pub[33:65]},
		6: pinHashEnc,
	}
	if di.Options["pinUvAuthToken"] {
		params[2] = pinGetTokenWithPerms
		params[9] = perms
		params[10] = vault.ApprovalRPID
	}
	var tok struct {
		Token []byte `cbor:"2,keyasint"`
	}
	if err := c.call("check the PIN", cmdClientPIN, params, &tok, quickTimeout, nil); err != nil {
		return verification{}, err
	}
	token, err := proto.decrypt(tok.Token)
	if err != nil {
		return verification{}, fmt.Errorf("check the PIN: %w", err)
	}
	if len(token) != 16 && len(token) != 32 {
		return verification{}, errors.New("check the PIN: the security key sent a token of an unexpected size")
	}
	return verification{protocol: version, token: token}, nil
}

type credentialDescriptor struct {
	Type string `cbor:"type"`
	ID   []byte `cbor:"id"`
}

// ctapKey is a Key reached over CTAP2. Each call finds the key afresh, so a
// key plugged in after the CLI started is found.
type ctapKey struct {
	devices func() ([]hidDevice, error)
	askPIN  func(retries int) (string, error)
	notify  func(msg string)
}

// open returns a channel on each FIDO2 key plugged in.
func (k ctapKey) open() ([]*channel, error) {
	devs, err := k.devices()
	if err != nil {
		return nil, err
	}
	if len(devs) == 0 {
		return nil, errors.New("no security key found: plug one in and try again")
	}
	var chans []*channel
	for _, d := range devs {
		c, err := openChannel(d)
		if err != nil {
			d.Close()
			continue
		}
		chans = append(chans, c)
	}
	if len(chans) == 0 {
		return nil, errors.New("no FIDO2 security key answered: unplug it, plug it back in and try again")
	}
	return chans, nil
}

func closeAll(chans []*channel) {
	for _, c := range chans {
		c.dev.Close()
	}
}

func (k ctapKey) touch() func() {
	return func() {
		if k.notify != nil {
			k.notify("Touch your security key.")
		}
	}
}

func (k ctapKey) Register(userName string) ([]byte, []byte, error) {
	if userName == "" {
		userName = "vault approver"
	}
	chans, err := k.open()
	if err != nil {
		return nil, nil, err
	}
	defer closeAll(chans)
	if len(chans) > 1 {
		return nil, nil, errors.New("several security keys are plugged in: leave only the one to register")
	}
	c := chans[0]
	di, err := c.info()
	if err != nil {
		return nil, nil, err
	}
	v, err := c.verify(di, permMakeCredential, k.askPIN)
	if err != nil {
		return nil, nil, err
	}
	userID := make([]byte, 32)
	if _, err := rand.Read(userID); err != nil {
		return nil, nil, err
	}
	// Nothing is signed at registration that the vaults read; the client
	// data is a fixed text so it can never be mistaken for an approval.
	cdh := sha256.Sum256([]byte("privasys-vault-register/v1"))
	params := map[int]any{
		1: cdh[:],
		2: map[string]string{"id": vault.ApprovalRPID, "name": "Privasys vaults"},
		3: map[string]any{"id": userID, "name": userName, "displayName": userName},
		4: []map[string]any{{"alg": algES256, "type": "public-key"}, {"alg": algEdDSA, "type": "public-key"}},
	}
	if v.token != nil {
		params[8] = authenticate(v.protocol, v.token, cdh[:])
		params[9] = v.protocol
	} else {
		params[7] = map[string]bool{"uv": true}
	}
	var out struct {
		AuthData []byte `cbor:"2,keyasint"`
	}
	if err := c.call("register the security key", cmdMakeCredential, params, &out, userActionTimeout, k.touch()); err != nil {
		return nil, nil, err
	}
	att, err := ParseAttested(out.AuthData)
	if err != nil {
		return nil, nil, err
	}
	return att.CredentialID, att.COSEKey, nil
}

func (k ctapKey) Sign(credentialID, text []byte) ([]byte, []byte, error) {
	if len(credentialID) == 0 || len(text) == 0 {
		return nil, nil, errors.New("sign: a credential id and a text are needed")
	}
	chans, err := k.open()
	if err != nil {
		return nil, nil, err
	}
	defer closeAll(chans)
	allow := []credentialDescriptor{{Type: "public-key", ID: credentialID}}
	c := chans[0]
	if len(chans) > 1 {
		// Find the key that holds the credential without a touch or a PIN.
		c = nil
		for _, ch := range chans {
			probe := map[int]any{1: vault.ApprovalRPID, 2: make([]byte, 32), 3: allow, 5: map[string]bool{"up": false}}
			if ch.call("look for the credential", cmdGetAssertion, probe, nil, quickTimeout, nil) == nil {
				c = ch
				break
			}
		}
		if c == nil {
			return nil, nil, ctapError("sign with the security key", 0x2E)
		}
	}
	di, err := c.info()
	if err != nil {
		return nil, nil, err
	}
	v, err := c.verify(di, permGetAssertion, k.askPIN)
	if err != nil {
		return nil, nil, err
	}
	cdh := sha256.Sum256(text)
	params := map[int]any{1: vault.ApprovalRPID, 2: cdh[:], 3: allow}
	if v.token != nil {
		params[6] = authenticate(v.protocol, v.token, cdh[:])
		params[7] = v.protocol
	} else {
		params[5] = map[string]bool{"uv": true}
	}
	var out struct {
		Credential *credentialDescriptor `cbor:"1,keyasint"`
		AuthData   []byte                `cbor:"2,keyasint"`
		Signature  []byte                `cbor:"3,keyasint"`
	}
	if err := c.call("sign with the security key", cmdGetAssertion, params, &out, userActionTimeout, k.touch()); err != nil {
		return nil, nil, err
	}
	if out.Credential != nil && string(out.Credential.ID) != string(credentialID) {
		return nil, nil, errors.New("sign with the security key: another credential answered")
	}
	if len(out.AuthData) < 37 || len(out.Signature) == 0 {
		return nil, nil, errors.New("sign with the security key: an incomplete answer")
	}
	return out.AuthData, out.Signature, nil
}
