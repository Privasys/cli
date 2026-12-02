// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package seckey

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/enclave-vaults-client/go/vault"
	"github.com/fxamacker/cbor/v2"
)

// softKey is a software FIDO2 authenticator behind CTAPHID, written from the
// CTAP 2.1 text independently of the client code, so the two meet only on
// the wire.
type softKey struct {
	t        *testing.T
	pin      string // "": no PIN set
	builtin  bool   // built-in user verification
	protos   []uint64
	perms    bool // supports getPinUvAuthTokenUsingPinWithPermissions
	retries  int
	cid      uint32
	out      [][]byte
	inBuf    []byte
	inCmd    byte
	inWant   int
	inSeq    byte
	ka       *ecdh.PrivateKey
	token    []byte
	tokProto uint64
	tokPerms uint64
	creds    map[string]*ecdsa.PrivateKey
	held     string // a credential this key already holds
	touches  int
}

func newSoftKey(t *testing.T, pin string, protos []uint64, perms bool) *softKey {
	ka, _ := ecdh.P256().GenerateKey(rand.Reader)
	return &softKey{t: t, pin: pin, protos: protos, perms: perms, retries: 8, ka: ka, creds: map[string]*ecdsa.PrivateKey{}}
}

func (k *softKey) Close() error { return nil }

func (k *softKey) Read(timeout time.Duration) ([]byte, error) {
	if len(k.out) == 0 {
		return nil, errTimeout
	}
	p := k.out[0]
	k.out = k.out[1:]
	return p, nil
}

func (k *softKey) Write(p []byte) error {
	if len(p) != reportSize {
		k.t.Fatalf("a report of %d bytes", len(p))
	}
	cid := binary.BigEndian.Uint32(p[0:4])
	if p[4]&0x80 != 0 {
		k.inCmd = p[4]
		k.inWant = int(binary.BigEndian.Uint16(p[5:7]))
		k.inBuf = append([]byte(nil), p[7:min(reportSize, 7+k.inWant)]...)
		k.inSeq = 0
	} else {
		if p[4] != k.inSeq {
			k.t.Fatalf("continuation %d, want %d", p[4], k.inSeq)
		}
		k.inSeq++
		k.inBuf = append(k.inBuf, p[5:min(reportSize, 5+k.inWant-len(k.inBuf))]...)
	}
	if len(k.inBuf) < k.inWant {
		return nil
	}
	switch k.inCmd {
	case hidInit:
		if cid != broadcastCID {
			k.t.Fatal("INIT not on the broadcast channel")
		}
		// Someone else's INIT answer first: the client must skip it.
		k.reply(broadcastCID, hidInit, append(bytes.Repeat([]byte{9}, 8), make([]byte, 9)...))
		k.cid = 0x01020304
		resp := append(append([]byte(nil), k.inBuf...), 1, 2, 3, 4, 2, 5, 0, 0, capCBOR)
		k.reply(broadcastCID, hidInit, resp)
	case hidCBOR:
		if cid != k.cid {
			k.t.Fatal("CBOR on the wrong channel")
		}
		status, body := k.command(k.inBuf[0], k.inBuf[1:])
		k.reply(k.cid, hidCBOR, append([]byte{status}, body...))
	case hidCancel:
	default:
		k.t.Fatalf("unexpected command 0x%x", k.inCmd)
	}
	return nil
}

func (k *softKey) reply(cid uint32, cmd byte, data []byte) {
	p := make([]byte, reportSize)
	binary.BigEndian.PutUint32(p, cid)
	p[4] = cmd
	binary.BigEndian.PutUint16(p[5:], uint16(len(data)))
	n := copy(p[7:], data)
	k.out = append(k.out, p)
	for seq := byte(0); n < len(data); seq++ {
		p = make([]byte, reportSize)
		binary.BigEndian.PutUint32(p, cid)
		p[4] = seq
		n += copy(p[5:], data[n:])
		k.out = append(k.out, p)
	}
}

func (k *softKey) keepalive() {
	k.reply(k.cid, hidKeepalive, []byte{keepaliveUP})
	k.reply(k.cid, hidKeepalive, []byte{keepaliveUP})
}

func enc(v any) []byte {
	b, err := cbor.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func (k *softKey) shared(proto uint64, peer map[int]any) ([]byte, []byte) {
	x, _ := peer[-2].([]byte)
	y, _ := peer[-3].([]byte)
	pub, err := ecdh.P256().NewPublicKey(append(append([]byte{4}, x...), y...))
	if err != nil {
		k.t.Fatal(err)
	}
	z, _ := k.ka.ECDH(pub)
	if proto == 1 {
		s := sha256.Sum256(z)
		return s[:], s[:]
	}
	salt := make([]byte, 32)
	h, _ := hkdf.Key(sha256.New, z, salt, "CTAP2 HMAC key", 32)
	a, _ := hkdf.Key(sha256.New, z, salt, "CTAP2 AES key", 32)
	return h, a
}

func cbc(decrypt bool, key, iv, data []byte) []byte {
	b, _ := aes.NewCipher(key)
	out := make([]byte, len(data))
	if decrypt {
		cipher.NewCBCDecrypter(b, iv).CryptBlocks(out, data)
	} else {
		cipher.NewCBCEncrypter(b, iv).CryptBlocks(out, data)
	}
	return out
}

func asUint(v any) uint64 {
	switch n := v.(type) {
	case uint64:
		return n
	case int64:
		return uint64(n)
	}
	return 0
}

// checkAuth verifies a command's pinUvAuthParam over the client data hash.
func (k *softKey) checkAuth(param any, proto any, cdh []byte, perm uint64) byte {
	if param == nil {
		if k.pin != "" {
			return 0x36 // PUAT required
		}
		return 0
	}
	if k.token == nil || asUint(proto) != k.tokProto {
		return 0x33
	}
	if k.perms && k.tokPerms&perm == 0 {
		return 0x33
	}
	m := hmac.New(sha256.New, k.token)
	m.Write(cdh)
	want := m.Sum(nil)
	if k.tokProto == 1 {
		want = want[:16]
	}
	got, _ := param.([]byte)
	if !hmac.Equal(got, want) {
		return 0x33
	}
	return 0
}

func (k *softKey) command(cmd byte, body []byte) (byte, []byte) {
	var p map[int]any
	if len(body) > 0 {
		if err := cbor.Unmarshal(body, &p); err != nil {
			k.t.Fatal(err)
		}
		// The client must send CTAP2 canonical CBOR.
		if canon, _ := encMode.Marshal(p); !bytes.Equal(canon, body) {
			k.t.Fatalf("command 0x%x is not canonical CBOR", cmd)
		}
	}
	switch cmd {
	case cmdGetInfo:
		opts := map[string]bool{"rk": true, "up": true}
		if k.pin != "" || len(k.protos) > 0 {
			opts["clientPin"] = k.pin != ""
		}
		if k.builtin {
			opts["uv"] = true
		}
		if k.perms {
			opts["pinUvAuthToken"] = true
		}
		return 0, enc(map[int]any{1: []string{"FIDO_2_0", "FIDO_2_1"}, 4: opts, 6: k.protos})
	case cmdClientPIN:
		proto := asUint(p[1])
		switch asUint(p[2]) {
		case pinGetRetries:
			return 0, enc(map[int]any{3: k.retries})
		case pinGetKeyAgreement:
			pub := k.ka.PublicKey().Bytes()
			return 0, enc(map[int]any{1: map[int]any{1: 2, 3: -25, -1: 1, -2: pub[1:33], -3: pub[33:65]}})
		case pinGetToken, pinGetTokenWithPerms:
			if asUint(p[2]) == pinGetTokenWithPerms {
				if !k.perms {
					return 0x01, nil
				}
				if p[10] != vault.ApprovalRPID {
					k.t.Fatalf("token for rp %v", p[10])
				}
				k.tokPerms = asUint(p[9])
			}
			peer, _ := p[3].(map[any]any)
			pm := map[int]any{}
			for kk, vv := range peer {
				pm[int(asInt(kk))] = vv
			}
			hkey, akey := k.shared(proto, pm)
			ct, _ := p[6].([]byte)
			iv := make([]byte, 16)
			if proto == 2 {
				iv, ct = ct[:16], ct[16:]
			}
			ph := sha256.Sum256([]byte(k.pin))
			if !bytes.Equal(cbc(true, akey, iv, ct), ph[:16]) {
				k.retries--
				return 0x31, nil
			}
			_ = hkey
			k.tokProto = proto
			k.token = make([]byte, 32)
			rand.Read(k.token)
			oiv := make([]byte, 16)
			if proto == 2 {
				rand.Read(oiv)
				return 0, enc(map[int]any{2: append(oiv, cbc(false, akey, oiv, k.token)...)})
			}
			return 0, enc(map[int]any{2: cbc(false, akey, oiv, k.token)})
		}
		return 0x01, nil
	case cmdMakeCredential:
		cdh, _ := p[1].([]byte)
		if p[8] == nil && !k.builtin {
			if k.pin == "" {
				return 0x35, nil
			}
			return 0x36, nil
		}
		if s := k.checkAuth(p[8], p[9], cdh, permMakeCredential); s != 0 {
			return s, nil
		}
		rp, _ := p[2].(map[any]any)
		if rp["id"] != vault.ApprovalRPID {
			k.t.Fatalf("registration for rp %v", rp["id"])
		}
		k.keepalive()
		k.touches++
		priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		id := make([]byte, 64) // a long id, so the answer spans packets
		rand.Read(id)
		k.creds[string(id)] = priv
		h := sha256.Sum256([]byte(vault.ApprovalRPID))
		ad := append(h[:], 0x45, 0, 0, 0, 1)
		ad = append(ad, make([]byte, 16)...)
		ad = binary.BigEndian.AppendUint16(ad, uint16(len(id)))
		ad = append(ad, id...)
		ad = append(ad, cose(&priv.PublicKey)...)
		return 0, enc(map[int]any{1: "none", 2: ad, 3: map[string]any{}})
	case cmdGetAssertion:
		if p[1] != vault.ApprovalRPID {
			k.t.Fatalf("assertion for rp %v", p[1])
		}
		cdh, _ := p[2].([]byte)
		allow, _ := p[3].([]any)
		var priv *ecdsa.PrivateKey
		var id []byte
		for _, a := range allow {
			d, _ := a.(map[any]any)
			b, _ := d["id"].([]byte)
			if c := k.creds[string(b)]; c != nil {
				priv, id = c, b
			}
		}
		if priv == nil {
			return 0x2E, nil
		}
		opts, _ := p[5].(map[any]any)
		flags := byte(0x05)
		if up, ok := opts["up"].(bool); ok && !up {
			flags = 0x00 // a silent probe
		} else {
			if p[6] == nil && !k.builtin {
				return 0x36, nil
			}
			if s := k.checkAuth(p[6], p[7], cdh, permGetAssertion); s != 0 {
				return s, nil
			}
			k.keepalive()
			k.touches++
		}
		h := sha256.Sum256([]byte(vault.ApprovalRPID))
		ad := append(h[:], flags, 0, 0, 0, 9)
		d := sha256.Sum256(append(append([]byte(nil), ad...), cdh...))
		sig, _ := ecdsa.SignASN1(rand.Reader, priv, d[:])
		return 0, enc(map[int]any{1: map[string]any{"type": "public-key", "id": id}, 2: ad, 3: sig})
	}
	return 0x01, nil
}

func asInt(v any) int64 {
	switch n := v.(type) {
	case uint64:
		return int64(n)
	case int64:
		return n
	}
	return 0
}

func clientFor(devs func() []*softKey, pin string) (ctapKey, *[]string) {
	var said []string
	return ctapKey{
		devices: func() ([]hidDevice, error) {
			var out []hidDevice
			for _, d := range devs() {
				out = append(out, d)
			}
			return out, nil
		},
		askPIN: func(int) (string, error) { return pin, nil },
		notify: func(m string) { said = append(said, m) },
	}, &said
}

func registerAndSign(t *testing.T, sk *softKey, pin string) {
	t.Helper()
	key, said := clientFor(func() []*softKey { return []*softKey{sk} }, pin)
	id, coseKey, err := key.Register("approver")
	if err != nil {
		t.Fatal(err)
	}
	text := "privasys-vault-approval/v2\n1\n" + strings.Repeat("1", 64) + "\ndelete\nusers/s/k\n-\n1\ncredential:x\n-\nAAAAAAAAAAAAAAAAAAAAAA\n1"
	ad, sig, err := key.Sign(id, []byte(text))
	if err != nil {
		t.Fatal(err)
	}
	p := vault.CredentialPrincipal{CredentialID: base64.RawURLEncoding.EncodeToString(id), PublicKey: base64.RawURLEncoding.EncodeToString(coseKey)}
	a := vault.CredentialAssertion{AuthenticatorData: base64.RawURLEncoding.EncodeToString(ad), Signature: base64.RawURLEncoding.EncodeToString(sig)}
	if err := vault.VerifyCredentialAssertion(p, a, text); err != nil {
		t.Fatalf("the vault's check refuses the signature: %v", err)
	}
	if sk.touches != 2 || len(*said) != 2 {
		t.Fatalf("touches %d, notices %v", sk.touches, *said)
	}
}

func TestCTAP2PinProtocol2WithPermissions(t *testing.T) {
	registerAndSign(t, newSoftKey(t, "4826", []uint64{2, 1}, true), "4826")
}

func TestCTAP2PinProtocol1OnACTAP20Key(t *testing.T) {
	registerAndSign(t, newSoftKey(t, "123456", []uint64{1}, false), "123456")
}

func TestCTAP2BuiltInVerification(t *testing.T) {
	sk := newSoftKey(t, "", nil, false)
	sk.builtin = true
	registerAndSign(t, sk, "")
}

func TestCTAP2WrongPIN(t *testing.T) {
	sk := newSoftKey(t, "4826", []uint64{2}, true)
	key, _ := clientFor(func() []*softKey { return []*softKey{sk} }, "0000")
	if _, _, err := key.Register(""); err == nil || !strings.Contains(err.Error(), "wrong PIN") {
		t.Fatalf("want a wrong PIN, got %v", err)
	}
	if len(sk.creds) != 0 {
		t.Fatal("a credential was made after a wrong PIN")
	}
}

func TestCTAP2NoPINSet(t *testing.T) {
	sk := newSoftKey(t, "", []uint64{2}, true)
	key, _ := clientFor(func() []*softKey { return []*softKey{sk} }, "")
	if _, _, err := key.Register(""); err == nil || !strings.Contains(err.Error(), "has no PIN") {
		t.Fatalf("want no PIN, got %v", err)
	}
}

func TestCTAP2FindsTheKeyThatHoldsTheCredential(t *testing.T) {
	a := newSoftKey(t, "1111", []uint64{2}, true)
	b := newSoftKey(t, "2222", []uint64{1}, false)
	key, _ := clientFor(func() []*softKey { return []*softKey{b} }, "2222")
	id, _, err := key.Register("")
	if err != nil {
		t.Fatal(err)
	}
	both, _ := clientFor(func() []*softKey { return []*softKey{a, b} }, "2222")
	if _, _, err := both.Sign(id, []byte("text")); err != nil {
		t.Fatal(err)
	}
	if a.touches != 0 {
		t.Fatal("the other key was asked to sign")
	}
	if _, _, err := both.Register(""); err == nil || !strings.Contains(err.Error(), "several security keys") {
		t.Fatalf("want a refusal with two keys, got %v", err)
	}
	if _, _, err := both.Sign([]byte("unknown"), []byte("text")); err == nil || !strings.Contains(err.Error(), "does not hold") {
		t.Fatalf("want not held, got %v", err)
	}
}

func TestCTAP2NoKey(t *testing.T) {
	key, _ := clientFor(func() []*softKey { return nil }, "")
	if _, _, err := key.Register(""); err == nil || !strings.Contains(err.Error(), "no security key") {
		t.Fatalf("got %v", err)
	}
}

func TestPinProtocolVectorsAgree(t *testing.T) {
	// v1: AES-256-CBC with a zero IV over whole blocks; v2: a random IV in
	// front. Both decrypt what they encrypt.
	for _, v := range []uint64{1, 2} {
		plat, _ := ecdh.P256().GenerateKey(rand.Reader)
		auth, _ := ecdh.P256().GenerateKey(rand.Reader)
		pub := auth.PublicKey().Bytes()
		p, err := newPinProtocol(v, plat, coseEC2{Kty: 2, Alg: -25, Crv: 1, X: pub[1:33], Y: pub[33:65]})
		if err != nil {
			t.Fatal(err)
		}
		msg := bytes.Repeat([]byte{7}, 32)
		ct, _ := p.encrypt(msg)
		if v == 1 && len(ct) != 32 || v == 2 && len(ct) != 48 {
			t.Fatalf("v%d: ciphertext of %d bytes", v, len(ct))
		}
		back, err := p.decrypt(ct)
		if err != nil || !bytes.Equal(back, msg) {
			t.Fatalf("v%d: round trip failed", v)
		}
	}
	if _, err := newPinProtocol(2, nil, coseEC2{Kty: 2, Crv: 1, X: make([]byte, 32), Y: make([]byte, 32)}); err == nil {
		t.Fatal("a point off the curve was accepted")
	}
	_ = errors.New
}
