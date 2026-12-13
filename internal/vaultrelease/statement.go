// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package vaultrelease

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/Privasys/cli/internal/envelope"
)

// Release statements, the signature profile's section 6a: the envelope
// Monitoring and the verifiers share, under one label, saying "this source, at
// this tag, published these files".
const (
	LabelRelease   = "privasys-release-sig-v1"
	TreeRelease    = "privasys-release"
	StatementAsset = "release-statement.json"
)

const statementMaxRead = 64 << 10

// Private is a private deployment's vault release source, from its own CLI
// configuration (never from a server): the repository, the asset its releases
// state the build in, and the keys that must all have signed each release's
// statement. Dual only for now: one Ed25519 key and one ML-DSA-65 key.
type Private struct {
	// Source is github.com/<owner>/<name>.
	Source string
	// Asset is the release file holding the build, e.g. mrenclave.txt.
	Asset string
	// Keys are "ed25519:<base64>" (32 bytes) and "ml-dsa-65:<base64>"
	// (1,952 bytes), standard base64.
	Keys []string
}

// IsZero: nothing is configured.
func (p Private) IsZero() bool { return p.Source == "" && p.Asset == "" && len(p.Keys) == 0 }

var (
	sourceForm = regexp.MustCompile(`^github\.com/([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/([A-Za-z0-9._-]{1,100})$`)
	assetForm  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

// CheckSource says whether s names a GitHub repository as a source.
func CheckSource(s string) error {
	m := sourceForm.FindStringSubmatch(s)
	if m == nil || m[2] == "." || m[2] == ".." {
		return fmt.Errorf("vault release source %q is not github.com/<owner>/<repository>", s)
	}
	return nil
}

// CheckAsset says whether a is a release file name a build can be read from.
func CheckAsset(a string) error {
	if !assetForm.MatchString(a) || a == StatementAsset {
		return fmt.Errorf("vault release asset %q is not a release file name", a)
	}
	return nil
}

// ParseKeys reads the configured keys and builds the pin: exactly one Ed25519
// and one ML-DSA-65 key, both of which must sign.
func ParseKeys(keys []string) (envelope.Pin, error) {
	var ed, ml *envelope.Key
	for _, k := range keys {
		alg, b64, ok := strings.Cut(strings.TrimSpace(k), ":")
		if !ok {
			return envelope.Pin{}, fmt.Errorf("vault release key %q is not <alg>:<base64>", short(k))
		}
		raw, err := base64.StdEncoding.Strict().DecodeString(b64)
		if err != nil {
			return envelope.Pin{}, fmt.Errorf("vault release %s key: %v", alg, err)
		}
		switch alg {
		case envelope.AlgEd25519:
			if ed != nil {
				return envelope.Pin{}, errors.New("two Ed25519 vault release keys")
			}
			if len(raw) != ed25519.PublicKeySize {
				return envelope.Pin{}, fmt.Errorf("the Ed25519 vault release key is %d bytes, not %d", len(raw), ed25519.PublicKeySize)
			}
			ed = &envelope.Key{Alg: envelope.AlgEd25519, Ed25519: ed25519.PublicKey(raw)}
		case envelope.AlgMLDSA65:
			if ml != nil {
				return envelope.Pin{}, errors.New("two ML-DSA-65 vault release keys")
			}
			pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
			if err != nil {
				return envelope.Pin{}, fmt.Errorf("the ML-DSA-65 vault release key: %v", err)
			}
			ml = &envelope.Key{Alg: envelope.AlgMLDSA65, MLDSA: pub}
		default:
			return envelope.Pin{}, fmt.Errorf("vault release key algorithm %q is not ed25519 or ml-dsa-65", alg)
		}
	}
	if ed == nil || ml == nil {
		return envelope.Pin{}, errors.New("the vault release keys must be one ed25519 key and one ml-dsa-65 key, both of which sign every release")
	}
	return envelope.NewPin(LabelRelease, TreeRelease, *ed, *ml)
}

func short(s string) string {
	if len(s) > 24 {
		return s[:24] + "…"
	}
	return s
}

// Build checks the configuration and makes the source it names.
func (p Private) Build() (*Source, error) {
	if err := CheckSource(p.Source); err != nil {
		return nil, err
	}
	if err := CheckAsset(p.Asset); err != nil {
		return nil, err
	}
	pin, err := ParseKeys(p.Keys)
	if err != nil {
		return nil, err
	}
	return &Source{
		Platform: "private deployment's",
		Repo:     strings.TrimPrefix(p.Source, "github.com/"),
		Asset:    p.Asset,
		Pin:      &pin,
	}, nil
}

// statementBody is section 6a's body.
type statementBody struct {
	Source string           `json:"source"`
	Tag    string           `json:"tag"`
	Assets []statementAsset `json:"assets"`
}

type statementAsset struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

// verifyStatement opens raw (release-statement.json) under the source's pin,
// then decodes the signed body strictly and requires it to name the pinned
// source, the release's own tag, and asset with the exact bytes read.
func verifyStatement(s *Source, tag string, asset, raw []byte) error {
	var env envelope.Envelope
	if err := decodeStrict(raw, &env); err != nil {
		return fmt.Errorf("%s: %v", StatementAsset, err)
	}
	body, err := envelope.Open(*s.Pin, &env)
	if err != nil {
		return fmt.Errorf("%s: %v", StatementAsset, err)
	}
	// Decoded only once every pinned key has signed these exact bytes.
	if err := checkKeys(body, bodyKeys); err != nil {
		return fmt.Errorf("the release statement: %v", err)
	}
	var b statementBody
	if err := decodeStrict(body, &b); err != nil {
		return fmt.Errorf("the release statement: %v", err)
	}
	if b.Source == "" || b.Tag == "" || b.Assets == nil {
		return errors.New("the release statement lacks source, tag or assets")
	}
	seen := map[string]bool{}
	for _, a := range b.Assets {
		if a.Name == "" || strings.ContainsAny(a.Name, `/\`) {
			return fmt.Errorf("the release statement lists a bad file name %q", a.Name)
		}
		if seen[a.Name] {
			return fmt.Errorf("the release statement lists %q twice", a.Name)
		}
		seen[a.Name] = true
		if !hex64.MatchString(a.SHA256) {
			return fmt.Errorf("the release statement's digest for %q is not 64 lower-case hex", a.Name)
		}
	}
	if b.Source != "github.com/"+s.Repo {
		return fmt.Errorf("the release statement is for %q, not github.com/%s", b.Source, s.Repo)
	}
	if b.Tag != tag {
		return fmt.Errorf("the release statement is for tag %q, not %q", b.Tag, tag)
	}
	sum := sha256.Sum256(asset)
	for _, a := range b.Assets {
		if a.Name == s.Asset {
			if a.SHA256 != hex.EncodeToString(sum[:]) {
				return fmt.Errorf("%s does not match the release statement", s.Asset)
			}
			return nil
		}
	}
	return fmt.Errorf("the release statement does not list %s", s.Asset)
}

// decodeStrict decodes exactly one JSON value with no unknown field.
func decodeStrict(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

// bodyKeys are the only field names a statement body has, exactly as spelt
// (Go's decoder alone would also take "Source" or "SHA256").
var bodyKeys = map[string]bool{"source": true, "tag": true, "assets": true, "name": true, "sha256": true}

// checkKeys refuses a JSON document in which any object names a key twice,
// which a decoder would otherwise settle silently, or a key not in allowed.
func checkKeys(raw []byte, allowed map[string]bool) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var walk func() error
	walk = func() error {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		d, ok := t.(json.Delim)
		if !ok {
			return nil
		}
		switch d {
		case '{':
			keys := map[string]bool{}
			for dec.More() {
				k, err := dec.Token()
				if err != nil {
					return err
				}
				ks, _ := k.(string)
				if !allowed[ks] {
					return fmt.Errorf("unknown field %q", ks)
				}
				if keys[ks] {
					return fmt.Errorf("key %q appears twice", ks)
				}
				keys[ks] = true
				if err := walk(); err != nil {
					return err
				}
			}
		case '[':
			for dec.More() {
				if err := walk(); err != nil {
					return err
				}
			}
		}
		_, err = dec.Token() // the closing delimiter
		return err
	}
	return walk()
}
