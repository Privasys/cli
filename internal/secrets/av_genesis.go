// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/Privasys/enclave-vaults-client/go/vault"
)

// BindAvGenesis is the binding-v2 operation of the attribute verifier's
// genesis approval: the owner approves, before any key is created, the keys,
// the vault group exactly as the verifier dialled it, and its release. Vaults
// refuse it for every operation of theirs; only the verifier accepts it.
const BindAvGenesis vault.BindingOp = "av_genesis"

// genesisDomain prefixes the statement's canonical form in its target.
const genesisDomain = "privasys-av-genesis/v1\n"

// GenesisMember is one vault of the group as the verifier dialled it.
type GenesisMember struct {
	MemberID string `json:"member_id"`
	Endpoint string `json:"endpoint"`
}

// GenesisStatement is the verifier's pending statement, field for field as
// the verifier hashes it (container-app-attribute-verifier
// internal/vaultbind/genesis.go).
type GenesisStatement struct {
	AppID           string          `json:"app_id"`
	ConstellationID string          `json:"constellation_id"`
	Exp             int64           `json:"exp"`
	Handles         []string        `json:"handles"`
	ImageDigest     string          `json:"image_digest"`
	Members         []GenesisMember `json:"members"`
	MRENCLAVE       string          `json:"mrenclave"`
	N               int             `json:"n"`
	Nonce           string          `json:"nonce"`
}

var (
	genesisUUID     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	genesisHex64    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	genesisNonce    = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	genesisEndpoint = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}:[0-9]{1,5}$`)
	// A handle is printable ASCII, so its canonical form is the same in every
	// JSON encoder (the verifier's, privasys.id's and the wallet's).
	genesisHandle = regexp.MustCompile(`^[\x21-\x7e]{1,512}$`)
)

// Check is the verifier's own shape check, and a little more: printable
// ASCII handles and constellation id.
func (s GenesisStatement) Check() error {
	switch {
	case !genesisUUID.MatchString(s.AppID):
		return errors.New("genesis: app_id is not a lowercase dashed UUID")
	case !genesisHex64.MatchString(s.ImageDigest) || !genesisHex64.MatchString(s.MRENCLAVE):
		return errors.New("genesis: image_digest and mrenclave are 64 lowercase hex")
	case !genesisHandle.MatchString(s.ConstellationID):
		return errors.New("genesis: no constellation id")
	case !genesisNonce.MatchString(s.Nonce):
		return errors.New("genesis: nonce is not 43 base64url characters")
	case s.Exp <= 0:
		return errors.New("genesis: no expiry")
	case s.N != len(s.Members) || s.N == 0:
		return errors.New("genesis: n must equal the number of members")
	case len(s.Handles) == 0 || !slices.IsSorted(s.Handles):
		return errors.New("genesis: handles must be present and sorted")
	}
	for _, h := range s.Handles {
		if !genesisHandle.MatchString(h) {
			return fmt.Errorf("genesis: handle %q is not printable ASCII", h)
		}
	}
	for i, m := range s.Members {
		if !genesisHex64.MatchString(m.MemberID) {
			return errors.New("genesis: a member id is not 64 lowercase hex")
		}
		if !genesisEndpoint.MatchString(m.Endpoint) {
			return errors.New("genesis: a member endpoint is not host:port")
		}
		if i > 0 && s.Members[i-1].MemberID >= m.MemberID {
			return errors.New("genesis: members must be sorted by member_id, without repeats")
		}
	}
	return nil
}

// Canonical is the statement's JCS form, as the verifier writes it: keys
// sorted, no whitespace, no HTML escaping.
func (s GenesisStatement) Canonical() ([]byte, error) {
	if err := s.Check(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	var generic any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&generic); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(generic); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// Target is hex SHA-256 of the domain and the canonical statement: the
// binding's target line.
func (s GenesisStatement) Target() (string, error) {
	c, err := s.Canonical()
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(append([]byte(genesisDomain), c...))
	return hex.EncodeToString(h[:]), nil
}

// MemberIDs are the statement's member ids, in its (sorted) order.
func (s GenesisStatement) MemberIDs() []string {
	ids := make([]string, len(s.Members))
	for i, m := range s.Members {
		ids[i] = m.MemberID
	}
	return ids
}

// Endpoints are the statement's member endpoints, in its order.
func (s GenesisStatement) Endpoints() []string {
	eps := make([]string, len(s.Members))
	for i, m := range s.Members {
		eps[i] = m.Endpoint
	}
	return eps
}

// PendingGenesis is the verifier's GET /vault/genesis answer, checked: the
// statement, and its target as recomputed here (never taken from the app).
type PendingGenesis struct {
	Statement GenesisStatement
	Raw       json.RawMessage // the statement as the verifier sent it, for the wallet
	Target    string
}

// ParseGenesis reads GET /vault/genesis. The statement must decode with
// exactly the verifier's fields, pass its checks, and agree with every
// derived field the answer also gives: target (recomputed here), handle
// (the app id), members and policy version 0. appID is the app the call
// went to; the statement must be its own.
func ParseGenesis(body []byte, appID string) (PendingGenesis, error) {
	var ans struct {
		Operation     string          `json:"operation"`
		Genesis       json.RawMessage `json:"genesis"`
		Target        string          `json:"target"`
		Handle        string          `json:"handle"`
		Members       []string        `json:"members"`
		PolicyVersion *uint64         `json:"policy_version"`
	}
	if err := json.Unmarshal(body, &ans); err != nil {
		return PendingGenesis{}, fmt.Errorf("the verifier's answer is not JSON: %w", err)
	}
	if ans.Operation != string(BindAvGenesis) {
		return PendingGenesis{}, fmt.Errorf("the verifier's answer is for %q, not av_genesis", ans.Operation)
	}
	var s GenesisStatement
	dec := json.NewDecoder(bytes.NewReader(ans.Genesis))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return PendingGenesis{}, fmt.Errorf("the genesis statement: %w", err)
	}
	target, err := s.Target()
	if err != nil {
		return PendingGenesis{}, err
	}
	switch {
	case ans.Target != target:
		return PendingGenesis{}, fmt.Errorf("the verifier's target %s is not the statement's (%s)", ans.Target, target)
	case ans.Handle != s.AppID:
		return PendingGenesis{}, errors.New("the verifier's handle is not the statement's app id")
	case !slices.Equal(ans.Members, s.MemberIDs()):
		return PendingGenesis{}, errors.New("the verifier's members are not the statement's")
	case ans.PolicyVersion == nil || *ans.PolicyVersion != 0:
		return PendingGenesis{}, errors.New("the verifier's policy version is not 0")
	case !strings.EqualFold(strings.ReplaceAll(s.AppID, "-", ""), strings.ReplaceAll(appID, "-", "")):
		return PendingGenesis{}, fmt.Errorf("the statement is for app %s, not %s", s.AppID, appID)
	}
	raw, err := s.Canonical()
	if err != nil {
		return PendingGenesis{}, err
	}
	return PendingGenesis{Statement: s, Raw: raw, Target: target}, nil
}

// CheckGenesisIdentities checks the identities read over pinned RA-TLS from
// the statement's endpoints (in its order): one per member, each the member
// the statement names at that endpoint, each on the statement's build.
func CheckGenesisIdentities(s GenesisStatement, ids []PinnedIdentity) error {
	if len(ids) != len(s.Members) {
		return fmt.Errorf("%d vaults answered, the statement names %d", len(ids), len(s.Members))
	}
	for i, id := range ids {
		m := s.Members[i]
		if id.MemberID() != m.MemberID {
			return fmt.Errorf("the vault at %s is member %s, not the %s the statement names", m.Endpoint, genesisShort(id.MemberID()), genesisShort(m.MemberID))
		}
		if id.Build() != s.MRENCLAVE {
			return fmt.Errorf("the vault at %s runs %s, not the statement's build %s", m.Endpoint, genesisShort(id.Build()), genesisShort(s.MRENCLAVE))
		}
	}
	return nil
}

// GenesisApproval is the owner's approval of the statement: op av_genesis,
// handle the app id, target the statement's, policy version 0, the
// statement for the wallet to recompute the target from, and a lifetime that
// ends no later than the statement (the verifier refuses a later one).
func GenesisApproval(p PendingGenesis, ids []PinnedIdentity, audience string, ttl int64, context map[string]string) (ApprovalV2, error) {
	a := ApprovalV2{Operation: BindAvGenesis, Handle: p.Statement.AppID, Target: p.Target, PolicyVersion: 0,
		Identities: ids, Audience: audience, Context: context, Genesis: p.Raw, TTLSeconds: ttl}
	return a, a.check()
}

// genesisShort cuts a hex id to tell ids apart in a message.
func genesisShort(s string) string {
	if len(s) > 16 {
		return s[:16]
	}
	return s
}

// bindingText is the binding's canonical text for av_genesis, which the
// vault client (whose operations are the vaults') does not build. It is the
// client's Text line for line; a test holds the two equal for every
// operation the client knows, and to the verifier's vector for av_genesis.
func bindingText(b vault.BindingV2) (string, error) {
	if b.Op != BindAvGenesis {
		return b.Text()
	}
	if len(b.Members) == 0 {
		return "", errors.New("binding: no members")
	}
	members := append([]string(nil), b.Members...)
	sort.Strings(members)
	for i, m := range members {
		if !genesisHex64.MatchString(m) {
			return "", fmt.Errorf("binding: member %q is not a lowercase hex member id", m)
		}
		if i > 0 && members[i-1] == m {
			return "", fmt.Errorf("binding: member %s is listed twice", m)
		}
	}
	if b.Handle == "" || b.Approver == "" || b.Nonce == "" || b.Exp <= 0 {
		return "", errors.New("binding: handle, approver, nonce and expiry are required")
	}
	lines := []string{"privasys-vault-approval/v2", strconv.Itoa(len(members))}
	lines = append(lines, members...)
	lines = append(lines, string(b.Op), b.Handle, orDash(b.Target), strconv.FormatUint(b.PolicyVersion, 10),
		b.Approver, orDash(b.HolderHead), b.Nonce, strconv.FormatInt(b.Exp, 10))
	for _, l := range lines {
		if strings.ContainsAny(l, "\n\r") {
			return "", errors.New("binding: a value contains a line break")
		}
	}
	return strings.Join(lines, "\n"), nil
}

// bindingVaultOp is b64u(SHA-256(bindingText)).
func bindingVaultOp(b vault.BindingV2) (string, error) {
	t, err := bindingText(b)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(t))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}
