// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

// Members destroyed with their host (signed "destroyed" marks).
//
// A vault group must keep a strict majority of its members for a key on it to
// be approved past a lost member. A member whose store was destroyed with its
// host holds nothing, so the key's owner may say so: a statement he approves
// by step-up (privasys.id's token carrying vault_op, as for app policies). The
// control plane stores and carries marks; it cannot make one. A verified mark
// takes its member out of the group's count entirely. It counts only for the
// group a key is approved on, never for a group a key moves to, and never in
// a key creation. These are the runtime's checks (enclave-os-virtual
// vaultkey/destroyed.go), plus the member's lost_at, which only the control
// plane records: a statement made before the loss is refused.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// OpMemberDestroyed is the approval operation a destroyed mark names.
const OpMemberDestroyed = "member_destroyed"

const (
	destroyedType = "privasys-member-destroyed"
	// withdrawnType withdraws an earlier mark for the same member. Per member
	// the statement with the latest stated_at decides.
	withdrawnType   = "privasys-member-destroyed-withdrawn"
	memberIDUnknown = "unknown"
	// statedAtSkew bounds how far a statement's stated_at may be from its
	// step-up's iat, so stated_at is the time the owner approved it.
	statedAtSkew = 600
)

// DestroyedMark is a signed statement that one member of a vault group was
// destroyed with its host: the statement's exact bytes and the step-up token
// that approves them.
type DestroyedMark struct {
	Statement     []byte
	ApprovalToken string
}

// destroyedStatement is a mark's statement. Unknown fields are refused.
type destroyedStatement struct {
	V         int    `json:"v"`
	Type      string `json:"type"`
	GroupID   string `json:"group_id"`
	GroupName string `json:"group_name"`
	MemberID  string `json:"member_id"`
	// MemberName and Remaining are what the owner's card showed: the
	// member's name and the members the group keeps, signed with the rest.
	MemberName string            `json:"member_name"`
	Remaining  []remainingMember `json:"remaining"`
	Endpoint   string            `json:"endpoint"`
	Evidence   string            `json:"evidence"`
	StatedAt   int64             `json:"stated_at"`
}

// remainingMember is one member the group keeps, as a statement names it.
type remainingMember struct {
	Name     string `json:"name"`
	Endpoint string `json:"endpoint"`
}

// DestroyedMember is a verified mark, as the count and the approver see it.
type DestroyedMember struct {
	Endpoint string // normalised host:port
	Name     string // the member's name, as the signed statement gives it
	MemberID string // lowercase hex, or "" when the statement says unknown
	Evidence string
	StatedAt time.Time
}

// TokenVerifier checks a step-up token's signature (the key chosen by kid from
// the issuer's key set), and returns its claims. It does not check expiry.
type TokenVerifier func(token string) (map[string]interface{}, error)

// DestroyedCheck is what a group's marks are checked against.
type DestroyedCheck struct {
	GroupID string
	// Members are all the group's members, lost ones included, by
	// normalised endpoint.
	Members map[string]bool
	// Lost are the group's members the directory marks lost: normalised
	// endpoint -> lost_at. Only a lost member can be marked destroyed.
	Lost map[string]time.Time
	// OwnerIssuer and OwnerSub are the key's owner, as its policy names it.
	OwnerIssuer, OwnerSub string
	// Audience is the platform audience the token must carry.
	Audience string
	Verify   TokenVerifier
	Now      time.Time
	// Retired says the group is deprecated and not active: it is being taken
	// apart, so a mark may name lost members among those it keeps.
	Retired bool
}

// DestroyedBinding is the approval text a mark's token binds (wire formats
// §16.1 form, as for app policies, with no vault members), and returns
// vault_op = b64u(SHA-256(text)):
//
//	privasys-vault-approval/v2 \n 0 \n member_destroyed \n
//	group:<group id>:member:<member id> \n <sha256(statement) hex> \n 1 \n
//	<approver> \n - \n <nonce> \n <exp>
func DestroyedBinding(groupID, memberID, targetHex, approver, nonce string, exp int64) (string, error) {
	lines := []string{
		"privasys-vault-approval/v2", "0", OpMemberDestroyed,
		"group:" + groupID + ":member:" + memberID, targetHex, "1",
		approver, "-", nonce, strconv.FormatInt(exp, 10),
	}
	for _, l := range lines {
		if l == "" || strings.ContainsAny(l, "\r\n") {
			return "", errors.New("a destroyed-mark approval line is empty or holds a line break")
		}
	}
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// NormEndpoint is host:port with the host in lower case and the port a number,
// as the runtime compares endpoints.
func NormEndpoint(ep string) (string, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(ep))
	if err != nil || host == "" {
		return "", fmt.Errorf("%q is not host:port", ep)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("%q has no valid port", ep)
	}
	return net.JoinHostPort(strings.ToLower(host), strconv.Itoa(n)), nil
}

// VerifyDestroyedMarks checks each statement and returns the members whose
// latest verified statement is a mark, by normalised endpoint. A statement
// that does not verify counts as nothing, and the reason is returned to be
// shown. Per member the statement with the latest stated_at decides: a
// withdrawal puts the member back in the count. Two verified statements for
// one member sharing the latest stated_at leave it in the count, as neither
// is the latest.
func VerifyDestroyedMarks(marks []DestroyedMark, c DestroyedCheck) (map[string]DestroyedMember, []string) {
	type latest struct {
		member    DestroyedMember
		withdrawn bool
		tied      bool
	}
	byEndpoint := map[string]*latest{}
	var refused []string
	for i, m := range marks {
		dm, withdrawn, err := verifyDestroyedMark(m, c)
		if err != nil {
			refused = append(refused, fmt.Sprintf("destroyed mark %d is not counted: %v", i+1, err))
			continue
		}
		prev, seen := byEndpoint[dm.Endpoint]
		switch {
		case !seen || dm.StatedAt.After(prev.member.StatedAt):
			byEndpoint[dm.Endpoint] = &latest{member: dm, withdrawn: withdrawn}
		case dm.StatedAt.Equal(prev.member.StatedAt):
			prev.tied = true
		}
	}
	out := map[string]DestroyedMember{}
	for ep, l := range byEndpoint {
		switch {
		case l.tied:
			refused = append(refused, fmt.Sprintf("the statements about %s share their latest date, so none is counted", ep))
		case !l.withdrawn:
			out[ep] = l.member
		}
	}
	return out, refused
}

func verifyDestroyedMark(m DestroyedMark, c DestroyedCheck) (DestroyedMember, bool, error) {
	var st destroyedStatement
	dec := json.NewDecoder(bytes.NewReader(m.Statement))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		return DestroyedMember{}, false, fmt.Errorf("its statement: %w", err)
	}
	if dec.More() {
		return DestroyedMember{}, false, errors.New("its statement holds more than one value")
	}
	switch {
	case st.V != 1 || (st.Type != destroyedType && st.Type != withdrawnType):
		return DestroyedMember{}, false, errors.New("it is not a member-destroyed statement")
	case st.StatedAt <= 0:
		return DestroyedMember{}, false, errors.New("it carries no stated_at")
	case st.GroupID == "" || st.MemberID == "" || st.Evidence == "":
		return DestroyedMember{}, false, errors.New("it names no group, member or evidence")
	case strings.TrimSpace(st.MemberName) == "" || (len(st.Remaining) == 0 && !c.Retired):
		return DestroyedMember{}, false, errors.New("it names no member name or no remaining members")
	case c.GroupID == "" || st.GroupID != c.GroupID:
		return DestroyedMember{}, false, fmt.Errorf("it is about the group %s, not this one", st.GroupID)
	}
	memberID := strings.ToLower(st.MemberID)
	if memberID != memberIDUnknown {
		if b, err := hex.DecodeString(memberID); err != nil || len(b) != 32 {
			return DestroyedMember{}, false, fmt.Errorf("its member id is neither 64 hex nor %q", memberIDUnknown)
		}
	}
	ep, err := NormEndpoint(st.Endpoint)
	if err != nil {
		return DestroyedMember{}, false, err
	}
	// What the card showed as remaining must be members of this group,
	// other than the one marked, each once, and none of them lost: the key
	// must not be said to move with a member that is itself gone.
	seen := map[string]bool{}
	for _, r := range st.Remaining {
		rep, err := NormEndpoint(r.Endpoint)
		_, repLost := c.Lost[rep]
		switch {
		case err != nil || strings.TrimSpace(r.Name) == "":
			return DestroyedMember{}, false, errors.New("it names a remaining member without a name or address")
		case !c.Members[rep] || rep == ep || seen[rep]:
			return DestroyedMember{}, false, fmt.Errorf("it names %s as remaining, which is not another member of this group", r.Endpoint)
		case repLost && !c.Retired:
			return DestroyedMember{}, false, fmt.Errorf("it names %s as remaining, which is marked lost", r.Endpoint)
		}
		seen[rep] = true
	}
	lostAt, lost := c.Lost[ep]
	if !lost {
		return DestroyedMember{}, false, fmt.Errorf("%s is not a member of this group marked lost", ep)
	}
	withdrawn := st.Type == withdrawnType
	stated := time.Unix(st.StatedAt, 0)
	// A mark made before the member was lost cannot be about that loss. A
	// withdrawal only puts a member back, so its date is not held to it.
	if !withdrawn && stated.Before(lostAt) {
		return DestroyedMember{}, false, fmt.Errorf("the statement about %s was made before the member was marked lost", ep)
	}
	if c.Verify == nil {
		return DestroyedMember{}, false, errors.New("no token verifier")
	}
	claims, err := c.Verify(m.ApprovalToken)
	if err != nil {
		return DestroyedMember{}, false, fmt.Errorf("the approval of %s: %w", ep, err)
	}
	iss, _ := claims["iss"].(string)
	sub, _ := claims["sub"].(string)
	if c.OwnerIssuer == "" || c.OwnerSub == "" || iss != c.OwnerIssuer || sub != c.OwnerSub {
		return DestroyedMember{}, false, fmt.Errorf("the statement about %s was not approved by the key's owner", ep)
	}
	if !audienceHas(claims["aud"], c.Audience) {
		return DestroyedMember{}, false, fmt.Errorf("the approval of %s is not for the platform audience %q", ep, c.Audience)
	}
	if !amrWebAuthn(claims["amr"]) {
		return DestroyedMember{}, false, fmt.Errorf("the statement about %s was not approved by step-up", ep)
	}
	// Expiry is not checked: the mark is a lasting fact. It must still not
	// claim to be issued in the future.
	iat, ok := claims["iat"].(float64)
	if !ok || int64(iat) > c.Now.Unix() {
		return DestroyedMember{}, false, fmt.Errorf("the approval of %s has no issue time, or one in the future", ep)
	}
	if nbf, ok := claims["nbf"].(float64); ok && c.Now.Unix() < int64(nbf) {
		return DestroyedMember{}, false, fmt.Errorf("the approval of %s is not valid yet", ep)
	}
	// stated_at orders a member's statements, so it must be the time of the
	// owner's step-up, not a number whoever drafted the statement chose.
	if d := st.StatedAt - int64(iat); d > statedAtSkew || d < -statedAtSkew {
		return DestroyedMember{}, false, fmt.Errorf("the statement about %s is dated %d s from its approval", ep, d)
	}
	vaultOp, _ := claims["vault_op"].(string)
	nonce, _ := claims["nonce"].(string)
	exp, ok := claims["exp"].(float64)
	if vaultOp == "" || nonce == "" || !ok {
		return DestroyedMember{}, false, fmt.Errorf("the approval of %s binds no operation", ep)
	}
	sum := sha256.Sum256(m.Statement)
	want, err := DestroyedBinding(st.GroupID, memberID, hex.EncodeToString(sum[:]), "oidc:0:"+sub, nonce, int64(exp))
	if err != nil || want != vaultOp {
		return DestroyedMember{}, false, fmt.Errorf("the approval of %s does not bind its statement", ep)
	}
	known := memberID
	if known == memberIDUnknown {
		known = ""
	}
	return DestroyedMember{Endpoint: ep, Name: st.MemberName, MemberID: known, Evidence: st.Evidence, StatedAt: stated}, withdrawn, nil
}

func audienceHas(aud interface{}, want string) bool {
	if want == "" {
		return false
	}
	switch v := aud.(type) {
	case string:
		return v == want
	case []interface{}:
		for _, a := range v {
			if s, _ := a.(string); s == want {
				return true
			}
		}
	}
	return false
}

func amrWebAuthn(amr interface{}) bool {
	switch v := amr.(type) {
	case string:
		return v == "webauthn"
	case []interface{}:
		for _, m := range v {
			if s, _ := m.(string); s == "webauthn" {
				return true
			}
		}
	}
	return false
}
