// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/enclave-vaults-client/go/vault"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/idphttp"
)

const (
	tIssuer   = "https://privasys.id"
	tOwner    = "owner-sub"
	tAudience = "privasys-platform"
	tGroup    = "274d4c4f-353d-4b7e-8aea-1a11b7697e0a"
)

var (
	tLostAt = time.Unix(1796600000, 0)
	tNow    = time.Unix(1796800000, 0)
)

type signer struct {
	key *ecdsa.PrivateKey
	ks  *idphttp.KeySet
}

func newSigner(t *testing.T) *signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &signer{key: k, ks: idphttp.NewKeySet(tIssuer, map[string]*ecdsa.PublicKey{"k1": &k.PublicKey})}
}

func (s *signer) token(t *testing.T, claims map[string]interface{}) string {
	t.Helper()
	h, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": "k1", "typ": "JWT"})
	c, _ := json.Marshal(claims)
	in := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	sum := sha256.Sum256([]byte(in))
	r, ss, err := ecdsa.Sign(rand.Reader, s.key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	ss.FillBytes(sig[32:])
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

type stmt map[string]interface{}

func statement(endpoint, name string, statedAt int64) stmt {
	return stmt{
		"v": 1, "type": "privasys-member-destroyed", "group_id": tGroup, "group_name": "prod-v0.44.0",
		"member_id": "unknown", "member_name": name, "endpoint": endpoint,
		"remaining": []map[string]string{{"name": "lon-54304", "endpoint": "10.0.0.3:54304"}, {"name": "rbx-54304", "endpoint": "10.0.0.4:54304"}},
		"evidence": "host reinstalled with empty disks", "stated_at": statedAt,
	}
}

// mark signs a statement the way the owner's step-up does, then lets mut
// change the claims before signing.
func (s *signer) mark(t *testing.T, st stmt, mut func(map[string]interface{})) DestroyedMark {
	t.Helper()
	b, _ := json.Marshal(st)
	sum := sha256.Sum256(b)
	statedAt, _ := st["stated_at"].(int64)
	exp := statedAt + 300
	op, err := DestroyedBinding(tGroup, strings.ToLower(st["member_id"].(string)), hex.EncodeToString(sum[:]), "oidc:0:"+tOwner, "n1", exp)
	if err != nil {
		t.Fatal(err)
	}
	claims := map[string]interface{}{
		"iss": tIssuer, "sub": tOwner, "aud": []string{tAudience}, "amr": []string{"webauthn"},
		"iat": statedAt, "exp": exp, "nonce": "n1", "vault_op": op,
	}
	if mut != nil {
		mut(claims)
	}
	return DestroyedMark{Statement: b, ApprovalToken: s.token(t, claims)}
}

func check(s *signer) DestroyedCheck {
	return DestroyedCheck{
		GroupID: tGroup,
		Members: map[string]bool{"10.0.0.1:54304": true, "10.0.0.2:54304": true, "10.0.0.3:54304": true, "10.0.0.4:54304": true},
		Lost:    map[string]time.Time{"10.0.0.1:54304": tLostAt, "10.0.0.2:54304": tLostAt},
		OwnerIssuer: tIssuer, OwnerSub: tOwner, Audience: tAudience,
		Verify: s.ks.VerifySigned, Now: tNow,
	}
}

func TestDestroyedMarkCounts(t *testing.T) {
	s := newSigner(t)
	at := tLostAt.Unix() + 3600
	got, refused := VerifyDestroyedMarks([]DestroyedMark{
		s.mark(t, statement("10.0.0.1:54304", "paris-54304", at), nil),
		s.mark(t, statement("10.0.0.2:54304", "montreal-54304", at+60), nil),
	}, check(s))
	if len(refused) != 0 || len(got) != 2 || got["10.0.0.1:54304"].Name != "paris-54304" || !got["10.0.0.2:54304"].StatedAt.Equal(time.Unix(at+60, 0)) {
		t.Fatalf("got %+v, refused %v", got, refused)
	}
}

// Each failing check makes the mark count as nothing, with a reason.
func TestDestroyedMarkRefusals(t *testing.T) {
	s := newSigner(t)
	other := newSigner(t)
	at := tLostAt.Unix() + 3600
	base := func() stmt { return statement("10.0.0.1:54304", "paris-54304", at) }
	with := func(k string, v interface{}) stmt { st := base(); st[k] = v; return st }
	without := func(k string) stmt { st := base(); delete(st, k); return st }
	cases := map[string]DestroyedMark{
		"another owner":         s.mark(t, base(), func(c map[string]interface{}) { c["sub"] = "someone" }),
		"another issuer":        s.mark(t, base(), func(c map[string]interface{}) { c["iss"] = "https://evil.example" }),
		"another audience":      s.mark(t, base(), func(c map[string]interface{}) { c["aud"] = "privasys-platform-test" }),
		"no step-up":            s.mark(t, base(), func(c map[string]interface{}) { c["amr"] = []string{"pwd"} }),
		"iat in the future":     s.mark(t, with("stated_at", tNow.Unix()+100), func(c map[string]interface{}) { c["iat"] = tNow.Unix() + 100 }),
		"not valid yet":         s.mark(t, base(), func(c map[string]interface{}) { c["nbf"] = tNow.Unix() + 100 }),
		"dated far from iat":    s.mark(t, base(), func(c map[string]interface{}) { c["iat"] = at + 601 }),
		"another statement":     s.mark(t, base(), func(c map[string]interface{}) { c["vault_op"] = "AAAA" }),
		"another group":         s.mark(t, with("group_id", "11111111-1111-1111-1111-111111111111"), nil),
		"a live member":         s.mark(t, with("endpoint", "10.0.0.3:54304"), nil),
		"not in the group":      s.mark(t, with("endpoint", "10.9.9.9:54304"), nil),
		"before the loss":       s.mark(t, with("stated_at", tLostAt.Unix()-10), func(c map[string]interface{}) { c["iat"] = tLostAt.Unix() - 10 }),
		"no member name":        s.mark(t, with("member_name", " "), nil),
		"no remaining":          s.mark(t, with("remaining", []map[string]string{}), nil),
		"itself remaining":      s.mark(t, with("remaining", []map[string]string{{"name": "x", "endpoint": "10.0.0.1:54304"}}), nil),
		"remaining twice":       s.mark(t, with("remaining", []map[string]string{{"name": "x", "endpoint": "10.0.0.3:54304"}, {"name": "y", "endpoint": "10.0.0.3:54304"}}), nil),
		"remaining outsider":    s.mark(t, with("remaining", []map[string]string{{"name": "x", "endpoint": "10.9.9.9:1"}}), nil),
		"a lost one remaining":  s.mark(t, with("remaining", []map[string]string{{"name": "lon-54304", "endpoint": "10.0.0.3:54304"}, {"name": "montreal-54304", "endpoint": "10.0.0.2:54304"}}), nil),
		"an unknown field":      s.mark(t, with("extra", true), nil),
		"no stated_at":          s.mark(t, without("stated_at"), nil),
		"another type":          s.mark(t, with("type", "privasys-member-gone"), nil),
		"a bad member id":       s.mark(t, with("member_id", "abc"), nil),
		"signed by another key": other.mark(t, base(), nil),
	}
	for name, m := range cases {
		got, refused := VerifyDestroyedMarks([]DestroyedMark{m}, check(s))
		if len(got) != 0 || len(refused) != 1 {
			t.Errorf("%s: counted %v, refused %v", name, got, refused)
		}
	}
	// A signature that does not verify.
	m := s.mark(t, base(), nil)
	m.ApprovalToken = m.ApprovalToken[:len(m.ApprovalToken)-4] + "AAAA"
	if got, refused := VerifyDestroyedMarks([]DestroyedMark{m}, check(s)); len(got) != 0 || len(refused) != 1 {
		t.Errorf("a forged signature: counted %v, refused %v", got, refused)
	}
	// Expiry is not checked: a mark is a lasting fact.
	if got, _ := VerifyDestroyedMarks([]DestroyedMark{s.mark(t, base(), nil)}, check(s)); len(got) != 1 {
		t.Error("an expired step-up token was not counted")
	}
}

// Per member the latest statement decides, and a tie decides nothing.
func TestDestroyedMarkWithdrawal(t *testing.T) {
	s := newSigner(t)
	at := tLostAt.Unix() + 3600
	mark := func(at int64) DestroyedMark { return s.mark(t, statement("10.0.0.1:54304", "paris-54304", at), nil) }
	withdraw := func(at int64) DestroyedMark {
		st := statement("10.0.0.1:54304", "paris-54304", at)
		st["type"] = "privasys-member-destroyed-withdrawn"
		return s.mark(t, st, nil)
	}
	for name, tc := range map[string]struct {
		marks []DestroyedMark
		want  int
	}{
		"withdrawn later":         {[]DestroyedMark{mark(at), withdraw(at + 60)}, 0},
		"marked again":            {[]DestroyedMark{withdraw(at + 60), mark(at), mark(at + 120)}, 1},
		"a tie":                   {[]DestroyedMark{mark(at), withdraw(at)}, 0},
		"a withdrawal alone":      {[]DestroyedMark{withdraw(at)}, 0},
		"an older withdrawal":     {[]DestroyedMark{withdraw(at), mark(at + 60)}, 1},
		"a tie under a later one": {[]DestroyedMark{mark(at), withdraw(at), mark(at + 60)}, 1},
	} {
		got, _ := VerifyDestroyedMarks(tc.marks, check(s))
		if len(got) != tc.want {
			t.Errorf("%s: %d counted, want %d", name, len(got), tc.want)
		}
	}
}

// The source count: verified marks take their members out of the group, and
// nothing else does.
func TestCountSourceWithMarks(t *testing.T) {
	s := newSigner(t)
	at := tLostAt.Unix() + 3600
	paris := s.mark(t, statement("10.0.0.1:54304", "paris-54304", at), nil)
	montreal := s.mark(t, statement("10.0.0.2:54304", "montreal-54304", at+60), nil)
	dir := func(marks ...DestroyedMark) *api.VaultDirectory {
		d := &api.VaultDirectory{ID: tGroup, Name: "prod-v0.44.0", Threshold: 2,
			Members: []api.VaultMember{{ID: "c", Endpoint: "10.0.0.3:54304"}, {ID: "d", Endpoint: "10.0.0.4:54304"}},
			Lost:    []api.VaultMember{{ID: "a", Endpoint: "10.0.0.1:54304", LostAt: tLostAt}, {ID: "b", Endpoint: "10.0.0.2:54304", LostAt: tLostAt}},
		}
		for _, m := range marks {
			d.DestroyedMarks = append(d.DestroyedMarks, api.DestroyedMark{Statement: m.Statement, ApprovalToken: m.ApprovalToken})
		}
		return d
	}
	owner := vault.KeyPolicy{}
	owner.Principals.Owner.Oidc = &vault.OidcPrincipal{Issuer: tIssuer, Sub: tOwner}
	src := func(d *api.VaultDirectory, issuer string) (*SourceGroup, *[]string, *int) {
		var refused []string
		told := 0
		return &SourceGroup{Dir: d, Issuer: issuer, Audience: tAudience,
			Keys:   func(context.Context) (TokenVerifier, error) { return s.ks.VerifySigned, nil },
			Report: func(_ []DestroyedMember, r []string) { refused = append(refused, r...) },
			Tell:   func(*api.VaultDirectory) { told++ },
			Now:    func() time.Time { return tNow },
		}, &refused, &told
	}
	ctx := context.Background()

	g, _, told := src(dir(paris, montreal), tIssuer)
	if err := countSource(ctx, g, owner); err != nil || *told != 1 {
		t.Fatalf("2 of 4 with 2 destroyed: %v (told %d)", err, *told)
	}
	// One destroyed: 2 of the 3 counted members are a strict majority.
	g, _, _ = src(dir(paris), tIssuer)
	if err := countSource(ctx, g, owner); err != nil {
		t.Fatalf("2 of 3 counted: %v", err)
	}
	g, _, _ = src(dir(), tIssuer)
	if err := countSource(ctx, g, owner); !errors.Is(err, api.ErrTooFewLiveMembers) {
		t.Fatalf("no marks: %v", err)
	}
	// The key's owner at another identity provider: no mark counts.
	g, refused, _ := src(dir(paris, montreal), "https://other.example")
	if err := countSource(ctx, g, owner); !errors.Is(err, api.ErrTooFewLiveMembers) || len(*refused) != 1 {
		t.Fatalf("another issuer: %v %v", err, *refused)
	}
	// A key owned by no OIDC subject: no mark counts.
	g, refused, _ = src(dir(paris, montreal), tIssuer)
	if err := countSource(ctx, g, vault.KeyPolicy{}); !errors.Is(err, api.ErrTooFewLiveMembers) || len(*refused) != 1 {
		t.Fatalf("no owner: %v %v", err, *refused)
	}
	// Forged marks: their members stay in the count.
	forge := func(m DestroyedMark) DestroyedMark {
		m.ApprovalToken = m.ApprovalToken[:len(m.ApprovalToken)-4] + "AAAA"
		return m
	}
	g, refused, _ = src(dir(forge(paris), forge(montreal)), tIssuer)
	if err := countSource(ctx, g, owner); !errors.Is(err, api.ErrTooFewLiveMembers) || len(*refused) != 2 {
		t.Fatalf("forged: %v %v", err, *refused)
	}
	// A group of 5 with 3 lost: one verified mark leaves 2 of 4, refused;
	// the count is the destroyed members', never the marks'.
	five := dir(paris)
	five.Members = append(five.Members, api.VaultMember{ID: "e", Endpoint: "10.0.0.5:54304"})
	five.Members = five.Members[:2]
	five.Lost = append(five.Lost, api.VaultMember{ID: "e", Endpoint: "10.0.0.5:54304", LostAt: tLostAt})
	g, _, _ = src(five, tIssuer)
	if err := countSource(ctx, g, owner); !errors.Is(err, api.ErrTooFewLiveMembers) {
		t.Fatalf("2 of 4 counted: %v", err)
	}
	// A group with no lost member is not touched, marks or not.
	d := dir(paris)
	d.Lost = nil
	g, _, told = src(d, tIssuer)
	if err := countSource(ctx, g, owner); err != nil || *told != 0 {
		t.Fatalf("no lost member: %v", err)
	}
}

