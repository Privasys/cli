// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/Privasys/enclave-vaults-client/go/vault"

	"github.com/Privasys/cli/internal/api"
)

// RetireMember is a member that still holds the release to retire, and where.
type RetireMember struct {
	Endpoint string
	Index    uint32
}

// RetirePlan is what retiring one release of a key needs: which members still
// hold it (and at which index, which can differ between members), which no
// longer do, and the one policy version every member left to change shares,
// which the approval binds.
type RetirePlan struct {
	Release  KeyRelease
	ToRetire []RetireMember
	Done     []string
	Version  uint32
	// Current is the policy of a member left to change: its rules decide the
	// approval, and its enclaves are shown.
	Current  json.RawMessage
	Releases []KeyRelease
}

var (
	digestSelector = regexp.MustCompile(`^[0-9a-f]{64}$`)
	indexSelector  = regexp.MustCompile(`^[0-9]{1,4}$`)
)

// PlanRetireTee plans retiring the release sel names, from every member's
// policy. sel is the release's profile digest (64 lowercase hex), or its
// index; an index is accepted only while every member holds the same
// enclaves, so a retry after a partial retire names the release by digest.
// Each member's index is found from its own policy, by digest. Nothing is
// planned when the members left to change disagree on their enclaves or
// policy version (one approval binds one version), or when the vault would
// refuse: the last enclave, or a key whose rules name an enclave by index.
func PlanRetireTee(members []MemberPolicy, sel string) (RetirePlan, error) {
	if len(members) == 0 {
		return RetirePlan{}, errors.New("no vault holds the key")
	}
	sel = strings.ToLower(strings.TrimSpace(sel))
	lists := make([][]KeyRelease, len(members))
	for i, m := range members {
		rs, err := Releases(m.Raw)
		if err != nil {
			return RetirePlan{}, fmt.Errorf("%s: %w", m.Endpoint, err)
		}
		lists[i] = rs
	}
	var digest string
	switch {
	case digestSelector.MatchString(sel):
		digest = sel
	case indexSelector.MatchString(sel):
		for i := 1; i < len(lists); i++ {
			if !sameDigests(lists[0], lists[i]) {
				return RetirePlan{}, fmt.Errorf("the vaults hold different enclaves for this key (%s and %s differ), so an index is ambiguous; name the release by its profile digest",
					members[0].Endpoint, members[i].Endpoint)
			}
		}
		n, _ := strconv.Atoi(sel)
		if n >= len(lists[0]) {
			return RetirePlan{}, fmt.Errorf("the key has %d enclaves; there is no enclave %d", len(lists[0]), n)
		}
		digest = lists[0][n].Digest
	default:
		return RetirePlan{}, fmt.Errorf("--tee %q is neither an enclave index nor a 64-hex profile digest", sel)
	}

	var p RetirePlan
	var left []int // indexes into members still holding the release
	for i, m := range members {
		at := -1
		for _, r := range lists[i] {
			if r.Digest != digest {
				continue
			}
			if at >= 0 {
				return RetirePlan{}, fmt.Errorf("%s holds the release %s twice; nothing was changed", m.Endpoint, short(digest))
			}
			at = r.Index
		}
		if at < 0 {
			p.Done = append(p.Done, m.Endpoint)
			continue
		}
		p.ToRetire = append(p.ToRetire, RetireMember{Endpoint: m.Endpoint, Index: uint32(at)})
		p.Release = lists[i][at]
		left = append(left, i)
	}
	if len(left) == 0 {
		if !digestSelector.MatchString(sel) {
			return RetirePlan{}, errors.New("no vault holds that release")
		}
		return p, nil
	}
	first := left[0]
	p.Version, p.Current, p.Releases = members[first].Version, members[first].Raw, lists[first]
	for _, i := range left[1:] {
		if members[i].Version != p.Version || !sameDigests(lists[i], lists[first]) {
			return RetirePlan{}, fmt.Errorf("the vaults left to change disagree on the key (%s at v%d, %s at v%d); nothing was changed",
				members[first].Endpoint, p.Version, members[i].Endpoint, members[i].Version)
		}
	}
	// A member that no longer holds the release must hold exactly the others:
	// anything else is not a partial retire of this release.
	for _, ep := range p.Done {
		for i, m := range members {
			if m.Endpoint == ep && !sameDigests(lists[i], without(lists[first], digest)) {
				return RetirePlan{}, fmt.Errorf("%s holds neither this key's enclaves nor them less the release; nothing was changed", ep)
			}
		}
	}
	if err := checkRetire(p.Current, len(p.Releases)); err != nil {
		return RetirePlan{}, err
	}
	return p, nil
}

// checkRetire mirrors the vault's check_retire: never the last enclave, and
// only a key whose rules name no enclave by index.
func checkRetire(raw json.RawMessage, n int) error {
	if n <= 1 {
		return errors.New("the last enclave of a key is never retired")
	}
	var kp vault.KeyPolicy
	if err := json.Unmarshal(raw, &kp); err != nil {
		return fmt.Errorf("the key's policy: %w", err)
	}
	for _, r := range kp.Operations {
		for _, ref := range r.Principals {
			if ref.Tee != nil {
				return errors.New("a key whose rules name an enclave by index cannot retire one")
			}
		}
	}
	return nil
}

func sameDigests(a, b []KeyRelease) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Digest != b[i].Digest {
			return false
		}
	}
	return true
}

func without(rs []KeyRelease, digest string) []KeyRelease {
	var out []KeyRelease
	for _, r := range rs {
		if r.Digest != digest {
			out = append(out, r)
		}
	}
	return out
}

func short(s string) string {
	if len(s) > 16 {
		return s[:16]
	}
	return s
}

// RetireApproval is the owner's binding v2 approval of retiring the release:
// op retire_tee, target its profile digest, bound to the policy version the
// members left to change share.
func RetireApproval(handle string, p RetirePlan, ids []PinnedIdentity, audience string, context map[string]string) (ApprovalV2, error) {
	a := ApprovalV2{Operation: vault.BindRetireTee, Handle: handle, Target: p.Release.Digest,
		PolicyVersion: uint64(p.Version), Identities: ids, Audience: audience, Context: context}
	return a, a.check()
}

// ApplyRetireTee sends RetireTee to each member left to change, at that
// member's own index, and returns each member's error (nil when it took it).
// A member whose enclave at that index is not the approved release refuses:
// the vault recomputes the digest it is asked to retire.
func ApplyRetireTee(ctx context.Context, d *api.VaultDirectory, attTok, handle string, p RetirePlan, a DirectApproval) map[string]error {
	out := map[string]error{}
	verify, err := verifyPolicy(d.MRENCLAVE, d.AttestationServer, attTok)
	for _, m := range p.ToRetire {
		if err != nil {
			out[m.Endpoint] = err
			continue
		}
		c, derr := dialVault(ctx, vaultReg(m.Endpoint), vault.DialOptions{VaultPolicy: verify,
			AuthToken: staticToken(a.Bearer), BindingMembers: a.BindingMembers})
		if derr != nil {
			out[m.Endpoint] = derr
			continue
		}
		uctx := ctx
		if len(a.Approvals) > 0 {
			uctx = vault.WithApprovals(uctx, a.Approvals)
		}
		_, rerr := c.RetireTee(uctx, handle, m.Index)
		out[m.Endpoint] = retireError(rerr)
		c.Close()
	}
	return out
}

// ErrRetireUnsupported is a member whose vault release predates RetireTee.
var ErrRetireUnsupported = errors.New("this vault group's release does not support retiring a release yet")

// retireError names the refusal of a vault release that predates RetireTee:
// the enclave answers a request it does not know by echoing it back, which
// the client reads as an unexpected response.
func retireError(err error) error {
	if errors.Is(err, vault.ErrUnexpectedResponse) {
		return ErrRetireUnsupported
	}
	return err
}
