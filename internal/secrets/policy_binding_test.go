// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/enclave-vaults-client/go/vault"
)

// A step-up rule covering the operation means binding v2, whatever binding it
// names; no step-up rule means no approval; a binding above 2 is refused.
func TestBindingVersion(t *testing.T) {
	rule := func(binding uint8, ops ...vault.Operation) vault.OperationRule {
		return vault.OperationRule{Ops: ops, Requires: []vault.Condition{{OidcStepUp: &vault.OidcStepUpCond{OperationBound: true, Binding: binding}}}}
	}
	plain := vault.OperationRule{Ops: []vault.Operation{vault.OpWrap}}
	for name, c := range map[string]struct {
		rules []vault.OperationRule
		op    vault.Operation
		want  int
		err   bool
	}{
		"v2":               {[]vault.OperationRule{rule(2, vault.OpExportKey, vault.OpDeleteKey)}, vault.OpExportKey, 2, false},
		"no binding named": {[]vault.OperationRule{rule(0, vault.OpExportKey)}, vault.OpExportKey, 2, false},
		"binding 1 named":  {[]vault.OperationRule{rule(1, vault.OpExportKey)}, vault.OpExportKey, 2, false},
		"no step-up":       {[]vault.OperationRule{plain}, vault.OpWrap, 0, false},
		"another op":       {[]vault.OperationRule{rule(2, vault.OpDeleteKey)}, vault.OpExportKey, 0, false},
		"two rules":        {[]vault.OperationRule{rule(2, vault.OpExportKey), rule(0, vault.OpExportKey)}, vault.OpExportKey, 2, false},
		"unknown":          {[]vault.OperationRule{rule(3, vault.OpExportKey)}, vault.OpExportKey, 0, true},
	} {
		got, err := BindingVersion(vault.KeyPolicy{Operations: c.rules}, c.op)
		if (err != nil) != c.err || got != c.want {
			t.Errorf("%s: got %d, %v", name, got, err)
		}
	}
}

// A key whose vaults are not named has no readable policy: that is an error,
// never a guess at the approval it needs.
func TestKeyApprovalWithoutVaultsIsAnError(t *testing.T) {
	_, _, _, err := KeyApproval(context.Background(), KeyTarget{Handle: "users/x/k"}, vault.OpExportKey)
	if !errors.Is(err, ErrPolicyUnreadable) {
		t.Fatalf("err = %v", err)
	}
}

// A member the directory does not mark lost stays in the list, so one that
// cannot be reached fails the identity read: it is waited for and retried,
// never dropped on a failed dial.
func TestUnreachableMemberFailsTheIdentityRead(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gone := ln.Addr().String()
	ln.Close() // nothing listens there now
	_, err = ConstellationIdentities(ctx, []string{gone}, strings.Repeat("ab", 32), "https://as.example", "tok")
	if err == nil || !strings.Contains(err.Error(), gone) {
		t.Fatalf("an unreachable member was passed by: %v", err)
	}
}
