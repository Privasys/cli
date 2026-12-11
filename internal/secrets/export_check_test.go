// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"errors"
	"testing"

	"github.com/Privasys/enclave-vaults-client/go/vault"
)

func TestExportCheck(t *testing.T) {
	const iss, owner = "https://privasys.id", "owner-sub"
	one := uint32(1)
	zero := uint32(0)
	base := func(rules ...vault.OperationRule) vault.KeyPolicy {
		return vault.KeyPolicy{
			Principals: vault.PrincipalSet{
				Owner: vault.Principal{Oidc: &vault.OidcPrincipal{Issuer: iss, Sub: owner}},
				Managers: []vault.Principal{
					{Oidc: &vault.OidcPrincipal{Issuer: iss, RequiredRoles: []string{"aud:app:01:approver"}}},
					{Oidc: &vault.OidcPrincipal{Issuer: iss, RequiredRoles: []string{"aud:app:01:exporter"}}},
				},
				Tees: []vault.Principal{{Tee: &vault.AttestationProfile{Name: "app"}}},
			},
			Operations: append([]vault.OperationRule{
				{Ops: []vault.Operation{vault.OpExportKey}, Principals: []vault.PrincipalRef{{AnyTee: true}}},
				{Ops: []vault.Operation{vault.OpPromoteProfile}, Principals: []vault.PrincipalRef{{Owner: true}, {Manager: &zero}}},
			}, rules...),
		}
	}
	export := func(refs ...vault.PrincipalRef) vault.OperationRule {
		return vault.OperationRule{Ops: []vault.Operation{vault.OpExportKey}, Principals: refs}
	}
	for _, c := range []struct {
		name   string
		policy vault.KeyPolicy
		sub    string
		want   error
	}{
		{"enclave only (the new default)", base(), owner, ErrNotExportable},
		{"enclave only, by Tee index", base(export(vault.PrincipalRef{Tee: &zero})), owner, ErrNotExportable},
		{"promote by owner does not export", base(), "someone", ErrNotExportable},
		{"owner on the old rules", base(export(vault.PrincipalRef{Owner: true})), owner, nil},
		{"not the owner on the old rules", base(export(vault.PrincipalRef{Owner: true})), "member", ErrNotExporter},
		{"owner on an exportable key", base(export(vault.PrincipalRef{Owner: true}, vault.PrincipalRef{Manager: &one})), owner, nil},
		{"a member: the role is the vaults' to judge", base(export(vault.PrincipalRef{Owner: true}, vault.PrincipalRef{Manager: &one})), "member", nil},
		{"a manager index out of range", base(export(vault.PrincipalRef{Manager: &[]uint32{7}[0]})), "member", nil},
	} {
		if got := ExportCheck(c.policy, iss, c.sub); !errors.Is(got, c.want) || (c.want == nil && got != nil) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// The same sub at another issuer is not the owner.
func TestExportCheckIssuer(t *testing.T) {
	p := vault.KeyPolicy{
		Principals: vault.PrincipalSet{Owner: vault.Principal{Oidc: &vault.OidcPrincipal{Issuer: "https://privasys.id", Sub: "s"}}},
		Operations: []vault.OperationRule{{Ops: []vault.Operation{vault.OpExportKey}, Principals: []vault.PrincipalRef{{Owner: true}}}},
	}
	if err := ExportCheck(p, "https://other.example", "s"); !errors.Is(err, ErrNotExporter) {
		t.Fatalf("got %v", err)
	}
}
