// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Privasys/enclave-vaults-client/go/vault"

	"github.com/Privasys/cli/internal/api"
)

// ErrNotExportable: no person may export the key; only the app's own enclave
// reads it.
var ErrNotExportable = errors.New("this app's key is not exportable: only the app's own enclave can read it. " +
	"Exportable is chosen when the app is created ('apps create --exportable') and is locked with the key; " +
	"to export, the app moves onto a new key that is exportable")

// ErrNotExporter: people may export the key, and the caller is provably not
// one of them.
var ErrNotExporter = errors.New("you are not an exporter of this key: its owner and the members the owner chose can export it")

// CheckExport reads the key's policy from every member of d over pinned
// RA-TLS and says, before any approval is asked, whether the caller can
// export it: ErrNotExportable when no person holds ExportKey, ErrNotExporter
// when the caller is provably none of those who do. It is a courtesy: the
// vaults decide. A policy that cannot be read or parsed returns that error,
// and the caller goes on to the export, where the vaults answer.
func CheckExport(ctx context.Context, d *api.VaultDirectory, tok, attTok, handle, issuer, sub string) error {
	raw, _, err := carriedPolicy(ctx, d, tok, attTok, handle)
	if err != nil {
		return err
	}
	var p vault.KeyPolicy
	if err := json.Unmarshal(raw, &p); err != nil {
		return fmt.Errorf("read the key's policy: %w", err)
	}
	return ExportCheck(p, issuer, sub)
}

// ExportCheck is CheckExport on a policy already read. Only a certain answer
// refuses: an enclave is AnyTee, a Tee, or a manager or auditor that is a
// Tee profile; everyone else is a person. A person principal the CLI cannot
// match (a role, which the vault reads from a claim it is configured with, a
// holder, a security key, an unknown form) leaves the answer to the vaults.
func ExportCheck(p vault.KeyPolicy, issuer, sub string) error {
	at := func(list []vault.Principal, i *uint32) *vault.Principal {
		if i == nil || int(*i) >= len(list) {
			return nil
		}
		return &list[*i]
	}
	isEnclave := func(pr *vault.Principal) bool {
		return pr != nil && pr.Tee != nil && pr.Oidc == nil && pr.Holder == nil && pr.Credential == nil
	}
	person, unsure := false, false
	for _, rule := range p.Operations {
		exports := false
		for _, op := range rule.Ops {
			if op == vault.OpExportKey {
				exports = true
			}
		}
		if !exports {
			continue
		}
		for _, ref := range rule.Principals {
			var pr *vault.Principal
			switch {
			case ref.AnyTee, ref.Tee != nil:
				continue
			case ref.Owner:
				pr = &p.Principals.Owner
			case ref.Manager != nil:
				pr = at(p.Principals.Managers, ref.Manager)
			case ref.Auditor != nil:
				pr = at(p.Principals.Auditors, ref.Auditor)
			}
			if isEnclave(pr) {
				continue
			}
			person = true
			switch {
			case pr == nil || pr.Oidc == nil || pr.Oidc.Sub == "" || pr.Holder != nil || pr.Credential != nil:
				unsure = true
			case pr.Oidc.Sub == sub && (pr.Oidc.Issuer == "" || pr.Oidc.Issuer == issuer):
				return nil
			}
		}
	}
	switch {
	case !person:
		return ErrNotExportable
	case unsure:
		return nil
	}
	return ErrNotExporter
}

// ExportPrecheck runs CheckExport against an app's export target. refusal is
// ErrNotExportable or ErrNotExporter, and the export must stop. unread is any
// other failure to read the rules: the export goes on, and the vaults decide.
func ExportPrecheck(ctx context.Context, t *api.VaultExportTarget, tok, attTok, issuer, sub string) (refusal, unread error) {
	d := &api.VaultDirectory{MRENCLAVE: t.MRENCLAVE, AttestationServer: t.AttestationServer,
		Endpoints: t.Endpoints, OIDCAudience: t.OIDCAudience}
	err := CheckExport(ctx, d, tok, attTok, t.Handle, issuer, sub)
	if errors.Is(err, ErrNotExportable) || errors.Is(err, ErrNotExporter) {
		return err, nil
	}
	return nil, err
}
