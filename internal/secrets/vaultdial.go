// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"

	ratls "enclave-os-mini/clients/go/ratls"
	vault "github.com/Privasys/enclave-vaults-client/go/vault"

	"github.com/Privasys/cli/internal/vaultrelease"
)

// These are the only ways the CLI dials a vault (TestVaultDialsGoThroughVaultdial
// checks it). Each one:
//   - refuses, before dialling, a vault build that is not a published vault
//     release of this run's platform (vaultrelease.Check): the MRENCLAVE the
//     control plane, a record or a flag names is never trusted on its own;
//   - requires the hybrid post-quantum key exchange, which every vault
//     runtime offers.

// vaultBuildCheck is vaultrelease.Check; a test may stand in for GitHub.
var vaultBuildCheck = vaultrelease.Check

// errVaultPolicy: a vault dial without an SGX MRENCLAVE pin is refused.
var errVaultPolicy = errors.New("a vault is dialled only with an SGX policy that pins its MRENCLAVE")

// checkVaultBuild refuses opts unless they pin a published vault build.
func checkVaultBuild(ctx context.Context, opts vault.DialOptions) error {
	p := opts.VaultPolicy
	if p == nil || p.TEE != ratls.TeeTypeSGX || len(p.MRENCLAVE) != 32 {
		return errVaultPolicy
	}
	if _, err := vaultBuildCheck(ctx, hex.EncodeToString(p.MRENCLAVE)); err != nil {
		return fmt.Errorf("%w; nothing was sent", err)
	}
	return nil
}

// dialVault is vault.Dial for a published vault build, with the hybrid group
// required.
func dialVault(ctx context.Context, reg vault.VaultRegistration, opts vault.DialOptions) (*vault.Client, error) {
	if err := checkVaultBuild(ctx, opts); err != nil {
		return nil, err
	}
	opts.KeyExchange = ratls.KeyExchangeRequireHybrid
	return vault.Dial(ctx, reg, opts)
}

// newStaticConstellation is vault.NewStaticConstellation for a published vault
// build, with the hybrid group required on each dial.
func newStaticConstellation(ctx context.Context, endpoints []string, opts vault.DialOptions) (*vault.Constellation, error) {
	if err := checkVaultBuild(ctx, opts); err != nil {
		return nil, err
	}
	opts.KeyExchange = ratls.KeyExchangeRequireHybrid
	return vault.NewStaticConstellation(endpoints, opts), nil
}
