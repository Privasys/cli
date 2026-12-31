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

	cliratls "github.com/Privasys/cli/internal/ratls"
	"github.com/Privasys/cli/internal/vaultrelease"
)

// These are the only ways the CLI dials a vault (TestVaultDialsGoThroughVaultdial
// checks it). Each one:
//   - refuses, before dialling, a vault build that is not a published vault
//     release of this run's platform (vaultrelease.Check): the MRENCLAVE the
//     control plane, a record or a flag names is never trusted on its own;
//   - accepts the production platform's vaults only, or the test platform's
//     too when the run is for that platform;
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

// checkedOptions are opts for a dial, once they pin a published vault build,
// with the hybrid group required and the machines of this run's platform.
func checkedOptions(ctx context.Context, opts vault.DialOptions) (vault.DialOptions, error) {
	if err := checkVaultBuild(ctx, opts); err != nil {
		return vault.DialOptions{}, err
	}
	opts.KeyExchange = ratls.KeyExchangeRequireHybrid
	opts.AcceptDevelopmentFleet = vaultrelease.TestPlatform()
	opts.Connect = cliratls.Dial
	return opts, nil
}

// dialVault is vault.Dial with checkedOptions.
func dialVault(ctx context.Context, reg vault.VaultRegistration, opts vault.DialOptions) (*vault.Client, error) {
	opts, err := checkedOptions(ctx, opts)
	if err != nil {
		return nil, err
	}
	return vault.Dial(ctx, reg, opts)
}

// reshareThresholdKey is vault.ReshareThresholdKey with checkedOptions for the
// key's current vaults and for the new ones.
func reshareThresholdKey(ctx context.Context, p vault.ReshareParams) (*vault.ThresholdKey, error) {
	var err error
	if p.HomeDial, err = checkedOptions(ctx, p.HomeDial); err != nil {
		return nil, err
	}
	if p.TargetDial, err = checkedOptions(ctx, p.TargetDial); err != nil {
		return nil, err
	}
	return vault.ReshareThresholdKey(ctx, p)
}

// newStaticConstellation is vault.NewStaticConstellation with checkedOptions on
// each dial.
func newStaticConstellation(ctx context.Context, endpoints []string, opts vault.DialOptions) (*vault.Constellation, error) {
	opts, err := checkedOptions(ctx, opts)
	if err != nil {
		return nil, err
	}
	return vault.NewStaticConstellation(endpoints, opts), nil
}
