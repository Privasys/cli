// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"context"

	ratls "enclave-os-mini/clients/go/ratls"
	vault "github.com/Privasys/enclave-vaults-client/go/vault"
)

// Every vault connection of the CLI requires the hybrid post-quantum key
// exchange: every vault runtime offers it. These are the only ways this
// package dials a vault (TestVaultDialsRequireTheHybridGroup checks it).

// dialVault is vault.Dial with the hybrid group required.
func dialVault(ctx context.Context, reg vault.VaultRegistration, opts vault.DialOptions) (*vault.Client, error) {
	opts.KeyExchange = ratls.KeyExchangeRequireHybrid
	return vault.Dial(ctx, reg, opts)
}

// newStaticConstellation is vault.NewStaticConstellation with the hybrid
// group required on each dial.
func newStaticConstellation(endpoints []string, opts vault.DialOptions) *vault.Constellation {
	opts.KeyExchange = ratls.KeyExchangeRequireHybrid
	return vault.NewStaticConstellation(endpoints, opts)
}

// newConstellation is vault.NewConstellation with the hybrid group required
// on each dial.
func newConstellation(reg *vault.RegistryClient, opts vault.DialOptions) *vault.Constellation {
	opts.KeyExchange = ratls.KeyExchangeRequireHybrid
	return vault.NewConstellation(reg, opts)
}
