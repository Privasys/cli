// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	ratls "enclave-os-mini/clients/go/ratls"
	vault "github.com/Privasys/enclave-vaults-client/go/vault"

	"github.com/Privasys/cli/internal/vaultrelease"
)

// No file of the CLI dials a vault but through vaultdial.go, which checks the
// vault build and requires the hybrid post-quantum key exchange.
func TestVaultDialsGoThroughVaultdial(t *testing.T) {
	direct := regexp.MustCompile(`\bvault\.(Dial|NewStaticConstellation|NewConstellation|ReshareThresholdKey)\(`)
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); n == ".git" || n == "node_modules" || n == "dist" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") || filepath.Base(p) == "vaultdial.go" {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if loc := direct.FindIndex(b); loc != nil {
			t.Errorf("%s dials a vault directly at byte %d: use dialVault, newStaticConstellation or reshareThresholdKey", p, loc[0])
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// The wrappers check the vault build before anything is dialled, and refuse a
// dial with no SGX MRENCLAVE pin.
func TestVaultDialsRefuseAnUntrustedBuild(t *testing.T) {
	saved := vaultBuildCheck
	t.Cleanup(func() { vaultBuildCheck = saved })
	var asked []string
	refuse := errors.New("not published")
	vaultBuildCheck = func(_ context.Context, m string) (string, error) {
		asked = append(asked, m)
		return "", refuse
	}
	ctx := context.Background()
	mre := make([]byte, 32)
	mre[0] = 0xab
	pinned := vault.DialOptions{VaultPolicy: &ratls.VerificationPolicy{TEE: ratls.TeeTypeSGX, MRENCLAVE: mre}}

	// 127.0.0.1:1 would refuse a connection: an error other than the check's
	// would show the dial was attempted.
	if _, err := dialVault(ctx, vaultReg("127.0.0.1:1"), pinned); !errors.Is(err, refuse) {
		t.Fatalf("dialVault: %v", err)
	}
	if _, err := newStaticConstellation(ctx, []string{"127.0.0.1:1"}, pinned); !errors.Is(err, refuse) {
		t.Fatalf("newStaticConstellation: %v", err)
	}
	if _, err := reshareThresholdKey(ctx, vault.ReshareParams{HomeDial: pinned, TargetDial: pinned}); !errors.Is(err, refuse) {
		t.Fatalf("reshareThresholdKey: %v", err)
	}
	if len(asked) != 3 || asked[0] != "ab"+strings.Repeat("00", 31) {
		t.Fatalf("checked %q", asked)
	}

	for name, opts := range map[string]vault.DialOptions{
		"no policy": {},
		"TDX":       {VaultPolicy: &ratls.VerificationPolicy{TEE: ratls.TeeTypeTDX, MRENCLAVE: mre}},
		"no pin":    {VaultPolicy: &ratls.VerificationPolicy{TEE: ratls.TeeTypeSGX}},
	} {
		if _, err := dialVault(ctx, vaultReg("127.0.0.1:1"), opts); !errors.Is(err, errVaultPolicy) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A renewal checks the new vaults too, before it dials the old ones.
	vaultBuildCheck = func(_ context.Context, m string) (string, error) {
		if strings.HasPrefix(m, "ab") {
			return "published", nil
		}
		return "", refuse
	}
	other := vault.DialOptions{VaultPolicy: &ratls.VerificationPolicy{TEE: ratls.TeeTypeSGX, MRENCLAVE: make([]byte, 32)}}
	if _, err := reshareThresholdKey(ctx, vault.ReshareParams{HomeDial: pinned, TargetDial: other}); !errors.Is(err, refuse) {
		t.Fatalf("reshareThresholdKey to an unpublished build: %v", err)
	}
	if len(asked) != 3 {
		t.Fatal("an unpinned dial reached the build check")
	}
}

// A vault dial accepts the test platform's machines only in a run for that
// platform; a production, private or unset one does not.
func TestVaultDialsAcceptTheRunsPlatform(t *testing.T) {
	saved := vaultBuildCheck
	t.Cleanup(func() { vaultBuildCheck = saved; vaultrelease.UseNone() })
	vaultBuildCheck = func(context.Context, string) (string, error) { return "published", nil }
	pinned := vault.DialOptions{VaultPolicy: &ratls.VerificationPolicy{TEE: ratls.TeeTypeSGX, MRENCLAVE: make([]byte, 32)}}
	for _, c := range []struct {
		name string
		use  func()
		want bool
	}{
		{"test", vaultrelease.UseTest, true}, {"production", vaultrelease.UseProduction, false}, {"none", vaultrelease.UseNone, false},
	} {
		c.use()
		opts, err := checkedOptions(context.Background(), pinned)
		if err != nil || opts.AcceptDevelopmentFleet != c.want || opts.KeyExchange != ratls.KeyExchangeRequireHybrid || opts.Connect == nil {
			t.Errorf("%s: %+v, %v", c.name, opts, err)
		}
	}
}

// The wrappers use the real check unless a test stands in for it, and with no
// platform source it refuses.
func TestVaultDialsUseTheReleaseCheck(t *testing.T) {
	vaultrelease.UseNone()
	mre := make([]byte, 32)
	opts := vault.DialOptions{VaultPolicy: &ratls.VerificationPolicy{TEE: ratls.TeeTypeSGX, MRENCLAVE: mre}}
	if _, err := dialVault(context.Background(), vaultReg("127.0.0.1:1"), opts); !errors.Is(err, vaultrelease.ErrNoSource) {
		t.Fatalf("got %v", err)
	}
}
