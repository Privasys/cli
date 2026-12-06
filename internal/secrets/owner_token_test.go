// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"context"
	"encoding/base64"
	"testing"

	"github.com/Privasys/enclave-vaults-client/go/vault"
)

func jwtFor(sub string) string {
	return "e30." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"`+sub+`"}`)) + ".sig"
}

func TestWithOwnerToken(t *testing.T) {
	ctx := context.Background()
	own := func(sub string) func(context.Context, string) (string, error) {
		return func(_ context.Context, aud string) (string, error) {
			if aud != "aud-1" {
				t.Errorf("audience %q", aud)
			}
			return jwtFor(sub), nil
		}
	}
	addr := VaultAddressing{Audience: "aud-1", OwnerTokenRequired: true}

	var opts vault.DialOptions
	if err := withOwnerToken(ctx, VaultCreateParams{Sub: "me"}, VaultAddressing{}, &opts); err != nil || opts.AuthToken != nil {
		t.Fatal("a key without providers must send no token")
	}
	if err := withOwnerToken(ctx, VaultCreateParams{Sub: "me", OwnerToken: own("me")}, addr, &opts); err != nil || opts.AuthToken == nil {
		t.Fatalf("the owner's token: %v", err)
	}
	opts = vault.DialOptions{}
	if err := withOwnerToken(ctx, VaultCreateParams{Sub: "me", OwnerToken: own("someone-else")}, addr, &opts); err == nil || opts.AuthToken != nil {
		t.Fatal("another person's token was sent")
	}
	if err := withOwnerToken(ctx, VaultCreateParams{Sub: "me"}, addr, &opts); err == nil {
		t.Fatal("a command that cannot ask for the token went on")
	}
	if err := withOwnerToken(ctx, VaultCreateParams{Sub: "me", OwnerToken: own("me")}, VaultAddressing{OwnerTokenRequired: true}, &opts); err == nil {
		t.Fatal("no audience was accepted")
	}
}
