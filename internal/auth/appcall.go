// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package auth

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

// App credential modes for a direct app call: what the CLI presents to the app
// as the caller's own credential. Neither is ever the platform token.
const (
	// AppCredToken: an access token the identity provider issues for the app
	// itself (audience "app:<id>"), for the signed-in person.
	AppCredToken = "app"
	// AppCredAPIKey: an account API key from PRIVASYS_APP_API_KEY.
	AppCredAPIKey = "api-key"
)

// EnvAppAPIKey holds the API key `--auth api-key` presents. It is read from
// the environment only, never from a flag, so it stays out of shell history.
const EnvAppAPIKey = "PRIVASYS_APP_API_KEY"

// AppAudience is the audience of a token issued for an app itself: "app:"
// and the app id as 32 lowercase hex digits, without dashes.
func AppAudience(appID string) (string, error) {
	id := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(appID), "-", ""))
	if b, err := hex.DecodeString(id); err != nil || len(b) != 16 {
		return "", fmt.Errorf("%q is not an app id", appID)
	}
	return "app:" + id, nil
}

// AppCredential returns the credential a direct call to appID presents for
// mode (AppCredToken or AppCredAPIKey). A token is checked to be for the
// app's audience and for no platform audience, so the platform token never
// goes to an app this way, even when PRIVASYS_ACCESS_TOKEN holds one.
func AppCredential(ctx context.Context, issuer, appID, mode string) (string, error) {
	switch mode {
	case AppCredAPIKey:
		k := strings.TrimSpace(os.Getenv(EnvAppAPIKey))
		if k == "" {
			return "", fmt.Errorf("--auth api-key reads the key from %s, which is empty", EnvAppAPIKey)
		}
		return k, nil
	case AppCredToken:
	default:
		return "", fmt.Errorf("unknown app credential %q (app | api-key)", mode)
	}
	aud, err := AppAudience(appID)
	if err != nil {
		return "", err
	}
	tok, err := AccessTokenForAudience(ctx, issuer, aud)
	if err != nil {
		return "", fmt.Errorf("a token for the app (%s): %w", aud, err)
	}
	if err := checkAppToken(tok, aud); err != nil {
		return "", err
	}
	return tok, nil
}

// checkAppToken refuses a token that is not for want, or that is also for a
// platform audience.
func checkAppToken(tok, want string) error {
	claims, err := Claims(tok)
	if err != nil {
		return fmt.Errorf("the token for the app cannot be read: %w", err)
	}
	var auds []string
	switch a := claims["aud"].(type) {
	case string:
		auds = []string{a}
	case []interface{}:
		for _, v := range a {
			if s, ok := v.(string); ok {
				auds = append(auds, s)
			}
		}
	}
	found := false
	for _, a := range auds {
		if isPlatformAudience(a) {
			return errors.New("the token for the app is also a platform token; nothing was sent (unset PRIVASYS_ACCESS_TOKEN, or pass the app's own token with --token)")
		}
		if a == want {
			found = true
		}
	}
	if !found {
		return fmt.Errorf("the token is not for %s (its audience is %v); nothing was sent", want, auds)
	}
	return nil
}
