// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package auth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/Privasys/cli/internal/idphttp"
)

// ErrNoSession: this run's credential is not a sign-in the identity provider
// can end (a token or service key from the environment, a service account, or
// a sign-in older than per-session ids).
var ErrNoSession = errors.New("no session at the identity provider to end")

// RevokeSession ends this run's platform sign-in at the issuer, so its refresh
// token is refused from then on. It mints a fresh access token from the stored
// sign-in (never prompting), reads the session id it carries and asks the
// issuer to revoke that session; the issuer checks the session is the
// caller's. Access tokens already issued stay valid until they expire. It
// returns the session id ended. A session the issuer no longer knows counts as
// ended.
func RevokeSession(ctx context.Context, issuer string) (string, error) {
	if os.Getenv("PRIVASYS_ACCESS_TOKEN") != "" || os.Getenv("PRIVASYS_SERVICE_KEY") != "" {
		return "", fmt.Errorf("%w: the credential comes from the environment", ErrNoSession)
	}
	tok, err := AccessToken(ctx, issuer)
	if err != nil {
		return "", err
	}
	return revokeWith(ctx, issuer, tok)
}

// revokeWith ends the session tok names at issuer.
func revokeWith(ctx context.Context, issuer, tok string) (string, error) {
	claims, err := Claims(tok)
	if err != nil {
		return "", err
	}
	sid, _ := claims["sid"].(string)
	if sid == "" {
		return "", fmt.Errorf("%w: this sign-in carries no session id (a service account, or an older sign-in)", ErrNoSession)
	}
	u := strings.TrimRight(issuer, "/") + "/sessions/" + url.PathEscape(sid) + "/revoke"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := idphttp.Client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK, http.StatusNotFound:
		return sid, nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	return "", fmt.Errorf("the identity provider answered %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
}
