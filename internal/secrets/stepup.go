// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"

	"github.com/Privasys/cli/internal/idphttp"
)

// StepUpAssertFunc produces a WebAuthn assertion (the JSON body privasys.id's
// /fido2/vault-approval/complete expects) for the given assertion options, in
// process. ExportParams.Assert takes one only to mark a caller that cannot
// show the owner an approval: a binding v2 approval is made in the Privasys
// Wallet, never by an in-process authenticator.
type StepUpAssertFunc func(ctx context.Context, optionsJSON []byte) (assertionJSON []byte, err error)

// postBearer POSTs a JSON body with an owner bearer and returns the response
// body, erroring on any non-2xx status.
func postBearer(ctx context.Context, u, bearer string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Content-Type", "application/json")
	resp, err := idphttp.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("%s -> %d: %s", u, resp.StatusCode, data)
	}
	return data, nil
}
