// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package mcp

import (
	"context"
	"fmt"
	"strings"

	"github.com/Privasys/cli/internal/auth"
	"github.com/Privasys/cli/internal/ratls"
)

// attServerURL is the attestation server every app call verifies the
// enclave's quote with.
const attServerURL = ratls.PrivasysAttServer

// expectationArg reads an argument that says what the enclave must be. The
// server does not validate arguments against the schema, so one that is there
// but unusable (blank, or not a string) is refused: dropping it would answer
// "verified" without the check that was asked for.
func expectationArg(args map[string]interface{}, name string) (string, error) {
	v, present := args[name]
	if !present {
		return "", nil
	}
	s, ok := v.(string)
	if !ok || strings.TrimSpace(s) == "" {
		return "", fmt.Errorf("%s must be a non-empty string, or left out; nothing was verified", name)
	}
	return s, nil
}

// expectationListArg is expectationArg for a list of strings.
func expectationListArg(args map[string]interface{}, name string) ([]string, error) {
	v, present := args[name]
	if !present {
		return nil, nil
	}
	list, ok := v.([]interface{})
	if !ok || len(list) == 0 {
		return nil, fmt.Errorf("%s must be a non-empty list of strings, or left out; nothing was verified", name)
	}
	out := make([]string, 0, len(list))
	for _, e := range list {
		s, ok := e.(string)
		if !ok || strings.TrimSpace(s) == "" {
			return nil, fmt.Errorf("%s has an entry that is not a non-empty string; nothing was verified", name)
		}
		out = append(out, s)
	}
	return out, nil
}

// attServerToken is a token for the attestation server, or "" (the call is
// then refused before anything is sent).
func attServerToken(ctx context.Context, d Deps) string {
	tok, _ := auth.AccessTokenForAudience(ctx, d.Issuer, "attestation-server")
	return tok
}
