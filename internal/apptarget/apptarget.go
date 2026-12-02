// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package apptarget finds where an app runs and what the enclave answering for
// it must prove. The CLI and the MCP server both use it, for calls and for
// attest, so every command means the same thing by "this app".
package apptarget

import (
	"context"
	"errors"
	"fmt"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/ratls"
)

// Resolve returns the hostname of the app's running deployment and the pin
// its serving leaf must match (ratls.PinFor), both from the same deployment.
func Resolve(ctx context.Context, client *api.Client, app map[string]interface{}, appID string) (string, *ratls.AppPin, error) {
	dep, ver, err := client.RunningDeploymentAndVersion(ctx, appID)
	if err != nil {
		return "", nil, fmt.Errorf("%w; the app must be deployed and running", err)
	}
	host, _ := dep["hostname"].(string)
	if host == "" {
		return "", nil, errors.New("the app's running deployment has no hostname")
	}
	pin, err := ratls.PinFor(app, dep, ver)
	if err != nil {
		return "", nil, ratls.Refused("the app's enclave cannot be pinned, so nothing was sent: %w", err)
	}
	return host, pin, nil
}
