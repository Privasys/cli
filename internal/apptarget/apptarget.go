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
	"regexp"
	"strings"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/ratls"
)

// uuidForm is an app id, as opposed to an app name.
var uuidForm = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)

// Resolve returns the hostname of the app's running deployment and the pin
// its serving leaf must match (ratls.PinFor), both from the same deployment.
func Resolve(ctx context.Context, client *api.Client, app map[string]interface{}, appID string) (string, *ratls.AppPin, error) {
	// The pin takes the app id from this record: when the app was asked for
	// by id (a name is for the platform to resolve), it must be that one.
	if id, _ := app["id"].(string); uuidForm.MatchString(appID) && !strings.EqualFold(id, appID) {
		return "", nil, ratls.Refused("the platform answered with app %q when asked for %q, so nothing was sent", id, appID)
	}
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
