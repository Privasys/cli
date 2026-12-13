// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package mcp

import (
	"context"

	"github.com/Privasys/cli/internal/auth"
)

// withFingerprints adds, next to each owner's subject, the short fingerprint
// privasys.id gives for the app's team ("fingerprint_short"): the value to
// show a person, as the Wallet shows it. The subjects stay for machines.
// When the fingerprints cannot be had, the answer says so and is otherwise
// unchanged.
func withFingerprints(ctx context.Context, d Deps, appID string, res map[string]interface{}, err error) (interface{}, error) {
	if err != nil || res == nil {
		return res, err
	}
	owners, _ := res["owners"].([]interface{})
	var subs []string
	for _, o := range owners {
		if om, ok := o.(map[string]interface{}); ok {
			if s, _ := om["sub"].(string); s != "" {
				subs = append(subs, s)
			}
		}
	}
	if len(subs) == 0 {
		return res, nil
	}
	fps, ferr := auth.TeamFingerprints(ctx, d.Issuer, d.Token, appID, subs)
	if ferr != nil {
		res["fingerprints_note"] = "fingerprints unavailable: the owners are listed by account id only"
		return res, nil
	}
	for _, o := range owners {
		if om, ok := o.(map[string]interface{}); ok {
			if s, _ := om["sub"].(string); fps[s] != "" {
				om["fingerprint_short"] = fps[s]
			}
		}
	}
	return res, nil
}
