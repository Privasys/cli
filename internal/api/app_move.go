// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package api

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/Privasys/cli/internal/output"
)

// ListMyAccounts lists the accounts the caller belongs to, each with the
// caller's role in it ({accounts: [{id, name, slug, kind, role, ...}]}).
func (c *Client) ListMyAccounts(ctx context.Context) ([]map[string]interface{}, error) {
	var out struct {
		Accounts []map[string]interface{} `json:"accounts"`
	}
	if err := c.getJSON(ctx, "/api/v1/accounts", &out); err != nil {
		return nil, err
	}
	return out.Accounts, nil
}

// MoveApp moves an app to another account: its charges from then on, and who
// manages it beside its team. The caller must be an admin of both accounts.
func (c *Client) MoveApp(ctx context.Context, appID, accountID string) (map[string]interface{}, error) {
	var out map[string]interface{}
	if err := c.do(ctx, http.MethodPost, "/api/v1/apps/"+url.PathEscape(appID)+"/account",
		map[string]string{"account_id": accountID}, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// AccountRefError is an account reference that names none of the caller's
// admin accounts (Ambiguous false), or several (true). Its message lists them.
type AccountRefError struct {
	Ambiguous bool
	msg       string
}

func (e *AccountRefError) Error() string { return e.msg }

// AdminAccount finds ref among the accounts the caller administers: by id,
// then short name, then name, case aside. A reference two accounts share is
// refused: the id says which.
func (c *Client) AdminAccount(ctx context.Context, ref string) (map[string]interface{}, error) {
	accounts, err := c.ListMyAccounts(ctx)
	if err != nil {
		return nil, err
	}
	ref = strings.TrimSpace(ref)
	var admin []map[string]interface{}
	for _, a := range accounts {
		if s, _ := a["role"].(string); s == "admin" {
			admin = append(admin, a)
		}
	}
	for _, field := range []string{"id", "slug", "name"} {
		var found []map[string]interface{}
		for _, a := range admin {
			if v, _ := a[field].(string); v != "" && strings.EqualFold(v, ref) {
				found = append(found, a)
			}
		}
		switch len(found) {
		case 0:
			continue
		case 1:
			return found[0], nil
		default:
			return nil, &AccountRefError{Ambiguous: true, msg: fmt.Sprintf("%d of your accounts are named %q: name one by its id (%s)", len(found), output.Cell(ref), AccountChoices(found))}
		}
	}
	if len(admin) == 0 {
		return nil, &AccountRefError{msg: "you administer no account to move an app to"}
	}
	return nil, &AccountRefError{msg: fmt.Sprintf("no account you administer is %q; yours: %s", output.Cell(ref), AccountChoices(admin))}
}

// AccountChoices names accounts as "name" (id). The names are chosen by each
// account's admins, and the message also goes to agents: each is one clean line,
// cut to 64 characters, and quoted.
func AccountChoices(accounts []map[string]interface{}) string {
	var s []string
	for _, a := range accounts {
		name, _ := a["name"].(string)
		name = output.Cell(name)
		id, _ := a["id"].(string)
		id = output.Cell(id)
		if r := []rune(name); len(r) > 64 {
			name = string(r[:64]) + "…"
		}
		s = append(s, fmt.Sprintf("%q (%s)", name, id))
	}
	return strings.Join(s, ", ")
}

// PendingAppMove is the move of the app that waits for another admin of the
// account it leaves, or nil.
func (c *Client) PendingAppMove(ctx context.Context, appID string) (map[string]interface{}, error) {
	var out struct {
		Move map[string]interface{} `json:"move"`
	}
	if err := c.getJSON(ctx, "/api/v1/apps/"+url.PathEscape(appID)+"/account/move", &out); err != nil {
		return nil, err
	}
	return out.Move, nil
}

// DecideAppMove confirms ("confirm") or cancels ("cancel") a waiting move.
func (c *Client) DecideAppMove(ctx context.Context, appID, moveID, decision string) (map[string]interface{}, error) {
	var out map[string]interface{}
	if err := c.do(ctx, http.MethodPost, "/api/v1/apps/"+url.PathEscape(appID)+"/account/move/"+url.PathEscape(moveID)+"/"+decision,
		map[string]string{}, &out); err != nil {
		return nil, err
	}
	return out, nil
}
