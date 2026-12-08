// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package api is a thin typed client for the public Privasys platform API
// (the management service). It speaks only the documented public surface.
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Privasys/cli/internal/redirect"
)

// Client calls the platform API with a bearer access token.
type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
	// Account is the account requests act in (X-Privasys-Account), from
	// --account or the configuration; "" is the caller's personal account.
	// The control plane honours it only for an account the caller belongs to.
	Account string
	// announce runs once, before the first request that changes something in
	// a chosen account (SetAccount). Shared by copies of the client.
	announce *accountAnnounce
	// lost, when set, is told once per vault group when the directory names
	// members of it as lost, which this client then leaves out. Shared by
	// copies of the client.
	lost *lostNotice
}

type lostNotice struct {
	mu   sync.Mutex
	seen map[string]bool
	fn   func(*VaultDirectory)
}

// OnLostMembers sets what is told, once per vault group, when the directory
// names members of a group as lost: the group's live members and the lost
// ones, so whoever approves sees the members an approval covers.
func (c *Client) OnLostMembers(fn func(*VaultDirectory)) {
	c.lost = nil
	if fn != nil {
		c.lost = &lostNotice{seen: map[string]bool{}, fn: fn}
	}
}

// TellLost tells, once per group, about a group's lost members (OnLostMembers).
func (c *Client) TellLost(d *VaultDirectory) {
	if c.lost == nil || len(d.Lost) == 0 {
		return
	}
	c.lost.mu.Lock()
	first := !c.lost.seen[d.ID]
	c.lost.seen[d.ID] = true
	c.lost.mu.Unlock()
	if first {
		c.lost.fn(d)
	}
}

// New creates a client for the given API base URL and access token.
func New(baseURL, token string) *Client {
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		Token:   token,
		// 120s matches the server's deploy/lifecycle route timeout: some
		// operations (dedicated instance stop/start/delete) drive the
		// cloud-ops agent synchronously through gcloud, which takes ~40s.
		HTTP: &http.Client{Timeout: 120 * time.Second, CheckRedirect: redirect.SameServer},
	}
}

// getJSON performs an authenticated GET and decodes the JSON body.
func (c *Client) getJSON(ctx context.Context, path string, out interface{}) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+path, nil)
	if err != nil {
		return err
	}
	c.authorize(req)
	req.Header.Set("Accept", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err := statusError(resp.StatusCode, body); err != nil {
		return err
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	return nil
}

// ListApps returns the caller's apps as generic records (the CLI renders a
// stable subset of columns and can emit the full objects as JSON/YAML, so it
// does not pin the full server schema).
func (c *Client) ListApps(ctx context.Context) ([]map[string]interface{}, error) {
	var raw json.RawMessage
	if err := c.getJSON(ctx, "/api/v1/apps", &raw); err != nil {
		return nil, err
	}
	return unwrapList(raw, "apps")
}

// GetApp returns a single app's full record.
func (c *Client) GetApp(ctx context.Context, id string) (map[string]interface{}, error) {
	var raw json.RawMessage
	if err := c.getJSON(ctx, "/api/v1/apps/"+id, &raw); err != nil {
		return nil, err
	}
	return unwrapObject(raw, "app")
}

// AppFriendlyName returns the name an approver recognises (the display title,
// else the app name), or "" when the lookup fails.
func (c *Client) AppFriendlyName(ctx context.Context, id string) string {
	app, err := c.GetApp(ctx, id)
	if err != nil {
		return ""
	}
	for _, k := range []string{"display_name", "name"} {
		if s, ok := app[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

// KeyVaultName returns a key vault's name, or "" when the lookup fails.
func (c *Client) KeyVaultName(ctx context.Context, id string) string {
	vaults, err := c.ListVaults(ctx)
	if err != nil {
		return ""
	}
	for _, v := range vaults {
		if vid, _ := v["id"].(string); vid == id {
			name, _ := v["name"].(string)
			return name
		}
	}
	return ""
}

// unwrapList accepts either a bare JSON array or an object wrapping the array
// under a known key (e.g. {"apps":[...]} or {"data":[...]}).
func unwrapList(raw json.RawMessage, key string) ([]map[string]interface{}, error) {
	var arr []map[string]interface{}
	if err := json.Unmarshal(raw, &arr); err == nil {
		return arr, nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, fmt.Errorf("unexpected list response")
	}
	for _, k := range []string{key, "data", "items", "results"} {
		if v, ok := obj[k]; ok {
			if err := json.Unmarshal(v, &arr); err == nil {
				return arr, nil
			}
		}
	}
	return nil, fmt.Errorf("could not find a list in the response")
}

func unwrapObject(raw json.RawMessage, key string) (map[string]interface{}, error) {
	var obj map[string]interface{}
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, fmt.Errorf("unexpected object response")
	}
	// Some endpoints wrap the entity (e.g. {"app":{...}}); unwrap when the
	// wrapper is the sole, object-valued key.
	if len(obj) == 1 {
		if inner, ok := obj[key].(map[string]interface{}); ok {
			return inner, nil
		}
	}
	return obj, nil
}

// StatusError is a non-2xx answer from the platform, with the body kept so a
// command can read a structured refusal (for example a version that needs an
// owner to confirm the routes it serves in the clear) and act on it.
type StatusError struct {
	Status int
	Body   []byte
}

// Error is the platform's own words when it gave some, never its raw JSON.
func (e *StatusError) Error() string {
	reason := e.reason()
	switch {
	case e.Status == http.StatusUnauthorized:
		return join("not authenticated: the platform did not accept your sign-in (run `privasys auth login`)", reason)
	case e.Status == http.StatusForbidden:
		return join("not authorized: your account cannot do this", reason)
	case e.Status >= 500:
		return join(fmt.Sprintf("the platform failed to answer (HTTP %d); try again in a moment", e.Status), reason)
	case reason == "":
		return fmt.Sprintf("the platform refused the request (HTTP %d)", e.Status)
	}
	return reason
}

func join(what, reason string) string {
	if reason == "" {
		return what
	}
	return what + ": " + reason
}

// reason is the "message" of a JSON body, else its "error" (some answers put a
// machine code there and the explanation in "message"), else the start of a
// body that is plain text.
func (e *StatusError) reason() string {
	var doc struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	s := strings.TrimSpace(string(e.Body))
	if json.Unmarshal(e.Body, &doc) == nil {
		if s = doc.Message; s == "" {
			s = doc.Error
		}
	} else if strings.HasPrefix(s, "<") {
		return "" // a proxy's HTML page
	}
	if r := []rune(s); len(r) > 300 {
		s = string(r[:300]) + "…"
	}
	return s
}

// Code returns the body's "error" field when the body is a JSON object.
func (e *StatusError) Code() string {
	var doc struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(e.Body, &doc) != nil {
		return ""
	}
	return doc.Error
}

// Decode reads the body into out.
func (e *StatusError) Decode(out interface{}) error {
	return json.Unmarshal(e.Body, out)
}

func statusError(status int, body []byte) error {
	if status < 400 {
		return nil
	}
	return &StatusError{Status: status, Body: body}
}

// AccountHeader names the account a request acts in.
const AccountHeader = "X-Privasys-Account"

// authorize sets the bearer and, when one is chosen, the account.
func (c *Client) authorize(req *http.Request) {
	req.Header.Set("Authorization", "Bearer "+c.Token)
	if c.Account != "" {
		req.Header.Set(AccountHeader, c.Account)
		if req.Method != http.MethodGet && req.Method != http.MethodHead && c.announce != nil {
			c.announce.once.Do(func() { c.announce.fn(req.Context(), c) })
		}
	}
}

type accountAnnounce struct {
	once sync.Once
	fn   func(context.Context, *Client)
}

// SetAccount chooses the account requests act in. announce, when set, runs
// once before the first request that changes something there, so a write
// never lands in an account the user did not see named.
func (c *Client) SetAccount(account string, announce func(ctx context.Context, c *Client)) {
	c.Account = account
	c.announce = nil
	if account != "" && announce != nil {
		c.announce = &accountAnnounce{fn: announce}
	}
}
