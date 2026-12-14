// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package api

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"
)

// redactApprovalToken replaces the approval token a policy read carries with
// what it was for, so no output (table, JSON, MCP) ever holds the token
// itself. A spent, expired token is still a bearer credential in form, and
// nothing reading a policy needs it: the enclave checked it at upload.
func redactApprovalToken(out map[string]interface{}) {
	tok, ok := out["approval_token"].(string)
	if !ok || tok == "" {
		return
	}
	out["approval_token"] = approvalTokenLabel(tok)
}

// approvalTokenLabel names a token by its operation and expiry, read from its
// claims without trusting them: a label, never a check.
func approvalTokenLabel(tok string) string {
	op, exp := "unknown operation", "unknown"
	parts := strings.Split(tok, ".")
	if len(parts) == 3 {
		if raw, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
			var c struct {
				Operation string `json:"operation"`
				VaultOp   string `json:"vault_op"`
				Exp       int64  `json:"exp"`
			}
			if json.Unmarshal(raw, &c) == nil {
				switch {
				case safeLabel(c.Operation):
					op = c.Operation
				case c.VaultOp != "":
					op = "vault op"
				}
				if c.Exp > 0 {
					exp = time.Unix(c.Exp, 0).UTC().Format(time.RFC3339)
				}
			}
		}
	}
	return "[redacted: approval token, " + op + ", exp " + exp + "]"
}

// safeLabel admits an operation name such as app_policy, nothing longer or
// stranger, since the claims are whatever the token says.
func safeLabel(s string) bool {
	if s == "" || len(s) > 40 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}
