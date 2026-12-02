// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package mcp

import (
	"context"
	"strings"
	"testing"
)

// A client that still sends the arguments mr replaced is refused, never told
// "verified" without its check.
func TestAttestRefusesTheReplacedArguments(t *testing.T) {
	s := &Server{}
	s.registerTools()
	for _, tl := range s.tools {
		if tl.Name != "attest" {
			continue
		}
		for _, old := range []string{"mrtd", "mrenclave"} {
			_, err := tl.Handler(context.Background(), Deps{}, map[string]interface{}{"app_id": "a", "host": "192.0.2.1", old: "ab"})
			if err == nil || !strings.Contains(err.Error(), "replaced by mr") {
				t.Errorf("%s: %v", old, err)
			}
		}
		return
	}
	t.Fatal("no attest tool")
}
