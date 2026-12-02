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
		// An expectation that is there but unusable is refused, not dropped.
		for name, bad := range map[string][]interface{}{
			"mr":               {"", " ", nil, 7.0, []interface{}{"sgx:ab"}, map[string]interface{}{}},
			"allowed_platform": {"d460", nil, []interface{}{}, []interface{}{""}, []interface{}{7.0}, []interface{}{"d460", nil}},
		} {
			for _, v := range bad {
				_, err := tl.Handler(context.Background(), Deps{}, map[string]interface{}{"app_id": "a", "host": "192.0.2.1", name: v})
				if err == nil || !strings.Contains(err.Error(), "nothing was verified") {
					t.Errorf("%s=%#v: %v", name, v, err)
				}
			}
		}
		return
	}
	t.Fatal("no attest tool")
}
