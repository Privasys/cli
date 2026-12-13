// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"bytes"
	"strings"
	"testing"
)

func TestAppTokenFlags(t *testing.T) {
	cases := []struct {
		name      string
		token     string
		fromStdin bool
		data      string
		stdin     string
		want      string
		ok        bool
		warns     bool
	}{
		{"none", "", false, "", "", "", true, false},
		{"argv warns", "abc", false, "", "", "abc", true, true},
		{"stdin", "", true, "", "eyJ.x.y\n", "eyJ.x.y", true, false},
		{"stdin CRLF", "", true, "@body.json", "  eyJ.x.y\r\n", "eyJ.x.y", true, false},
		{"both", "abc", true, "", "eyJ.x.y", "", false, false},
		{"stdin shared with --data -", "", true, "-", "eyJ.x.y", "", false, false},
		{"empty stdin", "", true, "", " \n", "", false, false},
		{"two tokens", "", true, "", "a.b.c\nd.e.f\n", "", false, false},
		{"a body, not a token", "", true, "", `{"k": "v"}`, "", false, false},
		{"too long", "", true, "", strings.Repeat("a", maxStdinToken+1), "", false, false},
	}
	for _, c := range cases {
		var warn bytes.Buffer
		got, err := appTokenFlags(c.token, c.fromStdin, c.data, strings.NewReader(c.stdin), &warn)
		if (err == nil) != c.ok || got != c.want {
			t.Errorf("%s: got %q, err %v; want %q, ok=%v", c.name, got, err, c.want, c.ok)
		}
		if (warn.Len() > 0) != c.warns {
			t.Errorf("%s: warning %q, want one: %v", c.name, warn.String(), c.warns)
		}
		if s := strings.TrimSpace(c.stdin); err != nil && s != "" && strings.Contains(err.Error(), s) {
			t.Errorf("%s: the error repeats what stdin held", c.name)
		}
	}
}
