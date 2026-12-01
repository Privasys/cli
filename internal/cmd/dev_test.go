// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"testing"
)

// The local edge asserts the developer's identity on every private request,
// so it must never listen where another machine can reach it.
func TestDevRunListensOnLoopbackOnly(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:8787", "[::1]:8787", "localhost:8787", "127.0.0.2:1"} {
		if err := checkLoopbackListen(ok); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"0.0.0.0:8787", ":8787", "[::]:8787", "192.168.1.5:8787", "example.com:80", "8787"} {
		if err := checkLoopbackListen(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestDevRunIdentityFlags(t *testing.T) {
	id, err := devIdentity(nil, "", "", "", true, []string{"owner"})
	if err != nil || id != nil {
		t.Fatalf("--anonymous: %v %v", id, err)
	}
	if _, err := devIdentity(nil, "alice", "", "", true, nil); err == nil {
		t.Error("--anonymous with --as accepted")
	}
	id, err = devIdentity(nil, "alice", "a@example.com", "Alice", false, []string{"owner", " ops ", "none", ""})
	if err != nil {
		t.Fatal(err)
	}
	if id.Sub != "alice" || id.Email != "a@example.com" || id.Name != "Alice" || len(id.Roles) != 2 || id.Roles[1] != "ops" {
		t.Errorf("--as identity: %+v", id)
	}
	for _, bad := range []string{"a b", "a;b", "a=b", "é"} {
		if _, err := devIdentity(nil, bad, "", "", false, nil); err == nil {
			t.Errorf("--as %q accepted", bad)
		}
	}
	id, _ = devIdentity(nil, "bob", "", "", false, []string{"none"})
	if len(id.Roles) != 0 {
		t.Errorf("--roles none kept %v", id.Roles)
	}
}

func TestDevRunAppAddress(t *testing.T) {
	for _, ok := range []string{"http://127.0.0.1:8080", "https://localhost:3000"} {
		if _, err := parseLocalAppURL(ok); err != nil {
			t.Errorf("%s refused", ok)
		}
	}
	for _, bad := range []string{"", "127.0.0.1:8080", "ftp://x", "http://", "http://example.com:8080", "http://192.168.1.5:80"} {
		if _, err := parseLocalAppURL(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
