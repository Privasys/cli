// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/config"
)

const (
	pinOld = "aa11000000000000000000000000000000000000000000000000000000000000"
	pinNew = "bb22000000000000000000000000000000000000000000000000000000000000"
)

// pinPlatform serves two live groups, the new one active, and an app policy.
func pinPlatform(t *testing.T, stored map[string]any) *api.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enc := json.NewEncoder(w)
		switch {
		case r.URL.Path == "/api/v1/vaults/constellations":
			_ = enc.Encode(map[string]any{"constellations": []map[string]any{
				{"id": "new", "name": "prod-new", "active": true},
				{"id": "old", "name": "prod-old"},
			}})
		case r.URL.Path == "/api/v1/vaults":
			con, vaults := map[string]any{"id": "new", "name": "prod-new", "mrenclave": strings.ToUpper(pinNew), "active": true},
				[]map[string]any{{"id": "n1", "host": "10.0.0.1", "port": 8445}, {"id": "n2", "host": "10.0.0.2", "port": 8445},
					{"id": "n3", "host": "10.0.0.3", "port": 8445, "lost_at": "2026-12-01T00:00:00Z"}}
			if r.URL.Query().Get("constellation") == "old" {
				con, vaults = map[string]any{"id": "old", "name": "prod-old", "mrenclave": pinOld},
					[]map[string]any{{"id": "o1", "host": "10.1.0.1", "port": 8445}, {"id": "o2", "host": "10.1.0.2", "port": 8445}}
			}
			_ = enc.Encode(map[string]any{"constellation": con, "vaults": vaults})
		case strings.HasSuffix(r.URL.Path, "/policy"):
			if stored == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = enc.Encode(map[string]any{"seq": 4, "document": stored})
		default:
			_ = enc.Encode(map[string]string{"name": "drive"})
		}
	}))
	t.Cleanup(srv.Close)
	return api.New(srv.URL, "owner")
}

func published(context.Context, string) (string, error) { return "vault-v0.64.0", nil }

func TestPinKeyHomePinsTheGroupThePlatformAddresses(t *testing.T) {
	client := pinPlatform(t, nil)
	var read string
	pin, err := pinKeyHome(context.Background(), client,
		&api.VaultExportTarget{Handle: "h", MRENCLAVE: pinOld, Endpoints: []string{"10.1.0.2:8445", "10.1.0.1:8445"}},
		func(c api.LiveConstellation) (*keyHome, error) {
			read = c.Name
			d, err := client.VaultDirectoryAt(context.Background(), c.ID)
			return &keyHome{dir: d}, err
		}, published)
	if err != nil {
		t.Fatal(err)
	}
	if read != "prod-old" || pin.group != "prod-old" || len(pin.doc().Builds) != 1 || pin.doc().Builds[0] != pinOld {
		t.Fatalf("read %s, pinned %+v", read, pin)
	}
	if got := pin.label(); got != "vault-v0.64.0 (build aa110000…, the key's vaults now: prod-old)" {
		t.Fatalf("label %q", got)
	}
}

// A lost member is not one the platform loads from: the pin leaves it out,
// as the platform does, and the pinned build is lower case whatever the
// directory's case.
func TestPinKeyHomeLeavesLostMembersOut(t *testing.T) {
	client := pinPlatform(t, nil)
	pin, err := pinKeyHome(context.Background(), client,
		&api.VaultExportTarget{Handle: "h", MRENCLAVE: pinNew, Endpoints: []string{"10.0.0.1:8445", "10.0.0.2:8445"}},
		func(c api.LiveConstellation) (*keyHome, error) {
			d, err := client.VaultDirectoryAt(context.Background(), c.ID)
			return &keyHome{dir: d}, err
		}, published)
	if err != nil {
		t.Fatal(err)
	}
	if len(pin.doc().Builds) != 1 || pin.doc().Builds[0] != pinNew {
		t.Fatalf("pinned %+v", pin.doc())
	}
}

func TestPinKeyHomeRefuses(t *testing.T) {
	client := pinPlatform(t, nil)
	ctx := context.Background()
	readDir := func(c api.LiveConstellation) (*keyHome, error) {
		d, err := client.VaultDirectoryAt(ctx, c.ID)
		return &keyHome{dir: d}, err
	}
	cases := map[string]struct {
		tgt     api.VaultExportTarget
		read    func(api.LiveConstellation) (*keyHome, error)
		release func(context.Context, string) (string, error)
		want    string
	}{
		"vaults of no group": {
			tgt:  api.VaultExportTarget{MRENCLAVE: pinOld, Endpoints: []string{"10.1.0.1:8445", "10.0.0.1:8445"}},
			read: readDir, release: published, want: "not, all of them, one live vault group's",
		},
		"another build at the group's vaults": {
			tgt:  api.VaultExportTarget{MRENCLAVE: pinNew, Endpoints: []string{"10.1.0.1:8445", "10.1.0.2:8445"}},
			read: readDir, release: published, want: "not, all of them",
		},
		"a lost member included": {
			tgt:  api.VaultExportTarget{MRENCLAVE: pinNew, Endpoints: []string{"10.0.0.1:8445", "10.0.0.2:8445", "10.0.0.3:8445"}},
			read: readDir, release: published, want: "not, all of them",
		},
		"the key is not there": {
			tgt: api.VaultExportTarget{MRENCLAVE: pinOld, Endpoints: []string{"10.1.0.1:8445", "10.1.0.2:8445"}},
			read: func(api.LiveConstellation) (*keyHome, error) {
				return nil, errors.New("no live constellation holds h")
			},
			release: published, want: "no live constellation holds h",
		},
		"an unpublished build": {
			tgt:  api.VaultExportTarget{MRENCLAVE: pinOld, Endpoints: []string{"10.1.0.1:8445", "10.1.0.2:8445"}},
			read: readDir,
			release: func(context.Context, string) (string, error) {
				return "", errors.New("the vaults' build is not trusted")
			},
			want: "not trusted",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			tgt := c.tgt
			pin, err := pinKeyHome(ctx, client, &tgt, c.read, c.release)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("pin %+v, err %v; want %q", pin, err, c.want)
			}
		})
	}
}

func TestBuildPolicyPinsTheConstellation(t *testing.T) {
	stale := json.RawMessage(`{"mrenclave":"` + pinOld + `","endpoints":["10.1.0.1:8445"]}`)
	client := pinPlatform(t, map[string]any{"constellation": stale, "domains": []any{"a.example.com"}})
	pin := &constellationPin{builds: []pinnedBuild{{build: pinNew, release: "vault-v0.64.0"}}, group: "prod-new"}
	pinner := func(context.Context, string, []string) (*constellationPin, error) { return pin, nil }
	ctx := context.Background()

	// The key moved from aa11 to bb22: narrowing back drops aa11, which takes
	// --narrow-constellation.
	if _, err := buildPolicy(ctx, client, "11111111-1111-1111-1111-111111111111", policyChange{}, pinner); err == nil {
		t.Fatal("a pin dropping the stored build was built unasked")
	}
	p, err := buildPolicy(ctx, client, "11111111-1111-1111-1111-111111111111", policyChange{NarrowConstellation: true}, pinner)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(p.bytes), `"constellation":{"builds":["`+pinNew+`"]}`) {
		t.Fatalf("document %s", p.bytes)
	}
	if line := constellationLine(p.doc, p.pin); line != "Data key loaded and backed up only from vaults running vault-v0.64.0 (build bb220000…, the key's vaults now: prod-new)" {
		t.Fatalf("card line %q", line)
	}

	// Kept: the stored member as it was, and the card says it is unchanged.
	kept, err := buildPolicy(ctx, client, "11111111-1111-1111-1111-111111111111", policyChange{KeepConstellation: true}, func(context.Context, string, []string) (*constellationPin, error) {
		t.Fatal("asked where the key is although the constellation is kept")
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !sameConstellation(t, kept.bytes, stale) || kept.pin != nil {
		t.Fatalf("document %s", kept.bytes)
	}
	if line := constellationLine(kept.doc, kept.pin); line != "Data key loaded and backed up only from vault build aa110000… at 1 named vault, unchanged" {
		t.Fatalf("card line %q", line)
	}

	// No data key: the stored member is carried.
	none, err := buildPolicy(ctx, client, "11111111-1111-1111-1111-111111111111", policyChange{}, func(context.Context, string, []string) (*constellationPin, error) { return nil, nil })
	if err != nil || !sameConstellation(t, none.bytes, stale) {
		t.Fatalf("document %s, err %v", none.bytes, err)
	}

	// A failed lookup approves nothing.
	if _, err := buildPolicy(ctx, client, "11111111-1111-1111-1111-111111111111", policyChange{}, func(context.Context, string, []string) (*constellationPin, error) {
		return nil, errors.New("vaults unreachable")
	}); err == nil || !strings.Contains(err.Error(), "vaults unreachable") {
		t.Fatalf("err %v", err)
	}
}

// sameConstellation reports whether doc carries want as its constellation.
func sameConstellation(t *testing.T, doc []byte, want json.RawMessage) bool {
	t.Helper()
	type con struct {
		Mrenclave string   `json:"mrenclave"`
		Endpoints []string `json:"endpoints"`
		Builds    []string `json:"builds"`
	}
	var d struct {
		C con `json:"constellation"`
	}
	var w con
	if json.Unmarshal(doc, &d) != nil || json.Unmarshal(want, &w) != nil {
		return false
	}
	return d.C.Mrenclave == w.Mrenclave && sameEndpointSet(d.C.Endpoints, w.Endpoints) && strings.Join(d.C.Builds, ",") == strings.Join(w.Builds, ",")
}

// A release approved ahead of a roll is added by its name, resolved to its
// published build, after the current one; the current release again, or a
// repeat, adds nothing; an unpublished one approves nothing.
func TestAllowBuilds(t *testing.T) {
	ctx := context.Background()
	builds := map[string]string{"vault-v0.64.0": pinOld, "vault-v0.65.0": pinNew}
	resolve := func(_ context.Context, tag string) (string, error) {
		if b, ok := builds[tag]; ok {
			return b, nil
		}
		return "", errors.New("not a published vault release")
	}
	pin := &constellationPin{builds: []pinnedBuild{{build: pinOld, release: "vault-v0.64.0"}}, group: "prod-old"}
	if err := pin.allow(ctx, []string{" vault-v0.65.0", "vault-v0.64.0", "vault-v0.65.0"}, resolve); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(pin.doc().Builds, ","); got != pinOld+","+pinNew {
		t.Fatalf("builds %s", got)
	}
	want := "vault-v0.64.0 (build aa110000…, the key's vaults now: prod-old) or vault-v0.65.0 (build bb220000…, approved ahead of a move)"
	if got := pin.label(); got != want {
		t.Fatalf("label %q", got)
	}
	if err := pin.allow(ctx, []string{"vault-v9.9.9"}, resolve); err == nil || !strings.Contains(err.Error(), "--allow-build vault-v9.9.9") {
		t.Fatalf("err %v", err)
	}
	many := map[string]string{}
	var tags []string
	for i := 0; i < maxAllowedBuilds+1; i++ {
		tag := fmt.Sprintf("vault-v1.%d.0", i)
		many[tag] = strings.Repeat(fmt.Sprintf("%x", i+1), 64)
		tags = append(tags, tag)
	}
	big := &constellationPin{builds: []pinnedBuild{{build: pinOld, release: "vault-v0.64.0"}}}
	if err := big.allow(ctx, tags, func(_ context.Context, tag string) (string, error) { return many[tag], nil }); err == nil {
		t.Fatal("more releases than the bound accepted")
	}
}

// Approve pins builds only where the runtimes read the builds-only form, and
// the flags that shape the pin are refused elsewhere.
func TestApprovePinsOnlyWhereTheRuntimesReadBuilds(t *testing.T) {
	prod, test, private := config.DefaultEndpoint, config.TestEndpoint, "https://cp.example.com"
	if !config.IsProduction(prod) || !config.IsTestEndpoint(test) {
		t.Fatal("the platform endpoints moved")
	}
	for ep, live := range map[string]bool{prod: constellationBuildsLiveProduction, test: true, private: false} {
		if got := approvePinner(&Env{Cfg: &config.Configuration{Endpoint: ep}}, nil) != nil; got != live {
			t.Errorf("%s: pinner %v, want %v", ep, got, live)
		}
		for _, c := range []policyChange{{AllowBuilds: []string{"vault-v0.65.0"}}, {KeepConstellation: true}} {
			err := c.checkPin(ep)
			if live && err != nil || !live && err != errConstellationNotLive {
				t.Errorf("%s %+v: %v", ep, c, err)
			}
		}
	}
	if err := (policyChange{AllowBuilds: []string{"x"}, KeepConstellation: true}).check(); err == nil || !strings.Contains(err.Error(), "cannot be used together") {
		t.Errorf("both: %v", err)
	}
}

// A builds pin goes only to an app whose runtime reads it: a container app.
// For a WASM app, or one whose type is not known, the pinner pins nothing and
// never asks where the key is, and --allow-build is refused.
func TestPinOnlyForRuntimesThatReadBuilds(t *testing.T) {
	for _, c := range []struct {
		typ    string
		reads  bool
		asksAt bool
	}{{"container", true, true}, {"wasm", false, false}, {"", false, false}} {
		asked := false
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/vault-export-target") {
				asked = true
				w.WriteHeader(http.StatusConflict)
				return
			}
			app := map[string]string{"name": "app"}
			if c.typ != "" {
				app["app_type"] = c.typ
			}
			_ = json.NewEncoder(w).Encode(app)
		}))
		pinner := keyHomePinner(&Env{Cfg: &config.Configuration{}}, api.New(srv.URL, "owner"))
		pin, err := pinner(context.Background(), "a1", nil)
		if err != nil || pin != nil || asked != c.asksAt {
			t.Errorf("%q: pin %v, err %v, asked %v", c.typ, pin, err, asked)
		}
		_, err = pinner(context.Background(), "a1", []string{"vault-v0.65.0"})
		if c.reads != (err == nil || strings.Contains(err.Error(), "no data key")) {
			t.Errorf("%q --allow-build: %v", c.typ, err)
		}
		if runtimeReadsBuilds(map[string]interface{}{"app_type": c.typ}) != c.reads {
			t.Errorf("%q: runtimeReadsBuilds", c.typ)
		}
		srv.Close()
	}
}

func TestHex64Build(t *testing.T) {
	if !hex64Build(pinOld) || hex64Build(strings.ToUpper(pinOld)) || hex64Build(pinOld[:63]) || hex64Build(pinOld[:63]+"g") {
		t.Fatal("hex64Build")
	}
}

func TestSameEndpointSet(t *testing.T) {
	for _, c := range []struct {
		a, b []string
		want bool
	}{
		{[]string{"a:1", "b:1"}, []string{"b:1", "a:1"}, true},
		{[]string{"a:1", "a:1"}, []string{"a:1", "b:1"}, false},
		{[]string{"a:1"}, []string{"a:1", "b:1"}, false},
		{nil, nil, false},
	} {
		if got := sameEndpointSet(c.a, c.b); got != c.want {
			t.Errorf("%v %v: %v", c.a, c.b, got)
		}
	}
}
