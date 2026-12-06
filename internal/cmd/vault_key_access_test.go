// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"encoding/base64"
	"strings"
	"testing"
)

const entraIss = "iss=https://login.microsoftonline.com/t/v2.0,aud=client-1,subject-claim=oid,roles-claim=roles"

func TestKeyAccessFlags(t *testing.T) {
	got, err := keyAccessFlags([]string{entraIss}, []string{"provider=1,sub=oid-1,role=VaultSigner,op=Sign"})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"providers":[{"iss":"https://login.microsoftonline.com/t/v2.0","aud":"client-1","subject_claim":"oid","roles_claim":"roles"}],"members":[{"provider":1,"sub":"oid-1","roles":["VaultSigner"],"ops":["Sign"]}]}`
	if string(got) != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	if got, err := keyAccessFlags(nil, nil); err != nil || got != nil {
		t.Fatal("no flags must send nothing")
	}
	for want, c := range map[string][2][]string{
		"go together":           {{entraIss}, nil},
		"not 0 (privasys.id)":   {{entraIss}, {"provider=2,sub=x,op=Sign"}},
		"sub and at least one":  {{entraIss}, {"provider=1,op=Sign"}},
		"unknown field":         {{entraIss + ",binds=true"}, {"sub=x,op=Sign"}},
		"is not key=value":      {{entraIss}, {"provider=1,sub"}},
		"https URL":             {{"iss=http://x,aud=y"}, {"sub=x,op=Sign"}},
		"named twice":           {{entraIss, entraIss}, {"sub=x,op=Sign"}},
		"unknown field \"group": {{entraIss}, {"sub=x,op=Sign,group=a"}},
	} {
		if _, err := keyAccessFlags(c[0], c[1]); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v", want, err)
		}
	}
}

func TestKeyCardCheck(t *testing.T) {
	ok := keyCard{Version: KeyCardVersion, Handle: "vaults/v/k", Endpoints: []string{"1.2.3.4:54305"},
		MRENCLAVE: strings.Repeat("ab", 32), AttestationServer: "https://as.privasys.org/verify", Audiences: []string{"client-1"}}
	if err := ok.check(); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func(c *keyCard){
		"version":     func(c *keyCard) { c.Version = "x" },
		"no handle":   func(c *keyCard) { c.Handle = "" },
		"no vaults":   func(c *keyCard) { c.Endpoints = nil },
		"a url":       func(c *keyCard) { c.Endpoints = []string{"https://evil/x:1"} },
		"no port":     func(c *keyCard) { c.Endpoints = []string{"1.2.3.4"} },
		"short mre":   func(c *keyCard) { c.MRENCLAVE = "ab" },
		"no audience": func(c *keyCard) { c.Audiences = nil },
		"graph":       func(c *keyCard) { c.Audiences = []string{"client-1", "https://graph.microsoft.com/"} },
		"graph id":    func(c *keyCard) { c.Audiences = []string{"00000003-0000-0000-C000-000000000000"} },
		"azure":       func(c *keyCard) { c.Audiences = []string{"https://management.azure.com"} },
	} {
		c := ok
		f(&c)
		if c.check() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func tokenWith(claims string) string {
	return "e30." + base64.RawURLEncoding.EncodeToString([]byte(claims)) + ".sig"
}

// A member's token is sent only when it is for the key's provider audience.
func TestTokenAudienceOn(t *testing.T) {
	auds := []string{"client-1"}
	if err := tokenAudienceOn(tokenWith(`{"aud":"client-1"}`), auds); err != nil {
		t.Fatal(err)
	}
	if err := tokenAudienceOn(tokenWith(`{"aud":["client-1"]}`), auds); err != nil {
		t.Fatal(err)
	}
	for name, tok := range map[string]string{
		"another audience":  tokenWith(`{"aud":"https://graph.microsoft.com"}`),
		"two audiences":     tokenWith(`{"aud":["client-1","other"]}`),
		"no audience":       tokenWith(`{"sub":"x"}`),
		"empty audience":    tokenWith(`{"aud":""}`),
		"not a token":       "abc",
		"unreadable claims": "e30.!!!.sig",
	} {
		if tokenAudienceOn(tok, auds) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
