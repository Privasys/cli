// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/zalando/go-keyring"

	"github.com/Privasys/cli/internal/auth"
	"github.com/Privasys/cli/internal/config"
)

func TestEveryCommandHasAGroup(t *testing.T) {
	root := NewRoot()
	for path, groups := range helpGroups {
		c, _, err := root.Find(strings.Fields(path)[1:])
		if err != nil {
			t.Fatal(err)
		}
		listed := map[string]bool{}
		for _, g := range groups {
			for _, name := range strings.Fields(g.commands) {
				if listed[name] {
					t.Errorf("%s: %s is in two groups", path, name)
				}
				listed[name] = true
			}
		}
		for _, s := range c.Commands() {
			if !s.Hidden && s.GroupID == "" {
				t.Errorf("%s %s is in no help group: add it to helpGroups", path, s.Name())
			}
			delete(listed, s.Name())
		}
		for name := range listed {
			t.Errorf("%s: helpGroups names %s, which is not a command", path, name)
		}
	}
}

// words splits an example as a shell would: quotes, and a comment after spaces.
func words(line string) []string {
	var out []string
	var b strings.Builder
	in, quote := false, rune(0)
	for _, r := range line {
		switch {
		case quote != 0 && r == quote:
			quote = 0
		case quote != 0:
			b.WriteRune(r)
		case r == '\'' || r == '"':
			quote, in = r, true
		case !in && (r == '#' || r == '|' || r == '>'): // a comment, a pipe, a redirect
			return out
		case r == ' ':
			if in {
				out = append(out, b.String())
				b.Reset()
				in = false
			}
		default:
			b.WriteRune(r)
			in = true
		}
	}
	if in {
		out = append(out, b.String())
	}
	return out
}

// Every example is a command line the CLI takes: its command, its flags and
// the number of its arguments. Nothing is run.
func TestExamplesRun(t *testing.T) {
	root := NewRoot()
	for path := range examples {
		if c, _, err := root.Find(strings.Fields(path)[1:]); err != nil || c.CommandPath() != path {
			t.Errorf("examples for %q, which is not a command", path)
		}
	}
	lines := 0
	walk(root, func(c *cobra.Command) {
		for _, line := range strings.Split(c.Example, "\n") {
			_, line, found := strings.Cut(line, "privasys ")
			if !found {
				continue
			}
			lines++
			line = strings.TrimSuffix(strings.SplitN(line, ")\"", 2)[0], " ")
			fresh := NewRoot() // flags keep their values between parses
			args := words(line)
			cmd, rest, err := fresh.Find(args)
			if err == nil {
				err = cmd.ParseFlags(rest)
			}
			if err == nil {
				err = cmd.ValidateArgs(cmd.Flags().Args())
			}
			if err == nil {
				err = cmd.ValidateRequiredFlags()
			}
			if err == nil && !cmd.Runnable() {
				err = errors.New("not a command that runs")
			}
			if err != nil {
				t.Errorf("%s: example %q: %v", c.CommandPath(), line, err)
			}
		}
	})
	if lines < 60 {
		t.Errorf("only %d example lines were checked", lines)
	}
}

func TestPlaceholders(t *testing.T) {
	for use, want := range map[string]struct {
		places  []string
		repeats bool
	}{
		"logs <app>":                        {[]string{"<app>"}, false},
		"approve <app> [<app>...]":          {[]string{"<app>"}, true},
		"sign <vault-id> <name> [message]":  {[]string{"<vault-id>", "<name>", "[message]"}, false},
		"rename <app> --title <title>":      {[]string{"<app>"}, false},
		"auto-migrate <app> (--on | --off)": {[]string{"<app>"}, false},
		"policy <app> [--interval hourly]":  {[]string{"<app>"}, false},
		"list":                              {nil, false},
	} {
		places, repeats := placeholders(use)
		if !reflect.DeepEqual(places, want.places) || repeats != want.repeats {
			t.Errorf("%q: %v %v", use, places, repeats)
		}
	}
}

// What a command takes is what it completes. A deleted app's backups are found
// by id, so they offer no names.
func TestCompletionIsWired(t *testing.T) {
	root := NewRoot()
	for path, want := range map[string]bool{"apps logs": true, "attest": true, "apps versions promote": true, "registry add": true, "instances stop": true,
		"volumes resize": true, "vault key sign": true, "apps policy approve": true, "backups delete": false, "apps list": false} {
		c, _, err := root.Find(strings.Fields(path))
		if err != nil || (c.ValidArgsFunction != nil) != want {
			t.Errorf("%s: completes=%v (%v)", path, c.ValidArgsFunction != nil, err)
		}
	}
	c, _, _ := root.Find([]string{"apps", "upload"})
	if _, d := c.ValidArgsFunction(c, []string{"my-app"}, ""); d != cobra.ShellCompDirectiveDefault {
		t.Error("apps upload <app> <file>: the file does not complete as a file")
	}
}

// Signed out, completion offers nothing and says nothing.
func TestCompletionWithoutASignIn(t *testing.T) {
	t.Setenv("PRIVASYS_CONFIG_DIR", t.TempDir())
	c, _, _ := NewRoot().Find([]string{"apps", "logs"})
	if got, d := c.ValidArgsFunction(c, nil, ""); len(got) != 0 || d != cobra.ShellCompDirectiveNoFileComp {
		t.Errorf("got %v %v", got, d)
	}
}

// A slow identity provider never costs the sign-in: the refresh is not under
// the listing's deadline, so the rotated token is saved and then used.
func TestCompletionKeepsARotatedSignIn(t *testing.T) {
	keyring.MockInit()
	t.Setenv("PRIVASYS_CONFIG_DIR", t.TempDir())
	t.Setenv("PRIVASYS_ACCESS_TOKEN", "")
	t.Setenv("PRIVASYS_SERVICE_KEY", "")
	saved := completionTimeout
	completionTimeout = 200 * time.Millisecond
	defer func() { completionTimeout = saved }()

	var refreshes atomic.Int32
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.FormValue("refresh_token") != "old-refresh" {
			t.Errorf("refresh with %q", r.FormValue("refresh_token"))
		}
		refreshes.Add(1)
		time.Sleep(3 * completionTimeout) // spent already, answered late
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"access_token": "new-access", "refresh_token": "new-refresh", "expires_in": 900})
	}))
	defer idp.Close()
	var slowList atomic.Bool
	platform := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer new-access" {
			t.Errorf("listed with %q", r.Header.Get("Authorization"))
		}
		if slowList.Load() {
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
			return
		}
		_ = json.NewEncoder(w).Encode([]map[string]string{{"name": "my-app"}})
	}))
	defer platform.Close()
	t.Setenv("PRIVASYS_ENDPOINT", platform.URL)
	t.Setenv("PRIVASYS_AUDIENCE", config.DefaultAudience)
	t.Setenv("PRIVASYS_ISSUER", idp.URL)
	auth.SetPlatformAudience(config.DefaultAudience)
	if err := auth.Save(&auth.Credential{Issuer: idp.URL, ClientID: auth.ClientID, AccessToken: "old-access", RefreshToken: "old-refresh",
		AccessExpiresAt: time.Now().Add(-time.Hour), Platform: config.DefaultAudience}); err != nil {
		t.Fatal(err)
	}

	c, _, _ := NewRoot().Find([]string{"apps", "logs"})
	if got, _ := c.ValidArgsFunction(c, nil, ""); !reflect.DeepEqual(got, []string{"my-app"}) {
		t.Errorf("offered %q", got)
	}
	// The stored sign-in is the new one: the next command needs no refresh.
	if tok, err := auth.AccessToken(context.Background(), idp.URL); err != nil || tok != "new-access" || refreshes.Load() != 1 {
		t.Errorf("stored sign-in: %q, %v, %d refreshes", tok, err, refreshes.Load())
	}
	if cred, err := auth.LoadFor(idp.URL, config.DefaultAudience); err != nil || cred.RefreshToken != "new-refresh" {
		t.Errorf("the rotated refresh token was not saved (%v)", err)
	}

	// The list is still hurried.
	slowList.Store(true)
	c, _, _ = NewRoot().Find([]string{"apps", "logs"})
	start := time.Now()
	if got, _ := c.ValidArgsFunction(c, nil, ""); len(got) != 0 || time.Since(start) > 3*time.Second {
		t.Errorf("a slow list: %q after %v", got, time.Since(start))
	}
}

// A name a shell could evaluate is never offered, and a description is one
// clean line.
func TestOffer(t *testing.T) {
	values := [][2]string{{"my-app", "My\tApp\x1b[2J\n"}, {"my-other", "my-other"}, {"$(rm -rf ~)", "x"}, {"a;b", "x"}, {"-rf", "x"}, {"has space", "x"}, {"`id`", "x"}, {"", ""}, {"done", "x"}}
	if got := offer(values, []string{"done"}, ""); !reflect.DeepEqual(got, []string{"my-app\tMy App[2J ", "my-other"}) {
		t.Errorf("got %q", got)
	}
	if got := offer(values, nil, "my-o"); !reflect.DeepEqual(got, []string{"my-other"}) {
		t.Errorf("prefix: %q", got)
	}
}

func TestChoosePlatform(t *testing.T) {
	const custom = "https://api.example.com"
	saved := config.Configuration{Endpoint: config.TestEndpoint, Audience: "saved-audience"}
	for _, c := range []struct {
		args          string
		env           string
		endpoint, aud string
		from          string
		refused       bool
	}{
		{args: "", endpoint: config.TestEndpoint, aud: config.TestAudience, from: "your saved configuration"},
		// A platform brings its own audience: never one platform's token to the other.
		{args: "--prod", endpoint: config.DefaultEndpoint, aud: config.DefaultAudience},
		{args: "--test", endpoint: config.TestEndpoint, aud: config.TestAudience},
		// A saved audience is for the saved endpoint, not for one typed here.
		{args: "--endpoint " + custom, endpoint: custom, aud: ""},
		{args: "--test --endpoint " + custom, endpoint: custom, aud: ""},
		{args: "", env: custom, endpoint: config.TestEndpoint, aud: config.TestAudience, from: "PRIVASYS_ENDPOINT"},
		{args: "--prod", env: custom, endpoint: config.DefaultEndpoint, aud: config.DefaultAudience},
		{args: "--prod --test", refused: true},
		{args: "--prod --endpoint " + custom, refused: true},
	} {
		t.Setenv("PRIVASYS_ENDPOINT", c.env)
		cmd, _, _ := NewRoot().Find([]string{"apps", "list"})
		if err := cmd.ParseFlags(strings.Fields(c.args)); err != nil {
			t.Fatal(err)
		}
		cfg := saved
		from, err := choosePlatform(cmd, &cfg)
		if c.refused {
			var usage *usageError
			if !errors.As(err, &usage) {
				t.Errorf("%q: %v", c.args, err)
			}
			continue
		}
		if err != nil || cfg.Endpoint != c.endpoint || cfg.PlatformAudience() != c.aud || from != c.from {
			t.Errorf("%q: %s %s from %q (%v)", c.args, cfg.Endpoint, cfg.PlatformAudience(), from, err)
		}
	}
}

// No command has a flag of its own named like a global one: it would be read
// as the global flag too (v0.78.0's mark-destroyed --endpoint was taken for
// the platform's address).
func TestNoFlagShadowsAGlobalFlag(t *testing.T) {
	root := NewRoot()
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		c.LocalNonPersistentFlags().VisitAll(func(f *pflag.Flag) {
			if root.PersistentFlags().Lookup(f.Name) != nil {
				t.Errorf("%s has its own --%s, the name of a global flag", c.CommandPath(), f.Name)
			}
		})
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(root)
}

// mark-destroyed names its member with --member, so --prod and --test choose
// the platform with it.
func TestMarkDestroyedChoosesThePlatform(t *testing.T) {
	t.Setenv("PRIVASYS_ENDPOINT", "")
	for args, want := range map[string]string{
		"--prod --member 141.94.219.130:54304": config.DefaultEndpoint,
		"--test --member 141.94.219.130:54304": config.TestEndpoint,
	} {
		cmd, _, _ := NewRoot().Find([]string{"vault", "mark-destroyed"})
		if err := cmd.ParseFlags(strings.Fields(args)); err != nil {
			t.Fatal(err)
		}
		cfg := config.Configuration{Endpoint: config.TestEndpoint}
		if _, err := choosePlatform(cmd, &cfg); err != nil || cfg.Endpoint != want {
			t.Errorf("%q: %s (%v)", args, cfg.Endpoint, err)
		}
		if m, _ := cmd.Flags().GetString("member"); m != "141.94.219.130:54304" {
			t.Errorf("%q: member %q", args, m)
		}
	}
}

func TestNoInputFromTheEnvironment(t *testing.T) {
	t.Setenv("PRIVASYS_CONFIG_DIR", t.TempDir())
	for value, want := range map[string]bool{"": false, "0": false, "false": false, "1": true, "true": true, "yes": true} {
		t.Setenv("PRIVASYS_NO_INPUT", value)
		cmd, _, _ := NewRoot().Find([]string{"apps", "list"})
		if env, err := loadEnv(cmd); err != nil || env.NoInput != want {
			t.Errorf("PRIVASYS_NO_INPUT=%q: %v (%v)", value, env.NoInput, err)
		}
	}
}

// Before a token goes anywhere: the address is safe to send one to, and the CLI
// knows which one it takes.
func TestCheckPlatform(t *testing.T) {
	t.Setenv("PRIVASYS_CONFIG_DIR", t.TempDir())
	t.Setenv("PRIVASYS_ENDPOINT", "")
	for _, c := range []struct {
		args, audience, token, refused string
	}{
		{args: "apps list"},
		{args: "apps list --test"},
		{args: "apps list --endpoint https://api.developer.test.privasys.org:443"},
		{args: "apps list --endpoint https://api.example.com", refused: "PRIVASYS_AUDIENCE"},
		{args: "auth login --endpoint https://api.example.com", refused: "PRIVASYS_AUDIENCE"},
		{args: "auth logout --endpoint https://api.example.com", refused: "PRIVASYS_AUDIENCE"},
		{args: "auth print-access-token --endpoint https://api.example.com", refused: "PRIVASYS_AUDIENCE"},
		{args: "mcp serve --endpoint https://api.example.com", refused: "PRIVASYS_AUDIENCE"},
		{args: "apps list --endpoint https://api.example.com", audience: "mine"},
		{args: "apps list --endpoint https://api.example.com", token: "given"},
		{args: "apps list --endpoint http://localhost:8080", audience: "mine"},
		{args: "apps list --endpoint http://api.developer.privasys.org", refused: "https"},
		{args: "apps list --endpoint http://api.example.com", audience: "mine", refused: "https"},
		{args: "apps list --endpoint http://api.example.com", token: "given", refused: "https"},
		{args: "apps list --endpoint api.example.com", audience: "mine", refused: "https"},
		{args: "apps list --issuer https://id.example.com"},
		{args: "auth login --issuer http://127.0.0.1:9000"},
		{args: "auth login --issuer http://privasys.id", refused: "issuer"},
		{args: "apps list --issuer http://id.example.com", token: "given", refused: "issuer"},
		{args: "auth print-access-token --issuer privasys.id", refused: "issuer"},
		// These never talk to a platform; config is how to put a bad one right.
		{args: "config list --issuer http://id.example.com"},
		{args: "config list --endpoint http://api.example.com"},
		{args: "config set --endpoint http://api.example.com"},
		{args: "version --endpoint http://api.example.com"},
	} {
		t.Setenv("PRIVASYS_AUDIENCE", c.audience)
		t.Setenv("PRIVASYS_ACCESS_TOKEN", c.token)
		cmd, rest, err := NewRoot().Find(strings.Fields(c.args))
		if err == nil {
			err = cmd.ParseFlags(rest)
		}
		if err != nil {
			t.Fatal(err)
		}
		_, err = loadEnv(cmd)
		var usage *usageError
		if c.refused == "" && err != nil || c.refused != "" && (!errors.As(err, &usage) || !strings.Contains(err.Error(), c.refused) || !strings.Contains(err.Error(), "nothing was sent")) {
			t.Errorf("%s (audience %q, token %q): %v", c.args, c.audience, c.token, err)
		}
	}
	auth.SetPlatformAudience(config.DefaultAudience)
}

// The message's own advice works: save the endpoint, then its audience.
func TestSavingACustomPlatform(t *testing.T) {
	const custom = "https://api.example.com"
	t.Setenv("PRIVASYS_CONFIG_DIR", t.TempDir())
	for _, v := range []string{"PRIVASYS_ENDPOINT", "PRIVASYS_AUDIENCE", "PRIVASYS_ACCESS_TOKEN"} {
		t.Setenv(v, "")
	}
	run := func(args ...string) error {
		root := NewRoot()
		root.SetArgs(args)
		return root.Execute()
	}
	list := func() error {
		cmd, _, _ := NewRoot().Find([]string{"apps", "list"})
		_, err := loadEnv(cmd)
		return err
	}
	for _, key := range []string{"endpoint", "issuer"} {
		if err := run("config", "set", key, "http://api.example.com"); err == nil {
			t.Errorf("an http %s was saved", key)
		}
	}
	if err := run("config", "set", "endpoint", custom); err != nil || list() == nil {
		t.Errorf("endpoint alone: %v", err)
	}
	if err := run("config", "set", "audience", "mine"); err != nil || list() != nil {
		t.Errorf("endpoint and audience: %v, %v", err, list())
	}
	// Back to production: the custom audience does not come along.
	if err := run("config", "set", "endpoint", config.DefaultEndpoint); err != nil || list() != nil {
		t.Errorf("production again: %v", err)
	}
	if f, _ := config.Load(); f.Active().Audience != "" || f.Active().PlatformAudience() != config.DefaultAudience {
		t.Errorf("saved = %+v", f.Active())
	}
	auth.SetPlatformAudience(config.DefaultAudience)
}

func TestPlatformLabel(t *testing.T) {
	for _, c := range [][3]string{
		{config.DefaultEndpoint, "your saved configuration", ""},
		{config.DefaultEndpoint + "/", "", ""},
		{config.TestEndpoint, "", "[test platform]"},
		{"https://api-test.developer.privasys.org", "your saved configuration", "[test platform, from your saved configuration; --prod for production]"},
		{"https://api.example.com", "PRIVASYS_ENDPOINT", "[api.example.com, from PRIVASYS_ENDPOINT; --prod for production]"},
	} {
		if got := platformLabel(c[0], c[1]); got != c[2] {
			t.Errorf("%s from %q: %q", c[0], c[1], got)
		}
	}
}
