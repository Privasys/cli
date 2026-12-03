// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/spf13/cobra"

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
		{args: "", endpoint: config.TestEndpoint, aud: "saved-audience", from: "your saved configuration"},
		// A preset brings its own audience: never one platform's token to the other.
		{args: "--prod", endpoint: config.DefaultEndpoint, aud: config.DefaultAudience},
		{args: "--test", endpoint: config.TestEndpoint, aud: config.TestAudience},
		{args: "--endpoint " + custom, endpoint: custom, aud: "saved-audience"},
		{args: "--test --endpoint " + custom, endpoint: custom, aud: "saved-audience"},
		{args: "", env: custom, endpoint: config.TestEndpoint, aud: "saved-audience", from: "PRIVASYS_ENDPOINT"},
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
