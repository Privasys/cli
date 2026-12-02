// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/auth"
	"github.com/Privasys/cli/internal/output"
	"github.com/Privasys/cli/internal/ratls"
)

// Every command either renders its result in the asked format or is marked
// rawOutput. It is checked in the source: a command's RunE must reach
// output.Emit or emitDone, directly or through a function of this package.
func TestEveryCommandFollowsFormat(t *testing.T) {
	pkgs, err := parser.ParseDir(token.NewFileSet(), ".", func(f fs.FileInfo) bool { return !strings.HasSuffix(f.Name(), "_test.go") }, 0)
	if err != nil {
		t.Fatal(err)
	}
	// The functions each function calls, and the command literals.
	calls := map[string]map[string]bool{}
	type command struct {
		use string
		raw bool
		run ast.Node
	}
	var commands []command
	called := func(n ast.Node) map[string]bool {
		out := map[string]bool{}
		ast.Inspect(n, func(n ast.Node) bool {
			// A command built inside a function is not what the function does.
			if lit, ok := n.(*ast.CompositeLit); ok && isCommand(lit) {
				return false
			}
			if c, ok := n.(*ast.CallExpr); ok {
				switch f := c.Fun.(type) {
				case *ast.Ident:
					out[f.Name] = true
				case *ast.SelectorExpr:
					if x, ok := f.X.(*ast.Ident); ok {
						out[x.Name+"."+f.Sel.Name] = true
					}
				}
			}
			return true
		})
		return out
	}
	for _, f := range pkgs["cmd"].Files {
		for _, d := range f.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Body != nil {
				calls[fn.Name.Name] = called(fn.Body)
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok || !isCommand(lit) {
				return true
			}
			var c command
			for _, e := range lit.Elts {
				kv := e.(*ast.KeyValueExpr)
				switch kv.Key.(*ast.Ident).Name {
				case "Use":
					if b, ok := kv.Value.(*ast.BasicLit); ok {
						c.use = b.Value
					}
				case "Annotations":
					id, ok := kv.Value.(*ast.Ident)
					c.raw = ok && id.Name == "rawOutput"
				case "RunE", "Run":
					c.run = kv.Value
				}
			}
			if c.run != nil {
				commands = append(commands, c)
			}
			return true
		})
	}
	var reaches func(set, seen map[string]bool) bool
	reaches = func(set, seen map[string]bool) bool {
		if set["output.Emit"] || set["emitDone"] {
			return true
		}
		for name := range set {
			if next, ok := calls[name]; ok && !seen[name] {
				seen[name] = true
				if reaches(next, seen) {
					return true
				}
			}
		}
		return false
	}
	if len(commands) < 100 {
		t.Fatalf("found only %d commands: the check reads the source wrongly", len(commands))
	}
	for _, c := range commands {
		if c.raw {
			continue
		}
		if !reaches(called(c.run), map[string]bool{}) {
			t.Errorf("command %s ignores --format: use output.Emit or emitDone, or mark it rawOutput", c.use)
		}
	}
}

func isCommand(lit *ast.CompositeLit) bool {
	s, ok := lit.Type.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	x, ok := s.X.(*ast.Ident)
	return ok && x.Name == "cobra" && s.Sel.Name == "Command"
}

func runCLI(t *testing.T, args ...string) (*cobra.Command, error) {
	t.Helper()
	t.Setenv("PRIVASYS_CONFIG_DIR", t.TempDir())
	root := NewRoot()
	root.SetArgs(args)
	root.SetOut(&bytes.Buffer{})
	root.SetErr(&bytes.Buffer{})
	if err := checkSubcommand(root, args); err != nil {
		return root, err
	}
	return root.ExecuteC()
}

func TestAMisspeltCommandIsAnError(t *testing.T) {
	for args, want := range map[string]string{
		"apps lst":                   "did you mean list?",
		"apps --test lst":            "did you mean list?",
		"apps versions lisst":        "did you mean list?",
		"apps nothing-like-it":       "apps --help",
		"vault key craete":           "did you mean create?",
		"apps --format json dscribe": "did you mean describe?",
	} {
		if _, err := runCLI(t, strings.Fields(args)...); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", args, err)
		}
	}
	for _, args := range []string{"apps", "apps --help", "help apps", "apps versions", "--version"} {
		if _, err := runCLI(t, strings.Fields(args)...); err != nil {
			t.Errorf("%s: %v", args, err)
		}
	}
}

func TestAWrongFormatIsAnError(t *testing.T) {
	for _, args := range []string{"version --format jsn", "config list --format tabel", "version --json --format yaml", "apps list --no-such-flag"} {
		var usage *usageError
		if _, err := runCLI(t, strings.Fields(args)...); !errors.As(err, &usage) {
			t.Errorf("%s: %v", args, err)
		}
	}
	for _, args := range []string{"version --json", "version --json --format json", "version --format yaml"} {
		if _, err := runCLI(t, strings.Fields(args)...); err != nil {
			t.Errorf("%s: %v", args, err)
		}
	}
}

func TestClassify(t *testing.T) {
	status := func(code int, body string) error {
		return fmt.Errorf("wrapped: %w", &api.StatusError{Status: code, Body: []byte(body)})
	}
	for _, c := range []struct {
		err  error
		code string
		exit int
	}{
		{ratls.Refused("OID not found"), "attestation_refused", 1},
		{usagef("x"), "usage", 1},
		{notFoundf("no app named %q", "x"), "not_found", 5},
		{&auth.NotSignedInError{Platform: "p"}, "not_authenticated", 3},
		{status(401, ``), "not_authenticated", 3},
		{status(403, ``), "not_authorized", 4},
		{status(404, `{"error":"this app has no signed policy"}`), "not_found", 5},
		// The status decides, not words in the platform's message.
		{status(400, `{"error":"the image was not found in the registry"}`), "error", 1},
		{status(500, ``), "error", 1},
		{errors.New("boom"), "error", 1},
	} {
		if code, exit := classify(c.err); code != c.code || exit != c.exit {
			t.Errorf("%v: %s %d, want %s %d", c.err, code, exit, c.code, c.exit)
		}
	}
}

func TestWriteError(t *testing.T) {
	err := &api.StatusError{Status: 409, Body: []byte(`{"error":"surfaces_unconfirmed","message":"confirm the routes \u001b[2J first"}`)}
	var plain, structured bytes.Buffer
	writeError(&plain, "", err)
	if plain.String() != "error: confirm the routes [2J first\n" {
		t.Errorf("plain = %q", plain.String())
	}
	writeError(&structured, "json", err)
	var got struct {
		Error struct {
			Code, Message, Reason string
			Status                int
		}
	}
	if e := json.Unmarshal(structured.Bytes(), &got); e != nil || got.Error.Code != "error" || got.Error.Status != 409 ||
		got.Error.Reason != "surfaces_unconfirmed" || got.Error.Message != "confirm the routes [2J first" {
		t.Errorf("json = %s (%v)", structured.String(), e)
	}
}

func TestDeploymentState(t *testing.T) {
	d := func(status, container, created string) map[string]interface{} {
		return map[string]interface{}{"status": status, "container_state": container, "created_at": created, "id": created}
	}
	for want, dep := range map[string]map[string]interface{}{
		"stopped": d("stopped", "running", ""), "running": d("active", "running", ""),
		"awaiting configuration": d("active", "awaiting_config", ""), "failed": d("failed", "unknown", ""),
		"crash loop": d("active", "crash_loop", ""),
	} {
		if got := deploymentState(dep); got != want {
			t.Errorf("%v: %q, want %q", dep, got, want)
		}
	}
	built := map[string]interface{}{"status": "built"}
	if got := appState(built, nil); got != "not deployed" {
		t.Errorf("no deployment: %q", got)
	}
	if got := appState(map[string]interface{}{"status": "building"}, nil); got != "building" {
		t.Errorf("building: %q", got)
	}
	// The running one wins over a later failed attempt.
	deps := []map[string]interface{}{d("active", "running", "2026-01-01"), d("failed", "", "2026-01-02")}
	if got := appState(built, deps); got != "running" {
		t.Errorf("running and failed: %q", got)
	}
	for i := 3; i < 13; i++ {
		deps = append(deps, d("stopped", "running", fmt.Sprintf("2026-01-%02d", i)))
	}
	shown, older := deploymentsToShow(deps, false)
	if len(shown) != 1+recentDeployments || older != 6 || shown[0]["status"] != "active" || shown[1]["id"] != "2026-01-12" {
		t.Errorf("shown %d, older %d", len(shown), older)
	}
	if shown, older := deploymentsToShow(deps, true); len(shown) != 12 || older != 0 {
		t.Errorf("--all: shown %d, older %d", len(shown), older)
	}
}

func TestPolicyTableNeverShowsTheApproval(t *testing.T) {
	tbl := policyTable(map[string]interface{}{"app": "a", "seq": 3.0, "approval_token": "eyJsecret",
		"document": map[string]interface{}{"domains": []interface{}{"x.example"}}, "last_delivery": "failed"})
	all := fmt.Sprint(tbl.Rows)
	if strings.Contains(all, "eyJsecret") || !strings.Contains(all, "x.example") || !strings.Contains(all, "last delivery failed") {
		t.Errorf("rows = %v", all)
	}
}

func TestResourceName(t *testing.T) {
	for in, want := range map[string]string{"container_minute_large": "container minutes (large)", "wasm_fuel": "wasm fuel",
		"storage_gb_hour_gcp_europe_west9": "storage, GB-hours (gcp europe west9)"} {
		if got := resourceName(in); got != want {
			t.Errorf("%s: %q", in, got)
		}
	}
}

// A delete never runs without --force, whatever --no-input says.
func TestAppsDeleteNeedsForce(t *testing.T) {
	for _, args := range [][]string{{"apps", "delete", "my-app"}, {"apps", "delete", "my-app", "--no-input"}} {
		var usage *usageError
		if _, err := runCLI(t, args...); !errors.As(err, &usage) || !strings.Contains(err.Error(), "--force") {
			t.Errorf("%v: %v", args, err)
		}
	}
}

var _ = output.Table{}
