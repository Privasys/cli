// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Privasys/enclave-vaults-client/go/vault"
	"github.com/spf13/cobra"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/output"
	"github.com/Privasys/cli/internal/secrets"
)

// The characters that could rewrite a screen someone approves on.
var hiddenChars = map[string]string{"\x1b": `\u001b`, "\u009b": `\u009b`, "\u202e": `\u202e`}

func checkShown(t *testing.T, what, screen, c, written string) {
	t.Helper()
	if output.Visible(screen) != screen {
		t.Errorf("%s: %q reached the screen: %q", what, c, screen)
	}
	if !strings.Contains(screen, written) {
		t.Errorf("%s: %q is not written out: %q", what, c, screen)
	}
}

// What is signed is never shown altered: with a hidden character it is refused.
func TestNothingHiddenIsSigned(t *testing.T) {
	if err := refuseHidden("app/data/key", "line one\nline two"); err != nil {
		t.Errorf("a plain text was refused: %v", err)
	}
	for c := range hiddenChars {
		for what, err := range map[string]error{"handle": refuseHidden("key"+c+"[2J", "text"), "text": refuseHidden("key", "text"+c)} {
			if err == nil || output.Visible(err.Error()) != err.Error() {
				t.Errorf("%s with %q: %v", what, c, err)
			}
		}
	}
	if refuseHidden("key\nOperation:  EXPORT", "text") == nil {
		t.Error("a handle with a line of its own was accepted")
	}
	_, _, err := credentialApprovalTarget(secrets.ApprovalRequest{Op: vault.BindDeleteAfter, Handle: "a", SuccessorHandle: "b\u202e"}, secrets.MemberPolicy{}, nil)
	if err == nil || !strings.Contains(err.Error(), "hidden") {
		t.Errorf("a successor with a hidden character: %v", err)
	}
}

func TestDecisionScreensWriteHiddenCharactersOut(t *testing.T) {
	newCmd := func() (*cobra.Command, *bytes.Buffer) {
		var buf bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetErr(&buf)
		return cmd, &buf
	}
	for c, written := range hiddenChars {
		evil := "x" + c + "[2J"

		// A build's values: on one line whatever they hold.
		p := vault.AttestationProfile{RequiredOIDs: []vault.OidRequirement{{OID: "1.2.3", Value: evil + "\nKey: other"}},
			AttestationServers: []vault.AttestationServer{{URL: "https://" + evil}}}
		d := describeProfile(p)
		checkShown(t, "describeProfile", d, c, written)
		if strings.Contains(d, "\n") {
			t.Errorf("describeProfile: a value added a line: %q", d)
		}

		// The new rules, as approveRequest prints them.
		policy, _ := json.Marshal(map[string]string{"label": evil})
		checkShown(t, "policy", output.Visible(indentJSON(policy)), c, written)

		cmd, buf := newCmd()
		printSurfaces(cmd, &api.SurfacesRefusal{Entries: []string{"GET /" + evil, "GET /b\nGET /c"}, Added: []string{"GET /" + evil}})
		checkShown(t, "printSurfaces", buf.String(), c, written)
		if n := strings.Count(buf.String(), "\n"); n != 4 {
			t.Errorf("printSurfaces: %d lines, want 4: %q", n, buf.String())
		}

		cmd, buf = newCmd()
		if err := showPending(cmd, &Env{Format: "table"}, map[string]string{"digest": evil}, true); err != nil {
			t.Fatal(err)
		}
		checkShown(t, "showPending", buf.String(), c, written)

		buf = &bytes.Buffer{}
		op := &approvalOp{Name: evil, Kind: "app key"}
		op.Handle, op.MeasurementDigest = evil, evil
		run := &approvalRun{Label: evil, Out: buf}
		run.printSummary([]*approvalOp{op})
		run.printOperations([]*approvalOp{op, {Name: evil, Kind: "k", Admitted: true}})
		run.report([]approvalResult{{op: op, err: errors.New(evil)}, {op: op, note: evil}})
		checkShown(t, "approval listings", buf.String(), c, written)
	}
}

// Whoever is asked to approve a measurement sees it, whatever the format.
func TestAMeasurementIsShownWhenAsked(t *testing.T) {
	for _, c := range []struct {
		env    Env
		asking bool
		shown  bool
	}{
		{Env{Format: "json"}, true, true}, {Env{Format: "yaml"}, true, true}, {Env{Format: "table", Quiet: true}, true, true},
		{Env{Format: "table"}, false, true}, {Env{Format: "json"}, false, false}, {Env{Format: "table", Quiet: true}, false, false},
	} {
		var buf bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetErr(&buf)
		env := c.env
		if err := showPending(cmd, &env, map[string]string{"digest": "abc"}, c.asking); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(buf.String(), "abc"); got != c.shown {
			t.Errorf("%+v: shown=%v", c, got)
		}
	}
	if err := showPending(&cobra.Command{}, &Env{Format: "json"}, func() {}, true); err == nil {
		t.Error("a measurement that cannot be shown did not stop the approval")
	}
}
