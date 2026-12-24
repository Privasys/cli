// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const narrowApp = "11111111-1111-1111-1111-111111111111"

// twoBuilds is a stored policy approved ahead of a vault roll: the key's
// build and the next one.
func twoBuilds() map[string]any {
	return map[string]any{"constellation": json.RawMessage(`{"builds":["` + pinOld + `","` + pinNew + `"]}`)}
}

// keyOnOld pins the build the key is on (aa11), plus any build allowed ahead
// (bb22 for vault-v0.65.0).
func keyOnOld(_ context.Context, _ string, allow []string) (*constellationPin, error) {
	p := &constellationPin{builds: []pinnedBuild{{build: pinOld, release: "vault-v0.64.0"}}, group: "prod-old"}
	for _, tag := range allow {
		if tag == "vault-v0.65.0" {
			p.builds = append(p.builds, pinnedBuild{build: pinNew, release: tag})
		}
	}
	return p, nil
}

func docBuilds(t *testing.T, b []byte) string {
	t.Helper()
	var d struct {
		C struct {
			Builds []string `json:"builds"`
		} `json:"constellation"`
	}
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	return strings.Join(d.C.Builds, ",")
}

// A plain approve that would drop a build the stored policy lists is refused
// before anything is asked, naming the build and the three ways on; each of
// them builds the expected document.
func TestApproveRefusesToDropAStoredBuild(t *testing.T) {
	ctx := context.Background()
	client := pinPlatform(t, twoBuilds())

	for name, c := range map[string]policyChange{"plain": {}, "fresh": {Fresh: true}} {
		_, err := buildPolicy(ctx, client, narrowApp, c, keyOnOld)
		if err == nil {
			t.Fatalf("%s: the drop was built", name)
		}
		for _, want := range []string{"bb220000", "--allow-build", "--keep-constellation", "--narrow-constellation", "narrow_constellation"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("%s: %q does not say %s", name, err, want)
			}
		}
	}

	narrow, err := buildPolicy(ctx, client, narrowApp, policyChange{NarrowConstellation: true}, keyOnOld)
	if err != nil {
		t.Fatal(err)
	}
	if got := docBuilds(t, narrow.bytes); got != pinOld {
		t.Fatalf("narrowed to %s", got)
	}
	if note := narrow.constellationNote(); !strings.Contains(note, "drops build bb220000") {
		t.Fatalf("note %q", note)
	}
	if card := narrow.approvalContext(ctx, client, "drive")["summary"]; !strings.Contains(card, "no longer from build bb220000") {
		t.Fatalf("card %q", card)
	}

	allowed, err := buildPolicy(ctx, client, narrowApp, policyChange{AllowBuilds: []string{"vault-v0.65.0"}}, keyOnOld)
	if err != nil {
		t.Fatal(err)
	}
	if got := docBuilds(t, allowed.bytes); got != pinOld+","+pinNew || len(allowed.dropped) != 0 {
		t.Fatalf("allowed: %s, dropped %v", got, allowed.dropped)
	}

	kept, err := buildPolicy(ctx, client, narrowApp, policyChange{KeepConstellation: true}, keyOnOld)
	if err != nil {
		t.Fatal(err)
	}
	if got := docBuilds(t, kept.bytes); got != pinOld+","+pinNew {
		t.Fatalf("kept: %s", got)
	}
	if note := kept.constellationNote(); !strings.Contains(note, "unchanged") {
		t.Fatalf("note %q", note)
	}

	// The same build in either form is no drop.
	same := pinPlatform(t, map[string]any{"constellation": json.RawMessage(`{"mrenclave":"` + strings.ToUpper(pinOld) + `","endpoints":["10.1.0.1:8445"]}`)})
	if _, err := buildPolicy(ctx, same, narrowApp, policyChange{}, keyOnOld); err != nil {
		t.Fatalf("same build refused: %v", err)
	}

	if err := (policyChange{NarrowConstellation: true, KeepConstellation: true}).check(); err == nil {
		t.Fatal("--narrow-constellation with --keep-constellation accepted")
	}
}

// One entry of a batch that would drop a build refuses the whole batch
// before any approval, naming the app; a dry run shows each final
// constellation and the drop.
func TestBatchRefusesADrop(t *testing.T) {
	keep := pinPlatform(t, map[string]any{"constellation": json.RawMessage(`{"builds":["` + pinOld + `"]}`)})
	drop := pinPlatform(t, twoBuilds())
	target := func(name string, c policyChange) approvalTarget {
		return approvalTarget{Name: name, Prepare: func(ctx context.Context) ([]*approvalOp, error) {
			if name == "harness" {
				return preparePolicy(ctx, drop, narrowApp, c, keyOnOld)
			}
			return preparePolicy(ctx, keep, narrowApp, c, keyOnOld)
		}}
	}
	var out bytes.Buffer
	asked := false
	run := &approvalRun{
		Label: "Policies", Targets: []approvalTarget{target("drive", policyChange{}), target("harness", policyChange{})},
		Parallel: 2, Out: &out,
		Ask:    func(string) (bool, error) { asked = true; return true, nil },
		Bearer: func(context.Context) (string, error) { t.Fatal("a token was asked for"); return "", nil },
	}
	err := run.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "harness") || !strings.Contains(err.Error(), "nothing was approved") || asked {
		t.Fatalf("err %v, asked %v", err, asked)
	}

	out.Reset()
	dry := &approvalRun{
		Label: "Policies", Targets: []approvalTarget{target("drive", policyChange{}), target("harness", policyChange{NarrowConstellation: true})},
		Parallel: 2, Out: &out, DryRun: true,
	}
	if err := dry.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if strings.Count(got, "constellation: Data key loaded") != 2 || !strings.Contains(got, "drops build bb220000") {
		t.Fatalf("dry run:\n%s", got)
	}
}

func TestFromFileTakesNarrowConstellation(t *testing.T) {
	f := filepath.Join(t.TempDir(), "plan.json")
	if err := os.WriteFile(f, []byte(`{"apps":[{"app":"harness","narrow_constellation":true}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	changes, err := policyChanges(nil, f, policyChange{}, false)
	if err != nil || len(changes) != 1 || !changes[0].NarrowConstellation {
		t.Fatalf("changes %+v, err %v", changes, err)
	}
	if err := os.WriteFile(f, []byte(`{"apps":[{"app":"harness","narrow_constellation":true,"keep_constellation":true}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := policyChanges(nil, f, policyChange{}, false); err == nil {
		t.Fatal("narrow with keep accepted")
	}
}

// --fresh on an app with no pin path (a WASM app, or no data key) would drop
// the stored constellation entirely: refused unless --narrow-constellation,
// and --keep-constellation does not carry it into a fresh document either.
func TestFreshWithoutAPinRefusesADrop(t *testing.T) {
	ctx := context.Background()
	client := pinPlatform(t, twoBuilds())
	noPin := func(context.Context, string, []string) (*constellationPin, error) { return nil, nil }
	for name, c := range map[string]policyChange{"fresh": {Fresh: true}, "fresh and keep": {Fresh: true, KeepConstellation: true}} {
		if _, err := buildPolicy(ctx, client, narrowApp, c, noPin); err == nil || !strings.Contains(err.Error(), "aa110000…, bb220000…") {
			t.Fatalf("%s: err %v", name, err)
		}
	}
	if _, err := buildPolicy(ctx, client, narrowApp, policyChange{Fresh: true}, nil); err == nil {
		t.Fatal("fresh with no pinner at all dropped the constellation")
	}
	p, err := buildPolicy(ctx, client, narrowApp, policyChange{Fresh: true, NarrowConstellation: true}, noPin)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(p.bytes), "constellation") {
		t.Fatalf("document %s", p.bytes)
	}
	if note := p.constellationNote(); !strings.HasPrefix(note, "No vault build pinned") || !strings.Contains(note, "drops build aa110000…, bb220000…") {
		t.Fatalf("note %q", note)
	}
	// Not fresh: the stored member is carried, no drop.
	if kept, err := buildPolicy(ctx, client, narrowApp, policyChange{}, noPin); err != nil || docBuilds(t, kept.bytes) != pinOld+","+pinNew {
		t.Fatalf("carried: err %v", err)
	}
	// Narrowing is allowed where the builds-only form is not live.
	if err := (policyChange{Fresh: true, NarrowConstellation: true}).checkPin("https://cp.example.com"); err != nil {
		t.Fatal(err)
	}
}

// The card carries the document in force for the wallet to compare, and
// none for an app's first policy or one too large.
func TestPolicyCardCarriesTheDocumentInForce(t *testing.T) {
	ctx := context.Background()
	client := pinPlatform(t, twoBuilds())
	p, err := buildPolicy(ctx, client, narrowApp, policyChange{KeepConstellation: true}, keyOnOld)
	if err != nil {
		t.Fatal(err)
	}
	cur := p.approvalContext(ctx, client, "drive")["current_document"]
	if cur != `{"constellation":{"builds":["`+pinOld+`","`+pinNew+`"]}}` {
		t.Fatalf("current_document %q", cur)
	}
	first := pinPlatform(t, nil)
	p, err = buildPolicy(ctx, first, narrowApp, policyChange{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := p.approvalContext(ctx, first, "drive")["current_document"]; ok {
		t.Fatal("a first policy carried a document in force")
	}
	if got := currentDocument(map[string]interface{}{"document": map[string]interface{}{"x": strings.Repeat("y", 70<<10)}}); got != "" {
		t.Fatal("an oversized document in force was carried")
	}
}
