// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"github.com/Privasys/cli/internal/api"
	"github.com/Privasys/cli/internal/auth"
	"github.com/Privasys/cli/internal/config"
	"github.com/Privasys/cli/internal/vaultrelease"
)

// constellationBuildsLiveProduction says whether every production app
// runtime reads the builds-only constellation: every production TDX and GPU
// host runs a release carrying it (tdx-v0.2.178, tdx-gpu-v0.6.82). Before
// that a document carrying "builds" failed delivery there (the runtimes
// refuse unknown members).
const constellationBuildsLiveProduction = true

// constellationBuildsLiveOn says whether approve pins builds on the platform
// at endpoint: the test platform's runtimes read them first, production's
// once constellationBuildsLiveProduction is set, and a private deployment's
// runtimes are not known to.
func constellationBuildsLiveOn(endpoint string) bool {
	switch {
	case config.IsTestEndpoint(endpoint):
		return true
	case config.IsProduction(endpoint):
		return constellationBuildsLiveProduction
	}
	return false
}

// policyConstellation is the "constellation" member of an app's policy, in
// its builds-only form: the vault builds the app's data key may be loaded
// from, on any vault group running one of them. The app's enclave then loads
// its key from no other build, and backs up or restores only with one
// approved (enclave-os-virtual apppolicy.Constellation). It names no group
// and no addresses, so a key moving between groups of an approved build
// needs no new approval; a new build does.
type policyConstellation struct {
	Builds []string `json:"builds"`
}

// errConstellationNotLive: no runtime reads the builds-only form yet.
var errConstellationNotLive = errors.New("the vault builds an app's key may be loaded from cannot be set on this platform: its app runtimes are not known to read them")

// maxAllowedBuilds bounds the builds approved ahead of a roll.
const maxAllowedBuilds = 4

// pinnedBuild is one build an approval pins, with the release it is.
type pinnedBuild struct {
	build   string
	release string
}

// constellationPin is the constellation an approval pins, with the words the
// approval card names it in: the build the key is on now (first), then any
// release the owner approves ahead of a vault roll.
type constellationPin struct {
	builds []pinnedBuild
	group  string
}

// doc is the policy member the pin writes.
func (p *constellationPin) doc() policyConstellation {
	c := policyConstellation{}
	for _, b := range p.builds {
		c.Builds = append(c.Builds, b.build)
	}
	return c
}

// label names every build by its release for the card, and the group that
// holds the key now.
func (p *constellationPin) label() string {
	var parts []string
	for i, b := range p.builds {
		if i == 0 {
			parts = append(parts, fmt.Sprintf("%s (build %s, the key's vaults now: %s)", b.release, shortBuild(b.build), p.group))
			continue
		}
		parts = append(parts, fmt.Sprintf("%s (build %s, approved ahead of a move)", b.release, shortBuild(b.build)))
	}
	return strings.Join(parts, " or ")
}

// allow adds the builds of the published vault releases tags, by name, after
// the current one: what lets the key move to a new build without the app
// refusing it. resolve is vaultrelease.Build.
func (p *constellationPin) allow(ctx context.Context, tags []string, resolve func(context.Context, string) (string, error)) error {
	for _, tag := range tags {
		tag = strings.TrimSpace(tag)
		build, err := resolve(ctx, tag)
		if err != nil {
			return fmt.Errorf("--allow-build %s: %w", tag, err)
		}
		dup := false
		for _, b := range p.builds {
			dup = dup || b.build == build
		}
		if !dup {
			p.builds = append(p.builds, pinnedBuild{build: build, release: tag})
		}
	}
	if len(p.builds) > 1+maxAllowedBuilds {
		return fmt.Errorf("--allow-build: at most %d releases besides the current one", maxAllowedBuilds)
	}
	return nil
}

// constellationPinner finds the constellation an app's policy pins, with the
// releases allow names approved besides the current build. It answers nil,
// nil for an app with no data key on vaults (and no allow): its stored
// member, if any, is carried over.
type constellationPinner func(ctx context.Context, appID string, allow []string) (*constellationPin, error)

// approvePinner is the pinner approve uses: none until every runtime reads
// the builds-only form.
func approvePinner(env *Env, client *api.Client) constellationPinner {
	if !constellationBuildsLiveOn(env.Cfg.Endpoint) {
		return nil
	}
	return keyHomePinner(env, client)
}

// runtimeReadsBuilds says whether an app's runtime reads the builds-only
// constellation: container apps, which run on the TDX and GPU hosts
// (enclave-os-virtual). A WASM app's runtime (Mini) or any other refuses a
// policy member it does not know, so no pin goes to it; an unknown type pins
// nothing either.
func runtimeReadsBuilds(app map[string]interface{}) bool {
	return appType(app) == "container"
}

// keyHomePinner pins the build the app's data key is on, as the CLI finds it,
// never on the platform's word alone:
//   - the group is the one the platform loads and backs up the key from (the
//     same build and the same vaults);
//   - the key is read on every one of its vaults over attested connections;
//   - the vaults' build is a published vault release of this platform.
func keyHomePinner(env *Env, client *api.Client) constellationPinner {
	var (
		once   sync.Once
		attTok string
	)
	return func(ctx context.Context, appID string, allow []string) (*constellationPin, error) {
		app, err := client.GetApp(ctx, appID)
		if err != nil {
			return nil, fmt.Errorf("the app's runtime: %w", err)
		}
		if !runtimeReadsBuilds(app) {
			if len(allow) > 0 {
				return nil, errors.New("--allow-build: the app's runtime does not read vault builds (only container apps do)")
			}
			return nil, nil
		}
		tgt, err := client.GetVaultExportTarget(ctx, appID)
		if err != nil {
			var se *api.StatusError
			if errors.As(err, &se) && se.Status == http.StatusConflict {
				if len(allow) > 0 {
					return nil, errors.New("--allow-build: the app has no data key on vaults")
				}
				return nil, nil
			}
			return nil, fmt.Errorf("where the app's data key is: %w", err)
		}
		once.Do(func() { attTok, _ = auth.AccessTokenForAudience(ctx, env.Cfg.Issuer, "attestation-server") })
		pin, err := pinKeyHome(ctx, client, tgt, func(c api.LiveConstellation) (*keyHome, error) {
			return readKeyHome(ctx, env, client, tgt.Handle, attTok, []api.LiveConstellation{c})
		}, vaultrelease.Check)
		if err != nil {
			return nil, err
		}
		if err := pin.allow(ctx, allow, vaultrelease.Build); err != nil {
			return nil, err
		}
		return pin, nil
	}
}

// pinKeyHome is keyHomePinner's checks, with the key read and the release
// check given: the live group the platform addresses tgt on, the key found
// there, and its build published.
func pinKeyHome(ctx context.Context, client *api.Client, tgt *api.VaultExportTarget,
	read func(api.LiveConstellation) (*keyHome, error), release func(context.Context, string) (string, error)) (*constellationPin, error) {
	cons, err := client.LiveVaultConstellations(ctx)
	if err != nil {
		return nil, fmt.Errorf("the vault groups: %w", err)
	}
	var group *api.LiveConstellation
	for i := range cons {
		d, err := client.VaultDirectoryAt(ctx, cons[i].ID)
		if err != nil {
			continue
		}
		if strings.EqualFold(d.MRENCLAVE, tgt.MRENCLAVE) && sameEndpointSet(d.Endpoints, tgt.Endpoints) {
			group = &cons[i]
			break
		}
	}
	if group == nil {
		return nil, fmt.Errorf("the platform addresses this app's data key on %d vaults that are not, all of them, one live vault group's; nothing was approved", len(tgt.Endpoints))
	}
	home, err := read(*group)
	if err != nil {
		return nil, fmt.Errorf("the app's data key on %s: %w", group.Name, err)
	}
	d := home.dir
	if !strings.EqualFold(d.MRENCLAVE, tgt.MRENCLAVE) || !sameEndpointSet(d.Endpoints, tgt.Endpoints) {
		return nil, fmt.Errorf("%s changed while it was read; try again", group.Name)
	}
	build := strings.ToLower(strings.TrimSpace(d.MRENCLAVE))
	if !hex64Build(build) {
		return nil, fmt.Errorf("%s's build %q is not a measurement", group.Name, d.MRENCLAVE)
	}
	tag, err := release(ctx, build)
	if err != nil {
		return nil, err
	}
	return &constellationPin{builds: []pinnedBuild{{build: build, release: tag}}, group: d.Name}, nil
}

// hex64Build reports whether b is a 64-hex measurement.
func hex64Build(b string) bool {
	if len(b) != 64 {
		return false
	}
	for _, r := range b {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}

// sameEndpointSet reports whether a and b hold the same addresses, in any
// order.
func sameEndpointSet(a, b []string) bool {
	if len(a) != len(b) || len(a) == 0 {
		return false
	}
	n := map[string]int{}
	for _, e := range a {
		n[strings.TrimSpace(e)]++
	}
	for _, e := range b {
		k := strings.TrimSpace(e)
		if n[k] == 0 {
			return false
		}
		n[k]--
	}
	return true
}

func shortBuild(b string) string {
	if len(b) > 8 {
		return b[:8] + "…"
	}
	return b
}

// constellationLine says on the card which vault builds the app's key may be
// loaded from: the one pinned now, or the stored one carried unchanged.
func constellationLine(doc map[string]any, pin *constellationPin) string {
	if pin != nil {
		return "Data key loaded and backed up only from vaults running " + pin.label()
	}
	raw, ok := doc["constellation"].(json.RawMessage)
	if !ok {
		return ""
	}
	var c struct {
		Mrenclave string   `json:"mrenclave"`
		Endpoints []string `json:"endpoints"`
		Builds    []string `json:"builds"`
	}
	if json.Unmarshal(raw, &c) != nil {
		return ""
	}
	var builds []string
	for _, b := range append([]string{c.Mrenclave}, c.Builds...) {
		if b = strings.TrimSpace(b); b != "" {
			builds = append(builds, shortBuild(b))
		}
	}
	if len(builds) == 0 {
		return ""
	}
	where := ""
	if len(c.Endpoints) > 0 {
		where = fmt.Sprintf(" at %d named vaults", len(c.Endpoints))
		if len(c.Endpoints) == 1 {
			where = " at 1 named vault"
		}
	}
	return fmt.Sprintf("Data key loaded and backed up only from vault build %s%s, unchanged", strings.Join(builds, ", "), where)
}

// constellationBuilds is every vault build a constellation member names, in
// lowercase: its builds and, in the older form, its mrenclave. nil when there
// is none or it does not parse.
func constellationBuilds(member any) []string {
	raw, ok := member.(json.RawMessage)
	if !ok {
		return nil
	}
	var c struct {
		Mrenclave string   `json:"mrenclave"`
		Builds    []string `json:"builds"`
	}
	if json.Unmarshal(raw, &c) != nil {
		return nil
	}
	var out []string
	for _, b := range append([]string{c.Mrenclave}, c.Builds...) {
		if b = strings.ToLower(strings.TrimSpace(b)); b != "" {
			out = append(out, b)
		}
	}
	return out
}

// droppedBuilds is every build of before that after leaves out.
func droppedBuilds(before, after []string) []string {
	keep := map[string]bool{}
	for _, b := range after {
		keep[strings.ToLower(strings.TrimSpace(b))] = true
	}
	var out []string
	seen := map[string]bool{}
	for _, b := range before {
		if !keep[b] && !seen[b] {
			seen[b] = true
			out = append(out, b)
		}
	}
	return out
}

func shortBuilds(bs []string) string {
	out := make([]string, len(bs))
	for i, b := range bs {
		out[i] = shortBuild(b)
	}
	return strings.Join(out, ", ")
}

// errDropsBuilds refuses a pin that would silently drop builds the stored
// policy lists, such as a build approved ahead of a vault roll.
func errDropsBuilds(dropped []string) error {
	return fmt.Errorf("the new policy would drop vault build %s, which the stored policy lists, so nothing was asked. "+
		"To keep it, add --allow-build <its release> (\"allow_builds\" in --from-file); to keep the stored constellation as it is, "+
		"--keep-constellation (\"keep_constellation\"); to drop it on purpose, --narrow-constellation (\"narrow_constellation\": true)", shortBuilds(dropped))
}

// constellationNote states the document's final constellation for the
// terminal, even when unchanged, and any build it drops.
func (p *builtPolicy) constellationNote() string {
	line := constellationLine(p.doc, p.pin)
	if line == "" {
		line = "No vault build pinned (the document has no constellation)"
	}
	if len(p.dropped) > 0 {
		line += "; drops build " + shortBuilds(p.dropped) + " (--narrow-constellation)"
	}
	return line
}
