// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"strings"

	"github.com/spf13/cobra"
)

// examples are the help's examples, by command. They are here and not beside
// each command so that they read as one set; TestExamplesRun parses every line
// with the real commands, so a renamed command, flag or argument breaks it.
var examples = map[string]string{
	"privasys": `
privasys auth login                      # sign in with your wallet
privasys apps list                       # your apps, and whether they run
privasys apps attest my-app              # prove which code runs, on which hardware
privasys apps list --json | jq '.[].name'`,

	"privasys auth login": `
privasys auth login
privasys auth login --test               # sign in to the test platform`,
	"privasys auth print-access-token": `
curl -H "Authorization: Bearer $(privasys auth print-access-token)" https://api.developer.privasys.org/api/v1/apps`,
	"privasys config set": `
privasys config set format table         # tables even when you had chosen JSON
privasys config set endpoint https://api.developer.privasys.org   # production by default`,

	"privasys apps create": `
privasys apps create --name my-app --source github --commit-url https://github.com/me/my-app/commit/<sha>
privasys apps create --name my-app --source package --image ghcr.io/me/my-app@sha256:<digest> --storage`,
	"privasys apps describe": `
privasys apps describe my-app`,
	"privasys apps deploy": `
privasys apps deploy my-app --watch      # the newest version, and wait until it runs
privasys apps deploy my-app --location europe-west9 --watch`,
	"privasys apps call": `
privasys apps call my-app hello
privasys apps call my-app greet --data '{"name":"Ada"}'
privasys apps call my-app greet --data @body.json
privasys apps call my-app status --method GET`,
	"privasys apps logs": `
privasys apps logs my-app
privasys apps logs my-app --stream stdout --tail 65536 > out.log`,
	"privasys apps attest": `
privasys apps attest my-app
privasys apps attest my-app --mr tdx:<mrtd>:<rtmr1>:<rtmr2>       # require the runtime you expect
privasys apps attest my-app --out ./attestation                   # keep the evidence`,
	"privasys apps stop": `
privasys apps deployments my-app         # the id is in the last column
privasys apps stop my-app <deployment-id>`,
	"privasys apps delete": `
privasys apps delete my-app --force                  # keeps its volume and backups
privasys apps delete my-app --force --with-volume    # destroys its data too`,
	"privasys apps deployments": `
privasys apps deployments my-app
privasys apps deployments my-app --all`,
	"privasys apps update": `
privasys apps update my-app --image ghcr.io/me/my-app@sha256:<digest> --watch
privasys apps update my-app --commit-url https://github.com/me/my-app/commit/<sha> --version v1.2.0`,
	"privasys apps upgrade": `
privasys apps upgrade my-app             # approve the newest version's measurement`,
	"privasys apps upload": `
privasys apps upload my-app ./app.wasm`,
	"privasys apps versions create": `
privasys apps versions create my-app --image ghcr.io/me/my-app@sha256:<digest> --version v1.2.0`,
	"privasys apps versions upload": `
privasys apps versions upload my-app ./app.wasm --version v1.2.0`,
	"privasys apps configure": `
privasys apps configure my-app                       # what it asks for
privasys apps configure my-app --set region=eu --set log_level=info
privasys apps configure my-app --data @settings.json`,
	"privasys apps action": `
privasys apps action my-app load_model --arg name=my-model`,
	"privasys apps store-listing": `
privasys apps store-listing my-app --description "What it does" --category "Developer Tools"`,
	"privasys apps move": `
privasys apps move my-app --to my-company`,
	"privasys apps rename": `
privasys apps rename my-app --title "My App"`,
	"privasys apps owners add": `
privasys apps owners add my-app <subject> --email ada@example.com`,
	"privasys apps dependencies": `
privasys apps dependencies my-app --data @dependencies.json
privasys apps dependencies my-app --clear`,
	"privasys apps allowed-callers": `
privasys apps allowed-callers my-app --data @callers.json
privasys apps allowed-callers my-app --any-attested --platform <platform-id>
privasys apps allowed-callers my-app --clear`,
	"privasys apps policy approve": `
privasys apps policy approve my-app --domains app.example.com
privasys apps policy approve my-app --allowed-callers @callers.json --print   # look before you approve`,
	"privasys apps domains add": `
privasys apps domains add my-app app.example.com
privasys apps domains verify my-app app.example.com
privasys apps domains mode my-app app.example.com direct`,
	"privasys apps backup policy": `
privasys apps backup policy my-app                                # show it
privasys apps backup policy my-app --interval daily --retention standard`,
	"privasys apps export-key": `
privasys apps export-key my-app --out ./my-app.key   # keep this file safe: it opens your data`,
	"privasys apps rotate-key": `
privasys apps rotate-key my-app`,
	"privasys apps retire-measurement": `
privasys apps measurements my-app        # what can still open the data
privasys apps retire-measurement my-app <workload-digest>`,

	"privasys registry add": `
privasys registry add my-app --token "$GHCR_PULL_TOKEN"    # a variable, so the token stays out of your shell history`,
	"privasys volumes resize": `
privasys volumes resize <volume-id> --size-gb 50`,
	"privasys instances create": `
privasys instances create --size medium --name my-vm`,
	"privasys billing usage": `
privasys billing usage
privasys billing usage --since 2026-12-01T00:00:00Z`,
	"privasys team add": `
privasys team add <subject> --email ada@example.com --role member`,

	"privasys secrets create": `
privasys secrets create db-password --from-file ./password.txt`,
	"privasys secrets export": `
privasys secrets export db-password --out ./password.txt`,
	"privasys vault create": `
privasys vault create signing`,
	"privasys vault key create": `
privasys vault key create <vault-id> release-key --type p256`,
	"privasys vault key sign": `
privasys vault key sign <vault-id> release-key "text to sign"`,
}

// applyExamples gives each command its examples. A command that writes its own
// keeps them.
func applyExamples(root *cobra.Command) {
	walk(root, func(c *cobra.Command) {
		if ex := examples[c.CommandPath()]; ex != "" && c.Example == "" {
			c.Example = "  " + strings.ReplaceAll(strings.TrimSpace(ex), "\n", "\n  ")
		}
	})
}
