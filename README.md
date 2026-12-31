# Privasys CLI

The command-line interface to the [Privasys](https://privasys.org) confidential-computing platform. Authenticate with the Privasys Wallet, deploy and manage confidential apps, manage teams and billing, and verify attestation — from a terminal, a CI pipeline, or an AI agent.

Licensed under AGPL-3.0.

## Install

**Script (macOS / Linux)** — [read it first](https://github.com/Privasys/cli/blob/main/install.sh):
```sh
curl -fsSL https://raw.githubusercontent.com/Privasys/cli/main/install.sh | sh
```

**Homebrew (macOS / Linux):**
```sh
brew install Privasys/tap/privasys
```

**Scoop (Windows):**
```powershell
scoop bucket add privasys https://github.com/Privasys/scoop-bucket
scoop install privasys
```

**Debian / RPM:** download the `.deb` or `.rpm` for your arch from the [releases page](https://github.com/Privasys/cli/releases) and install it with `dpkg -i` / `rpm -i`.

**Binaries:** download the archive for your OS/arch from the [releases page](https://github.com/Privasys/cli/releases) and put `privasys` on your `PATH`. Windows binaries are signed by Privasys Ltd.

> `go install` is not supported: the CLI links the RA-TLS client library through a `replace` directive. Use the released binaries, or check out `Privasys/ra-tls-clients` next to this repo and run `go build ./cmd/privasys`.

Verify:
```sh
privasys version
```

Tab completion, for commands, flags and the names of your apps, instances, volumes and vaults:
```sh
privasys completion powershell | Out-String | Invoke-Expression   # add this line to your $PROFILE
source <(privasys completion bash)                                # add this line to your ~/.bashrc
privasys completion zsh --help                                    # how to install it for zsh (or fish)
```

## Quickstart

```sh
privasys auth login                 # scan the QR with your Privasys Wallet
privasys apps list
privasys apps describe <app>
privasys apps attest <app>
```

## Authentication

The CLI never holds your signing key — it stays on your wallet. The CLI holds a short-lived access token it renews silently. Every interactive flow is the OAuth 2.0 device authorization grant (RFC 8628).

| Mode | Command | Use it for |
| --- | --- | --- |
| **Wallet (default)** | `privasys auth login` | A human with the Privasys Wallet — scan the QR; the wallet verifies enclave attestation before approving. |
| **Agent-brokered** | `privasys auth begin --agent "<name>"` then `privasys auth poll --wait` | An agent surfaces the verification URL + code to a human, who approves; the agent then gets the token. |
| **No wallet** | open the URL printed by `auth login` | Complete a passkey, security key, or social sign-in in the browser. |
| **Service account** | `privasys auth activate-service-account --key-file key.json` | Unattended CI / agents (no human). Or set `PRIVASYS_SERVICE_KEY`. |

Helpers: `privasys auth whoami`, `auth print-access-token`, `auth list`, `auth logout`.

Tokens are stored in the OS keychain (with a `0600` file fallback); the long-lived refresh token and service key live in the keychain.

## Commands

Commands that take an app accept either its **id or its name** (e.g. `privasys apps call my-app …`).

| Group | Commands |
| --- | --- |
| `apps` | `list`, `describe`, `create`, `upload <app> <file.wasm>`, `delete`, `versions {list,create,upload}`, `deploy [--watch]`, `deployments`, `stop`, `api`, `mcp`, `call`, `logs`, `builds`, `owners {list,add,remove}`, `policy {show,approve}`, `upgrade`, `update` |
| `account` | `show`, `update` |
| `vault` | `create`, `list`, `rm`, `key {create,list,rm,sign,public,wrap,unwrap,rotate,renew,audit}`, `serve`, `credential register`, `approve` |
| `key-policy` | `show`, `add-holder`, `remove-holder`, `add-credential`, `tcb-policy`, `retire-runtime` |
| `team` | `list`, `add`, `set-role`, `remove` |
| `billing` | `balance`, `usage`, `ledger`, `status`, `subscribe`, `buy-credits`, `portal` |
| `attest` | `attest <app>`, also `apps attest <app>` (see [Attestation](#attestation)) |
| `auth` | `login`, `begin`, `poll`, `activate-service-account`, `whoami`, `print-access-token`, `list`, `logout` |
| `config` | `set`, `get`, `list` |
| `mcp` | `serve` (see [For AI agents](#for-ai-agents)) |
| `agents` | `init` (wire MCP into Claude Code / Cursor / VS Code / Gemini) |

Deploy an app end to end:
```sh
privasys apps create --name demo --source github --commit-url https://github.com/you/demo/commit/<sha>
privasys apps deploy demo --watch
privasys apps call demo hello --data '{"who":"world"}'
```

> **Data plane is direct.** `apps call` connects to the enclave over RA-TLS, verifies it, and sends the request directly — the control plane is never in the data path. Responses **stream** (chunked and SSE work). By default it verifies the RA-TLS report-data binding locally (fast, no attestation-server round-trip); pass `--attest` for full quote verification against the attestation server. `attest` always does the full check. Control-plane operations (create/deploy/versions, accounts, team, billing) go through the platform API as usual.

A WebAssembly app is uploaded as a `.wasm` (up to 32 MiB): `privasys apps upload <app> <file.wasm>` for its first version, `privasys apps versions upload <app> <file.wasm>` for the next ones. Privasys's public [builder](https://github.com/Privasys/reproducible-app-builder) compiles it, and the version is deployable once that build succeeds.

Approvals: the operations that govern an app's keys and its policy ask for the owner's approval in the Privasys Wallet. `privasys apps policy approve <app>` builds the app's policy document, has you approve exactly that document, and uploads it. `privasys key-policy add-holder` makes a key also require a pinned wallet holder's phone approval, which the vaults verify themselves. `privasys vault credential register` makes a security key for vault approvals, `key-policy add-credential` requires it on a key, and `privasys vault approve <request-file> --out <proof-file>` approves with it, on Windows, Linux and macOS (on Linux and macOS the CLI talks to the key over USB and asks for its PIN in the terminal; neither has been tested with a hardware key yet). `privasys key-policy show <key-handle>` reads a key's policy from every one of its vaults and changes nothing: the builds it is released to, who attests them, and which constellation the answer comes from.

Manage a team and billing:
```sh
privasys team add <sub> --email dev@acme.com --role member
privasys apps owners add demo <sub>
privasys billing balance
privasys billing subscribe          # opens Stripe Checkout (no card data touches the CLI)
```

## For AI agents

The CLI is built to be driven by AI agents.

**MCP server.** `privasys mcp serve` exposes the full command surface as [Model Context Protocol](https://modelcontextprotocol.io) tools over stdio. Register it with an MCP client:

```jsonc
// MCP client config (e.g. Claude Desktop)
{
  "mcpServers": {
    "privasys": { "command": "privasys", "args": ["mcp", "serve"] }
  }
}
```

```sh
# Claude Code
claude mcp add privasys -- privasys mcp serve
# Codex
codex mcp add privasys -- privasys mcp serve
```

**One-command wiring.** `privasys agents init` drops the right MCP registration, the Privasys skill and an `AGENTS.md` briefing into your repo, so an agent picks up the tools and knows how to use them with no manual editing:

```sh
privasys agents init                 # Claude Code + skill + AGENTS.md
privasys agents init --harness codex # Codex: .codex/config.toml + .agents/skills
privasys agents init --all           # every supported harness (claude, codex, cursor, vscode, gemini)
privasys agents init --print         # show what would be written, touch nothing
```

The skill (`SKILL.md` and its references, in the open [Agent Skills](https://agentskills.io) format) teaches the deploy and attest loop, the `privasys.json` manifest, storage, upgrades and the vault. It goes where each harness loads skills from: `.claude/skills` (Claude Code), `.agents/skills` (Codex, Cursor, Gemini CLI) and `.github/skills` (VS Code). Codex reads `.codex/config.toml` only in a project you have marked as trusted. The skill is also published at [docs.privasys.org/skills/privasys/SKILL.md](https://docs.privasys.org/skills/privasys/SKILL.md).

It is idempotent and never writes secrets — the generated config only points at the local `privasys` binary, which reads its token from the OS keychain.

**Claude Code plugin.** Install the plugin for slash commands (`/deploy`, `/attest`), a workflow skill, and the MCP server in one step:

```sh
claude plugin marketplace add Privasys/cli
claude plugin install privasys@privasys
```

Tools include `whoami`, `apps_list`/`apps_describe`/`apps_create`/`apps_deploy`/`apps_call`/…, `attest`, `attest_direct` (client-side challenge), `verify_quote`, `account_show`, `team_list`/`team_add`, and `billing_*`. The server authenticates exactly like the CLI — a logged-in session, or a service account (`PRIVASYS_SERVICE_KEY`) for unattended use.

**Scripting.** Every command takes `--json` (short for `--format json`; `yaml` works too), and output switches to JSON by itself when stdout is not a TTY. Only the result goes to stdout: progress, warnings and questions go to stderr. With `--json`, an error is JSON too, on stderr: `{"error":{"code":"not_found","message":"…"}}`. A few commands print something of their own and ignore the format: `apps call`, `apps logs`, `auth print-access-token`, `config get`, `apps key backup-password`, `vault credential register`, and the servers (`mcp serve`, `vault serve`, `dev run`). `--no-input` never prompts. Stable exit codes:

| Code | Meaning |
| --- | --- |
| `0` | success |
| `1` | an error, a command line that cannot run, or a refused attestation check |
| `3` | not authenticated |
| `4` | not authorized |
| `5` | not found |

```sh
TOKEN=$(privasys auth print-access-token)        # pipe into curl
privasys apps list --format json | jq '.[].name'
```

**Custom environments.** With `--endpoint` (or `PRIVASYS_ENDPOINT`) the CLI must be told which token the platform takes, and sends nothing until it is: set `PRIVASYS_AUDIENCE`, or save both with `privasys config set endpoint <url>` and then `privasys config set audience <audience>`. The platform and the sign-in server (`--issuer`) must be https, or http on localhost.

## Attestation

`privasys apps attest <app>` (also `privasys attest <app>`, the same command) is **always client-side**: the CLI connects to the app's enclave over RA-TLS (through the gateway's L4 splice), **challenges it with a fresh nonce**, and verifies the quote against the attestation server. The hardware verdict never comes from the control plane: there is no server-side proxy path. It then checks that the enclave is this app, as `apps call` does: the host's recorded measurement, the app id and the running version's code hash. Those are the platform's own records; to check without relying on them, pin a measurement you know yourself with `--mr`. (`--host` asks the control plane nothing, so only the quote and what you pin yourself are checked, not which app answers.)

```sh
privasys apps attest <app>                                  # challenge, verify, show the measurement
privasys apps attest <app> --mr <mr>                        # require a measurement (copy the "mr" row)
privasys apps attest <app> --host <app>.apps.privasys.org   # no control-plane lookup at all
privasys apps attest <app> --extensions                     # print the certificate's OID extensions
privasys apps attest <app> --out ./att                      # dump certificate.pem, quote.bin, attestation.json
privasys apps attest <app> --format json                    # full result as JSON
```

`--mr` takes the whole measurement as one value, for any enclave type: `sgx:<mrenclave>`, `tdx:<mrtd>:<rtmr1>:<rtmr2>` or `snp:<measurement>`. An enclave of another type does not match. It replaces `--mrenclave` and `--mrtd`.

`--out <dir>` writes:

| File | Contents |
| --- | --- |
| `attestation.json` | the full attestation result |
| `certificate.pem` | the RA-TLS leaf certificate (x509 PEM) |
| `app-certificate.pem` | the per-workload certificate, when present |
| `quote.bin` | the raw TEE quote bytes |
| `extensions.json` | the Privasys OID extensions (`oid`, `label`, `value_hex`) |
| `verify.json` | the attestation-server verdict (with `--verify`) |

## Configuration & environment

Config lives at `~/.privasys/config.yaml` (named configurations). Global flags: `--prod`, `--test`, `--endpoint`, `--issuer`, `--account`, `--format`, `--json`, `--no-input`, `--quiet`. A run accepts the enclaves and vaults of the production platform only, unless it is for the test platform (`--test`).

```sh
privasys config set endpoint https://api.developer.privasys.org
privasys config set account <account-id>
privasys config list
```

| Env var | Purpose |
| --- | --- |
| `PRIVASYS_ENDPOINT` | platform API base URL |
| `PRIVASYS_ISSUER` | identity provider issuer URL |
| `PRIVASYS_ACCOUNT` | account to act on |
| `PRIVASYS_FORMAT` | default output format |
| `PRIVASYS_SERVICE_KEY` | service-account key (path or inline JSON) for unattended auth |
| `PRIVASYS_ACCESS_TOKEN` | inject a pre-minted access token |
| `PRIVASYS_NO_INPUT` | never prompt |
| `PRIVASYS_CONFIG_DIR` | override the config directory |
