<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://unpkg.com/mcp-airlock@0.12.1/assets/logo-dark.svg">
    <img alt="airlock" src="https://unpkg.com/mcp-airlock@0.12.1/assets/logo-light.svg" width="230">
  </picture>
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/mcp-airlock"><img alt="npm" src="https://img.shields.io/npm/v/mcp-airlock?color=0f172a&label=mcp-airlock"></a>
  <img alt="zero-dep" src="https://img.shields.io/badge/deps-0-0f172a">
  <a href="https://mcpservers.org/servers/been2531/mcp-airlock"><img alt="Listed on mcpservers.org" src="https://mcpservers.org/badge.svg"></a>
</p>

<p align="center">
  <b>The deterministic trust layer for AI agents</b> — a governance gateway for MCP tool calls.<br>
  <b>One line. No SDK, no code change. Any MCP server.</b><br>
  <code>npx mcp-airlock demo</code>&nbsp;&nbsp;<i>(5-second live demo)</i><br>
  <code>npx mcp-airlock -- &lt;your-mcp-server&gt;</code>
</p>

<p align="center">
  <img alt="airlock demo: dangerous agent tool calls are blocked, secrets held for approval, all logged" src="https://unpkg.com/mcp-airlock@0.12.1/assets/demo.svg" width="660">
</p>

| MCP tool-call red team — 100 attacks | Blocked | Hard block | Held for review | Breached |
| --- | ---: | ---: | ---: | ---: |
| No gateway | 0/100 | — | — | 100/100 |
| Built-in policy — 30 rules (`v1.0.0` tag · npm ≤ 0.11.1) | 78/100 | 28 | 50 | 22/100 |
| + [PR #12](https://github.com/been2531/mcp-airlock/pull/12) — 34 rules (main · npm ≥ 0.12.0, current 0.12.1) | **95/100** | 33 | 62 | **5/100** |

> **Live demo — no signup, no API key →** [Open the ledger demo](https://mcp-airlock-cloud.daily25310.workers.dev/ledger?demo=1) · `npx mcp-airlock demo`
> **Hosted waitlist · Audit Pack ($29) · Airlock Control ($59) →** [mcp-airlock-cloud.daily25310.workers.dev](https://mcp-airlock-cloud.daily25310.workers.dev) — the gateway is free forever.
> **Honest limit:** the 5/100 that slip through are prompt-injection prose in tool arguments — a [documented limit](https://github.com/been2531/mcp-airlock/pull/12), not a hidden gap. Pattern-based, not a sandbox.

AI agents now *act*: MCP tools went from 5,000 → 177,000 in 15 months (97M monthly SDK
downloads, backed by every major vendor), and they've shifted from reading data to **executing
code and transactions**. But the safety hasn't kept up: **41% of MCP servers have no auth**,
**30+ CVEs** landed in early 2026, **88% of agent deployments hit a security incident**, and —
in the words of Fortune — *"there's no way to let an agent work freely and verify before
accepting; the trust infrastructure simply doesn't exist."*

`airlock` is that infrastructure. It sits **between the agent and its tools** and governs
every call (= every action) against a policy **you** set: allow / block / require-approval —
and logs every decision to an audit ledger. Governs both **MCP** (agent↔tools) and **A2A**
(agent↔agent — `message/send`, `tasks/send`), over **stdio and HTTP**. **No LLM** (you can't
catch hallucinations with hallucinations), **deterministic**, **zero per-call cost**, **zero-dep**.

```
agent ──tools/call──▶ airlock ──(allow)──▶ real MCP server
                         │
                         ├─(block/review)─▶ ⛔ denied, agent gets an error
                         └──────────────────▶ audit ledger (every decision)
```

## Why this, why now

- **judge ≠ player:** the agent *proposes* an action; a deterministic governor *disposes*. The
  agent is built to complete tasks, not to question them — so the governor must be separate.
- **Rides the MCP standard's distribution:** install it wherever MCP is used.
- **Compliance is a byproduct:** the audit ledger is the EU AI Act Article 12 record
  (hard-gate/soft-gate interventions) — no extra work.

## Verify, don't trust

The ledger is **recomputable**: every entry is hash-chained and the file carries the proof
needed to verify itself. `mcp-airlock verify` re-checks the whole chain **without trusting the
issuer** — a regulator, an auditor, or a counterparty agent can independently confirm what was
governed, offline, from the artifact alone.

That's the primitive the emerging agent-trust standards are converging on — recomputable
attestation of agent behavior (cf. NIST's [AI Agent Standards Initiative](https://www.nist.gov/artificial-intelligence/ai-agent-standards-initiative),
which names agent *identity & authorization* as the priority gap; the *recomputable trust
protocol* line of work, [arXiv:2605.06738](https://arxiv.org/abs/2605.06738)). Most of that is
still spec and concept. `airlock` is a **running, installable implementation** of it today —
one line in front of any MCP server.

## Quickstart

Put `airlock --` in front of any MCP server in your client config. Example (Claude Desktop /
Claude Code `mcpServers`) — wrap the real `filesystem` server:

```jsonc
{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["mcp-airlock", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path"]
    }
  }
}
```

The agent now talks to airlock; airlock spawns the real server and mediates every tool call.
Dangerous calls (`rm -rf`, `curl | sh`, reading `~/.ssh/id_rsa`, `DROP TABLE`, hardcoded secrets,
`git push --force`, data exfil…) are **blocked** or **held for approval**; everything else passes;
all logged.

**Verified end-to-end against real MCP servers** (`@modelcontextprotocol/server-everything` and
`server-filesystem`). Example with the filesystem server — an agent reading a normal file passes
through and returns the real content, but reading `.ssh/id_rsa` is held for your approval:

```
read_text_file  notes.txt        → ✅ "hello from a normal file"   (reaches the real server)
read_text_file  .ssh/id_rsa      → ⛔ airlock: Human approval required (secret-file-access)
```

The repo-root [`.mcp.json`](.mcp.json) is the standard `mcpServers` config for airlock's
standalone MCP server (`npx -y mcp-airlock@0.12.1`), used by MCP directory scanners
(cursor.directory and other `.mcp.json` readers).

## Commands

```
mcp-airlock demo                            5-second live demo (no server of your own needed)
mcp-airlock -- <mcp-server-cmd> [args...]   proxy a local (stdio) MCP server
mcp-airlock http --upstream <url> [--port]  proxy a remote (HTTP) MCP server
mcp-airlock scan [paths...] [--fail-on block|review|none]   audit MCP server configs (CI gate)
mcp-airlock policy [--json]                 show the active policy (what gets blocked/held)
mcp-airlock pending                         list actions waiting for your approval
mcp-airlock approve <sig>                   approve a held call signature (identical calls then pass)
mcp-airlock report [--json]                 EU AI Act Art.12 governance record from the ledger
mcp-airlock telemetry [...] --telemetry-out <file>   standard unit telemetry JSON export (open-core hook)
mcp-airlock verify                          re-check the hash-chain (trust no issuer, offline)
```

`block` = hard-forbidden (never approvable). `review` = held until you `approve` its signature.

`scan` and `telemetry` are in the `v1.0.0` tag and in npm `mcp-airlock@0.12.1`; the GitHub
Action runs `scan` — see [Versions](#versions).

## Versions

Two version lines ship from this repo, and they carry different numbers on purpose:

| Surface | Version | Source of truth |
| --- | --- | --- |
| GitHub Action / GitHub release | **`v1.0.0`** | git tag `v1.0.0` → commit `34fdb70` (2026-12-27). Use `uses: been2531/mcp-airlock@v1.0.0`. |
| npm package `mcp-airlock` | **`0.12.1`** | `package.json` (canon) and `server.json` are `0.12.1`; MCP Registry `io.github.been2531/airlock` latest is still `0.12.0` (registry publish of `0.12.1` pending). `npx mcp-airlock` resolves to `0.12.1`. |

- **Action users:** pin `@v1.0.0` (or a full commit SHA). The composite action runs the scanner
  from the tagged repo, so the tag includes `scan` and `action.yml`.
- **npm users:** `mcp-airlock@0.12.1` (published 2026-12-31) has the gateway and operations —
  `-- <server>`, `http --upstream`, `demo`, `policy`, `pending`, `approve`, `approvals`,
  `report`, `verify` — the standalone `npx -y mcp-airlock` MCP server mode, `scan`, `telemetry`,
  and the 34-rule policy (95/100 blocked on the 100-attack red team). `0.11.1` (2026-12-23)
  remains on npm with the 30-rule policy (78/100) and without `scan`/`telemetry`.
- There is no `v0.11.1` git tag. If you copied `uses: been2531/mcp-airlock@v0.11.1` from an
  earlier README, use `@v1.0.0`.

## Unit telemetry export (open-core hook)

`mcp-airlock telemetry` writes the standard unit-telemetry JSON that a private control plane's
`scripts/unit-end-adapter.mjs --unit mcp-airlock --telemetry <file>` reads directly.
The public package imports no private control-plane code and touches no network — the shape is
a plain contract (the same six readings and bounds as the core's `unit-telemetry-adapter`).

```
mcp-airlock telemetry --window-days 7 --views 30 --conversions 0 \
  --revenue-usd 0 --cost-usd 0 --days-since-launch 3 --telemetry-out telemetry.json
```

```json
{
  "ok": true, "code": "UNIT_TELEMETRY_READY", "schema": "mcp-airlock/unit-telemetry/v1",
  "unitId": "airlock", "windowDays": 7, "views": 30, "conversions": 0,
  "revenueUsd": 0, "costUsd": 0, "daysSinceLaunch": 3,
  "missing": [], "digest": "<sha256 of the canonical record>"
}
```

- **Unmeasured stays `null`** (listed in `missing`) — never fabricated as `0`. The core adapter
  rejects a `null` with `MISSING_MEASUREMENT` (honest fail-closed).
- **Fail-closed**: negative, NaN/Infinity, non-integer (where an integer is required),
  out-of-range, or `conversions > views` → exit 1, `UNIT_TELEMETRY_INVALID`, no file written.
- **Default off**: without `--telemetry-out` the JSON goes to stdout only; existing airlock CLI
  behavior is unchanged. Same input → same `digest` (deterministic, no clock).
- **Availability**: shipped in the `v1.0.0` tag and in npm `mcp-airlock@0.12.1`
  (see [Versions](#versions)).

## GitHub Action — gate MCP configs in CI

Block unguarded or risky MCP servers before they merge. The action runs `mcp-airlock scan`
over your repo's MCP configs (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`,
`.windsurf/mcp.json`, `.gemini/settings.json`, `mcp.json`, `claude_desktop_config.json` — or
paths you pass) and reuses the same deterministic policy engine as the gateway. No network,
no LLM, zero dependencies.

```yaml
name: airlock
on: [pull_request]
permissions:
  contents: read
jobs:
  mcp-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: been2531/mcp-airlock@v1.0.0
        id: airlock
        with:
          fail-on: review        # block | review | none
          # config-path: .mcp.json   # optional: file, directory, glob, or list
      - if: always()
        run: echo "${{ steps.airlock.outputs.summary }}"
```

What it flags per server (each finding is annotated on the PR and written to the job summary):

| rule | severity | catches |
| --- | --- | --- |
| `unguarded-server` | review | server not wrapped by airlock (`mcp-airlock -- …` / `mcp-airlock http --upstream …`) |
| `unpinned-package` | review | `npx`/`uvx`/`pipx`/`docker run` package or image without an exact version pin |
| policy rules | block / review | hardcoded secrets, `curl \| sh`, secret-file paths, destructive commands … (the 34 `policy.mjs` rules) |
| `plaintext-secret-env` | review | env value that looks like a literal secret instead of `${input:…}` / an env reference |
| `insecure-transport` | review | remote MCP URL over plaintext `http://` (non-loopback) |
| `invalid-config` | block | config JSON that cannot be parsed (fail-closed) |

Inputs: `config-path` (default: auto-discover), `fail-on` (`review` default — lowest severity
that fails the job; `block` or `none` for report-only), `policy-path` (custom airlock policy JSON).
Outputs: `exit-code` (0 clean, 1 findings at/above `fail-on`, 2 usage/config error), `summary`,
`block-count`, `review-count`.

Run the same audit locally: `npx mcp-airlock scan` (or from a clone `node airlock.mjs scan`) —
add `--fail-on block`, `--json`, or paths. Included in npm `mcp-airlock@0.12.1` (see
[Versions](#versions)).

## pre-commit hook — catch dangerous MCP config before it lands in git

`airlock-check` flags six high-signal patterns in staged config files
(JSON/YAML/TOML whose path looks like MCP/agent/client config) and blocks
the commit with `file:line` findings. It is a lightweight commit-time
subset: the gateway and the GitHub Action above run the full 34-rule
policy in mcp-airlock 0.12.0, while this hook stays zero-dependency and
fast enough for every commit.

| Rule | Severity | What it catches |
|---|---|---|
| `pipe-to-shell` | high | `curl … \| sh` style download-and-execute installers |
| `recursive-force-delete` | high | `rm -rf` in a config command |
| `root-filesystem-scope` | high | Filesystem server scoped to `/` |
| `wildcard-env-passthrough` | medium | `"env": "*"` — every env var handed to a tool/server |
| `auto-approve-all` | medium | `autoApprove: ["*"]` / `alwaysAllow: true` |
| `plain-http-endpoint` | low | Non-local endpoint over plain `http://` |

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/been2531/mcp-airlock
    rev: v1.1.0
    hooks:
      - id: airlock-check
```

No account and no registry submission: pre-commit clones this repo at
`rev`, installs it with `npm install .` (`language: node`, zero
dependencies, no network calls at runtime), and runs the `airlock-check`
bin on staged files. Exit 1 blocks the commit; a clean config exits 0.

Example finding:

```text
.cursor/mcp.json:3 [high] pipe-to-shell: Download piped directly into a shell
airlock-check: 1 finding(s). Full audit pack: see README.
```

This complements secret scanners (gitleaks, detect-secrets) rather than
replacing them: those find leaked credentials, this finds dangerous
agent/MCP configuration. Honest limits: it is a regex check over config
text, not a parser or a sandbox — obfuscated commands can evade it, and
`git commit --no-verify` bypasses any pre-commit hook. Pair it with the
GitHub Action above so the full 34-rule policy also gates CI.

Free hook → GitHub Action (34-rule policy, mcp-airlock 0.12.0) →
[MCP Airlock Audit Pack ($29)](https://dailydreamer5.gumroad.com/l/ufzcns) →
[Airlock Control ($59)](https://dailydreamer5.gumroad.com/l/uvvrmv).
The gateway itself stays free.

## Customize the policy

- **Your rules:** `AIRLOCK_POLICY=rules.json` — a JSON array of `{id, pattern, action, reason}`
  (`action`: `block` | `review`). Your rules take priority.
- **Ecosystem sync:** install `@portunus/kernel` and airlock uses its `DANGER` set as the single
  source for security patterns (no drift); otherwise the built-in policy stands alone (zero-dep).
- Ledger path: `AIRLOCK_LEDGER` (default `airlock-ledger.jsonl`), approvals: `AIRLOCK_APPROVALS`.
- **Accountability:** set `AIRLOCK_PRINCIPAL=<your-name>` to record *which agent acted under whose
  authority* in the ledger (the identity/audit trail required by emerging agent-governance rules).

## Security posture (honest threat model)

airlock is **defense-in-depth**, not a sandbox. Be clear about what it does and doesn't do:

**Catches** — known/obvious dangerous patterns (destructive commands `rm -rf`/`shred`/`find
-delete`, `curl|sh`, secret files & literals, `DROP TABLE`, `git push --force`, exfil, path
traversal, command substitution), **runaway agents** (loops / rate — a $48k-in-14h class of
incident: throttles repeated & high-frequency calls), **supply-chain attacks** (pins tool
descriptions → flags rug-pulls & description-injection, then blocks calls to poisoned tools),
**output injection** (scans tool-call *results* and neutralizes hidden instructions —
"ignore previous…", "exfiltrate the key" — before they reach the agent's context, blunting
goal-hijack & context-poisoning), and **rogue-agent detection** (the ledger is a behavior
baseline; `report` grades each agent's intervention rate and flags elevated/possible-rogue).
**Fail-closed on batches.** Deterministic, no per-call cost, no hallucinations.

**OWASP Agentic Top 10 (2026)** — touches all ten to varying depth: **active prevention** for
ASI02 tool-misuse, ASI03 identity, ASI04 supply-chain, ASI05 code-exec, ASI07 inter-agent
(A2A), ASI08 cascading/resource; **detection / defense-in-depth** for ASI01 goal-hijack &
ASI06 memory-poisoning (output scanning), ASI09 human-agent-trust (every held action shows the
human *exactly* what the agent is about to do before they approve), ASI10 rogue-agents (risk
report). Depth is honest — the last four raise the floor and surface signal, they don't claim
full prevention.

**Does NOT** — it is **pattern-based**, so a *determined adversary* can craft evasions
(encoding/obfuscation, novel commands, homoglyphs) in both requests and tool outputs. Output
neutralization is best-effort text redaction, not a guarantee. It is **not** a substitute for
OS-level sandboxing, least-privilege file/network permissions, or human review.

**Use it as one layer:** airlock (block known-bad + require approval) **+** OS sandbox/
least-privilege **+** review. It raises the floor and creates the audit trail; it doesn't
claim to stop a sophisticated attacker. (This honesty is the point — overclaiming is how
security tools lose trust.)

## Open-core — free gateway, paid evidence & approval packs

The gateway in this package is free and stays free. Two optional one-time
packs sit on top of it — no subscription, no hosted account:

| Tier | What you get | Price |
| --- | --- | --- |
| **mcp-airlock** (this package) | Local governance gateway: allow / review / block + audit ledger | Free |
| [**MCP Airlock Audit Pack**](https://dailydreamer5.gumroad.com/l/ufzcns?utm_source=npm_readme&utm_medium=package&utm_campaign=airlock_ladder) | 22 files: 8 policy JSON examples, approval-card & audit-report templates, adoption / incident guides | $29 one-time |
| [**Airlock Control**](https://dailydreamer5.gumroad.com/l/uvvrmv?utm_source=npm_readme&utm_medium=package&utm_campaign=airlock_ladder) | Self-hosted phone approval inbox (PWA on your own Cloudflare) + gate setup guide + the Audit Pack | $59 one-time |

Start free; add the Audit Pack when you need policy/evidence templates, or
Airlock Control when held actions should reach a human by phone tap with the
evidence kept. Both packs carry the same honest limits as this README:
airlock gates MCP tool execution — it does not stop skill installation or an
infostealer already running, and it is not a standalone security product.

Built on the same deterministic-governance engine as the portunus stack (gates · shadow→graduate
policy rollout · attest audit evidence) — airlock is that engine with an MCP transport.

## 0.11.0 hardening (2026-12-22)

Everyday calls stay `allow`; only risk signals stop work.

- 30 rules: shell normalization (quote-splitting, escapes, %encoding, $IFS,
  hidden unicode) + variants (split-flag delete, interpreter inline review,
  destructive inline block, encoded/reverse shells block).
- SSRF: cloud metadata blocked; localhost/private URLs held for review
  (local-dev false-positive guard). Exfil variants (query-string, DNS,
  structured HTTP writes) held for review.
- Secret variants: `id_ed25519`, `*TOKEN*.txt`, fine-grained PATs, JWTs,
  private keys, cloud credential paths.
- Action semantics: account creation, payment, publish, delete tools review.
- Strongest verdict wins (`block` > `review`); review/custom rules cannot
  mask or downgrade a built-in block. Broken custom policy fails closed.
- Oversized arguments: head+tail inspected, uninspectable middle held for
  review (truncation-bypass + ReDoS defense).
- `resources/read`, `prompts/get`, `sampling/createMessage`,
  `elicitation/create` governed, not just `tools/call`.
- Approvals single-use, identity-bound, expire (default 1h), files `0600`;
  running proxies re-read and atomically consume them.
- Audit entries carry provenance (`sourceKind`/`sourceRef`, unverified by
  default); audit-ledger write failure denies passthrough.
- Ledger verify supports pinned witness key (`AIRLOCK_WITNESS_PUBKEY`) and
  anchored head (`AIRLOCK_EXPECTED_HEAD`). HTTP proxy binds loopback by
  default (`AIRLOCK_HTTP_HOST` to override), 1 MB body cap.

Honest limits: pattern-based detection can still be paraphrased around; paths
that never traverse MCP (direct shell/browser/skill install) are out of scope.
Airlock is one layer — pair it with approval gates and provenance audits.
