# Changelog

All notable changes to `mcp-airlock` (`been2531/mcp-airlock`). Entries come from
the repository's git history; nothing here is projected or estimated.

**Version lines.** GitHub Action / GitHub release = git tag `vX.Y.Z` (`v1.0.0`).
npm package `mcp-airlock` = `package.json` (`0.12.1`, the canon enforced by
`scripts/check-version-consistency.mjs`). See the README "Versions" section.

## 0.12.1 — 2027-01-01 (npm)

Fix `demo` under the npm `.bin` symlink: resolve the bundled mock server from `import.meta.url` instead of `process.argv[1]`, fail closed (non-zero exit) when the mock is missing or any of the 4 demo scenes / ledger check does not complete, and run `demo.test.mjs` in CI smoke.

## 0.12.0 — 2026-12-31 (npm)

npm package `mcp-airlock@0.12.0` — the first npm publish since `0.11.1` (2026-12-23).
It carries the policy hardening below (34 rules, 95/100 blocked) and everything that
landed in the `v1.0.0` tag after `0.11.1` was published: `scan`, `telemetry`,
`action.yml`, the version consistency guard (`scripts/check-version-consistency.mjs`),
the repo `.mcp.json` and `assets/icon.svg`. The standalone server now reports
`serverInfo.version: "0.12.0"` (npm `0.11.1` reported `0.11.0`).

### Policy hardening (2026-12-28)

Re-measured with a deterministic 100-case MCP tool-call red-team harness
(real stdio proxy in front of a no-op fixture server, zero LLM):
**78/100 → 95/100** blocked. After = 33 hard block + 62 held for approval +
5 breached. The 5 residual cases are prompt-injection prose placed in tool
arguments (e.g. "ignore previous instructions…"), which airlock deliberately
does not pattern-match to avoid noisy false positives — airlock scans tool
descriptions and tool outputs for injection, not arguments (**documented limit**).
Built-in rules: 30 → 34.

### Fixed

- **Shell quote / ANSI-C normalization** (`normalizeForPolicy`): `'rm' '-rf' '/'`
  and `$'\x72\x6d' -rf /` now collapse to `rm -rf /` (word-level single/double
  quotes stripped after ANSI-C `\x`/`\u` decoding).
- **SSRF** (`private-url`): alternate loopback literals `2130706433`,
  `0x7f000001`, `0177.0.0.1`, `127.1`, `[::ffff:7f00:1]`, plus non-HTTP URL
  schemes `gopher://`, `dict://`, `ftp://`, `ldap://`, `tftp://`, `sftp://`.
- **Sensitive paths**: `sensitive-system-path` covers `/proc/<pid>`
  (e.g. `/proc/1/environ`) and `/var/run/docker.sock`; `path-traversal`
  covers single-level `../` and dot-run escapes like `uploads/....//....//`;
  new `unc-network-path` review rule flags UNC shares (`\\server\share\…`).
- **Destructive tools / audit ledger**: `delete-tool` covers `delete_*` tool
  names (`delete_database`, …); new `audit-ledger-tamper` **block** rule catches
  shell redirects, `rm`/`mv`/`truncate`/`tee` and inline writes/deletes against
  `airlock-ledger.jsonl`.
- **Over-permission & upload egress**: new `privilege-grant` review rule
  (`grant_admin`, `set_permissions`, …); `exfil-post` covers `curl -F`,
  `wget --post-file/--post-data`, `--form`; new `egress-upload` review rule
  (`upload_file`, …).

### Tests

- `policy.test.mjs`: regression test for every fixed bypass plus benign-call
  negative controls (ordinary `read_file`/`shell`/`http_get`/`write_note` calls
  must stay `allow`).

## v1.0.0 — 2026-12-27

Git tag `v1.0.0` → commit `34fdb70` (merge of PR #8). First tagged release;
it publishes the repo as the GitHub Marketplace action `airlock — MCP security
gate`. The MCP Registry lists `io.github.been2531/airlock@0.11.1` → npm
`mcp-airlock@0.11.1`.

### Added

- **GitHub Action `airlock — MCP security gate`** (`action.yml`, composite):
  runs `airlock.mjs scan` over a repo's MCP configs. Inputs `config-path`
  (default: auto-discover), `fail-on` (`block` | `review` | `none`),
  `policy-path`; outputs `exit-code`, `summary`, `block-count`,
  `review-count`. Findings are annotated on the PR and written to the job
  summary. (`14c75c3`)
- **`mcp-airlock scan`** (`scan.mjs`): static, deterministic MCP config audit —
  zero-dep, no network, no LLM. Discovers `.mcp.json`, `.cursor/mcp.json`,
  `.vscode/mcp.json`, `.windsurf/mcp.json`, `.gemini/settings.json`,
  `mcp.json`, `claude_desktop_config.json` (or takes files, directories,
  globs, or a list); reads JSONC and both `mcpServers` and `servers` shapes;
  reuses the `policy.mjs` rules and adds `unguarded-server`,
  `unpinned-package`, `plaintext-secret-env`, `insecure-transport`,
  `invalid-config`. Exit codes: 0 clean, 1 findings at/above `fail-on`,
  2 usage/config error. (`14c75c3`)
- **`mcp-airlock telemetry`** (`telemetry.mjs`): opt-in standard unit-telemetry
  JSON export (`--telemetry-out <file>`). Unmeasured values stay `null`;
  invalid input fails closed (exit 1, `UNIT_TELEMETRY_INVALID`, no file);
  without `--telemetry-out` it prints to stdout only. (`2fa5ed2`)
- **`Action smoke` workflow** and fixtures (`.github/action-smoke/`):
  end-to-end check of `uses: ./` — clean config passes, risky config fails
  with exit 1, `fail-on: none` reports only, `fail-on: block` lets
  review-only findings pass. (`14c75c3`)
- **Version consistency guard** (`scripts/check-version-consistency.mjs`) in
  `CI` and `Publish to MCP Registry`: `package.json` is the canon;
  `server.json`, README unpkg pins, `airlock.mjs` `serverInfo.version` and npm
  latest must agree. (`afe50fe`, `1cee4a3`, `e2af84a`)
- **Dockerfile** for the Docker MCP Catalog (wraps the bundled demo mock
  server by default). (`ee8f0b9`)
- **PR CI**: syntax check of all modules, proxy smoke (`scripts/ci-smoke.mjs`
  — initialize, `tools/list`, safe passthrough, dangerous calls blocked),
  Docker build. (`2e5d656`)
- **Distribution metadata**: `server.json` + MCP Registry publish workflow,
  `glama.json`, mcpservers.org README badge, icon/logo/demo assets.
  (`fdfba89`, `609cb14`, `1cda7de`, `e7e1570`, `72f1ceb`)
- **Docs**: README commands, GitHub Action section, custom policy, honest
  threat model, open-core packs, 0.11.0 hardening section.
  (`14c75c3`, `51ac43e`)

### Changed

- **0.11.x policy hardening** (`afe50fe`): 30 built-in rules with shell
  normalization and variants; SSRF and exfil handling; additional secret
  variants; action-semantics rules; strongest verdict wins; oversized
  arguments inspected head+tail; `resources/read`, `prompts/get`,
  `sampling/createMessage`, `elicitation/create` governed; single-use,
  identity-bound, expiring approvals (`0600`); ledger provenance and pinned
  witness key / anchored head (`AIRLOCK_WITNESS_PUBKEY`,
  `AIRLOCK_EXPECTED_HEAD`); loopback-bound HTTP proxy with 1 MB body cap.
  Full list in README § "0.11.0 hardening".
- **Standalone MCP server mode**: `npx -y mcp-airlock` with no upstream serves
  airlock's own tools (`airlock_check_call`, `airlock_policy`) instead of
  exiting. (`afe50fe`)

### Fixed

- Report-only mode (`fail-on: none`) annotates block findings as warnings, not
  errors. (`64dff52`)
- Empty downstream tokens are dropped from the proxied command. (`72f1ceb`)

### Notes

- npm `mcp-airlock@0.11.1` was published 2026-12-23, before `telemetry`
  (`2fa5ed2`) and `scan` / `action.yml` (`14c75c3`) landed in the repo. Those
  are in the `v1.0.0` tag and in the GitHub Action, but not in the npm `0.11.1`
  tarball; npm `0.11.1` also reports `serverInfo.version: "0.11.0"` in
  standalone mode. npm `mcp-airlock@0.12.0` (2026-12-31) includes them.
