# Changelog

All notable changes to `mcp-airlock` (`been2531/mcp-airlock`). Entries come from
the repository's git history; nothing here is projected or estimated.

**Version lines.** GitHub Action / GitHub release = git tag `vX.Y.Z` (`v1.0.0`).
npm package `mcp-airlock` = `package.json` (`0.11.1`, the canon enforced by
`scripts/check-version-consistency.mjs`). See the README "Versions" section.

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
  standalone mode. Until an npm publish includes them, run `scan` /
  `telemetry` from the Action or from a clone (`node airlock.mjs scan`).
