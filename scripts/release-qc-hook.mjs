#!/usr/bin/env node
// ─── release-qc-hook — pre-publish quality gate for mcp-airlock releases ────────────────────────
//
// The publish workflow runs this hook right before the registry publish step. It measures the
// three mcp-airlock release checks with this repository's own validators, asks the release-QC
// evaluation service to judge them, and exits 0 ONLY when the service returns an enforced PASS
// receipt bound to the artifact about to ship. Anything else exits 1 and the publish step is
// never reached.
//
// Required checks (rule ids of the mcp-airlock release quality spec — unit `mcp-airlock`,
// channel `npm_registry`):
//   ci_pass            scripts/check-version-consistency.mjs + `node --check` on every module
//                      + `node --test` (same checks as .github/workflows/ci.yml)
//   smoke_test_pass    scripts/ci-smoke.mjs (proxy initialize / tools/list · safe passthrough ·
//                      dangerous tools blocked) + the action-smoke scan fixtures
//                      (.github/workflows/action-smoke.yml: clean passes · risky fails ·
//                      vscode review-only passes under fail-on block)
//   secret_scan_clean  scan.mjs over the repo's MCP configs (auto-discovered) — zero
//                      `plaintext-secret-env` and zero `secret-literal` findings, AND at least
//                      one config actually scanned (0 configs = UNMEASURED, never a vacuous PASS)
//
// Artifact: the npm package tarball (`npm pack --json` — packs only, never publishes).
// artifactId is `mcp-airlock@<version>` (package.json is canon) and artifactHash is the sha256
// of the tgz bytes.
//
// Evaluate call (zero deps — global fetch):
//   POST {RELEASE_QC_URL}/output-qc/evaluate
//   Authorization: Bearer {RELEASE_QC_TOKEN}
//   { unit: 'mcp-airlock', channel: 'npm_registry', artifactId, artifactHash,
//     checks: [{ name, status: 'PASS'|'FAIL'|'UNMEASURED', detail }],
//     requiredChecks: ['ci_pass','smoke_test_pass','secret_scan_clean'], ttlSeconds: 86400 }
// The service issues the receipt from `checks` and returns it in `outputQc.receipt`
// (outputQc.status === 'PASS', enforced: true), and MUST echo the receipt hash
// (`outputQc.receiptHash`, or the top-level `receiptHash` field). On PASS the receipt is
// written to `--receipt-out` (default release-qc-receipt.json) for the release record.
//
// RELEASE_QC_URL must be https://. http:// is accepted ONLY for loopback hosts (localhost,
// 127.0.0.1, [::1]) so the bearer token can never cross cleartext off the machine.
//
// Fail-closed: missing URL/token, non-loopback http:// URL, pack failure, validator crash,
// non-200, shadow/unenforced response, missing or mismatched receipt or receiptHash echo, or
// any non-PASS check → exit 1 (no publish). There is no skip switch.
//
// CLI:
//   node scripts/release-qc-hook.mjs [--root <dir>] [--artifact-id <id>]
//        [--receipt-out <file>] [--eval-out <file>] [--ttl-seconds N]
//        [--qc-url <url>] [--http-timeout <seconds>] [--json] [--help]
//   env: RELEASE_QC_URL (required) · RELEASE_QC_TOKEN (required, sent as Bearer)
//   exit 0 = verified PASS receipt · 1 = blocked (no publish) · 2 = usage error
//
// Laws: pure ESM · zero npm deps · no clock read in measurement logic · deterministic checks ·
// input never mutated · validators run as child processes so a crash is an UNMEASURED check.

import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import * as fs from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

// ── 0. Contract constants ───────────────────────────────────────────────────────────────────────

export const QC_UNIT = 'mcp-airlock'
export const QC_CHANNEL = 'npm_registry'
export const REQUIRED_CHECKS = Object.freeze(['ci_pass', 'smoke_test_pass', 'secret_scan_clean'])
export const CHECK_STATUS = Object.freeze({ PASS: 'PASS', FAIL: 'FAIL', UNMEASURED: 'UNMEASURED' })
export const EVALUATE_PATH = '/output-qc/evaluate'
export const DEFAULT_TTL_SECONDS = 86400
export const DEFAULT_RECEIPT_FILE = 'release-qc-receipt.json'
export const DETAIL_LIMIT = 280
export const SECRET_SCAN_RULES = Object.freeze(['plaintext-secret-env', 'secret-literal'])

export const REPO_ROOT_DEFAULT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

/** Hook failure codes (stable — surfaced in logs and in the result JSON). */
export const HOOK_CODES = Object.freeze({
  CONFIG_MISSING: 'HOOK_CONFIG_MISSING',
  CONFIG_INVALID_URL: 'HOOK_CONFIG_INVALID_URL',
  ARTIFACT_PACK_FAILED: 'ARTIFACT_PACK_FAILED',
  QC_UNREACHABLE: 'RELEASE_QC_UNREACHABLE',
  QC_NOT_ENFORCED: 'QC_NOT_ENFORCED',
  QC_BLOCKED: 'QC_BLOCKED',
  RECEIPT_MISSING: 'RECEIPT_MISSING',
  RECEIPT_HASH_MISSING: 'RECEIPT_HASH_MISSING',
  RECEIPT_HASH_MISMATCH: 'RECEIPT_HASH_MISMATCH',
  RECEIPT_NOT_PASSED: 'RECEIPT_NOT_PASSED',
  RECEIPT_BINDING_MISMATCH: 'RECEIPT_BINDING_MISMATCH',
  RECEIPT_CHECKS_NOT_PASS: 'RECEIPT_CHECKS_NOT_PASS',
  REQUIRED_CHECK_MISSING: 'REQUIRED_CHECK_MISSING',
  LOCAL_CHECK_FAILED: 'LOCAL_CHECK_FAILED',
})

const HEX64_RE = /^[0-9a-f]{64}$/i
const LOOPBACK_HOSTS = Object.freeze(['localhost', '127.0.0.1', '[::1]'])
const ACTION_SMOKE_FIXTURES = Object.freeze([
  { label: 'clean', configPath: '.github/action-smoke/clean', failOn: 'review', exit: 0, block: 0, review: 0, fullyGuarded: true },
  { label: 'risky', configPath: '.github/action-smoke/risky/.mcp.json', failOn: 'review', exit: 1, block: 2, review: 4, fullyGuarded: false },
  { label: 'vscode', configPath: '.github/action-smoke/vscode/mcp.json', failOn: 'block', exit: 0, block: 0, review: 1, fullyGuarded: false },
])

export const USAGE = `Usage: node scripts/release-qc-hook.mjs [options]

Pre-publish release quality gate for mcp-airlock. Exit 0 only when the release-QC service returns
an enforced PASS receipt (unit mcp-airlock · channel npm_registry) covering ci_pass,
smoke_test_pass and secret_scan_clean for the packed tarball. Anything else exits 1.

Options:
  --root <dir>            repository root to measure (default: this script's repo)
  --artifact-id <id>      override the receipt artifact id (default mcp-airlock@<version>)
  --receipt-out <file>    where the verified PASS receipt is written (default <root>/${DEFAULT_RECEIPT_FILE})
  --eval-out <file>       optional: write the full evaluation result JSON here
  --ttl-seconds <n>       receipt TTL asked from the service (default ${DEFAULT_TTL_SECONDS})
  --qc-url <url>          release-QC service base URL (default env RELEASE_QC_URL)
  --http-timeout <sec>    HTTP timeout seconds (default 30)
  --json                  print the full result JSON
  --help, -h              show this help

Environment:
  RELEASE_QC_URL          required · release-QC service base URL — https:// only
                          (http:// accepted only for loopback: localhost · 127.0.0.1 · [::1])
  RELEASE_QC_TOKEN        required · bearer token for POST /output-qc/evaluate
  RELEASE_QC_RECEIPT_OUT  optional · default receipt path when --receipt-out is omitted
`

// ── 1. Small helpers ────────────────────────────────────────────────────────────────────────────

function oneLine(value) {
  return String(value ?? '').replace(/\s+/g, ' ').trim()
}

/** Detail text for a check — single line, bounded length. */
export function detailText(value) {
  const t = oneLine(value)
  return t.length <= DETAIL_LIMIT ? t : t.slice(0, DETAIL_LIMIT - 1) + '…'
}

function chk(name, status, detail) {
  return { name, status, detail: detailText(detail) }
}

function safeReaddir(dir) {
  try { return fs.readdirSync(dir, { withFileTypes: true }).filter((e) => e.isFile()).map((e) => e.name).sort() } catch { return [] }
}

/** Environment for validator child processes — never forwards the release-QC token.
 *  NODE_TEST_CONTEXT is dropped too: a nested `node --test` that inherits it skips every file
 *  and exits 0, which would turn ci_pass into a silent pass with zero tests. */
export function childEnv(base = process.env) {
  const out = { ...base }
  delete out.RELEASE_QC_TOKEN
  delete out.NODE_TEST_CONTEXT
  return out
}

/** Run a child process synchronously; never throws. status 127 = command could not start. */
export function runCommand(cmd, args, { cwd, env, timeoutMs = 300000 } = {}) {
  const r = spawnSync(cmd, args, {
    cwd, env: env || process.env, encoding: 'utf8', timeout: timeoutMs, maxBuffer: 64 * 1024 * 1024,
  })
  return {
    status: typeof r.status === 'number' ? r.status : (r.error ? 127 : 1),
    stdout: r.stdout || '',
    stderr: r.stderr || '',
    error: r.error ? String(r.error.message || r.error) : null,
  }
}

function writeJson(path, obj) {
  if (!path) return
  const p = resolve(path)
  fs.mkdirSync(dirname(p), { recursive: true })
  const tmp = `${p}.tmp-${process.pid}`
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2) + '\n', 'utf8')
  fs.renameSync(tmp, p)
}

function parseJsonSafe(text) {
  try { return JSON.parse(text) } catch { return null }
}

/** Validate the release-QC base URL. https:// is required; http:// is allowed only for loopback
 *  hosts (localhost · 127.0.0.1 · [::1]) so the bearer token never crosses cleartext off the box.
 *  Returns { ok: true } or { ok: false, reason }. */
export function validateQcUrl(raw) {
  const text = String(raw ?? '').trim()
  if (!text) return { ok: false, reason: 'empty URL' }
  let u
  try { u = new URL(text) } catch { return { ok: false, reason: 'not a valid URL' } }
  if (u.protocol === 'https:') return { ok: true }
  if (u.protocol === 'http:') {
    const host = u.hostname.toLowerCase()
    if (LOOPBACK_HOSTS.includes(host)) return { ok: true }
    return { ok: false, reason: `plain http:// is allowed only for loopback hosts (localhost, 127.0.0.1, [::1]) — got host "${host}"` }
  }
  return { ok: false, reason: `unsupported URL scheme "${u.protocol}"` }
}

/** Module files checked by `node --check` — the same set as the CI workflow. */
export function listModuleFiles(root) {
  const out = []
  for (const f of safeReaddir(root)) if (f.endsWith('.mjs')) out.push(f)
  for (const dir of ['examples', 'scripts']) {
    for (const f of safeReaddir(join(root, dir))) if (f.endsWith('.mjs')) out.push(`${dir}/${f}`)
  }
  return out.sort()
}

function parseTestCounts(stdout) {
  const text = String(stdout || '')
  const grab = (label) => {
    const m = new RegExp(`(?:^|\\n)\\s*(?:#|ℹ)\\s*${label}\\s+(\\d+)`).exec(text)
    return m ? Number(m[1]) : null
  }
  return { pass: grab('pass'), fail: grab('fail') }
}

// ── 2. Check measurements (name = release quality spec rule id) ─────────────────────────────────

/**
 * ci_pass ← scripts/check-version-consistency.mjs (package.json is canon) + `node --check` on every
 * module + `node --test` (the repo's unit tests, same as `npm test`).
 */
export function measureCiPass(root, { run = runCommand } = {}) {
  const node = process.execPath
  const env = childEnv()
  const problems = []

  // 1) version consistency — every version surface must equal package.json
  const vr = run(node, ['scripts/check-version-consistency.mjs', '.', '--require-server-json', '--json'], { cwd: root, env })
  const vj = parseJsonSafe(vr.stdout)
  const versionOk = vr.status === 0 && !!vj && vj.ok === true && !vj.fatal
  if (!versionOk) {
    const why = (vj && (vj.fatal || (Array.isArray(vj.problems) && vj.problems.join('; ')))) || oneLine(vr.stderr || vr.stdout)
    problems.push(`version-consistency rc=${vr.status} ${oneLine(why).slice(0, 120)}`)
  }

  // 2) syntax check every module (CI workflow step)
  const files = listModuleFiles(root)
  const badSyntax = []
  for (const rel of files) {
    const r = run(node, ['--check', rel], { cwd: root, env })
    if (r.status !== 0) badSyntax.push(`${rel} (rc=${r.status})`)
  }
  if (!files.length) problems.push('no .mjs modules found')
  if (badSyntax.length) problems.push(`node --check failed: ${badSyntax.join(', ')}`)

  // 3) unit tests — `node --test` (same as `npm test`); a run with zero tests is not a pass
  const tr = run(node, ['--test'], { cwd: root, env, timeoutMs: 600000 })
  const counts = parseTestCounts(tr.stdout)
  const testsOk = tr.status === 0 && counts.pass !== null && counts.pass > 0 && (counts.fail === null || counts.fail === 0)
  if (!testsOk) {
    problems.push(`node --test rc=${tr.status} pass=${counts.pass ?? '?'} fail=${counts.fail ?? '?'} ${oneLine(tr.stderr).slice(0, 100)}`)
  }

  if (problems.length) return chk('ci_pass', CHECK_STATUS.FAIL, problems.join(' · '))
  const ver = vj && vj.canon ? String(vj.canon) : '?'
  return chk('ci_pass', CHECK_STATUS.PASS,
    `version ${ver} consistent · syntax ${files.length} modules ok · node --test ${counts.pass ?? '?'} pass / 0 fail`)
}

/**
 * smoke_test_pass ← scripts/ci-smoke.mjs + the action-smoke scan fixtures (mirrors
 * .github/workflows/action-smoke.yml: clean passes, risky fails closed, vscode review-only passes
 * under fail-on block).
 */
export function measureSmokeTestPass(root, { run = runCommand } = {}) {
  const node = process.execPath
  const env = childEnv()
  const problems = []
  const bits = []

  // 1) proxy smoke — initialize + tools/list + safe passthrough + dangerous tools blocked
  const sm = run(node, ['scripts/ci-smoke.mjs'], { cwd: root, env, timeoutMs: 120000 })
  const smokeOk = sm.status === 0 && /ci-smoke OK/.test(sm.stdout || '')
  if (!smokeOk) {
    problems.push(`ci-smoke rc=${sm.status} ${oneLine(sm.stderr || sm.stdout).slice(0, 120)}`)
  } else {
    const m = /ci-smoke OK\s+(.+)/.exec(sm.stdout)
    bits.push(`ci-smoke OK${m ? ` (${oneLine(m[1]).slice(0, 70)})` : ''}`)
  }

  // 2) action-smoke fixtures — the same assertions as the Action smoke workflow
  for (const fx of ACTION_SMOKE_FIXTURES) {
    const r = run(node, ['airlock.mjs', 'scan', '--json', '--config-path', fx.configPath, '--fail-on', fx.failOn], { cwd: root, env, timeoutMs: 120000 })
    const j = parseJsonSafe(r.stdout)
    const counts = j && j.counts ? j.counts : null
    const ok = !!j && j.exitCode === fx.exit && !!counts && counts.block === fx.block && counts.review === fx.review &&
      (!fx.fullyGuarded || (counts.servers > 0 && counts.guarded === counts.servers))
    if (!ok) {
      problems.push(`action-smoke ${fx.label} expected exit=${fx.exit} block=${fx.block} review=${fx.review}` +
        `${fx.fullyGuarded ? ' guarded=servers' : ''}, got exit=${j ? j.exitCode : `no-json(rc=${r.status})`} ` +
        `block=${counts ? counts.block : '?'} review=${counts ? counts.review : '?'}`)
    } else {
      bits.push(`${fx.label} exit=${fx.exit} block=${fx.block} review=${fx.review}`)
    }
  }

  if (problems.length) return chk('smoke_test_pass', CHECK_STATUS.FAIL, problems.join(' · '))
  return chk('smoke_test_pass', CHECK_STATUS.PASS, bits.join(' · '))
}

/**
 * secret_scan_clean ← scan.mjs over the repo's auto-discovered MCP configs: zero
 * `plaintext-secret-env` and zero `secret-literal` findings.
 */
export function measureSecretScanClean(root, { run = runCommand } = {}) {
  const node = process.execPath
  const r = run(node, ['airlock.mjs', 'scan', '--json', '--fail-on', 'none'], { cwd: root, env: childEnv(), timeoutMs: 120000 })
  const j = parseJsonSafe(r.stdout)
  if (!j || !Array.isArray(j.findings)) {
    return chk('secret_scan_clean', CHECK_STATUS.UNMEASURED,
      `scan produced no JSON (rc=${r.status}) ${oneLine(r.stderr || r.stdout).slice(0, 140)}`)
  }
  if (j.exitCode === 2 || (Array.isArray(j.errors) && j.errors.length)) {
    return chk('secret_scan_clean', CHECK_STATUS.UNMEASURED,
      `scan error: ${oneLine((j.errors || []).join('; ') || 'exit 2').slice(0, 140)}`)
  }
  const findings = j.findings
  const secretFindings = findings.filter((f) => f && SECRET_SCAN_RULES.includes(f.rule))
  const otherFindings = findings.filter((f) => f && !SECRET_SCAN_RULES.includes(f.rule))
  if (secretFindings.length) {
    const where = secretFindings.slice(0, 6).map((f) => `${f.rule}@${f.config}${f.server ? `:${f.server}` : ''}`).join(', ')
    return chk('secret_scan_clean', CHECK_STATUS.FAIL, `secret leaks=${secretFindings.length}: ${where}`)
  }
  const configs = j.counts && typeof j.counts.configs === 'number'
    ? j.counts.configs
    : (Array.isArray(j.configs) ? j.configs.length : 0)
  // A clean result over zero scanned configs proves nothing — never a vacuous PASS.
  if (!(configs >= 1)) {
    return chk('secret_scan_clean', CHECK_STATUS.UNMEASURED,
      `scan measured ${configs} config(s) — nothing was scanned, so secret_scan_clean cannot PASS (fail-closed)`)
  }
  return chk('secret_scan_clean', CHECK_STATUS.PASS,
    `scan ${configs} config(s) · secret leaks 0 (plaintext-secret-env 0 · secret-literal 0) · other findings ${otherFindings.length}`)
}

/** All three required checks, in spec order. */
export function measureChecks(root, { run = runCommand } = {}) {
  return [
    measureCiPass(root, { run }),
    measureSmokeTestPass(root, { run }),
    measureSecretScanClean(root, { run }),
  ]
}

// ── 3. Artifact (npm tarball — pack only, never publish) ────────────────────────────────────────

export function packArtifact(root, { run = runCommand } = {}) {
  let tmp = null
  try {
    tmp = fs.mkdtempSync(join(tmpdir(), 'mcp-airlock-pack-'))
    // Prefer the npm that sits next to this node binary (works even when PATH lacks it).
    const candidates = []
    if (process.platform !== 'win32') {
      const sibling = join(dirname(process.execPath), 'npm')
      try { if (fs.existsSync(sibling)) candidates.push(sibling) } catch { /* ignore */ }
    }
    candidates.push(process.platform === 'win32' ? 'npm.cmd' : 'npm')
    let r = null
    for (const npm of candidates) {
      r = run(npm, ['pack', '--json', '--pack-destination', tmp], { cwd: root, env: childEnv(), timeoutMs: 120000 })
      if (r.status !== 127) break
    }
    if (!r || r.status !== 0) return { ok: false, error: `npm pack rc=${r ? r.status : '?'} ${oneLine((r && (r.stderr || r.stdout)) || '').slice(0, 160)}` }
    const report = parseJsonSafe(r.stdout)
    const entry = Array.isArray(report) ? report[0] : null
    if (!entry || typeof entry.filename !== 'string' || typeof entry.name !== 'string' || typeof entry.version !== 'string') {
      return { ok: false, error: 'npm pack --json returned no package entry' }
    }
    const bytes = fs.readFileSync(join(tmp, entry.filename))
    const artifactHash = createHash('sha256').update(bytes).digest('hex')
    return {
      ok: true,
      artifactId: `${entry.name}@${entry.version}`,
      artifactHash,
      filename: entry.filename,
      size: bytes.length,
    }
  } catch (e) {
    return { ok: false, error: `${(e && e.name) || 'Error'}: ${(e && e.message) || e}` }
  } finally {
    if (tmp) { try { fs.rmSync(tmp, { recursive: true, force: true }) } catch { /* best-effort cleanup */ } }
  }
}

// ── 4. Evaluate request / response verification ─────────────────────────────────────────────────

export function buildEvaluateBody({ artifactId, artifactHash, checks, ttlSeconds = DEFAULT_TTL_SECONDS }) {
  const ttlNum = Number(ttlSeconds)
  return {
    unit: QC_UNIT,
    channel: QC_CHANNEL,
    artifactId,
    artifactHash,
    checks: (Array.isArray(checks) ? checks : []).map((c) => {
      const out = { name: c && c.name, status: c && c.status }
      if (c && typeof c.detail === 'string' && c.detail.length > 0) out.detail = c.detail
      return out
    }),
    requiredChecks: [...REQUIRED_CHECKS],
    ttlSeconds: Number.isFinite(ttlNum) && ttlNum > 0 ? Math.trunc(ttlNum) : DEFAULT_TTL_SECONDS,
  }
}

/**
 * Judge the service response. PASS only when: HTTP 200 · enforced (not shadow) · outputQc PASS ·
 * receipt present · 64-hex qcReceiptHash AND a present, non-empty, strictly equal hash echo
 * (outputQc.receiptHash, or the top-level receiptHash field) · passed === true · receipt bound
 * to unit/channel/artifactId/artifactHash · every receipt check PASS · every required check
 * present. Never throws.
 */
export function verifyEvaluation({ httpStatus, payload, sent }) {
  const fail = (code, reasons) => ({
    pass: false, code, reasons: Array.isArray(reasons) && reasons.length ? [...new Set(reasons)] : [code],
    receipt: null, outputQc: payload && typeof payload === 'object' && payload.outputQc && typeof payload.outputQc === 'object' ? payload.outputQc : null,
  })

  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return fail(httpStatus === 200 ? HOOK_CODES.QC_BLOCKED : `RELEASE_QC_HTTP_${httpStatus}`)
  }
  const outputQc = payload.outputQc && typeof payload.outputQc === 'object' ? payload.outputQc : null

  if (httpStatus !== 200) {
    const code = (outputQc && outputQc.code) || payload.code || `RELEASE_QC_HTTP_${httpStatus}`
    const reasons = (outputQc && Array.isArray(outputQc.reasons) && outputQc.reasons.length && outputQc.reasons) ||
      (Array.isArray(payload.reasons) && payload.reasons.length && payload.reasons) || [code]
    return fail(code, reasons.map(String))
  }
  // A shadow response never blocks anything — refuse it.
  if (payload.enforced !== true || payload.shadow === true) return fail(HOOK_CODES.QC_NOT_ENFORCED)
  if (!outputQc) return fail(HOOK_CODES.QC_BLOCKED)
  if (outputQc.status !== 'PASS' || outputQc.pass !== true) {
    const code = outputQc.code || payload.code || HOOK_CODES.QC_BLOCKED
    const reasons = (Array.isArray(outputQc.reasons) && outputQc.reasons.length && outputQc.reasons) ||
      (Array.isArray(payload.reasons) && payload.reasons.length && payload.reasons) || [code]
    return fail(code, reasons.map(String))
  }

  const receipt = outputQc.receipt && typeof outputQc.receipt === 'object' && !Array.isArray(outputQc.receipt) ? outputQc.receipt : null
  if (!receipt) return fail(HOOK_CODES.RECEIPT_MISSING)

  const hash = receipt.qcReceiptHash
  if (typeof hash !== 'string' || !HEX64_RE.test(hash)) return fail(HOOK_CODES.RECEIPT_HASH_MISMATCH)
  // The PASS response must ECHO the receipt hash the service issued. A 200 PASS with no echo
  // (or an empty / non-string echo) is not trusted: RECEIPT_HASH_MISSING. Any echo that is
  // present must equal the receipt's own qcReceiptHash: RECEIPT_HASH_MISMATCH.
  const echoes = []
  if (outputQc.receiptHash !== undefined) echoes.push(outputQc.receiptHash)
  if (payload.receiptHash !== undefined) echoes.push(payload.receiptHash)
  if (!echoes.length) return fail(HOOK_CODES.RECEIPT_HASH_MISSING)
  if (echoes.some((v) => typeof v !== 'string' || v.trim() === '')) return fail(HOOK_CODES.RECEIPT_HASH_MISSING)
  if (echoes.some((v) => v !== hash)) return fail(HOOK_CODES.RECEIPT_HASH_MISMATCH)
  if (receipt.passed !== true) return fail(HOOK_CODES.RECEIPT_NOT_PASSED)

  // Binding: the receipt must be for the exact unit / channel / artifact we are releasing.
  const bindBad = []
  if (receipt.unit !== QC_UNIT) bindBad.push('unit')
  if (receipt.channel !== QC_CHANNEL) bindBad.push('channel')
  if (receipt.artifactId !== sent.artifactId) bindBad.push('artifactId')
  if (receipt.artifactHash !== sent.artifactHash) bindBad.push('artifactHash')
  if (bindBad.length) return fail(HOOK_CODES.RECEIPT_BINDING_MISMATCH)

  const rchecks = Array.isArray(receipt.checks) ? receipt.checks : []
  if (!rchecks.length) return fail(HOOK_CODES.RECEIPT_CHECKS_NOT_PASS)
  const notPass = rchecks.filter((c) => !c || c.status !== 'PASS').map((c) => `${c && c.name}=${c && c.status}`)
  if (notPass.length) return fail(HOOK_CODES.RECEIPT_CHECKS_NOT_PASS, [HOOK_CODES.RECEIPT_CHECKS_NOT_PASS, ...notPass])
  const names = new Set(rchecks.map((c) => c && c.name))
  const missing = REQUIRED_CHECKS.filter((n) => !names.has(n))
  if (missing.length) return fail(HOOK_CODES.REQUIRED_CHECK_MISSING, [HOOK_CODES.REQUIRED_CHECK_MISSING, ...missing.map((n) => `missing:${n}`)])

  return { pass: true, code: outputQc.code || 'QC_PASS', reasons: [], receipt, outputQc }
}

// ── 5. The hook flow ────────────────────────────────────────────────────────────────────────────

/**
 * Run the whole gate. Returns a result object; status === 'PASS' only with a verified receipt
 * (which is then written to receiptOut). Never throws on gate outcomes.
 */
export async function runHook(options = {}) {
  const {
    root = REPO_ROOT_DEFAULT,
    artifactId: artifactIdOverride = null,
    receiptOut = null,
    evalOut = null,
    ttlSeconds = DEFAULT_TTL_SECONDS,
    qcUrl = null,
    token = null,
    httpTimeoutS = 30,
    env = process.env,
    run = runCommand,
    fetchImpl = globalThis.fetch,
    pack = (dir) => packArtifact(dir, { run }),
  } = options

  const result = {
    status: 'BLOCKED', code: null, reason: null, reasons: [],
    unit: QC_UNIT, channel: QC_CHANNEL,
    checks: [], artifact: { artifactId: null, artifactHash: null, size: null },
    receipt: null, receiptHash: null, outputQc: null, httpStatus: null,
    qcUrl: null, receiptPath: receiptOut, evalPath: evalOut, checkedAt: null,
  }

  const block = (code, reason, extra = {}) => {
    result.status = 'BLOCKED'
    result.code = code
    result.reason = reason || code
    result.reasons = [code]
    Object.assign(result, extra)
    if (evalOut) { try { writeJson(evalOut, result) } catch { /* record failure never changes the verdict */ } }
    return result
  }

  // 0) configuration — fail-closed before doing any work
  const baseUrl = String(qcUrl || env.RELEASE_QC_URL || '').trim().replace(/\/+$/, '')
  const bearer = String(token || env.RELEASE_QC_TOKEN || '').trim()
  if (!baseUrl) return block(HOOK_CODES.CONFIG_MISSING, 'RELEASE_QC_URL is not set (or --qc-url) — fail-closed, no publish')
  const urlCheck = validateQcUrl(baseUrl)
  if (!urlCheck.ok) return block(HOOK_CODES.CONFIG_INVALID_URL, `RELEASE_QC_URL rejected: ${urlCheck.reason} — fail-closed, no publish`)
  if (!bearer) return block(HOOK_CODES.CONFIG_MISSING, 'RELEASE_QC_TOKEN is not set — fail-closed, no publish')
  const evaluateUrl = `${baseUrl}${EVALUATE_PATH}`
  result.qcUrl = evaluateUrl

  // 1) artifact — the exact npm tarball bytes about to be released
  let packed
  try { packed = pack(root) } catch (e) { packed = { ok: false, error: `${(e && e.name) || 'Error'}: ${(e && e.message) || e}` } }
  if (!packed || packed.ok !== true || typeof packed.artifactHash !== 'string' || !HEX64_RE.test(packed.artifactHash)) {
    return block(HOOK_CODES.ARTIFACT_PACK_FAILED, `npm pack failed: ${packed && packed.error ? packed.error : 'unknown'}`)
  }
  const artifactId = artifactIdOverride && String(artifactIdOverride).trim() ? String(artifactIdOverride).trim() : packed.artifactId
  result.artifact = { artifactId, artifactHash: packed.artifactHash, size: packed.size ?? null }

  // 2) measure the three required checks with this repo's real validators
  const checks = measureChecks(root, { run })
  result.checks = checks

  // 3) ask the release-QC service to judge the checks and issue the receipt
  const sent = buildEvaluateBody({ artifactId, artifactHash: packed.artifactHash, checks, ttlSeconds })
  let httpStatus = null
  let raw = ''
  let payload = null
  try {
    const timeoutMs = Math.max(1, Number(httpTimeoutS) || 30) * 1000
    const signal = typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function' ? AbortSignal.timeout(timeoutMs) : undefined
    const resp = await fetchImpl(evaluateUrl, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        accept: 'application/json',
        authorization: `Bearer ${bearer}`,
        'user-agent': 'mcp-airlock-release-qc-hook/1.0',
      },
      body: JSON.stringify(sent),
      ...(signal ? { signal } : {}),
    })
    httpStatus = Number(resp && resp.status)
    raw = typeof resp.text === 'function' ? await resp.text() : ''
    payload = parseJsonSafe(raw)
  } catch (e) {
    return block(HOOK_CODES.QC_UNREACHABLE, `POST ${evaluateUrl} failed: ${(e && e.name) || 'Error'}: ${(e && e.message) || e}`)
  }
  result.httpStatus = httpStatus
  result.outputQc = payload && typeof payload === 'object' && payload.outputQc && typeof payload.outputQc === 'object' ? payload.outputQc : null

  // 4) verify the response — an enforced PASS receipt bound to this artifact, or block
  const verdict = verifyEvaluation({ httpStatus, payload, sent })
  if (!verdict.pass) {
    const failing = checks.filter((c) => c.status !== 'PASS').map((c) => `${c.name}=${c.status}`)
    const tail = failing.length ? ` (${failing.join(', ')})` : (raw ? ` (${oneLine(raw).slice(0, 120)})` : '')
    return block(verdict.code, `release-QC gate did not PASS: code=${verdict.code} http=${httpStatus}${tail} reasons=${verdict.reasons.join(',')}`,
      { reasons: verdict.reasons })
  }

  // 5) local guard — never trust a PASS unless every locally measured check is PASS too
  const localBad = checks.filter((c) => c.status !== 'PASS').map((c) => `${c.name}=${c.status}`)
  if (localBad.length) {
    return block(HOOK_CODES.LOCAL_CHECK_FAILED, `local checks are not all PASS: ${localBad.join(', ')}`)
  }

  // 6) PASS — persist the verified receipt for the release record
  result.status = 'PASS'
  result.code = verdict.code || 'QC_PASS'
  result.reason = null
  result.reasons = []
  result.receipt = verdict.receipt
  result.receiptHash = verdict.receipt.qcReceiptHash
  result.outputQc = verdict.outputQc
  result.checkedAt = verdict.receipt.checkedAt || null
  const outPath = receiptOut || join(root, DEFAULT_RECEIPT_FILE)
  result.receiptPath = outPath
  try { writeJson(outPath, verdict.receipt) } catch (e) {
    result.status = 'BLOCKED'
    result.code = 'RECEIPT_WRITE_FAILED'
    result.reason = `PASS receipt could not be written to ${outPath}: ${(e && e.message) || e}`
    result.reasons = [result.code]
  }
  if (evalOut) { try { writeJson(evalOut, result) } catch { /* best-effort */ } }
  return result
}

// ── 6. CLI ──────────────────────────────────────────────────────────────────────────────────────

export function parseArgs(argv) {
  const out = {
    json: false, help: false, root: null, artifactId: null, receiptOut: null, evalOut: null,
    ttlSeconds: DEFAULT_TTL_SECONDS, qcUrl: null, httpTimeout: 30,
  }
  const valueFlags = {
    '--root': 'root', '--artifact-id': 'artifactId', '--receipt-out': 'receiptOut', '--eval-out': 'evalOut',
    '--ttl-seconds': 'ttlSeconds', '--qc-url': 'qcUrl', '--http-timeout': 'httpTimeout',
  }
  for (let i = 0; i < argv.length; i++) {
    let a = argv[i]
    if (a === '--json') { out.json = true; continue }
    if (a === '--help' || a === '-h') { out.help = true; continue }
    let inlineVal
    const eq = a.indexOf('=')
    if (a.startsWith('--') && eq > 0) { inlineVal = a.slice(eq + 1); a = a.slice(0, eq) }
    if (Object.prototype.hasOwnProperty.call(valueFlags, a)) {
      let v = inlineVal
      if (v === undefined) { v = argv[++i]; if (v === undefined) throw new Error(`${a} needs a value`) }
      const key = valueFlags[a]
      if (key === 'ttlSeconds' || key === 'httpTimeout') {
        const n = Number(v)
        if (!Number.isFinite(n) || n <= 0) throw new Error(`${a} must be a positive number`)
        out[key] = key === 'ttlSeconds' ? Math.trunc(n) : n
      } else out[key] = v
      continue
    }
    throw new Error(`unknown option: ${a}`)
  }
  return out
}

function printResult(result, stream, json) {
  if (json) { stream.write(JSON.stringify(result, null, 2) + '\n'); return }
  const head = `[release-qc] ${result.status} ${result.unit}/${result.channel} code=${result.code}` +
    `${result.receiptHash ? ` receiptHash=${result.receiptHash}` : ''}` +
    `${result.artifact && result.artifact.artifactId ? ` artifact=${result.artifact.artifactId}` : ''}`
  stream.write(head + '\n')
  for (const c of result.checks || []) stream.write(`  ${String(c.name).padEnd(20)} ${String(c.status).padEnd(10)} ${c.detail || ''}\n`)
  if (result.status !== 'PASS') {
    stream.write(`  reason: ${result.reason}\n`)
    if (result.reasons && result.reasons.length) stream.write(`  reasons: ${result.reasons.join(', ')}\n`)
  } else if (result.receiptPath) {
    stream.write(`  receipt: ${result.receiptPath}\n`)
  }
}

export async function main(argv = process.argv.slice(2), { env = process.env } = {}) {
  let args
  try { args = parseArgs(argv) } catch (e) {
    process.stderr.write(`release-qc-hook: ${e.message}\n\n${USAGE}`)
    return 2
  }
  if (args.help) { process.stdout.write(USAGE); return 0 }

  const root = args.root ? resolve(args.root) : REPO_ROOT_DEFAULT
  const receiptOut = args.receiptOut
    ? resolve(args.receiptOut)
    : (env.RELEASE_QC_RECEIPT_OUT ? resolve(env.RELEASE_QC_RECEIPT_OUT) : join(root, DEFAULT_RECEIPT_FILE))

  let result
  try {
    result = await runHook({
      root, artifactId: args.artifactId, receiptOut,
      evalOut: args.evalOut ? resolve(args.evalOut) : null,
      ttlSeconds: args.ttlSeconds, qcUrl: args.qcUrl, httpTimeoutS: args.httpTimeout, env,
    })
  } catch (e) {
    process.stderr.write(`[release-qc] BLOCKED hook error: ${(e && e.name) || 'Error'}: ${(e && e.message) || e}\n`)
    return 1
  }
  if (result.status === 'PASS') {
    printResult(result, process.stdout, args.json)
    return 0
  }
  printResult(result, process.stderr, args.json)
  return 1
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().then((code) => { process.exitCode = code }).catch((e) => {
    process.stderr.write(`release-qc-hook: fatal: ${(e && e.message) || e}\n`)
    process.exitCode = 1
  })
}
