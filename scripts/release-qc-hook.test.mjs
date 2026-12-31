// Tests for scripts/release-qc-hook.mjs — the pre-publish release quality gate.
//   node --test scripts/release-qc-hook.test.mjs
//
// Unit tests inject a fake child-process runner / fake evaluate service (fast, deterministic).
// CLI end-to-end tests copy this repo into a temp fixture and talk to a local HTTP server that
// speaks the same /output-qc/evaluate contract as the release-QC service.

import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import * as fs from 'node:fs'
import http from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join, relative, resolve, sep } from 'node:path'
import { execFile } from 'node:child_process'
import { fileURLToPath } from 'node:url'

import {
  QC_UNIT, QC_CHANNEL, REQUIRED_CHECKS, HOOK_CODES, DEFAULT_TTL_SECONDS, EVALUATE_PATH,
  buildEvaluateBody, verifyEvaluation, measureCiPass, measureSmokeTestPass,
  measureSecretScanClean, runHook, parseArgs, packArtifact, listModuleFiles, childEnv, validateQcUrl,
} from './release-qc-hook.mjs'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const HASH_A = 'a'.repeat(64)
const HASH_B = 'b'.repeat(64)

// ── Fake child-process runners ──────────────────────────────────────────────────────────────────

const okVersion = () => ({ status: 0, stdout: JSON.stringify({ ok: true, canon: '0.11.1', problems: [], surfaces: {} }), stderr: '' })
const okTests = (pass = 113) => ({ status: 0, stdout: `1..${pass}\n# tests ${pass}\n# pass ${pass}\n# fail 0\n`, stderr: '' })
const okSmoke = () => ({ status: 0, stdout: 'ci-smoke OK initialize+tools/list(3 tools)+safe-passthrough+dangerous-blocked(2)\n', stderr: '' })
const cleanScan = (over = {}) => ({
  schema: 'mcp-airlock/scan/v1', ok: true, exitCode: 0, failOn: 'none', status: 'PASS',
  counts: { configs: 1, servers: 1, guarded: 1, skipped: 0, block: 0, review: 0 },
  configs: ['.mcp.json'], findings: [], errors: [], ...over,
})

function smokeFixtureJson(configPath) {
  if (configPath === '.github/action-smoke/clean') return { exitCode: 0, counts: { servers: 2, guarded: 2, block: 0, review: 0 } }
  if (configPath === '.github/action-smoke/risky/.mcp.json') return { exitCode: 1, counts: { servers: 3, guarded: 0, block: 2, review: 4 } }
  if (configPath === '.github/action-smoke/vscode/mcp.json') return { exitCode: 0, counts: { servers: 1, guarded: 0, block: 0, review: 1 } }
  return null
}

/** A run() that makes every measurement PASS; pass `override(key)` → result|null to change one. */
function passingRun(override) {
  return (cmd, args) => {
    const key = args.join(' ')
    const o = override ? override(key, args) : null
    if (o) return o
    if (args[0] === '--check') return { status: 0, stdout: '', stderr: '' }
    if (args[0] === '--test') return okTests()
    if (key.startsWith('scripts/check-version-consistency.mjs')) return okVersion()
    if (key === 'scripts/ci-smoke.mjs') return okSmoke()
    if (args[0] === 'airlock.mjs' && args[1] === 'scan') {
      const cpIdx = args.indexOf('--config-path')
      if (cpIdx >= 0) {
        const j = smokeFixtureJson(args[cpIdx + 1])
        if (j) return { status: j.exitCode, stdout: JSON.stringify(j), stderr: '' }
      }
      return { status: 0, stdout: JSON.stringify(cleanScan()), stderr: '' }
    }
    return { status: 1, stdout: '', stderr: `unexpected command: ${key}` }
  }
}

const okPack = () => ({ ok: true, artifactId: 'mcp-airlock@0.11.1', artifactHash: HASH_A, size: 51100 })

function passPayloadFor(sent, over = {}) {
  const checks = sent.checks.map((c) => ({ name: c.name, status: 'PASS', detail: c.detail }))
  const receipt = {
    schema: 'test.output-qc/v1', unit: sent.unit, channel: sent.channel,
    artifactId: sent.artifactId, artifactHash: sent.artifactHash, checks,
    checkedAt: '2026-12-28T09:00:00.000Z', expiresAt: '2026-12-29T09:00:00.000Z',
    passed: true, qcReceiptHash: HASH_B, ...over.receipt,
  }
  const outputQc = {
    status: 'PASS', pass: true, code: 'QC_PASS', reasons: [], receiptHash: HASH_B, receipt, ...over.outputQc,
  }
  return { ok: true, enforced: true, shadow: false, blocked: false, outputQc, ...over.top }
}

function fakeFetch(responseFactory) {
  const calls = []
  const fn = async (url, init) => {
    const body = JSON.parse(init.body)
    calls.push({ url, init, body })
    const { status, payload } = responseFactory(body, calls.length)
    return { status, text: async () => (typeof payload === 'string' ? payload : JSON.stringify(payload)) }
  }
  fn.calls = calls
  return fn
}

function tmpDir(prefix) { return fs.mkdtempSync(join(tmpdir(), prefix)) }

function runHookWith({ run = passingRun(), fetchImpl, pack = okPack, ...rest } = {}) {
  const dir = tmpDir('airlock-hook-out-')
  return runHook({
    root: REPO, env: { RELEASE_QC_URL: 'https://qc.example.test', RELEASE_QC_TOKEN: 'test-token' },
    receiptOut: join(dir, 'receipt.json'), run, pack, fetchImpl, ...rest,
  })
}

// ── Contract constants ──────────────────────────────────────────────────────────────────────────

test('contract: unit/channel and the three required rule ids are exactly the release quality spec', () => {
  assert.equal(QC_UNIT, 'mcp-airlock')
  assert.equal(QC_CHANNEL, 'npm_registry')
  assert.deepEqual([...REQUIRED_CHECKS], ['ci_pass', 'smoke_test_pass', 'secret_scan_clean'])
  assert.equal(DEFAULT_TTL_SECONDS, 86400)
  assert.equal(EVALUATE_PATH, '/output-qc/evaluate')
  assert.ok(Object.isFrozen(REQUIRED_CHECKS))
})

test('buildEvaluateBody: carries checks/requiredChecks/ttlSeconds and never a client-issued receipt', () => {
  const body = buildEvaluateBody({
    artifactId: 'mcp-airlock@0.11.1', artifactHash: HASH_A,
    checks: REQUIRED_CHECKS.map((name) => ({ name, status: 'PASS', detail: 'ok' })),
  })
  assert.equal(body.unit, 'mcp-airlock')
  assert.equal(body.channel, 'npm_registry')
  assert.equal(body.artifactId, 'mcp-airlock@0.11.1')
  assert.equal(body.artifactHash, HASH_A)
  assert.deepEqual(body.requiredChecks, [...REQUIRED_CHECKS])
  assert.equal(body.ttlSeconds, 86400)
  assert.equal(body.receipt, undefined)
  assert.equal(body.checks.length, 3)
  assert.equal(buildEvaluateBody({ artifactId: 'x', artifactHash: HASH_A, checks: [], ttlSeconds: -5 }).ttlSeconds, 86400)
})

// ── verifyEvaluation ────────────────────────────────────────────────────────────────────────────

const SENT = buildEvaluateBody({
  artifactId: 'mcp-airlock@0.11.1', artifactHash: HASH_A,
  checks: REQUIRED_CHECKS.map((name) => ({ name, status: 'PASS', detail: 'ok' })),
})

test('verifyEvaluation: enforced PASS with bound receipt passes', () => {
  const v = verifyEvaluation({ httpStatus: 200, payload: passPayloadFor(SENT), sent: SENT })
  assert.equal(v.pass, true)
  assert.equal(v.receipt.qcReceiptHash, HASH_B)
  assert.equal(v.code, 'QC_PASS')
})

test('verifyEvaluation: 422 BLOCKED carries the service code and reasons', () => {
  const payload = {
    ok: false, enforced: true, shadow: false, blocked: true, code: 'QC_CHECK_FAILED', reasons: ['QC_CHECK_FAILED'],
    outputQc: { status: 'BLOCKED', pass: false, code: 'QC_CHECK_FAILED', reasons: ['QC_CHECK_FAILED'] },
  }
  const v = verifyEvaluation({ httpStatus: 422, payload, sent: SENT })
  assert.equal(v.pass, false)
  assert.equal(v.code, 'QC_CHECK_FAILED')
  assert.deepEqual(v.reasons, ['QC_CHECK_FAILED'])
})

test('verifyEvaluation: a shadow / unenforced response is refused', () => {
  const shadow = { ...passPayloadFor(SENT), enforced: false, shadow: true }
  const v = verifyEvaluation({ httpStatus: 200, payload: shadow, sent: SENT })
  assert.equal(v.pass, false)
  assert.equal(v.code, HOOK_CODES.QC_NOT_ENFORCED)
})

test('verifyEvaluation: missing receipt is refused', () => {
  const payload = passPayloadFor(SENT)
  delete payload.outputQc.receipt
  const v = verifyEvaluation({ httpStatus: 200, payload, sent: SENT })
  assert.equal(v.pass, false)
  assert.equal(v.code, HOOK_CODES.RECEIPT_MISSING)
})

test('verifyEvaluation: receipt hash mismatch (receipt vs echoed hash) is refused', () => {
  const payload = passPayloadFor(SENT, { outputQc: { receiptHash: HASH_A } })
  const v = verifyEvaluation({ httpStatus: 200, payload, sent: SENT })
  assert.equal(v.pass, false)
  assert.equal(v.code, HOOK_CODES.RECEIPT_HASH_MISMATCH)

  const badHash = passPayloadFor(SENT, { receipt: { qcReceiptHash: 'not-a-hash' }, outputQc: { receiptHash: 'not-a-hash' } })
  assert.equal(verifyEvaluation({ httpStatus: 200, payload: badHash, sent: SENT }).code, HOOK_CODES.RECEIPT_HASH_MISMATCH)
})

test('REGRESSION: a 200 PASS with NO receiptHash echo is refused (RECEIPT_HASH_MISSING), never passed', () => {
  // 1) the echo field is absent entirely
  const absent = passPayloadFor(SENT)
  delete absent.outputQc.receiptHash
  const v1 = verifyEvaluation({ httpStatus: 200, payload: absent, sent: SENT })
  assert.equal(v1.pass, false)
  assert.equal(v1.code, HOOK_CODES.RECEIPT_HASH_MISSING)

  // 2) present but empty / null / non-string echo is treated as missing
  for (const bad of ['', '   ', null, 42]) {
    const payload = passPayloadFor(SENT, { outputQc: { receiptHash: bad } })
    assert.equal(verifyEvaluation({ httpStatus: 200, payload, sent: SENT }).code, HOOK_CODES.RECEIPT_HASH_MISSING, String(bad))
  }

  // 3) the top-level contract echo field may stand in for outputQc.receiptHash
  const topOnly = passPayloadFor(SENT)
  delete topOnly.outputQc.receiptHash
  topOnly.receiptHash = HASH_B
  assert.equal(verifyEvaluation({ httpStatus: 200, payload: topOnly, sent: SENT }).pass, true)
  topOnly.receiptHash = HASH_A
  assert.equal(verifyEvaluation({ httpStatus: 200, payload: topOnly, sent: SENT }).code, HOOK_CODES.RECEIPT_HASH_MISMATCH)
})

test('verifyEvaluation: receipt.passed !== true is refused', () => {
  const payload = passPayloadFor(SENT, { receipt: { passed: false } })
  const v = verifyEvaluation({ httpStatus: 200, payload, sent: SENT })
  assert.equal(v.pass, false)
  assert.equal(v.code, HOOK_CODES.RECEIPT_NOT_PASSED)
})

test('verifyEvaluation: receipt bound to another artifact / channel / unit is refused', () => {
  for (const patch of [
    { artifactHash: HASH_B },
    { artifactId: 'other@1.0.0' },
    { unit: 'other-unit' },
    { channel: 'npm_registry_other' },
  ]) {
    const payload = passPayloadFor(SENT, { receipt: patch })
    const v = verifyEvaluation({ httpStatus: 200, payload, sent: SENT })
    assert.equal(v.pass, false, JSON.stringify(patch))
    assert.equal(v.code, HOOK_CODES.RECEIPT_BINDING_MISMATCH, JSON.stringify(patch))
  }
})

test('verifyEvaluation: a receipt check that is not PASS is refused', () => {
  const payload = passPayloadFor(SENT)
  payload.outputQc.receipt.checks[1].status = 'FAIL'
  const v = verifyEvaluation({ httpStatus: 200, payload, sent: SENT })
  assert.equal(v.pass, false)
  assert.equal(v.code, HOOK_CODES.RECEIPT_CHECKS_NOT_PASS)
})

test('verifyEvaluation: a receipt missing a required check is refused', () => {
  const payload = passPayloadFor(SENT)
  payload.outputQc.receipt.checks = payload.outputQc.receipt.checks.filter((c) => c.name !== 'secret_scan_clean')
  const v = verifyEvaluation({ httpStatus: 200, payload, sent: SENT })
  assert.equal(v.pass, false)
  assert.equal(v.code, HOOK_CODES.REQUIRED_CHECK_MISSING)
  assert.ok(v.reasons.includes('missing:secret_scan_clean'))
})

test('verifyEvaluation: non-JSON / 5xx responses are refused', () => {
  assert.equal(verifyEvaluation({ httpStatus: 500, payload: null, sent: SENT }).code, 'RELEASE_QC_HTTP_500')
  assert.equal(verifyEvaluation({ httpStatus: 200, payload: 'not json', sent: SENT }).code, HOOK_CODES.QC_BLOCKED)
})

// ── measureCiPass ───────────────────────────────────────────────────────────────────────────────

test('ci_pass PASS: version + syntax + node --test', () => {
  const c = measureCiPass(REPO, { run: passingRun() })
  assert.equal(c.name, 'ci_pass')
  assert.equal(c.status, 'PASS')
  assert.match(c.detail, /version 0\.11\.1 consistent/)
  assert.match(c.detail, /syntax \d+ modules ok/)
  assert.match(c.detail, /node --test 113 pass \/ 0 fail/)
  assert.ok(listModuleFiles(REPO).includes('scripts/release-qc-hook.mjs'))
})

test('ci_pass FAIL on version drift', () => {
  const run = passingRun((key) => (key.startsWith('scripts/check-version-consistency.mjs')
    ? { status: 1, stdout: JSON.stringify({ ok: false, canon: '0.11.1', problems: ['server.json=0.10.0 != package.json=0.11.1'] }), stderr: '' } : null))
  const c = measureCiPass(REPO, { run })
  assert.equal(c.status, 'FAIL')
  assert.match(c.detail, /version-consistency rc=1/)
})

test('ci_pass FAIL on a failing unit test', () => {
  const run = passingRun((key, args) => (args[0] === '--test'
    ? { status: 1, stdout: '1..113\n# tests 113\n# pass 112\n# fail 1\n', stderr: '' } : null))
  const c = measureCiPass(REPO, { run })
  assert.equal(c.status, 'FAIL')
  assert.match(c.detail, /node --test rc=1 pass=112 fail=1/)
})

test('ci_pass FAIL on a syntax error', () => {
  const run = passingRun((key, args) => (args[0] === '--check' && args[1] === 'airlock.mjs'
    ? { status: 1, stdout: '', stderr: 'SyntaxError' } : null))
  const c = measureCiPass(REPO, { run })
  assert.equal(c.status, 'FAIL')
  assert.match(c.detail, /node --check failed: airlock\.mjs/)
})

test('measurements never forward the release-QC token to child processes', () => {
  const seen = []
  const run = (cmd, args, opts) => { seen.push(opts && opts.env); return passingRun()(cmd, args) }
  const prev = process.env.RELEASE_QC_TOKEN
  process.env.RELEASE_QC_TOKEN = 'must-not-leak'
  try { measureCiPass(REPO, { run }) } finally {
    if (prev === undefined) delete process.env.RELEASE_QC_TOKEN; else process.env.RELEASE_QC_TOKEN = prev
  }
  assert.ok(seen.length > 0)
  for (const env of seen) assert.equal(env.RELEASE_QC_TOKEN, undefined)
})

test('childEnv strips the token and NODE_TEST_CONTEXT (nested node --test would silently skip)', () => {
  const env = childEnv({ PATH: '/bin', RELEASE_QC_TOKEN: 't', NODE_TEST_CONTEXT: 'child-v8', KEEP: '1' })
  assert.equal(env.RELEASE_QC_TOKEN, undefined)
  assert.equal(env.NODE_TEST_CONTEXT, undefined)
  assert.equal(env.KEEP, '1')
})

test('ci_pass FAIL when node --test reports zero tests (silent skip)', () => {
  const run = passingRun((key, args) => (args[0] === '--test'
    ? { status: 0, stdout: 'Warning: node:test run() is being called recursively within a test file. skipping running files.\n', stderr: '' } : null))
  const c = measureCiPass(REPO, { run })
  assert.equal(c.status, 'FAIL')
  assert.match(c.detail, /pass=\?/)
})

// ── measureSmokeTestPass ────────────────────────────────────────────────────────────────────────

test('smoke_test_pass PASS: ci-smoke + clean/risky/vscode fixtures', () => {
  const c = measureSmokeTestPass(REPO, { run: passingRun() })
  assert.equal(c.name, 'smoke_test_pass')
  assert.equal(c.status, 'PASS')
  assert.match(c.detail, /ci-smoke OK/)
  assert.match(c.detail, /clean exit=0 block=0 review=0/)
  assert.match(c.detail, /risky exit=1 block=2 review=4/)
  assert.match(c.detail, /vscode exit=0 block=0 review=1/)
})

test('smoke_test_pass FAIL when ci-smoke fails', () => {
  const run = passingRun((key) => (key === 'scripts/ci-smoke.mjs' ? { status: 1, stdout: '', stderr: 'tools/call dangerous shell' } : null))
  const c = measureSmokeTestPass(REPO, { run })
  assert.equal(c.status, 'FAIL')
  assert.match(c.detail, /ci-smoke rc=1/)
})

test('smoke_test_pass FAIL when the risky fixture stops failing closed', () => {
  const run = passingRun((key, args) => {
    if (args[0] === 'airlock.mjs' && args.includes('.github/action-smoke/risky/.mcp.json')) {
      return { status: 0, stdout: JSON.stringify({ exitCode: 0, counts: { servers: 3, guarded: 0, block: 0, review: 0 } }), stderr: '' }
    }
    return null
  })
  const c = measureSmokeTestPass(REPO, { run })
  assert.equal(c.status, 'FAIL')
  assert.match(c.detail, /action-smoke risky expected exit=1 block=2 review=4/)
})

// ── measureSecretScanClean ──────────────────────────────────────────────────────────────────────

test('secret_scan_clean PASS with zero secret findings', () => {
  const c = measureSecretScanClean(REPO, { run: passingRun() })
  assert.equal(c.name, 'secret_scan_clean')
  assert.equal(c.status, 'PASS')
  assert.match(c.detail, /secret leaks 0/)
})

test('secret_scan_clean FAIL on a plaintext-secret-env finding', () => {
  const findings = [{ severity: 'review', rule: 'plaintext-secret-env', config: '.mcp.json', server: 'leaky', message: 'env API_TOKEN looks like a literal secret' }]
  const run = () => ({ status: 0, stdout: JSON.stringify(cleanScan({ counts: { configs: 1, block: 0, review: 1, servers: 2, guarded: 1, skipped: 0 }, findings })), stderr: '' })
  const c = measureSecretScanClean(REPO, { run })
  assert.equal(c.status, 'FAIL')
  assert.match(c.detail, /secret leaks=1: plaintext-secret-env@\.mcp\.json:leaky/)
})

test('secret_scan_clean FAIL on a secret-literal finding', () => {
  const findings = [{ severity: 'block', rule: 'secret-literal', config: '.mcp.json', server: 'db', message: 'Hardcoded secret' }]
  const run = () => ({ status: 0, stdout: JSON.stringify(cleanScan({ findings })), stderr: '' })
  const c = measureSecretScanClean(REPO, { run })
  assert.equal(c.status, 'FAIL')
  assert.match(c.detail, /secret-literal@\.mcp\.json:db/)
})

test('secret_scan_clean passes over non-secret findings but reports them', () => {
  const findings = [{ severity: 'review', rule: 'unguarded-server', config: '.mcp.json', server: 'x', message: 'Not wrapped' }]
  const run = () => ({ status: 0, stdout: JSON.stringify(cleanScan({ findings })), stderr: '' })
  const c = measureSecretScanClean(REPO, { run })
  assert.equal(c.status, 'PASS')
  assert.match(c.detail, /other findings 1/)
})

test('secret_scan_clean is UNMEASURED when the scan cannot run', () => {
  const c1 = measureSecretScanClean(REPO, { run: () => ({ status: 127, stdout: '', stderr: 'ENOENT' }) })
  assert.equal(c1.status, 'UNMEASURED')
  const c2 = measureSecretScanClean(REPO, { run: () => ({ status: 2, stdout: JSON.stringify(cleanScan({ exitCode: 2, errors: ['config-path not found'] })), stderr: '' }) })
  assert.equal(c2.status, 'UNMEASURED')
})

test('REGRESSION: secret_scan_clean with 0 configs scanned is UNMEASURED (no vacuous PASS)', () => {
  const run = () => ({ status: 0, stdout: JSON.stringify(cleanScan({ counts: { configs: 0, servers: 0, guarded: 0, skipped: 0, block: 0, review: 0 } })), stderr: '' })
  const c = measureSecretScanClean(REPO, { run })
  assert.equal(c.name, 'secret_scan_clean')
  assert.equal(c.status, 'UNMEASURED')
  assert.match(c.detail, /0 config\(s\)/)

  // missing counts entirely is equally unmeasured
  const noCounts = () => ({ status: 0, stdout: JSON.stringify(cleanScan({ counts: undefined, configs: [] })), stderr: '' })
  assert.equal(measureSecretScanClean(REPO, { run: noCounts }).status, 'UNMEASURED')
})

test('REGRESSION: runHook BLOCKED when secret_scan_clean is UNMEASURED (0 configs) even if the service answers PASS', async () => {
  const run = passingRun((key, args) => {
    if (args[0] === 'airlock.mjs' && args[1] === 'scan' && !args.includes('--config-path')) {
      return { status: 0, stdout: JSON.stringify(cleanScan({ counts: { configs: 0, servers: 0, guarded: 0, skipped: 0, block: 0, review: 0 } })), stderr: '' }
    }
    return null
  })
  const fetchImpl = fakeFetch((sent) => ({ status: 200, payload: passPayloadFor(sent) }))
  const res = await runHookWith({ run, fetchImpl })
  assert.equal(res.status, 'BLOCKED')
  assert.equal(res.code, HOOK_CODES.LOCAL_CHECK_FAILED)
  assert.equal(res.checks.find((c) => c.name === 'secret_scan_clean').status, 'UNMEASURED')
  assert.equal(fs.existsSync(res.receiptPath), false)
})

// ── runHook flow (injected) ─────────────────────────────────────────────────────────────────────

test('runHook PASS: posts the body, verifies the receipt and writes it to disk', async () => {
  const fetchImpl = fakeFetch((sent) => ({ status: 200, payload: passPayloadFor(sent) }))
  const res = await runHookWith({ fetchImpl })
  assert.equal(res.status, 'PASS')
  assert.equal(res.code, 'QC_PASS')
  assert.equal(res.receiptHash, HASH_B)
  assert.equal(res.receipt.qcReceiptHash, HASH_B)
  assert.equal(fetchImpl.calls.length, 1)
  const call = fetchImpl.calls[0]
  assert.equal(call.url, `https://qc.example.test${EVALUATE_PATH}`)
  assert.equal(call.init.method, 'POST')
  assert.equal(call.init.headers.authorization, 'Bearer test-token')
  assert.equal(call.body.unit, 'mcp-airlock')
  assert.equal(call.body.channel, 'npm_registry')
  assert.equal(call.body.artifactHash, HASH_A)
  assert.equal(call.body.artifactId, 'mcp-airlock@0.11.1')
  assert.deepEqual(call.body.requiredChecks, [...REQUIRED_CHECKS])
  assert.equal(call.body.ttlSeconds, 86400)
  assert.deepEqual(call.body.checks.map((c) => c.name), [...REQUIRED_CHECKS])
  assert.ok(call.body.checks.every((c) => c.status === 'PASS'))
  const written = JSON.parse(fs.readFileSync(res.receiptPath, 'utf8'))
  assert.equal(written.qcReceiptHash, HASH_B)
  assert.equal(written.passed, true)
})

test('runHook BLOCKED when RELEASE_QC_URL is missing — nothing is packed or sent', async () => {
  let fetched = 0; let packed = 0
  const res = await runHook({
    root: REPO, env: { RELEASE_QC_TOKEN: 'test-token' }, run: passingRun(),
    pack: () => { packed++; return okPack() }, fetchImpl: async () => { fetched++; return { status: 200, text: async () => '{}' } },
  })
  assert.equal(res.status, 'BLOCKED')
  assert.equal(res.code, HOOK_CODES.CONFIG_MISSING)
  assert.equal(fetched, 0)
  assert.equal(packed, 0)
})

test('runHook BLOCKED when RELEASE_QC_TOKEN is missing — nothing is sent', async () => {
  let fetched = 0
  const res = await runHook({
    root: REPO, env: { RELEASE_QC_URL: 'https://qc.example.test' }, run: passingRun(),
    pack: okPack, fetchImpl: async () => { fetched++; return { status: 200, text: async () => '{}' } },
  })
  assert.equal(res.status, 'BLOCKED')
  assert.equal(res.code, HOOK_CODES.CONFIG_MISSING)
  assert.equal(fetched, 0)
})

test('runHook BLOCKED when npm pack fails', async () => {
  const res = await runHookWith({ pack: () => ({ ok: false, error: 'npm pack rc=1 ENOENT' }), fetchImpl: async () => { throw new Error('must not be called') } })
  assert.equal(res.status, 'BLOCKED')
  assert.equal(res.code, HOOK_CODES.ARTIFACT_PACK_FAILED)
  assert.equal(res.receipt, null)
})

test('runHook BLOCKED when the service is unreachable', async () => {
  const res = await runHookWith({ fetchImpl: async () => { throw new Error('connect ECONNREFUSED') } })
  assert.equal(res.status, 'BLOCKED')
  assert.equal(res.code, HOOK_CODES.QC_UNREACHABLE)
  assert.equal(res.receipt, null)
})

test('runHook BLOCKED on 422 QC_CHECK_FAILED — no receipt file', async () => {
  const fetchImpl = fakeFetch((sent) => ({
    status: 422,
    payload: {
      ok: false, enforced: true, shadow: false, blocked: true, code: 'QC_CHECK_FAILED', reasons: ['QC_CHECK_FAILED'],
      outputQc: { status: 'BLOCKED', pass: false, code: 'QC_CHECK_FAILED', reasons: ['QC_CHECK_FAILED'] },
    },
  }))
  const res = await runHookWith({ fetchImpl })
  assert.equal(res.status, 'BLOCKED')
  assert.equal(res.code, 'QC_CHECK_FAILED')
  assert.equal(res.receipt, null)
  assert.equal(fs.existsSync(res.receiptPath), false)
})

test('runHook BLOCKED when a local check fails even if the service answered PASS', async () => {
  const run = passingRun((key, args) => (args[0] === '--test' ? { status: 1, stdout: '# tests 1\n# pass 0\n# fail 1\n', stderr: '' } : null))
  const fetchImpl = fakeFetch((sent) => ({ status: 200, payload: passPayloadFor(sent) }))
  const res = await runHookWith({ run, fetchImpl })
  assert.equal(res.status, 'BLOCKED')
  assert.equal(res.code, HOOK_CODES.LOCAL_CHECK_FAILED)
  assert.equal(fs.existsSync(res.receiptPath), false)
})

test('runHook BLOCKED when the service reply is missing the receipt', async () => {
  const fetchImpl = fakeFetch((sent) => {
    const p = passPayloadFor(sent)
    delete p.outputQc.receipt
    return { status: 200, payload: p }
  })
  const res = await runHookWith({ fetchImpl })
  assert.equal(res.status, 'BLOCKED')
  assert.equal(res.code, HOOK_CODES.RECEIPT_MISSING)
  assert.equal(fs.existsSync(res.receiptPath), false)
})

test('REGRESSION: runHook BLOCKED when a 200 PASS reply omits the receiptHash echo (no receipt written)', async () => {
  const fetchImpl = fakeFetch((sent) => {
    const p = passPayloadFor(sent)
    delete p.outputQc.receiptHash
    return { status: 200, payload: p }
  })
  const res = await runHookWith({ fetchImpl })
  assert.equal(res.status, 'BLOCKED')
  assert.equal(res.code, HOOK_CODES.RECEIPT_HASH_MISSING)
  assert.equal(fs.existsSync(res.receiptPath), false)
})

test('REGRESSION: RELEASE_QC_URL accepts https and loopback http only; other http:// is rejected fail-closed', async () => {
  // pure validator
  assert.equal(validateQcUrl('https://qc.example.test').ok, true)
  assert.equal(validateQcUrl('https://qc.example.test:8443/base').ok, true)
  assert.equal(validateQcUrl('http://localhost:8787').ok, true)
  assert.equal(validateQcUrl('http://127.0.0.1:8787').ok, true)
  assert.equal(validateQcUrl('http://[::1]:8787').ok, true)
  assert.equal(validateQcUrl('http://qc.example.test').ok, false)
  assert.equal(validateQcUrl('http://10.0.0.5:8787').ok, false)
  assert.equal(validateQcUrl('http://localhost.evil.test').ok, false)
  assert.equal(validateQcUrl('ftp://qc.example.test').ok, false)
  assert.equal(validateQcUrl('not a url').ok, false)

  // hook: non-loopback http:// blocks BEFORE any request is sent (token never leaves over cleartext)
  let fetched = 0
  const res = await runHook({
    root: REPO, env: { RELEASE_QC_URL: 'http://qc.example.test', RELEASE_QC_TOKEN: 'secret-token' },
    run: passingRun(), pack: okPack,
    fetchImpl: async () => { fetched++; return { status: 200, text: async () => '{}' } },
  })
  assert.equal(res.status, 'BLOCKED')
  assert.equal(res.code, HOOK_CODES.CONFIG_INVALID_URL)
  assert.equal(fetched, 0)

  // hook: loopback http:// is allowed through to the request (local dev stub)
  const loop = await runHookWith({
    env: { RELEASE_QC_URL: 'http://127.0.0.1:8787', RELEASE_QC_TOKEN: 'test-token' },
    fetchImpl: fakeFetch((sent) => ({ status: 200, payload: passPayloadFor(sent) })),
  })
  assert.equal(loop.status, 'PASS')
})

test('runHook sends FAIL checks so the service records the blocked evaluation', async () => {
  const run = passingRun((key, args) => (args[0] === '--test' ? { status: 1, stdout: '# tests 1\n# pass 0\n# fail 1\n', stderr: '' } : null))
  const fetchImpl = fakeFetch(() => ({ status: 422, payload: { ok: false, enforced: true, code: 'QC_CHECK_FAILED', reasons: ['QC_CHECK_FAILED'], outputQc: { status: 'BLOCKED', pass: false, code: 'QC_CHECK_FAILED', reasons: ['QC_CHECK_FAILED'] } } }))
  const res = await runHookWith({ run, fetchImpl })
  assert.equal(fetchImpl.calls.length, 1)
  const sentChecks = fetchImpl.calls[0].body.checks
  assert.equal(sentChecks.find((c) => c.name === 'ci_pass').status, 'FAIL')
  assert.equal(res.status, 'BLOCKED')
})

test('packArtifact: real npm pack hashes the tgz bytes', () => {
  const p = packArtifact(REPO)
  const pkg = JSON.parse(fs.readFileSync(join(REPO, 'package.json'), 'utf8'))
  assert.equal(p.ok, true, p.error)
  assert.equal(p.artifactId, `mcp-airlock@${pkg.version}`)
  assert.match(p.artifactHash, /^[0-9a-f]{64}$/)
  assert.ok(p.size > 1000)
})

test('parseArgs: parses flags and rejects unknown options', () => {
  const a = parseArgs(['--root', '/tmp/x', '--ttl-seconds', '600', '--json', '--qc-url=https://q.test'])
  assert.equal(a.root, '/tmp/x')
  assert.equal(a.ttlSeconds, 600)
  assert.equal(a.json, true)
  assert.equal(a.qcUrl, 'https://q.test')
  assert.throws(() => parseArgs(['--nope']), /unknown option/)
  assert.throws(() => parseArgs(['--ttl-seconds', '0']), /positive number/)
})

// ── CLI end-to-end: real fixture copies + a local /output-qc/evaluate stub ──────────────────────

function startEvaluateStub() {
  const bodies = []
  const server = http.createServer((req, res) => {
    let data = ''
    req.on('data', (c) => { data += c })
    req.on('end', () => {
      let body = null
      try { body = JSON.parse(data) } catch { body = null }
      bodies.push({ url: req.url, method: req.method, auth: req.headers.authorization, body })
      const checks = body && Array.isArray(body.checks) ? body.checks : []
      const allPass = checks.length > 0 && checks.every((c) => c.status === 'PASS')
      const hash = createHash('sha256').update(JSON.stringify(checks)).digest('hex')
      if (allPass) {
        const receipt = {
          schema: 'test.output-qc/v1', unit: body.unit, channel: body.channel,
          artifactId: body.artifactId, artifactHash: body.artifactHash, checks,
          checkedAt: '2026-12-28T09:00:00.000Z', expiresAt: '2026-12-29T09:00:00.000Z',
          passed: true, qcReceiptHash: hash,
        }
        res.writeHead(200, { 'content-type': 'application/json', connection: 'close' })
        res.end(JSON.stringify({ ok: true, enforced: true, shadow: false, blocked: false, outputQc: { status: 'PASS', pass: true, code: 'QC_PASS', reasons: [], receiptHash: hash, receipt } }))
      } else {
        const failing = checks.filter((c) => c.status !== 'PASS').map((c) => `${c.name}=${c.status}`).join(', ')
        res.writeHead(422, { 'content-type': 'application/json', connection: 'close' })
        res.end(JSON.stringify({
          ok: false, enforced: true, shadow: false, blocked: true, code: 'QC_CHECK_FAILED', reasons: ['QC_CHECK_FAILED'],
          outputQc: { status: 'BLOCKED', pass: false, code: 'QC_CHECK_FAILED', reasons: ['QC_CHECK_FAILED'], blockers: [{ code: 'QC_CHECK_FAILED', detail: failing }] },
        }))
      }
    })
  })
  return new Promise((resolveStart) => {
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address()
      resolveStart({
        url: `http://127.0.0.1:${port}`,
        bodies,
        close: () => new Promise((r) => { if (typeof server.closeAllConnections === 'function') server.closeAllConnections(); server.close(r) }),
      })
    })
  })
}

function makeFixture() {
  const dir = tmpDir('airlock-qc-fixture-')
  fs.cpSync(REPO, dir, {
    recursive: true,
    filter: (src) => {
      const rel = relative(REPO, src).split(sep).join('/')
      if (rel === '.git' || rel.startsWith('.git/')) return false
      if (rel === 'node_modules' || rel.startsWith('node_modules/')) return false
      if (rel === 'scripts/release-qc-hook.test.mjs') return false
      if (rel === 'release-qc-receipt.json' || rel.endsWith('.tgz')) return false
      return true
    },
  })
  return dir
}

function runCli(args, env = {}) {
  return runCliWithEnv(args, { ...process.env, ...env })
}

function runCliWithEnv(args, env) {
  // async execFile — the evaluate stub server lives in this process, so the event loop must stay free
  return new Promise((resolveRun) => {
    execFile(process.execPath, [join(REPO, 'scripts/release-qc-hook.mjs'), ...args], {
      encoding: 'utf8', env, timeout: 180000, maxBuffer: 16 * 1024 * 1024,
    }, (err, stdout, stderr) => {
      const status = err ? (typeof err.code === 'number' ? err.code : 1) : 0
      resolveRun({ status, stdout: stdout || '', stderr: stderr || '' })
    })
  })
}

test('CLI e2e: happy path exits 0, posts PASS checks, writes release-qc-receipt.json', async () => {
  const stub = await startEvaluateStub()
  const fx = makeFixture()
  try {
    const r = await runCli(['--root', fx, '--qc-url', stub.url, '--json'], { RELEASE_QC_TOKEN: 'fixture-token' })
    assert.equal(r.status, 0, r.stderr || r.stdout)
    const out = JSON.parse(r.stdout)
    assert.equal(out.status, 'PASS')
    assert.equal(out.checks.length, 3)
    assert.ok(out.checks.every((c) => c.status === 'PASS'), JSON.stringify(out.checks))
    const receipt = JSON.parse(fs.readFileSync(join(fx, 'release-qc-receipt.json'), 'utf8'))
    assert.equal(receipt.passed, true)
    assert.equal(receipt.artifactHash, out.artifact.artifactHash)
    assert.equal(receipt.unit, 'mcp-airlock')
    assert.equal(receipt.channel, 'npm_registry')
    assert.equal(stub.bodies.length, 1)
    assert.equal(stub.bodies[0].url, EVALUATE_PATH)
    assert.equal(stub.bodies[0].auth, 'Bearer fixture-token')
    assert.equal(stub.bodies[0].body.ttlSeconds, 86400)
    assert.match(stub.bodies[0].body.artifactHash, /^[0-9a-f]{64}$/)
  } finally { await stub.close(); fs.rmSync(fx, { recursive: true, force: true }) }
})

test('CLI e2e negative proof: a failing unit test blocks the publish (exit 1, no receipt)', async () => {
  const stub = await startEvaluateStub()
  const fx = makeFixture()
  try {
    fs.writeFileSync(join(fx, 'zz-deliberately-failing.test.mjs'),
      "import test from 'node:test'\nimport assert from 'node:assert/strict'\ntest('deliberate failure', () => { assert.equal(1, 2) })\n", 'utf8')
    const r = await runCli(['--root', fx, '--qc-url', stub.url, '--json'], { RELEASE_QC_TOKEN: 'fixture-token' })
    assert.equal(r.status, 1)
    const out = JSON.parse(r.stderr)
    assert.equal(out.status, 'BLOCKED')
    assert.equal(out.code, 'QC_CHECK_FAILED')
    assert.equal(out.checks.find((c) => c.name === 'ci_pass').status, 'FAIL')
    assert.equal(fs.existsSync(join(fx, 'release-qc-receipt.json')), false)
    const sent = stub.bodies[0].body.checks
    assert.equal(sent.find((c) => c.name === 'ci_pass').status, 'FAIL')
  } finally { await stub.close(); fs.rmSync(fx, { recursive: true, force: true }) }
})

test('CLI e2e negative proof: a plaintext secret in .mcp.json blocks the publish (exit 1, no receipt)', async () => {
  const stub = await startEvaluateStub()
  const fx = makeFixture()
  try {
    fs.writeFileSync(join(fx, '.mcp.json'), JSON.stringify({
      mcpServers: {
        airlock: { command: 'npx', args: ['-y', 'mcp-airlock@0.11.1'] },
        leaky: { command: 'node', args: ['server.mjs'], env: { API_TOKEN: 'supersecretvalue123456' } },
      },
    }, null, 2) + '\n', 'utf8')
    const r = await runCli(['--root', fx, '--qc-url', stub.url, '--json'], { RELEASE_QC_TOKEN: 'fixture-token' })
    assert.equal(r.status, 1)
    const out = JSON.parse(r.stderr)
    assert.equal(out.status, 'BLOCKED')
    assert.equal(out.checks.find((c) => c.name === 'secret_scan_clean').status, 'FAIL')
    assert.match(out.checks.find((c) => c.name === 'secret_scan_clean').detail, /plaintext-secret-env/)
    assert.equal(fs.existsSync(join(fx, 'release-qc-receipt.json')), false)
    const sent = stub.bodies[0].body.checks
    assert.equal(sent.find((c) => c.name === 'secret_scan_clean').status, 'FAIL')
  } finally { await stub.close(); fs.rmSync(fx, { recursive: true, force: true }) }
})

test('CLI e2e: missing token exits 1 with HOOK_CONFIG_MISSING and never calls the service', async () => {
  const stub = await startEvaluateStub()
  const fx = makeFixture()
  try {
    const env = { ...process.env }
    delete env.RELEASE_QC_TOKEN
    delete env.RELEASE_QC_URL
    const r = await runCliWithEnv(['--root', fx, '--qc-url', stub.url, '--json'], env)
    assert.equal(r.status, 1)
    const out = JSON.parse(r.stderr)
    assert.equal(out.code, HOOK_CODES.CONFIG_MISSING)
    assert.equal(stub.bodies.length, 0)
  } finally { await stub.close(); fs.rmSync(fx, { recursive: true, force: true }) }
})
