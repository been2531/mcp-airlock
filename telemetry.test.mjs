// telemetry.test.mjs — 유닛 텔레메트리 내보내기 훅(telemetry.mjs + CLI `airlock telemetry`) 회귀 테스트
// 실행: node --test telemetry.test.mjs   (또는 저장소 루트에서 npm test)
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, writeFileSync, existsSync, readdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, dirname, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { createHash } from 'node:crypto'
import {
  exportUnitTelemetry,
  UNIT_TELEMETRY_SCHEMA,
  UNIT_TELEMETRY_CODES,
  TELEMETRY_FIELDS,
  TELEMETRY_BOUNDS,
  TELEMETRY_ISSUES,
  DEFAULT_UNIT_ID,
} from './telemetry.mjs'
import { canonicalJson } from './ledger.mjs'

const HERE = dirname(fileURLToPath(import.meta.url))
const AIRLOCK = join(HERE, 'airlock.mjs')

// Foundry unit-end-adapter 의 mcp-airlock 픽스처와 같은 측정치(판정 HOLD_DATA — daysSinceLaunch 3 < minDays 7).
const GOOD = Object.freeze({
  unitId: 'airlock', windowDays: 7, views: 30, conversions: 0,
  revenueUsd: 0, costUsd: 0, daysSinceLaunch: 3,
})

const runCli = (args, opts = {}) => spawnSync(process.execPath, [AIRLOCK, ...args], {
  encoding: 'utf8',
  cwd: opts.cwd || HERE,
  env: { ...process.env, ...(opts.env || {}) },
})

const tmp = () => mkdtempSync(join(tmpdir(), 'airlock-telemetry-test-'))

// ── exportUnitTelemetry: ready 경로 ─────────────────────────────────────────────────────────────

test('exportUnitTelemetry — measured values export the standard telemetry JSON', () => {
  const res = exportUnitTelemetry({ ...GOOD })
  assert.equal(res.ok, true)
  assert.equal(res.code, UNIT_TELEMETRY_CODES.READY)
  assert.equal(res.schema, UNIT_TELEMETRY_SCHEMA)
  assert.equal(res.unitId, 'airlock')
  for (const f of TELEMETRY_FIELDS) assert.equal(res[f], GOOD[f], f)
  assert.deepEqual(res.missing, [])
  assert.match(res.digest, /^[0-9a-f]{64}$/)
  assert.equal(Object.isFrozen(res), true, 'result is deep-frozen')
  // 계약 필드는 top-level 에 있어야 코어 어댑터(`--telemetry <file>`)가 그대로 읽는다.
  const json = JSON.parse(JSON.stringify(res))
  for (const f of TELEMETRY_FIELDS) assert.equal(typeof json[f], 'number')
  assert.equal(json.unitId, 'airlock')
})

test('exportUnitTelemetry — unitId defaults to airlock (DEFAULT_UNIT_ID)', () => {
  assert.equal(DEFAULT_UNIT_ID, 'airlock')
  const { unitId, ...noUnit } = GOOD
  const res = exportUnitTelemetry(noUnit)
  assert.equal(res.ok, true)
  assert.equal(res.unitId, 'airlock')
})

test('exportUnitTelemetry — unmeasured stays null (never fabricated 0) and lands in missing', () => {
  const res = exportUnitTelemetry({ unitId: 'airlock', windowDays: 7, views: 30, conversions: 0, daysSinceLaunch: 3 })
  assert.equal(res.ok, true)
  assert.equal(res.revenueUsd, null)
  assert.equal(res.costUsd, null)
  assert.deepEqual(res.missing, ['revenueUsd', 'costUsd'])

  const explicitNull = exportUnitTelemetry({ ...GOOD, views: null })
  assert.equal(explicitNull.ok, true)
  assert.equal(explicitNull.views, null)
  assert.deepEqual(explicitNull.missing, ['views'])

  const all = exportUnitTelemetry({})
  assert.equal(all.ok, true)
  assert.deepEqual(all.missing, [...TELEMETRY_FIELDS])
  for (const f of TELEMETRY_FIELDS) assert.equal(all[f], null)
})

// ── exportUnitTelemetry: fail-closed ────────────────────────────────────────────────────────────

test('exportUnitTelemetry — negative values fail closed (no payload, every issue reported)', () => {
  const res = exportUnitTelemetry({ windowDays: 7, views: -1, conversions: -2, revenueUsd: -0.01, costUsd: -5, daysSinceLaunch: -3 })
  assert.equal(res.ok, false)
  assert.equal(res.code, UNIT_TELEMETRY_CODES.INVALID)
  assert.equal(res.digest, null)
  assert.equal('views' in res, false, 'no measurement payload on a blocked export')
  assert.equal(res.issues.length, 5, 'no short-circuit — all 5 negative fields reported')
  assert.ok(res.reasons.includes(TELEMETRY_ISSUES.NEGATIVE_MEASUREMENT))

  const win = exportUnitTelemetry({ ...GOOD, windowDays: -1 })
  assert.equal(win.ok, false)
  assert.deepEqual(win.reasons, [TELEMETRY_ISSUES.INVALID_WINDOW])
})

test('exportUnitTelemetry — NaN / Infinity / non-number values fail closed', () => {
  const nan = exportUnitTelemetry({ ...GOOD, views: NaN })
  assert.equal(nan.ok, false)
  assert.deepEqual(nan.reasons, [TELEMETRY_ISSUES.NON_NUMERIC_MEASUREMENT])

  const inf = exportUnitTelemetry({ ...GOOD, costUsd: Infinity })
  assert.equal(inf.ok, false)
  assert.deepEqual(inf.reasons, [TELEMETRY_ISSUES.NON_FINITE_MEASUREMENT])

  const str = exportUnitTelemetry({ ...GOOD, revenueUsd: '10' })
  assert.equal(str.ok, false)
  assert.deepEqual(str.reasons, [TELEMETRY_ISSUES.NON_NUMERIC_MEASUREMENT])

  const bool = exportUnitTelemetry({ ...GOOD, conversions: true })
  assert.equal(bool.ok, false)
  assert.deepEqual(bool.reasons, [TELEMETRY_ISSUES.NON_NUMERIC_MEASUREMENT])
})

test('exportUnitTelemetry — non-integer, out-of-range and conversions > views fail closed', () => {
  assert.deepEqual(exportUnitTelemetry({ ...GOOD, views: 1.5 }).reasons, [TELEMETRY_ISSUES.NON_INTEGER_MEASUREMENT])
  assert.deepEqual(exportUnitTelemetry({ ...GOOD, daysSinceLaunch: 2.5 }).reasons, [TELEMETRY_ISSUES.NON_INTEGER_MEASUREMENT])
  assert.deepEqual(exportUnitTelemetry({ ...GOOD, windowDays: 0 }).reasons, [TELEMETRY_ISSUES.INVALID_WINDOW])
  assert.deepEqual(exportUnitTelemetry({ ...GOOD, windowDays: TELEMETRY_BOUNDS.windowDays.max + 1 }).reasons, [TELEMETRY_ISSUES.OUT_OF_RANGE_MEASUREMENT])
  assert.deepEqual(exportUnitTelemetry({ ...GOOD, views: TELEMETRY_BOUNDS.views.max + 1 }).reasons, [TELEMETRY_ISSUES.OUT_OF_RANGE_MEASUREMENT])
  assert.deepEqual(exportUnitTelemetry({ ...GOOD, views: 10, conversions: 11 }).reasons, [TELEMETRY_ISSUES.CONVERSIONS_EXCEED_VIEWS])
  // 분수 USD 는 허용(정수 요구 아님).
  const usd = exportUnitTelemetry({ ...GOOD, revenueUsd: 12.5, costUsd: 3.25 })
  assert.equal(usd.ok, true)
  assert.equal(usd.revenueUsd, 12.5)
})

test('exportUnitTelemetry — invalid unitId refused (same rule as the core)', () => {
  for (const unitId of ['../evil', 'bad id', 'a..b', 'trailing/', 'a//b', '', 123, {}]) {
    const res = exportUnitTelemetry({ ...GOOD, unitId })
    assert.equal(res.ok, false, JSON.stringify(unitId))
    assert.deepEqual(res.reasons, [TELEMETRY_ISSUES.INVALID_UNIT_ID], JSON.stringify(unitId))
    assert.equal(res.unitId, null)
  }
})

test('exportUnitTelemetry — non-object input refused (INVALID_INPUT)', () => {
  for (const bad of [null, 'x', 7, []]) {
    const res = exportUnitTelemetry(bad)
    assert.equal(res.ok, false)
    assert.deepEqual(res.reasons, [TELEMETRY_ISSUES.INVALID_INPUT])
  }
})

// ── 결정론 digest ──────────────────────────────────────────────────────────────────────────────

test('exportUnitTelemetry — deterministic digest over the canonical record', () => {
  const a = exportUnitTelemetry({ ...GOOD })
  const b = exportUnitTelemetry({ views: 30, daysSinceLaunch: 3, costUsd: 0, revenueUsd: 0, conversions: 0, windowDays: 7, unitId: 'airlock' })
  assert.equal(a.digest, b.digest, 'key order does not change the digest')

  const record = { schema: UNIT_TELEMETRY_SCHEMA, unitId: 'airlock', windowDays: 7, views: 30, conversions: 0, revenueUsd: 0, costUsd: 0, daysSinceLaunch: 3 }
  const expected = createHash('sha256').update(canonicalJson(record)).digest('hex')
  assert.equal(a.digest, expected)

  const changed = exportUnitTelemetry({ ...GOOD, views: 31 })
  assert.notEqual(a.digest, changed.digest, 'a changed measurement changes the digest')
})

// ── open-core 경계: Foundry import 0 · 네트워크 0 ──────────────────────────────────────────────

test('telemetry.mjs is open-core: only in-package and node builtin imports, no network', () => {
  const NETWORK = new Set(['node:http', 'node:https', 'node:http2', 'node:net', 'node:tls', 'node:dgram', 'node:dns'])
  const seen = new Set()
  const visit = (file) => {
    if (seen.has(file)) return
    seen.add(file)
    const src = readFileSync(file, 'utf8')
    const specs = [...src.matchAll(/(?:^|\n)\s*import\s+(?:[^'"]*?\s+from\s+)?['"]([^'"]+)['"]/g)].map((m) => m[1])
    for (const spec of specs) {
      assert.equal(/foundry/i.test(spec), false, `no Foundry import: ${spec}`)
      assert.equal(NETWORK.has(spec), false, `no network import: ${spec}`)
      if (spec.startsWith('node:')) continue
      assert.ok(spec.startsWith('./') || spec.startsWith('../'), `only local package imports: ${spec}`)
      const target = resolve(dirname(file), spec)
      assert.ok(target.startsWith(HERE + sep), `import stays inside the public package: ${spec}`)
      visit(target)
    }
    assert.equal(/\bfetch\s*\(/.test(src), false, `no fetch() in ${file}`)
    assert.equal(/node:(http|https|net|tls|dgram|dns)/.test(src), false, `no network module in ${file}`)
  }
  visit(join(HERE, 'telemetry.mjs'))
  assert.ok(seen.has(join(HERE, 'ledger.mjs')))
})

// ── CLI: airlock telemetry [--telemetry-out <path>] ────────────────────────────────────────────

test('CLI — --telemetry-out writes the standard JSON the core adapter can read', () => {
  const dir = tmp()
  try {
    const out = join(dir, 'nested', 'unit-telemetry.json')
    const r = runCli(['telemetry', '--window-days', '7', '--views', '30', '--conversions', '0',
      '--revenue-usd', '0', '--cost-usd', '0', '--days-since-launch', '3', '--telemetry-out', out])
    assert.equal(r.status, 0, r.stderr)
    assert.equal(existsSync(out), true)
    const body = JSON.parse(readFileSync(out, 'utf8'))
    assert.equal(body.ok, true)
    assert.equal(body.code, UNIT_TELEMETRY_CODES.READY)
    assert.equal(body.unitId, 'airlock')
    for (const f of TELEMETRY_FIELDS) assert.equal(body[f], GOOD[f], f)
    assert.deepEqual(body.missing, [])
    assert.equal(body.digest, exportUnitTelemetry({ ...GOOD }).digest)
    assert.match(r.stderr, /wrote/)
  } finally { rmSync(dir, { recursive: true, force: true }) }
})

test('CLI — default is off: without --telemetry-out nothing is written, JSON goes to stdout', () => {
  const dir = tmp()
  try {
    const r = runCli(['telemetry', '--window-days', '7', '--views', '30', '--conversions', '0',
      '--days-since-launch', '3'], { cwd: dir })
    assert.equal(r.status, 0, r.stderr)
    const body = JSON.parse(r.stdout)
    assert.equal(body.ok, true)
    // 미측정 플래그는 null 유지 — 0 으로 지어내지 않는다.
    assert.equal(body.revenueUsd, null)
    assert.equal(body.costUsd, null)
    assert.deepEqual(body.missing, ['revenueUsd', 'costUsd'])
    assert.deepEqual(readdirSync(dir), [], 'no file written when --telemetry-out is absent')
  } finally { rmSync(dir, { recursive: true, force: true }) }
})

test('CLI — --views null keeps the reading unmeasured', () => {
  const r = runCli(['telemetry', '--window-days', '7', '--views', 'null', '--conversions', '0', '--days-since-launch', '3'])
  assert.equal(r.status, 0, r.stderr)
  const body = JSON.parse(r.stdout)
  assert.equal(body.views, null)
  assert.ok(body.missing.includes('views'))
})

test('CLI — negative / NaN fails closed: exit 1, no file written', () => {
  const dir = tmp()
  try {
    const out = join(dir, 'bad.json')
    const neg = runCli(['telemetry', '--window-days', '7', '--views', '-1', '--conversions', '0', '--days-since-launch', '3', '--telemetry-out', out])
    assert.equal(neg.status, 1)
    assert.match(neg.stderr, /UNIT_TELEMETRY_INVALID/)
    assert.match(neg.stderr, /NEGATIVE_MEASUREMENT/)
    assert.equal(existsSync(out), false, 'blocked export writes no file')

    const nan = runCli(['telemetry', '--window-days', '7', '--views', 'NaN', '--conversions', '0', '--days-since-launch', '3', '--json'])
    assert.equal(nan.status, 1)
    const body = JSON.parse(nan.stdout)
    assert.equal(body.ok, false)
    assert.ok(body.reasons.includes(TELEMETRY_ISSUES.NON_NUMERIC_MEASUREMENT))
  } finally { rmSync(dir, { recursive: true, force: true }) }
})

test('CLI — usage errors exit 2 (missing value, unknown flag); --help exits 0', () => {
  assert.equal(runCli(['telemetry', '--views']).status, 2)
  assert.equal(runCli(['telemetry', '--bogus', '1']).status, 2)
  const help = runCli(['telemetry', '--help'])
  assert.equal(help.status, 0)
  assert.match(help.stderr, /--telemetry-out <path>/)
})

// ── 기존 CLI 회귀 — telemetry 추가가 기존 동작을 바꾸지 않는다 ──────────────────────────────────

test('CLI — existing subcommands are unchanged (pending / verify)', () => {
  const dir = tmp()
  try {
    const env = { AIRLOCK_LEDGER: join(dir, 'ledger.jsonl'), AIRLOCK_APPROVALS: join(dir, 'approvals.txt') }
    const p = runCli(['pending'], { cwd: dir, env })
    assert.equal(p.status, 0, p.stderr)
    assert.match(p.stderr, /No pending approvals/)

    writeFileSync(join(dir, 'ledger.jsonl'), '', 'utf8')
    const v = runCli(['verify'], { cwd: dir, env })
    assert.equal(v.status, 0, v.stderr)
    assert.match(v.stderr, /ledger integrity OK/)
  } finally { rmSync(dir, { recursive: true, force: true }) }
})

test('CLI — existing proxy smoke still passes (scripts/ci-smoke.mjs)', () => {
  const r = spawnSync(process.execPath, [join(HERE, 'scripts', 'ci-smoke.mjs')], { encoding: 'utf8', cwd: HERE })
  assert.equal(r.status, 0, r.stderr)
  assert.match(r.stdout, /ci-smoke OK/)
})
