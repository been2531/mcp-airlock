// tools-description.test.mjs — Glama TDQS 6축 자체 채점 가드 (seq6123)
// 축: 목적 명확성 25% · 사용 지침 20% · 행동 투명성 20% · 파라미터 의미 15% · 간결성 10% · 맥락 완전성 10%
// 설명문이 한 축이라도 비면(최저 도구 40% 가중) 등급이 끌려 내려가므로, 각 축의 필수 신호를 고정한다.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = dirname(fileURLToPath(import.meta.url))

function listTools() {
  const cwd = mkdtempSync(join(tmpdir(), 'airlock-tdqs-'))
  try {
    const input = [
      JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } }),
      JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }),
    ].join('\n') + '\n'
    const r = spawnSync(process.execPath, [join(HERE, 'airlock.mjs')], {
      input, encoding: 'utf8', cwd, timeout: 15000,
      env: { ...process.env, AIRLOCK_LEDGER: join(cwd, 'ledger.jsonl'), AIRLOCK_APPROVALS: join(cwd, 'approvals.txt') },
    })
    assert.equal(r.status, 0, r.stderr)
    const lines = r.stdout.trim().split('\n').map((l) => JSON.parse(l))
    return lines.find((m) => m.id === 2).result.tools
  } finally { rmSync(cwd, { recursive: true, force: true }) }
}

const tools = listTools()
const byName = Object.fromEntries(tools.map((t) => [t.name, t]))

test('standalone tools/list exposes exactly the two governance tools', () => {
  assert.deepEqual(Object.keys(byName).sort(), ['airlock_check_call', 'airlock_policy'])
})

for (const t of tools) {
  test(`${t.name}: description covers purpose, usage, transparency, context within concise bounds`, () => {
    const d = t.description
    assert.ok(d.length >= 200 && d.length <= 700, `length ${d.length} outside 200-700 (purpose/context vs conciseness)`)
    assert.match(d, /Use this|to test one specific call/, 'usage guidance: when to use')
    assert.match(d, /Returns/, 'context: return shape stated')
  })
}

test('airlock_check_call: transparency (no execution, ledger write) and next-step guidance', () => {
  const d = byName.airlock_check_call.description
  assert.match(d, /never executes/)
  assert.match(d, /audit ledger/)
  assert.match(d, /do not run the call/)
  assert.match(d, /allow\|review\|block/)
})

test('airlock_policy: read-only transparency and default-allow context', () => {
  const d = byName.airlock_policy.description
  assert.match(d, /Read-only/)
  assert.match(d, /allowed by default/)
  assert.match(d, /airlock_check_call/, 'cross-reference to sibling tool')
})

test('airlock_check_call: parameter semantics (exact values, matching, default)', () => {
  const p = byName.airlock_check_call.inputSchema.properties
  assert.match(p.tool.description, /Exact name/)
  assert.match(p.tool.description, /e\.g\./)
  assert.match(p.arguments.description, /exact arguments/)
  assert.match(p.arguments.description, /Defaults to \{\}/)
  assert.deepEqual(byName.airlock_check_call.inputSchema.required, ['tool'])
})
