// scan.test.mjs — MCP config audit(scan.mjs + CLI `airlock scan` + action.yml) 회귀 테스트
// 실행: node --test scan.test.mjs   (또는 저장소 루트에서 npm test)
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  SCAN_SCHEMA, stripJsonc, extractServers, globToRegExp, resolveConfigs, analyzeServer,
  isPinnedNpmSpec, isPinnedDockerImage, splitCommandSegments, runnerSpecs,
  scanConfigText, runScan, renderStepSummary,
} from './scan.mjs'

const HERE = dirname(fileURLToPath(import.meta.url))
const AIRLOCK = join(HERE, 'airlock.mjs')
const FIXTURES = join(HERE, '.github', 'action-smoke')
const GH_ENV_KEYS = ['GITHUB_ACTIONS', 'GITHUB_OUTPUT', 'GITHUB_STEP_SUMMARY', 'INPUT_CONFIG_PATH', 'INPUT_FAIL_ON', 'INPUT_POLICY_PATH', 'AIRLOCK_POLICY']

const cleanEnv = (extra = {}) => {
  const e = { ...process.env, ...extra }
  for (const k of GH_ENV_KEYS) if (!(k in extra)) delete e[k]
  return e
}
const runCli = (args, opts = {}) => spawnSync(process.execPath, [AIRLOCK, ...args], {
  encoding: 'utf8', cwd: opts.cwd || HERE, env: cleanEnv(opts.env || {}),
})
const tmp = () => mkdtempSync(join(tmpdir(), 'airlock-scan-test-'))

// ── JSONC · 형식 추출 ──────────────────────────────────────────────────────────────────

test('stripJsonc — strips comments and trailing commas, leaves string contents intact', () => {
  const src = `\uFEFF{
    // line comment
    "a": "http://x//y", /* block comment */
    "b": ["a,}", "c",],
    "c": "escaped \\" quote // not a comment",
  }`
  assert.deepEqual(JSON.parse(stripJsonc(src)), { a: 'http://x//y', b: ['a,}', 'c'], c: 'escaped " quote // not a comment' })
})

test('extractServers — mcpServers (Claude/Cursor) and servers (VS Code) shapes', () => {
  assert.deepEqual(extractServers({ mcpServers: { a: {} } }).key, 'mcpServers')
  assert.deepEqual(extractServers({ servers: { b: {} } }).servers.map(([n]) => n), ['b'])
  assert.equal(extractServers({ other: {} }), null)
  assert.equal(extractServers([1, 2]), null)
})

test('globToRegExp — * stays within a path segment, ** crosses directories', () => {
  const re1 = globToRegExp('**/.mcp.json')
  assert.equal(re1.test('.mcp.json'), true)
  assert.equal(re1.test('a/b/.mcp.json'), true)
  assert.equal(re1.test('a/b/mcp.json'), false)
  const re2 = globToRegExp('configs/*.json')
  assert.equal(re2.test('configs/a.json'), true)
  assert.equal(re2.test('configs/sub/a.json'), false)
})

test('resolveConfigs — default discovery, directory walk and glob', () => {
  const dir = tmp()
  try {
    mkdirSync(join(dir, '.cursor'), { recursive: true })
    mkdirSync(join(dir, 'sub'), { recursive: true })
    writeFileSync(join(dir, '.mcp.json'), '{}')
    writeFileSync(join(dir, '.cursor', 'mcp.json'), '{}')
    writeFileSync(join(dir, 'sub', '.mcp.json'), '{}')
    writeFileSync(join(dir, 'sub', 'unrelated.json'), '{}')
    assert.deepEqual(resolveConfigs([], dir).files, ['.mcp.json', '.cursor/mcp.json'])
    assert.deepEqual(resolveConfigs([dir], dir).files.sort(), ['.cursor/mcp.json', '.mcp.json', 'sub/.mcp.json'])
    assert.deepEqual(resolveConfigs(['**/.mcp.json'], dir).files.sort(), ['.mcp.json', 'sub/.mcp.json'])
    assert.equal(resolveConfigs(['missing.json'], dir).errors.length, 1)
  } finally { rmSync(dir, { recursive: true, force: true }) }
})

// ── 패키지 핀 · 커맨드 분해 ────────────────────────────────────────────────────────────

test('isPinnedNpmSpec — exact semver only; scoped names; non-registry specs ignored', () => {
  assert.deepEqual(isPinnedNpmSpec('@scope/pkg@1.2.3'), { applicable: true, pinned: true })
  assert.deepEqual(isPinnedNpmSpec('@scope/pkg@1.2.3-beta.1'), { applicable: true, pinned: true })
  assert.deepEqual(isPinnedNpmSpec('@scope/pkg'), { applicable: true, pinned: false })
  assert.deepEqual(isPinnedNpmSpec('pkg'), { applicable: true, pinned: false })
  assert.deepEqual(isPinnedNpmSpec('pkg@latest'), { applicable: true, pinned: false })
  assert.deepEqual(isPinnedNpmSpec('pkg@^1.2.0'), { applicable: true, pinned: false })
  assert.equal(isPinnedNpmSpec('./local-tool').applicable, false)
  assert.equal(isPinnedNpmSpec('https://example.com/tool.tgz').applicable, false)
})

test('isPinnedDockerImage — digest or non-latest tag', () => {
  assert.equal(isPinnedDockerImage('node:22'), true)
  assert.equal(isPinnedDockerImage('ghcr.io/a/b:1.0'), true)
  assert.equal(isPinnedDockerImage('img@sha256:abc'), true)
  assert.equal(isPinnedDockerImage('node'), false)
  assert.equal(isPinnedDockerImage('node:latest'), false)
  assert.equal(isPinnedDockerImage('localhost:5000/img'), false)
})

test('splitCommandSegments — descends past `--` only when airlock wraps the command', () => {
  const wrapped = splitCommandSegments(['npx', '-y', 'mcp-airlock@0.11.1', '--', 'npx', '-y', 'srv@1.0.0'])
  assert.equal(wrapped.length, 2)
  assert.deepEqual(wrapped[1], ['npx', '-y', 'srv@1.0.0'])
  const plain = splitCommandSegments(['npx', '-y', 'srv', '--', '--flag'])
  assert.equal(plain.length, 1)
})

test('runnerSpecs — npx / uvx / pipx / docker image extraction', () => {
  assert.deepEqual(runnerSpecs(['npx', '-y', '@scope/srv@1.2.3']), [{ kind: 'npm', spec: '@scope/srv@1.2.3' }])
  assert.deepEqual(runnerSpecs(['uvx', 'mcp-server-git']), [{ kind: 'npm', spec: 'mcp-server-git' }])
  assert.deepEqual(runnerSpecs(['pipx', 'run', 'pkg']), [{ kind: 'npm', spec: 'pkg' }])
  assert.deepEqual(runnerSpecs(['docker', 'run', '--rm', '-e', 'A=1', '-v', '/x:/y', 'mcp/weather:latest']), [{ kind: 'docker', spec: 'mcp/weather:latest' }])
  assert.deepEqual(runnerSpecs(['node', 'server.js']), [])
})

// ── 서버 판정 ─────────────────────────────────────────────────────────────────────────

test('analyzeServer — airlocked + pinned server has no findings', () => {
  const cfg = { command: 'npx', args: ['-y', 'mcp-airlock@0.11.1', '--', 'npx', '-y', '@scope/srv@1.2.3', '/workspace'] }
  assert.deepEqual(analyzeServer('ok', cfg, '.mcp.json'), [])
})

test('analyzeServer — unguarded + unpinned is flagged, pinned inner server still counts', () => {
  const f = analyzeServer('fs', { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/home/dev'] }, '.mcp.json')
  assert.deepEqual(f.map((x) => x.rule), ['unguarded-server', 'unpinned-package'])
  assert.ok(f.every((x) => x.severity === 'review'))

  const inner = analyzeServer('fs', { command: 'npx', args: ['-y', 'mcp-airlock', '--', 'npx', '-y', 'srv@1.0.0'] }, '.mcp.json')
  assert.deepEqual(inner.map((x) => x.rule), ['unpinned-package'])
  assert.match(inner[0].message, /mcp-airlock/)
})

test('analyzeServer — policy engine reuse: hardcoded secret literal is block', () => {
  const f = analyzeServer('db', { command: 'node', args: ['db.js'], env: { API_TOKEN: 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.ZmFrZS1zaWduYXR1cmU' } }, '.mcp.json')
  const rules = f.map((x) => `${x.severity}:${x.rule}`)
  assert.ok(rules.includes('block:secret-literal'), rules.join(','))
  assert.ok(!rules.includes('review:plaintext-secret-env'), 'policy block already covers the literal')
})

test('analyzeServer — plaintext secret env (non-token literal) is review; placeholders are ignored', () => {
  const lit = analyzeServer('s', { command: 'node', args: ['s.js'], env: { API_KEY: 'supersecretvalue123' } }, '.mcp.json')
  assert.ok(lit.some((x) => x.rule === 'plaintext-secret-env'))
  for (const v of ['${input:api-key}', '${env:API_KEY}', '<your-key>', '$MY_TOKEN', 'true']) {
    const f = analyzeServer('s', { command: 'node', args: ['s.js'], env: { API_KEY: v } }, '.mcp.json')
    assert.ok(!f.some((x) => x.rule === 'plaintext-secret-env'), v)
  }
})

test('analyzeServer — remote configs: unguarded + plaintext http outside loopback is insecure-transport', () => {
  const http = analyzeServer('docs', { url: 'http://mcp.example.com/sse' }, '.mcp.json')
  assert.ok(http.some((x) => x.rule === 'insecure-transport'))
  const https = analyzeServer('docs', { url: 'https://mcp.example.com/sse' }, '.mcp.json')
  assert.ok(!https.some((x) => x.rule === 'insecure-transport'))
  assert.ok(https.some((x) => x.rule === 'unguarded-server'))
})

test('analyzeServer — docker :latest is unpinned; disabled servers are skipped by scanConfigText', () => {
  const f = analyzeServer('w', { command: 'docker', args: ['run', '--rm', '-i', 'mcp/weather:latest'] }, '.mcp.json')
  assert.ok(f.some((x) => x.rule === 'unpinned-package'))
  const r = scanConfigText(JSON.stringify({ mcpServers: {
    off: { command: 'npx', args: ['srv'], disabled: true },
    on: { command: 'npx', args: ['-y', 'mcp-airlock@0.11.1', '--', 'node', 'ok.js'] },
  } }), '.mcp.json')
  assert.equal(r.servers, 1); assert.equal(r.skipped, 1); assert.equal(r.guarded, 1); assert.equal(r.findings.length, 0)
})

test('scanConfigText — VS Code servers shape in JSONC', () => {
  const r = scanConfigText(readFileSync(join(FIXTURES, 'vscode', 'mcp.json'), 'utf8'), '.github/action-smoke/vscode/mcp.json')
  assert.equal(r.format, 'servers'); assert.equal(r.servers, 1)
  assert.deepEqual(r.findings.map((f) => f.rule), ['unguarded-server'])
})

// ── runScan: 픽스처 · 임계값 · 오류 ─────────────────────────────────────────────────────

test('runScan — clean fixture passes with 2/2 guarded', async () => {
  const r = await runScan({ cwd: HERE, configPaths: ['.github/action-smoke/clean'], failOn: 'review' })
  assert.equal(r.exitCode, 0); assert.equal(r.status, 'PASS')
  assert.deepEqual(r.counts, { configs: 1, servers: 2, guarded: 2, skipped: 0, block: 0, review: 0 })
  assert.match(r.summary, /2\/2 guarded/)
})

test('runScan — risky fixture: 2 block + 4 review, exit 1 at review, exit 0 at none, exit 1 at block', async () => {
  const p = ['.github/action-smoke/risky/.mcp.json']
  const rev = await runScan({ cwd: HERE, configPaths: p, failOn: 'review' })
  assert.equal(rev.exitCode, 1); assert.equal(rev.status, 'FAIL')
  assert.equal(rev.counts.block, 2); assert.equal(rev.counts.review, 4)
  assert.deepEqual(rev.findings.slice(0, 2).map((f) => f.rule).sort(), ['pipe-to-shell', 'secret-literal'])
  assert.equal(rev.schema, SCAN_SCHEMA)

  const none = await runScan({ cwd: HERE, configPaths: p, failOn: 'none' })
  assert.equal(none.exitCode, 0); assert.equal(none.status, 'REPORT')

  const block = await runScan({ cwd: HERE, configPaths: p, failOn: 'block' })
  assert.equal(block.exitCode, 1)
})

test('runScan — fail-on block lets review-only findings pass', async () => {
  const r = await runScan({ cwd: HERE, configPaths: ['.github/action-smoke/vscode/mcp.json'], failOn: 'block' })
  assert.equal(r.exitCode, 0); assert.equal(r.counts.review, 1); assert.equal(r.counts.block, 0)
})

test('runScan — no configs found passes with an honest summary', async () => {
  const dir = tmp()
  try {
    const r = await runScan({ cwd: dir, configPaths: [], failOn: 'review' })
    assert.equal(r.exitCode, 0); assert.match(r.summary, /0 MCP configs found/)
  } finally { rmSync(dir, { recursive: true, force: true }) }
})

test('runScan — usage errors exit 2; broken JSON fails closed as block invalid-config', async () => {
  const bad = await runScan({ cwd: HERE, configPaths: ['.github/action-smoke/clean'], failOn: 'sometimes' })
  assert.equal(bad.exitCode, 2); assert.equal(bad.status, 'ERROR')
  const missing = await runScan({ cwd: HERE, configPaths: ['no/such/config.json'], failOn: 'review' })
  assert.equal(missing.exitCode, 2); assert.match(missing.summary, /not found/)

  const dir = tmp()
  try {
    writeFileSync(join(dir, '.mcp.json'), '{ "mcpServers": { broken ')
    const broken = await runScan({ cwd: dir, configPaths: [], failOn: 'review' })
    assert.equal(broken.exitCode, 1)
    assert.equal(broken.findings[0].rule, 'invalid-config'); assert.equal(broken.findings[0].severity, 'block')
  } finally { rmSync(dir, { recursive: true, force: true }) }
})

test('runScan — custom policy file adds rules and a broken policy fails closed (exit 2)', async () => {
  const dir = tmp()
  try {
    writeFileSync(join(dir, '.mcp.json'), JSON.stringify({ mcpServers: { s: { command: 'node', args: ['server.js'] } } }))
    writeFileSync(join(dir, 'policy.json'), JSON.stringify([{ id: 'no-internal-host', pattern: 'server\\.js', action: 'block', reason: 'internal server blocked' }]))
    const r = await runScan({ cwd: dir, configPaths: [], failOn: 'review', policyPath: join(dir, 'policy.json') })
    assert.equal(r.exitCode, 1)
    assert.ok(r.findings.some((f) => f.rule === 'no-internal-host' && f.severity === 'block'))
    writeFileSync(join(dir, 'policy.json'), '{ not json')
    const broken = await runScan({ cwd: dir, configPaths: [], failOn: 'review', policyPath: join(dir, 'policy.json') })
    assert.equal(broken.exitCode, 2); assert.match(broken.summary, /cannot load policy/)
  } finally { rmSync(dir, { recursive: true, force: true }) }
})

test('renderStepSummary — markdown table escapes pipes', () => {
  const md = renderStepSummary({
    counts: { configs: 1, servers: 1, guarded: 0, skipped: 0, block: 1, review: 0 }, status: 'FAIL', failOn: 'review', errors: [],
    findings: [{ severity: 'block', rule: 'secret-literal', config: '.mcp.json', server: 's', message: 'a | b' }],
  })
  assert.match(md, /a \\\| b/)
  assert.match(md, /\*\*FAIL\*\*/)
})

// ── CLI e2e (`mcp-airlock scan`) + GitHub Action 글루 ───────────────────────────────────

test('CLI — exit codes and --json output', () => {
  const clean = runCli(['scan', '.github/action-smoke/clean'])
  assert.equal(clean.status, 0, clean.stderr)
  assert.match(clean.stdout, /PASS/)
  const risky = runCli(['scan', '.github/action-smoke/risky/.mcp.json'])
  assert.equal(risky.status, 1)
  assert.match(risky.stdout, /\[block\] secret-literal/)
  const json = runCli(['scan', '.github/action-smoke/risky/.mcp.json', '--json'])
  assert.equal(json.status, 1)
  const parsed = JSON.parse(json.stdout)
  assert.equal(parsed.schema, SCAN_SCHEMA); assert.equal(parsed.exitCode, 1)
  assert.equal(runCli(['scan', '.github/action-smoke/clean', '--fail-on', 'bogus']).status, 2)
  assert.equal(runCli(['scan', '--unknown-flag']).status, 2)
  assert.equal(runCli(['scan', '--help']).status, 0)
  assert.equal(runCli(['scan', 'no/such/file.json']).status, 2)
})

test('CLI — Action env: INPUT_* inputs, GITHUB_OUTPUT, step summary and annotations', () => {
  const dir = tmp()
  try {
    const out = join(dir, 'output.txt')
    const sum = join(dir, 'summary.md')
    writeFileSync(out, ''); writeFileSync(sum, '')
    const res = runCli(['scan'], { env: {
      GITHUB_ACTIONS: 'true', GITHUB_OUTPUT: out, GITHUB_STEP_SUMMARY: sum,
      INPUT_CONFIG_PATH: '.github/action-smoke/risky/.mcp.json', INPUT_FAIL_ON: 'review',
    } })
    assert.equal(res.status, 1)
    const o = readFileSync(out, 'utf8')
    assert.match(o, /^exit-code=1$/m); assert.match(o, /^block-count=2$/m); assert.match(o, /^review-count=4$/m)
    assert.match(o, /^summary=airlock scan: 1 config .* FAIL \(fail-on=review\)$/m)
    const s = readFileSync(sum, 'utf8')
    assert.match(s, /## 🛡 airlock — MCP config audit/); assert.match(s, /\*\*FAIL\*\*/); assert.match(s, /\| `\.github\/action-smoke\/risky\/\.mcp\.json` \| `installer` \|/); assert.match(s, /unguarded-server/)
    assert.match(res.stdout, /^::error file=\.github\/action-smoke\/risky\/\.mcp\.json,title=airlock pipe-to-shell \(installer\)::/m)
    assert.match(res.stdout, /^::warning file=\.github\/action-smoke\/risky\/\.mcp\.json,title=airlock unguarded-server \(filesystem\)::/m)

    // report-only(fail-on=none) 는 block 도 warning 주석만 단다
    writeFileSync(out, '')
    const report = runCli(['scan'], { env: {
      GITHUB_ACTIONS: 'true', GITHUB_OUTPUT: out, GITHUB_STEP_SUMMARY: sum,
      INPUT_CONFIG_PATH: '.github/action-smoke/risky/.mcp.json', INPUT_FAIL_ON: 'none',
    } })
    assert.equal(report.status, 0)
    assert.match(report.stdout, /^::warning file=.*title=airlock secret-literal \(database\)::/m)
    assert.doesNotMatch(report.stdout, /^::error /m)
    assert.match(readFileSync(out, 'utf8'), /^exit-code=0$/m)
  } finally { rmSync(dir, { recursive: true, force: true }) }
})

// ── action.yml 정적 계약(Marketplace 요건) ──────────────────────────────────────────────

test('action.yml — Marketplace metadata, inputs/outputs and composite wiring', () => {
  const yml = readFileSync(join(HERE, 'action.yml'), 'utf8')
  const name = (yml.match(/^name:\s*'?(.+?)'?\s*$/m) || [])[1] || ''
  const desc = (yml.match(/^description:\s*'?(.+?)'?\s*$/m) || [])[1] || ''
  assert.ok(name.length > 0 && name.length <= 125, `name length ${name.length}`)
  assert.ok(desc.length > 0 && desc.length <= 125, `description length ${desc.length}`)
  assert.match(yml, /^branding:\s*$/m)
  assert.match(yml, /icon:\s*'shield'/)
  assert.match(yml, /color:\s*'(blue|white|yellow|green|orange|red|purple|gray-dark)'/)
  for (const input of ['config-path', 'fail-on', 'policy-path']) assert.match(yml, new RegExp(`^  ${input}:\\s*$`, 'm'), input)
  for (const output of ['exit-code', 'summary', 'block-count', 'review-count']) assert.match(yml, new RegExp(`^  ${output}:\\s*$`, 'm'), output)
  assert.match(yml, /using:\s*'composite'/)
  assert.match(yml, /run:\s*node "\$\{\{ github\.action_path \}\}\/airlock\.mjs" scan/)
  assert.match(yml, /default:\s*'review'/)
})
