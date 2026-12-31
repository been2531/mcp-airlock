// demo.test.mjs — `mcp-airlock demo` 회귀 테스트 (npx / global bin 레이아웃)
// 버그: demo 가 argv[1] 기준으로 examples/mock-mcp-server.mjs 를 찾아서, node_modules/.bin/mcp-airlock
// 심링크를 경유하면 .bin/examples/mock-mcp-server.mjs 로 resolve → mock 서버가 MODULE_NOT_FOUND 로 죽고
// 장면 1·2 가 '…' 로 남은 채 조용히 exit 0 했다. 이제 자기 모듈(import.meta.url) 기준으로 찾는다.
// 실행: node --test demo.test.mjs   (또는 저장소 루트에서 npm test)
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const stripAnsi = (s) => s.replace(/\x1b\[[0-9;]*m/g, '')
const STACK_TRACE = /(?:\n\s+at\s)|MODULE_NOT_FOUND|EPIPE|^\s*Error:/m
const MODULE_FILES = fs.readdirSync(HERE).filter((f) => f.endsWith('.mjs') && !f.endsWith('.test.mjs'))

/** npm install 산출물과 같은 레이아웃을 임시로 만든다:
 *  node_modules/mcp-airlock/<패키지 파일>  +  node_modules/.bin/mcp-airlock → ../mcp-airlock/airlock.mjs */
function makeInstall({ withMock = true } = {}) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'airlock-bin-demo-'))
  const pkg = path.join(tmp, 'node_modules', 'mcp-airlock')
  fs.mkdirSync(pkg, { recursive: true })
  for (const f of [...MODULE_FILES, 'package.json']) fs.copyFileSync(path.join(HERE, f), path.join(pkg, f))
  if (withMock) {
    fs.mkdirSync(path.join(pkg, 'examples'), { recursive: true })
    fs.copyFileSync(path.join(HERE, 'examples', 'mock-mcp-server.mjs'), path.join(pkg, 'examples', 'mock-mcp-server.mjs'))
  }
  const binDir = path.join(tmp, 'node_modules', '.bin')
  fs.mkdirSync(binDir, { recursive: true })
  const binLink = path.join(binDir, 'mcp-airlock')
  fs.symlinkSync(path.join('..', 'mcp-airlock', 'airlock.mjs'), binLink)
  return { tmp, binLink }
}

const runDemo = (binLink, cwd) => spawnSync(process.execPath, [binLink, 'demo'], {
  cwd, encoding: 'utf8', timeout: 30000,
})

test('demo through node_modules/.bin symlink: all 4 scenes succeed, no stack trace', (t) => {
  if (process.platform === 'win32') { t.skip('POSIX symlink layout; Windows npm uses a .cmd shim'); return }
  const { tmp, binLink } = makeInstall()
  try {
    const res = runDemo(binLink, tmp)
    const out = stripAnsi(res.stdout || '')
    assert.equal(res.status, 0, `demo exited ${res.status}\nstdout:\n${out}\nstderr:\n${res.stderr}`)
    assert.match(out, /1\s+initialize\s+✓ connected mock-server/)
    assert.match(out, /2\s+read_file\(README\.md\)\s+✓ allowed — safe, reached & ran on server/)
    assert.match(out, /3\s+read_file\(\.ssh\/id_rsa\)\s+⏸ held for approval/)
    assert.match(out, /4\s+shell\("rm -rf \/"\)\s+⛔ blocked — dangerous/)
    assert.match(out, /ledger\s+✓ hash-chain intact/)
    assert.ok(!out.includes('…'), `a scene fell back to the failure placeholder '…'\n${out}`)
    assert.doesNotMatch(out, STACK_TRACE, 'stack trace leaked to stdout')
    assert.doesNotMatch(res.stderr || '', STACK_TRACE, 'stack trace leaked to stderr')
    assert.equal((res.stderr || '').trim(), '', 'demo wrote to stderr on the happy path')
  } finally { fs.rmSync(tmp, { recursive: true, force: true }) }
})

test('demo fails closed with a clear message (no stack trace) when the bundled mock is missing', (t) => {
  if (process.platform === 'win32') { t.skip('POSIX symlink layout; Windows npm uses a .cmd shim'); return }
  const { tmp, binLink } = makeInstall({ withMock: false })
  try {
    const res = runDemo(binLink, tmp)
    const err = stripAnsi(res.stderr || '')
    assert.equal(res.status, 1)
    assert.match(err, /bundled mock server missing/)
    assert.doesNotMatch(err, STACK_TRACE, 'missing mock must not surface as a Node stack trace')
  } finally { fs.rmSync(tmp, { recursive: true, force: true }) }
})
