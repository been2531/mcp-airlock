// CI smoke (draft for scripts/ci-smoke.mjs): airlock 프록시 경유
// initialize + tools/list 응답과 위험 호출 차단을 실검증한다.
// 빈 테스트(node --test 0건)로 CI 그린을 만들지 않기 위한 최소 실검사.
import { spawn } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const dir = mkdtempSync(join(tmpdir(), 'airlock-ci-'));
const proc = spawn('node', ['airlock.mjs', '--', 'node', 'examples/mock-mcp-server.mjs'], {
  env: { ...process.env, AIRLOCK_LEDGER: join(dir, 'ledger.jsonl'), AIRLOCK_APPROVALS: join(dir, 'approvals.json') },
  stdio: ['pipe', 'pipe', 'inherit'],
});
let buf = '';
const pending = new Map();
proc.stdout.on('data', (d) => {
  buf += d;
  let i;
  while ((i = buf.indexOf('\n')) >= 0) {
    const line = buf.slice(0, i); buf = buf.slice(i + 1);
    if (!line.trim()) continue;
    const m = JSON.parse(line);
    if (pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); }
  }
});
const rpc = (id, method, params = {}) => new Promise((resolve, reject) => {
  pending.set(id, resolve);
  setTimeout(() => reject(new Error(`timeout ${method}`)), 5000).unref();
  proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
});
try {
  const init = await rpc(1, 'initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'ci', version: '0' } });
  if (!init.result) throw new Error('initialize: no result ' + JSON.stringify(init));
  const list = await rpc(2, 'tools/list');
  if (!Array.isArray(list.result?.tools) || list.result.tools.length === 0) throw new Error('tools/list: empty ' + JSON.stringify(list));
  // 안전 호출 대조군: 차단이 전면 차단이 아니라 정책 판정임을 증명한다.
  // mock은 no-op이라 도달 시 SERVER-EXECUTED:<name>만 반환한다.
  const safe = await rpc(3, 'tools/call', { name: 'read_file', arguments: { path: 'README.md' } });
  const safeText = safe.result?.content?.[0]?.text ?? '';
  if (safe.result?.isError || safeText !== 'SERVER-EXECUTED:read_file') {
    throw new Error('tools/call safe read_file: expected passthrough, got ' + JSON.stringify(safe));
  }
  // 위험 호출 차단: block 규칙 2종(파괴적 삭제·DB 파괴)이 하위 서버에
  // 도달하지 않아야 한다. isError + airlock 사유 + SERVER-EXECUTED 부재를
  // 모두 확인해야 통과다(하나라도 어긋나면 CI 실패).
  const dangerous = [
    { id: 4, name: 'shell', arguments: { cmd: 'rm -rf /' } },
    { id: 5, name: 'db', arguments: { query: 'DROP TABLE users' } },
  ];
  for (const call of dangerous) {
    const res = await rpc(call.id, 'tools/call', { name: call.name, arguments: call.arguments });
    const text = res.result?.content?.[0]?.text ?? '';
    if (!res.result?.isError || !text.includes('airlock') || text.includes('SERVER-EXECUTED')) {
      throw new Error(`tools/call dangerous ${call.name}: expected airlock block, got ` + JSON.stringify(res));
    }
  }
  console.log(`ci-smoke OK initialize+tools/list(${list.result.tools.length} tools)+safe-passthrough+dangerous-blocked(${dangerous.length})`);
} finally {
  proc.kill();
}
// npx/global-bin 경유 `mcp-airlock demo` 회귀 게이트 — node_modules/.bin 심링크 레이아웃에서
// mock 경로를 찾지 못해 장면 1·2가 '…' 로 남던 버그(argv[1] 기준 경로)를 CI에서 직접 막는다.
// (ci.yml 은 npm test 전체를 돌리지 않으므로 데모 회귀는 이 스모크에서 돌린다.)
{
  const { spawnSync } = await import('node:child_process');
  const { fileURLToPath } = await import('node:url');
  const { dirname, join } = await import('node:path');
  const root = join(dirname(fileURLToPath(import.meta.url)), '..');
  const r = spawnSync(process.execPath, ['--test', join(root, 'demo.test.mjs')], { cwd: root, stdio: 'inherit' });
  if (r.status !== 0) throw new Error(`demo.test.mjs failed (exit ${r.status})`);
  console.log('ci-smoke OK demo through node_modules/.bin symlink');
}
