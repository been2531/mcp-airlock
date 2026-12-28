#!/usr/bin/env node
// airlock 버전 일치 검사 (로컬 전용, 게시·머지 행동 없음)
// 정본은 package.json version 하나. 나머지 표면이 어긋나면 fail-closed(exit 1).
// 사용: node check-version-consistency.mjs <repoDir> [--npm-latest X.Y.Z]
//        [--require-server-json] [--require-published] [--json]
// exit: 0 일치 / 1 불일치·역행 위험 / 2 사용법·필수 파일 부재·파싱 실패
import { readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';

const SEMVER = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
export function cmpSemver(a, b) {
  const pa = a.split('-')[0].split('.').map(Number);
  const pb = b.split('-')[0].split('.').map(Number);
  for (let i = 0; i < 3; i++) if (pa[i] !== pb[i]) return pa[i] < pb[i] ? -1 : 1;
  return 0;
}

export function checkRepo(dir, opts = {}) {
  const problems = [], warnings = [], surfaces = {};
  const read = (rel) => {
    const p = join(dir, rel);
    return existsSync(p) ? readFileSync(p, 'utf8') : null;
  };
  const pkgRaw = read('package.json');
  if (pkgRaw === null) return { ok: false, fatal: 'package.json 없음', problems, warnings, surfaces };
  let pkg;
  try { pkg = JSON.parse(pkgRaw); } catch { return { ok: false, fatal: 'package.json 파싱 실패', problems, warnings, surfaces }; }
  const canon = pkg.version;
  surfaces['package.json'] = canon ?? null;
  if (!canon || !SEMVER.test(canon)) {
    return { ok: false, fatal: `package.json version 비정상: ${canon}`, problems, warnings, surfaces };
  }
  const expect = (label, value) => {
    surfaces[label] = value;
    if (value !== canon) problems.push(`${label}=${value} != package.json=${canon}`);
  };

  // server.json (MCP 레지스트리 정본 표면)
  const serverRaw = read('server.json');
  if (serverRaw === null) {
    (opts.requireServerJson ? problems : warnings).push('server.json 없음');
  } else {
    let server;
    try { server = JSON.parse(serverRaw); } catch { problems.push('server.json 파싱 실패'); server = null; }
    if (server) {
      expect('server.json:version', server.version ?? null);
      (server.packages ?? []).forEach((p, i) => expect(`server.json:packages[${i}].version`, p.version ?? null));
      if (!server.packages?.length) warnings.push('server.json packages 비어 있음');
    }
  }

  // README unpkg 핀
  const readme = read('README.md');
  if (readme === null) warnings.push('README.md 없음');
  else {
    const pins = [...readme.matchAll(/mcp-airlock@(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)/g)].map(m => m[1]);
    surfaces['README.md:unpkg-pins'] = pins;
    if (!pins.length) warnings.push('README.md에 mcp-airlock@버전 핀 없음');
    for (const pin of new Set(pins)) if (pin !== canon) problems.push(`README.md 핀 @${pin} != package.json=${canon}`);
  }

  // .mcp.json (repo-root MCP client/directory config) — mcp-airlock@x.y.z 핀
  const mcp = read('.mcp.json');
  if (mcp !== null) {
    const pins = [...mcp.matchAll(/mcp-airlock@(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)/g)].map(m => m[1]);
    surfaces['.mcp.json:airlock-pins'] = pins;
    if (!pins.length) warnings.push('.mcp.json에 mcp-airlock@버전 핀 없음');
    for (const pin of new Set(pins)) if (pin !== canon) problems.push(`.mcp.json 핀 @${pin} != package.json=${canon}`);
  }

  // airlock.mjs serverInfo version
  const main = read('airlock.mjs');
  if (main !== null) {
    const m = main.match(/serverInfo\s*:\s*\{[^}]*version\s*:\s*['"]([^'"]+)['"]/);
    if (m) expect('airlock.mjs:serverInfo.version', m[1]);
    else warnings.push('airlock.mjs serverInfo version 못 찾음');
  }

  // publish 워크플로의 하드코딩 버전 (드리프트·역행의 근원)
  for (const rel of ['.github/workflows/publish-mcp.yml', '.github/workflows/publish.yml']) {
    const yml = read(rel);
    if (yml === null) continue;
    const hard = [...yml.matchAll(/(?<![\w.@/-])(\d+\.\d+\.\d+)(?![\w.-])/g)].map(m => m[1]);
    surfaces[`${rel}:hardcoded`] = [...new Set(hard)];
    for (const v of new Set(hard)) {
      if (v !== canon) problems.push(`${rel} 하드코딩 ${v} != package.json=${canon} (실행 시 레지스트리 역행 위험)`);
      else warnings.push(`${rel}에 버전 ${v} 하드코딩 — package.json에서 읽도록 바꿀 것`);
    }
  }

  // npm latest 대조: 레포가 뒤처지면 publish 시 역행
  if (opts.npmLatest) {
    if (!SEMVER.test(opts.npmLatest)) problems.push(`--npm-latest 비정상: ${opts.npmLatest}`);
    else {
      surfaces['npm:latest'] = opts.npmLatest;
      const c = cmpSemver(canon, opts.npmLatest);
      if (c < 0) problems.push(`레포 ${canon} < npm latest ${opts.npmLatest} — 이 상태로 publish하면 역행`);
      else if (c > 0 && opts.requirePublished) problems.push(`레포 ${canon} > npm latest ${opts.npmLatest} — 미게시`);
      else if (c > 0) warnings.push(`레포 ${canon} > npm latest ${opts.npmLatest} (미게시 릴리스로 추정)`);
    }
  }
  return { ok: problems.length === 0, canon, problems, warnings, surfaces };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const args = process.argv.slice(2);
  const dir = args.find(a => !a.startsWith('--'));
  const val = (flag) => { const i = args.indexOf(flag); return i >= 0 ? args[i + 1] : undefined; };
  if (!dir) { console.error('사용법: node check-version-consistency.mjs <repoDir> [--npm-latest X.Y.Z] [--require-server-json] [--require-published] [--json]'); process.exit(2); }
  const r = checkRepo(dir, {
    npmLatest: val('--npm-latest'),
    requireServerJson: args.includes('--require-server-json'),
    requirePublished: args.includes('--require-published'),
  });
  if (args.includes('--json')) console.log(JSON.stringify(r, null, 2));
  else {
    if (r.fatal) console.error(`FATAL: ${r.fatal}`);
    for (const [k, v] of Object.entries(r.surfaces)) console.log(`  ${k}: ${JSON.stringify(v)}`);
    for (const w of r.warnings) console.log(`WARN: ${w}`);
    for (const p of r.problems) console.error(`FAIL: ${p}`);
    console.log(r.ok && !r.fatal ? `OK: 전 표면 ${r.canon} 일치` : 'NG: 버전 불일치 — publish 금지');
  }
  process.exit(r.fatal ? 2 : r.ok ? 0 : 1);
}
