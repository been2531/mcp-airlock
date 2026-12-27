// ─── airlock/scan — MCP config audit (static · deterministic · zero-dep) ──────────────
// `mcp-airlock scan`(CLI)와 GitHub Action(been2531/mcp-airlock) 뒤의 스캐너.
// 저장소 안 MCP 서버 설정(.mcp.json, .cursor/mcp.json, .vscode/mcp.json …)을 읽어
//   1) 서버가 airlock 으로 감싸졌는가 ................ unguarded-server (review)
//   2) 실행 패키지/이미지가 버전 핀됐는가 ........... unpinned-package (review)
//   3) 기존 policy.mjs 규칙에 걸리는가 ............. policy rule id (block | review)
//      — 시크릿 리터럴, curl|sh, 시크릿 파일 접근, 파괴적 명령 등 30+ 규칙 재사용
//   4) env 에 평문 시크릿이 박혀 있는가 ........... plaintext-secret-env (review)
//   5) 원격 URL 이 평문 http 인가 ................. insecure-transport (review)
// 를 판정한다. 판정 엔진은 policy.mjs evaluate 그대로 — no LLM · 결정론 · 네트워크 없음.
import * as fs from 'node:fs'
import * as path from 'node:path'
import { evaluate, DEFAULT_POLICY, loadPolicyFile, loadKernelPolicy } from './policy.mjs'

export const SCAN_SCHEMA = 'mcp-airlock/scan/v1'
export const FAIL_ON_VALUES = ['block', 'review', 'none']
export const SEVERITY_RANK = { review: 1, block: 2 }

// 설정이 없으면 이 위치를 자동으로 찾는다(저장소 루트 기준, 상대경로).
export const KNOWN_CONFIG_PATHS = [
  '.mcp.json',
  '.cursor/mcp.json',
  '.vscode/mcp.json',
  '.windsurf/mcp.json',
  '.gemini/settings.json',
  'mcp.json',
  'claude_desktop_config.json',
]
const WALK_BASENAMES = new Set(['mcp.json', '.mcp.json', 'claude_desktop_config.json', 'mcp_settings.json'])
const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'coverage', 'vendor', '.venv'])

// ── JSONC → JSON (주석·후행 쉼표 제거; 문자열 안은 건드리지 않는다) ─────────────────────
export function stripJsonc(text) {
  const s = String(text ?? '').replace(/^\uFEFF/, '')
  let out = ''
  let i = 0
  let inStr = false
  while (i < s.length) {
    const c = s[i]
    const n = s[i + 1]
    if (inStr) {
      out += c
      if (c === '\\') { out += n ?? ''; i += 2; continue }
      if (c === '"') inStr = false
      i++; continue
    }
    if (c === '"') { inStr = true; out += c; i++; continue }
    if (c === '/' && n === '/') { while (i < s.length && s[i] !== '\n') i++; continue }
    if (c === '/' && n === '*') { i += 2; while (i < s.length && !(s[i] === '*' && s[i + 1] === '/')) i++; i = Math.min(s.length, i + 2); continue }
    if (c === ',') {
      let j = i + 1
      while (j < s.length && /\s/.test(s[j])) j++
      if (s[j] === '}' || s[j] === ']') { i++; continue }
    }
    out += c; i++
  }
  return out
}

// ── 서버 목록 추출: Claude/Cursor `mcpServers` · VS Code/Windsurf `servers` ─────────────
export function extractServers(doc) {
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return null
  for (const key of ['mcpServers', 'servers', 'mcp_servers']) {
    const v = doc[key]
    if (v && typeof v === 'object' && !Array.isArray(v)) return { key, servers: Object.entries(v) }
  }
  return null
}

// ── 경로 해석: 파일 · 디렉터리 · 글롭(`*`, `**`, `?`) ──────────────────────────────────
export function globToRegExp(pattern) {
  const g = String(pattern).replace(/\\/g, '/').replace(/^\.\//, '')
  let re = ''
  for (let i = 0; i < g.length; i++) {
    const c = g[i]
    if (c === '*') {
      if (g[i + 1] === '*') {
        if (g[i + 2] === '/') { re += '(?:.*/)?'; i += 2 } else { re += '.*'; i += 1 }
      } else re += '[^/]*'
    } else if (c === '?') re += '[^/]'
    else re += c.replace(/[.+^${}()|[\]\\]/g, '\\$&')
  }
  return new RegExp('^' + re + '$')
}

function walkAbs(baseDir, depth = 0, acc = []) {
  if (depth > 6) return acc
  let ents
  try { ents = fs.readdirSync(baseDir, { withFileTypes: true }) } catch { return acc }
  for (const e of ents) {
    const full = path.join(baseDir, e.name)
    if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name)) walkAbs(full, depth + 1, acc) }
    else if (e.isFile()) acc.push(full)
  }
  return acc
}

export function resolveConfigs(entries = [], cwd = process.cwd()) {
  const files = []
  const errors = []
  // cwd 안이면 상대경로, 밖(절대경로 지정)이면 절대경로로 표시한다.
  const display = (abs) => {
    const r = path.relative(cwd, abs).replace(/\\/g, '/')
    return r && !r.startsWith('..') && !path.isAbsolute(r) ? r : abs.replace(/\\/g, '/')
  }
  const add = (abs) => {
    const rel = display(abs)
    if (rel && !files.includes(rel)) files.push(rel)
  }
  const list = (entries || []).map((e) => String(e || '').trim()).filter(Boolean)
  if (!list.length) {
    for (const rel of KNOWN_CONFIG_PATHS) if (fs.existsSync(path.join(cwd, rel))) add(path.resolve(cwd, rel))
    return { files, errors }
  }
  for (const entry of list) {
    const abs = path.resolve(cwd, entry)
    if (/[*?]/.test(entry)) {
      const absPat = abs.replace(/\\/g, '/').replace(/^([A-Za-z]:)/, (m) => m.toLowerCase())
      const segs = absPat.split('/')
      const firstGlob = segs.findIndex((s) => /[*?]/.test(s))
      const baseDir = segs.slice(0, firstGlob).join('/') || '/'
      const re = globToRegExp(absPat.replace(/^([A-Za-z]:)/, (m) => m.toLowerCase()))
      for (const full of walkAbs(baseDir)) if (re.test(full.replace(/\\/g, '/').replace(/^([A-Za-z]:)/, (m) => m.toLowerCase()))) add(full)
      continue
    }
    let st = null
    try { st = fs.statSync(abs) } catch { st = null }
    if (!st) { errors.push(`config-path not found: ${entry}`); continue }
    if (st.isDirectory()) {
      for (const full of walkAbs(abs)) {
        const base = path.posix.basename(full.replace(/\\/g, '/'))
        if (WALK_BASENAMES.has(base) || full.replace(/\\/g, '/').endsWith('.gemini/settings.json')) add(full)
      }
      continue
    }
    add(abs)
  }
  return { files, errors }
}

// ── 커맨드 세그먼트: `mcp-airlock -- <server>` 의 `--` 뒤 실제 서버 명령까지 내려간다 ────
export function isAirlockToken(t) {
  if (typeof t !== 'string') return false
  return /(^|[\\/])mcp-airlock(@[^\\/]*)?$/i.test(t) || /(^|[\\/])airlock(@[^\\/]*)?$/i.test(t) || /(^|[\\/])airlock\.mjs$/i.test(t)
}

export function splitCommandSegments(tokens) {
  const segs = []
  let cur = tokens.slice()
  for (let guard = 0; guard < 8 && cur.length; guard++) {
    segs.push(cur)
    const i = cur.indexOf('--')
    if (i < 0 || i >= cur.length - 1) break
    if (!cur.slice(0, i).some(isAirlockToken)) break   // 일반 CLI 의 `--` 구분자는 내려가지 않는다
    cur = cur.slice(i + 1)
  }
  return segs
}

function positionals(tokens, valueFlags = []) {
  const out = []
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i]
    if (t === '--') break
    if (valueFlags.includes(t)) { i++; continue }
    if (t.startsWith('-')) continue
    out.push(t)
  }
  return out
}

function flagValue(tokens, names) {
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i]
    if (t === '--') break
    if (names.includes(t)) return tokens[i + 1] ?? null
    for (const n of names) if (t.startsWith(n + '=')) return t.slice(n.length + 1)
  }
  return null
}

const DOCKER_RUN_VALUE_FLAGS = ['-e', '--env', '-v', '--volume', '-p', '--publish', '--name', '-w', '--workdir', '--entrypoint', '--network', '--net', '-u', '--user', '--add-host', '-l', '--label', '--platform', '--mount', '--env-file', '--cap-add', '--cap-drop', '--restart', '-m', '--memory', '--cpus', '--hostname', '-h', '--pull', '--log-driver', '--log-opt', '--device', '--tmpfs', '--ulimit', '--security-opt', '--pid', '--ipc', '--shm-size', '--expose', '--link', '--stop-signal', '--health-cmd', '--runtime', '--gpus']

/** 한 커맨드 세그먼트가 실행하는 패키지/이미지 목록. 모르는 러너면 빈 배열. */
export function runnerSpecs(seg) {
  const base = path.basename(String(seg[0] || '')).toLowerCase().replace(/\.(cmd|exe|bat)$/, '')
  const rest = seg.slice(1)
  const npmLike = (tokens, valueFlags) => {
    const pkg = flagValue(tokens, ['--package', '-p'])
    if (pkg) return [{ kind: 'npm', spec: pkg }]
    const pos = positionals(tokens, valueFlags)
    return pos.length ? [{ kind: 'npm', spec: pos[0] }] : []
  }
  if (['npx', 'bunx', 'pnpx'].includes(base)) return npmLike(rest, ['--call', '-c', '--shell', '--registry', '--userconfig', '--node-arg', '--prefix'])
  if (base === 'uvx') {
    const from = flagValue(rest, ['--from'])
    if (from) return [{ kind: 'npm', spec: from }]
    const pos = positionals(rest, ['--python', '-p', '--with', '--index'])
    return pos.length ? [{ kind: 'npm', spec: pos[0] }] : []
  }
  if (base === 'pipx' && rest[0] === 'run') {
    const tokens = rest.slice(1)
    const spec = flagValue(tokens, ['--spec']) || positionals(tokens, ['--python', '--pip-args'])[0]
    return spec ? [{ kind: 'npm', spec }] : []
  }
  if (base === 'uv' && rest[0] === 'tool' && rest[1] === 'run') {
    const tokens = rest.slice(2)
    const spec = flagValue(tokens, ['--from']) || positionals(tokens, ['--python', '--with', '--index'])[0]
    return spec ? [{ kind: 'npm', spec }] : []
  }
  if (base === 'pnpm' && rest[0] === 'dlx') {
    const pos = positionals(rest.slice(1), ['--package'])
    return pos.length ? [{ kind: 'npm', spec: pos[0] }] : []
  }
  if (base === 'yarn' && rest[0] === 'dlx') {
    const pos = positionals(rest.slice(1), ['--package'])
    return pos.length ? [{ kind: 'npm', spec: pos[0] }] : []
  }
  if (base === 'docker' || base === 'podman') {
    const runIdx = rest[0] === 'run' ? 0 : (rest[0] === 'container' && rest[1] === 'run' ? 1 : -1)
    if (runIdx >= 0) {
      const pos = positionals(rest.slice(runIdx + 1), DOCKER_RUN_VALUE_FLAGS)
      return pos.length ? [{ kind: 'docker', spec: pos[0] }] : []
    }
  }
  return []
}

/** npm 패키지 스펙이 정확한 버전으로 핀됐나. 로컬 경로/URL 스펙은 검사 대상 아님(applicable=false). */
export function isPinnedNpmSpec(spec) {
  if (typeof spec !== 'string' || !spec) return { applicable: false, pinned: false }
  if (/^(https?:|git\+|github:|gitlab:|bitbucket:|file:|\.{1,2}[\\/]|[\\/~]|[A-Za-z]:[\\/])/.test(spec)) return { applicable: false, pinned: false }
  if (spec.includes('#')) return { applicable: true, pinned: /#[0-9a-f]{7,40}$/i.test(spec) }
  let ver = null
  if (spec.startsWith('@')) { const i = spec.indexOf('@', 1); if (i > 0) ver = spec.slice(i + 1) }
  else { const i = spec.indexOf('@'); if (i > 0) ver = spec.slice(i + 1) }
  if (!ver) return { applicable: true, pinned: false }
  return { applicable: true, pinned: /^\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$/.test(ver) }
}

export function isPinnedDockerImage(image) {
  if (!image) return false
  if (image.includes('@sha256:')) return true
  const lastSlash = image.lastIndexOf('/')
  const colon = image.lastIndexOf(':')
  if (colon > lastSlash) { const tag = image.slice(colon + 1); return tag.length > 0 && tag !== 'latest' }
  return false
}

function isPlaceholder(v) {
  return /\$\{[^}]+\}/.test(v) || /^\$[A-Z_][A-Z0-9_]*$/.test(v) || /^<[^>]+>$/.test(v) || /^%[A-Za-z_][A-Za-z0-9_]*%$/.test(v)
}

const SECRET_KEY_RE = /(api[-_]?key|access[-_]?key|secret|token|password|passwd|passphrase|private[-_]?key|credential)/i
const NON_SECRET_VALUES = /^(true|false|none|null|enabled|disabled|debug|info|warn|warning|error)$/i

/** 서버 하나를 판정. findings: {severity, rule, config, server, message}[] */
export function analyzeServer(name, cfg, configRel, policy = DEFAULT_POLICY) {
  const findings = []
  const add = (severity, rule, message) => findings.push({ severity, rule, config: configRel, server: name, message })
  if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg)) { add('review', 'invalid-server', 'Server entry is not an object.'); return findings }
  if (cfg.disabled === true || cfg.enabled === false) return findings

  const command = typeof cfg.command === 'string' ? cfg.command : (Array.isArray(cfg.command) ? cfg.command.map(String).join(' ') : '')
  const args = Array.isArray(cfg.args) ? cfg.args.map(String) : []
  const tokens = [...(command ? [command] : []), ...args]
  const url = [cfg.url, cfg.serverUrl, cfg.httpUrl].find((u) => typeof u === 'string') || null

  if (!tokens.some(isAirlockToken)) {
    add('review', 'unguarded-server', 'Not wrapped by airlock — prefix the command with `mcp-airlock --` (stdio) or `mcp-airlock http --upstream <url>` (remote).')
  }

  if (tokens.length) {
    const unpinned = []
    for (const seg of splitCommandSegments(tokens)) {
      for (const s of runnerSpecs(seg)) {
        if (s.kind === 'docker') { if (!isPinnedDockerImage(s.spec)) unpinned.push(s.spec) }
        else { const r = isPinnedNpmSpec(s.spec); if (r.applicable && !r.pinned) unpinned.push(s.spec) }
      }
    }
    if (unpinned.length) {
      add('review', 'unpinned-package', `Unpinned package/image: ${[...new Set(unpinned)].join(', ')} — pin an exact version (pkg@x.y.z or @sha256 digest) to block silent supply-chain updates.`)
    }
  }

  // 기존 정책 엔진 판정(30+ 규칙) — 시크릿 리터럴(block), curl|sh(block), 시크릿 파일(review) 등
  const verdict = evaluate({ name, arguments: cfg }, policy)
  if (verdict.decision === 'block' || verdict.decision === 'review') {
    add(verdict.decision, verdict.rule || 'policy', verdict.reason || 'Policy violation')
  }

  // env 평문 시크릿 — 정책이 이미 block 한 값은 중복 보고하지 않는다
  if (cfg.env && typeof cfg.env === 'object' && !Array.isArray(cfg.env)) {
    for (const [k, raw] of Object.entries(cfg.env)) {
      if (typeof raw !== 'string') continue
      const v = raw.trim()
      if (!v || isPlaceholder(v)) continue
      if (!SECRET_KEY_RE.test(k)) continue
      if (v.length < 8 || /\s/.test(v) || NON_SECRET_VALUES.test(v)) continue
      if (evaluate({ name: '', arguments: { [k]: v } }, policy).decision === 'block') continue
      add('review', 'plaintext-secret-env', `env ${k} looks like a literal secret — use \${input:...} or an environment reference instead of committing the value.`)
    }
  }

  // 원격 URL 평문 http (루프백 제외 — 루프백은 정책 private-url 이 이미 review)
  if (url && /^http:\/\//i.test(url)) {
    const host = (url.match(/^http:\/\/([^/:?#]+)/i) || [])[1] || ''
    if (!/^(localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1\]|::1)$/i.test(host)) {
      add('review', 'insecure-transport', 'Remote MCP URL uses plaintext http:// — API keys in headers travel unencrypted; use https:// (or a local airlock http proxy).')
    }
  }
  return findings
}

/** 설정 텍스트 하나를 파싱해 서버별 판정. JSON 이 깨졌으면 throw(호출부가 invalid-config 처리). */
export function scanConfigText(text, configRel, policy = DEFAULT_POLICY) {
  const doc = JSON.parse(stripJsonc(text))
  const ex = extractServers(doc)
  const result = { config: configRel, format: ex ? ex.key : null, servers: 0, skipped: 0, guarded: 0, findings: [] }
  if (!ex) return result
  for (const [name, cfg] of ex.servers) {
    if (cfg && typeof cfg === 'object' && (cfg.disabled === true || cfg.enabled === false)) { result.skipped++; continue }
    result.servers++
    if (cfg && typeof cfg === 'object') {
      const cmd = typeof cfg.command === 'string' ? cfg.command : ''
      const args = Array.isArray(cfg.args) ? cfg.args.map(String) : []
      if ([...cmd ? [cmd] : [], ...args].some(isAirlockToken)) result.guarded++
    }
    result.findings.push(...analyzeServer(name, cfg, configRel, policy))
  }
  return result
}

function errorResult(message, failOn) {
  return {
    schema: SCAN_SCHEMA, ok: false, exitCode: 2, failOn, status: 'ERROR',
    summary: `airlock scan: ERROR — ${message}`,
    counts: { configs: 0, servers: 0, guarded: 0, skipped: 0, block: 0, review: 0 },
    configs: [], findings: [], errors: [message],
  }
}

/** 스캔 실행. exitCode: 0 통과 / 1 fail-on 이상 발견 / 2 사용법·정책·경로 오류. */
export async function runScan(opts = {}) {
  const cwd = opts.cwd || process.cwd()
  const failOn = String(opts.failOn || 'review').toLowerCase()
  if (!FAIL_ON_VALUES.includes(failOn)) return errorResult(`invalid fail-on '${opts.failOn}' (expected: ${FAIL_ON_VALUES.join(' | ')})`, failOn)
  let policy
  try {
    const custom = opts.policyPath ? loadPolicyFile(path.resolve(cwd, opts.policyPath)) : []
    policy = [...custom, ...(await loadKernelPolicy(DEFAULT_POLICY))]
  } catch (e) {
    return errorResult(`cannot load policy${opts.policyPath ? ` ${opts.policyPath}` : ''}: ${(e && e.message) || e}`, failOn)
  }
  const { files, errors } = resolveConfigs(opts.configPaths || [], cwd)
  if (errors.length) return errorResult(errors.join('; '), failOn)

  const configs = []
  const findings = []
  let servers = 0, guarded = 0, skipped = 0
  for (const rel of files) {
    configs.push(rel)
    let text
    try { text = fs.readFileSync(path.resolve(cwd, rel), 'utf8') } catch (e) {
      findings.push({ severity: 'block', rule: 'invalid-config', config: rel, server: null, message: `cannot read config: ${(e && e.message) || e}` })
      continue
    }
    try {
      const r = scanConfigText(text, rel, policy)
      servers += r.servers; guarded += r.guarded; skipped += r.skipped; findings.push(...r.findings)
    } catch (e) {
      findings.push({ severity: 'block', rule: 'invalid-config', config: rel, server: null, message: `cannot parse config JSON: ${(e && e.message) || e}` })
    }
  }
  findings.sort((a, b) => (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0))

  const block = findings.filter((f) => f.severity === 'block').length
  const review = findings.filter((f) => f.severity === 'review').length
  const threshold = failOn === 'block' ? 2 : failOn === 'review' ? 1 : Infinity
  const exitCode = findings.some((f) => (SEVERITY_RANK[f.severity] || 0) >= threshold) ? 1 : 0
  const status = exitCode ? 'FAIL' : (failOn === 'none' && findings.length ? 'REPORT' : 'PASS')
  const cfgWord = `${configs.length} config${configs.length === 1 ? '' : 's'}`
  const summary = configs.length === 0
    ? `airlock scan: 0 MCP configs found · ${status} (fail-on=${failOn})`
    : `airlock scan: ${cfgWord} · ${servers} server${servers === 1 ? '' : 's'} · ${guarded}/${servers} guarded · ${block} block · ${review} review · ${status} (fail-on=${failOn})`
  return {
    schema: SCAN_SCHEMA, ok: exitCode === 0, exitCode, failOn, status, summary,
    counts: { configs: configs.length, servers, guarded, skipped, block, review },
    configs, findings, errors: [],
  }
}

// ── 렌더링 ────────────────────────────────────────────────────────────────────────────
export function renderScanReport(result) {
  const lines = [result.summary]
  for (const f of result.findings) lines.push(`  [${f.severity}] ${f.rule} · ${f.config}${f.server ? ` · server ${f.server}` : ''} — ${f.message}`)
  for (const e of result.errors || []) lines.push(`  ${e}`)
  return lines.join('\n')
}

function mdCell(s) { return String(s ?? '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ') }

export function renderStepSummary(result) {
  const c = result.counts
  const lines = ['## 🛡 airlock — MCP config audit', '']
  lines.push('| configs | servers | guarded | block | review | result |', '| ---: | ---: | ---: | ---: | ---: | --- |')
  lines.push(`| ${c.configs} | ${c.servers} | ${c.guarded} | ${c.block} | ${c.review} | **${result.status}** (fail-on=\`${result.failOn}\`) |`)
  if (result.errors?.length) lines.push('', `**ERROR** — ${mdCell(result.errors.join('; '))}`)
  if (result.findings.length) {
    lines.push('', '| severity | rule | config | server | finding |', '| --- | --- | --- | --- | --- |')
    for (const f of result.findings) lines.push(`| ${f.severity === 'block' ? '**block**' : 'review'} | \`${f.rule}\` | \`${mdCell(f.config)}\` | ${f.server ? '`' + mdCell(f.server) + '`' : '—'} | ${mdCell(f.message)} |`)
  } else if (!result.errors?.length) {
    lines.push('', 'No findings — every MCP server config is airlocked and pinned. ✅')
  }
  lines.push('', '<sub>airlock scan · deterministic · zero-dep</sub>')
  return lines.join('\n') + '\n'
}

// ── CLI (`mcp-airlock scan`) + GitHub Action 글루 ──────────────────────────────────────
export const SCAN_USAGE = `Usage: mcp-airlock scan [paths...] [--config-path <p>] [--fail-on block|review|none] [--policy <file>] [--json]
  paths / --config-path   MCP config file, directory, or glob (repeatable / newline-separated).
                          Default: auto-discover ${KNOWN_CONFIG_PATHS.join(', ')}
  --fail-on               Lowest finding severity that exits 1: block | review | none (default: review)
  --policy <file>         Custom airlock policy JSON (runs before built-ins; default: $AIRLOCK_POLICY)
  --json                  Print the full result as JSON
  GitHub Action env: INPUT_CONFIG_PATH, INPUT_FAIL_ON, INPUT_POLICY_PATH — also writes
  GITHUB_OUTPUT (exit-code, summary, block-count, review-count), GITHUB_STEP_SUMMARY and annotations.`

function splitList(v) {
  return String(v || '').split(/[\n,]+/).map((s) => s.trim()).filter(Boolean)
}

function escapeData(s) { return String(s ?? '').replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A') }
function escapeProp(s) { return escapeData(s).replace(/:/g, '%3A').replace(/,/g, '%2C') }

function writeGithubOutput(result, env) {
  const f = env.GITHUB_OUTPUT
  if (!f) return
  const lines = [
    `exit-code=${result.exitCode}`,
    `summary=${String(result.summary).replace(/\r?\n/g, ' ')}`,
    `block-count=${result.counts.block}`,
    `review-count=${result.counts.review}`,
  ]
  fs.appendFileSync(f, lines.join('\n') + '\n')
}

function writeAnnotations(result, env) {
  if (env.GITHUB_ACTIONS !== 'true') return
  for (const f of result.findings) {
    // report-only(fail-on=none) 에서는 block 도 error 주석을 달지 않는다 — 작업을 실패시키지 않으니까
    const level = f.severity === 'block' && result.failOn !== 'none' ? 'error' : 'warning'
    const title = escapeProp(`airlock ${f.rule}${f.server ? ` (${f.server})` : ''}`)
    const props = [`file=${escapeProp(f.config)}`, `title=${title}`].join(',')
    console.log(`::${level} ${props}::${escapeData(f.message)}`)
  }
  for (const e of result.errors || []) console.log(`::error title=${escapeProp('airlock scan')}::${escapeData(e)}`)
}

/** `airlock scan` CLI 진입 — 종료 코드를 돌려준다(0/1/2). */
export async function scanCli(argv = [], env = process.env, cwd = process.cwd()) {
  const opts = {
    failOn: env.INPUT_FAIL_ON || 'review',
    cliPaths: [],
    envPaths: splitList(env.INPUT_CONFIG_PATH),
    policyPath: env.INPUT_POLICY_PATH || env.AIRLOCK_POLICY || '',
    json: false,
  }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--json') { opts.json = true; continue }
    if (a === '--help' || a === '-h') { console.error(SCAN_USAGE); return 0 }
    let flag = a
    let val
    const eq = a.indexOf('=')
    if (a.startsWith('--') && eq > 0) { flag = a.slice(0, eq); val = a.slice(eq + 1) }
    if (flag === '--config-path' || flag === '--fail-on' || flag === '--policy' || flag === '--policy-path') {
      if (val === undefined) {
        val = argv[++i]
        if (val === undefined) { console.error(`airlock scan: ${flag} needs a value\n${SCAN_USAGE}`); return 2 }
      }
      if (flag === '--config-path') opts.cliPaths.push(...splitList(val))
      else if (flag === '--fail-on') opts.failOn = val
      else opts.policyPath = val
      continue
    }
    if (a.startsWith('-')) { console.error(`airlock scan: unknown option ${a}\n${SCAN_USAGE}`); return 2 }
    opts.cliPaths.push(a)
  }
  const configPaths = opts.cliPaths.length ? opts.cliPaths : opts.envPaths
  const result = await runScan({ cwd, configPaths, failOn: opts.failOn, policyPath: opts.policyPath })
  const gh = env.GITHUB_ACTIONS === 'true' || !!env.GITHUB_OUTPUT
  try { writeGithubOutput(result, env) } catch (e) { console.error(`airlock scan: cannot write GITHUB_OUTPUT — ${(e && e.message) || e}`) }
  if (env.GITHUB_STEP_SUMMARY) { try { fs.appendFileSync(env.GITHUB_STEP_SUMMARY, renderStepSummary(result)) } catch { /* best-effort */ } }
  if (opts.json) console.log(JSON.stringify(result, null, 2))
  else if (result.exitCode === 2) console.error(result.summary)
  else if (gh) console.log(result.summary)
  else console.log(renderScanReport(result))
  if (gh && !opts.json) writeAnnotations(result, env)
  return result.exitCode
}
