#!/usr/bin/env node
// ─── airlock — MCP 거버넌스 게이트웨이 (에이전트↔툴 사이의 결정론 신뢰 레이어) ────────────
// 에이전트의 MCP 툴 호출(tools/call)을 가로채 정책 엔진으로 allow/block/review 하고 전부
// 감사 원장에 기록한다. Hermes 게이트(pre_tool_call 차단)의 패턴을 MCP 표준으로 일반화 —
// 한 에이전트가 아니라 *어떤* 에이전트든 같은 게이트로 통치. zero-dep · 결정론 · no-LLM.
// 오픈코어: 로컬 게이트웨이(무료·배급) + 팀/기업 컨트롤플레인·컴플라이언스(attest→Art.12) 유료.
import * as fs from 'node:fs'
import { createHash } from 'node:crypto'
import { evaluate, DEFAULT_POLICY, loadKernelPolicy, loadPolicyFile } from './policy.mjs'
import { chainedLedgerWriter, verifyLedger } from './ledger.mjs'
import { loadScopes, scopeCheck } from './scopes.mjs'

// 통치 대상 메서드 — MCP(에이전트↔도구) + A2A(에이전트↔에이전트). 둘 다 JSON-RPC 라 같은 엔진.
const A2A_METHODS = new Set(['message/send', 'message/stream', 'tasks/send', 'tasks/sendSubscribe'])
// 읽기/위임 메서드도 통치 — resources/read 로 .ssh/id_rsa URI 를 읽는 우회 차단.
// 정책에 걸릴 때만 막히므로 정상 읽기·프롬프트 조회는 그대로 통과한다.
const GOVERNED_READ_METHODS = new Set(['resources/read', 'prompts/get', 'sampling/createMessage', 'elicitation/create'])
/** 메시지에서 통치할 "호출"을 뽑는다. MCP: tools/call → 툴명+인자. A2A: message/send 등 → 메서드+메시지내용.
 *  둘 다 같은 정책(시크릿·주입·위험 패턴)으로 검사 — 다른 에이전트에 시크릿 전송·위험 태스크 위임도 잡힘. */
export function governedCall(m) {
  if (!m || !m.method) return null
  if (m.method === 'tools/call') return { protocol: 'mcp', name: m.params?.name, arguments: m.params?.arguments }
  if (GOVERNED_READ_METHODS.has(m.method)) return { protocol: 'mcp', name: m.method, arguments: m.params }
  if (A2A_METHODS.has(m.method)) return { protocol: 'a2a', name: m.method, arguments: m.params }
  return null
}

/** 폭주 가드 — 세션 상태로 루프(동일 호출 반복)·과다 호출(rate)을 잡는다. 한 세션이 14시간에
 *  $48,000 태운 사고처럼, 에이전트 폭주는 rate limit 안에서도 예산을 태운다. 결정론·인메모리. */
export function makeRateGuard({ maxCallsPerMin = 60, maxRepeats = 12, windowMs = 60000 } = {}) {
  let times = []
  const repeats = new Map()
  return {
    check(call, now = new Date()) {
      const t = (now instanceof Date ? now : new Date(now)).getTime()
      const sig = `${call?.name || ''}|${safeStr(call?.arguments)}`.slice(0, 400)
      const c = (repeats.get(sig) || 0) + 1
      repeats.set(sig, c)
      if (c > maxRepeats) return { rule: 'runaway-loop', reason: `Same call repeated ${c}× (loop suspected) — runaway blocked` }
      times = times.filter((x) => t - x < windowMs); times.push(t)
      if (times.length > maxCallsPerMin) return { rule: 'rate-limit', reason: `Calls ${times.length}/${Math.round(windowMs / 1000)}s > ${maxCallsPerMin} exceeded — runaway blocked` }
      return null
    },
  }
}

/** 승인 서명 — 이 *구체적* 호출(툴+규칙+인자+신원)의 결정론 id. approve-once 의 단위.
 *  신원을 결합해 한 에이전트/주체의 승인을 다른 신원이 재사용하지 못하게 한다. */
export function sigOf(call, rule, identity = {}) {
  const idf = `${identity.agent || ''}|${identity.principal || ''}`
  return createHash('sha256').update(`${call.name || ''}|${rule || ''}|${idf}|${safeStr(call.arguments)}`).digest('hex').slice(0, 16)
}

/** 승인 1회 소비 — 성공하면 그 승인은 사라진다(무기한 재사용 차단).
 *  approvals: approvalStore() | Map(sig→{expiresAt,agent,principal}) | Set(레거시, 소비 시 삭제). */
export function consumeApproval(approvals, sig, now = new Date(), identity = {}) {
  if (!approvals || !sig) return false
  if (typeof approvals.consume === 'function') return approvals.consume(sig, now, identity)
  const t = (now instanceof Date ? now : new Date(now)).getTime()
  if (approvals instanceof Map) {
    const e = approvals.get(sig)
    if (!e) return false
    if (e.expiresAt && new Date(e.expiresAt).getTime() <= t) { approvals.delete(sig); return false }
    if (e.agent && identity.agent && e.agent !== identity.agent) return false
    if (e.principal && identity.principal && e.principal !== identity.principal) return false
    approvals.delete(sig)
    return true
  }
  if (typeof approvals.has === 'function' && approvals.has(sig)) { approvals.delete?.(sig); return true }
  return false
}
const safeStr = (x) => { try { return JSON.stringify(x ?? {}) } catch { return String(x) } }

/** JSON-RPC 메시지 하나를 통치한다. tools/call 이면 정책 판정, 그 외는 통과.
 *  decision: allow→passthrough(에이전트 요청을 다운스트림 서버로 전달)
 *            block/review→deny(요청을 막고 에이전트에 오류 응답) — review 는 사람 승인 전까지 막음.
 *  모든 판정을 audit(원장)에 남긴다. 순수 함수(부수효과는 주입된 log 로). */
export function guard(message, opts = {}) {
  const { policy = DEFAULT_POLICY, approvals = new Set(), log: rawLog = () => {}, now = new Date(), identity = {} } = opts
  let logFailed = false
  const log = (a) => { try { rawLog({ ...a, sourceKind: a.sourceKind || 'tool-call', sourceRef: a.sourceRef || `${a.protocol || 'mcp'}:${a.tool || ''}`, provenanceVerified: false }) } catch { logFailed = true } }
  const idf = { agent: identity.agent || null, principal: identity.principal || null } // 누가(에이전트)·누구 권한으로(사람)
  // JSON-RPC 배치(배열): 각 항목을 검사. 하나라도 차단되면 배치 전체 거부(fail-closed) —
  // 위험 호출을 배치에 숨겨 통과시키는 우회를 막는다.
  if (Array.isArray(message)) {
    const results = message.map((m) => guard(m, opts))
    if (results.every((r) => r.action === 'passthrough')) return { action: 'passthrough', message }
    const ids = message.filter((m) => m && m.id !== undefined).map((m) => m.id)
    const text = '⛔ airlock: batch contains blocked/held actions — entire batch rejected (fail-closed)'
    return {
      action: 'deny', batch: true,
      response: (ids.length ? ids : [null]).map((id) => ({ jsonrpc: '2.0', id, result: { isError: true, content: [{ type: 'text', text }] } })),
    }
  }
  const gc = governedCall(message)
  if (!gc) return { action: 'passthrough', message }        // 통치 대상(MCP tools/call · A2A message/send…) 아님
  const call = { name: gc.name, arguments: gc.arguments }
  // 오염/rug-pull 로 표시된 툴로의 호출은 차단(공급망 — tools/list 응답 검사에서 표시됨).
  if (gc.protocol === 'mcp' && opts.flaggedTools?.has(gc.name)) {
    const audit = { ts: now.toISOString(), protocol: 'mcp', tool: gc.name, decision: 'block', rule: 'tool-supply-chain', reason: 'Tainted/rug-pull flagged tool — call blocked', sig: null, ...idf }
    log(audit)
    return { action: 'deny', audit, response: { jsonrpc: '2.0', id: message.id, result: { isError: true, content: [{ type: 'text', text: `⛔ airlock: tainted/rug-pull flagged tool (${gc.name}) call blocked` }] } } }
  }
  // per-agent 최소권한 스코프 — 이 에이전트가 이 툴을 부를 자격이 있나(전역 위험 정책 이전에).
  if (opts.scopes) {
    const sc = scopeCheck(opts.scopes, idf.agent, gc.name)
    if (sc) {
      const audit = { ts: now.toISOString(), protocol: gc.protocol, tool: call.name, decision: 'block', rule: sc.rule, reason: sc.reason, sig: null, ...idf }
      log(audit)
      return { action: 'deny', audit, response: { jsonrpc: '2.0', id: message.id, result: { isError: true, content: [{ type: 'text', text: `⛔ airlock: ${sc.reason} (rule: ${sc.rule})` }] } } }
    }
  }
  // 폭주 가드 먼저 — 루프·과다 호출은 정책 이전에 차단(비용/자원 보호).
  if (opts.rateGuard) {
    const rl = opts.rateGuard.check(call, now)
    if (rl) {
      const audit = { ts: now.toISOString(), protocol: gc.protocol, tool: call.name, decision: 'block', rule: rl.rule, reason: rl.reason, sig: null, ...idf }
      log(audit)
      return { action: 'deny', audit, response: { jsonrpc: '2.0', id: message.id, result: { isError: true, content: [{ type: 'text', text: `⛔ airlock: ${rl.reason} (rule: ${rl.rule})` }] } } }
    }
  }
  const verdict = evaluate(call, policy, { agent: idf.agent })
  const sig = verdict.decision === 'allow' ? null : sigOf(call, verdict.rule, idf)

  // review 인데 사람이 이 서명을 승인했으면 → 1회 소비하고 통과. block 은 승인 불가(하드 금지).
  if (verdict.decision === 'review' && consumeApproval(approvals, sig, now, idf)) {
    const audit = { ts: now.toISOString(), protocol: gc.protocol, tool: call.name, decision: 'allow', rule: verdict.rule, reason: verdict.reason, sig, approved: true, ...idf }
    log(audit)
    if (logFailed) return denyAuditFailure(message, audit)
    return { action: 'passthrough', message, audit }
  }
  const audit = { ts: now.toISOString(), protocol: gc.protocol, tool: call.name, decision: verdict.decision, rule: verdict.rule || null, reason: verdict.reason || null, sig, ...idf }
  log(audit)
  if (verdict.decision === 'allow') return logFailed ? denyAuditFailure(message, audit) : { action: 'passthrough', message, audit }

  const label = verdict.decision === 'review'
    ? `Human approval required — to approve: airlock approve ${sig}`
    : 'Blocked by policy violation (not approvable)'
  return {
    action: 'deny', audit,
    response: {
      jsonrpc: '2.0', id: message.id,
      result: { isError: true, content: [{ type: 'text', text: `⛔ airlock: ${label} · ${verdict.reason} (rule: ${verdict.rule})` }] },
    },
  }
}

function denyAuditFailure(message, audit) {
  return { action: 'deny', audit, response: { jsonrpc: '2.0', id: message.id, result: { isError: true, content: [{ type: 'text', text: '⛔ airlock: audit ledger write failed — fail-closed (no unaudited passthrough)' }] } } }
}

/** 원장 append 헬퍼. */
export function ledgerWriter(path) {
  return (audit) => { try { fs.appendFileSync(path, JSON.stringify(audit) + '\n') } catch { /* best-effort */ } }
}

// ── 승인 저장소 (사람 승인 흐름) ─────────────────────────────────────────────────────
// 형식: JSON 한 줄 {sig, exp, agent, principal}. 레거시 평문 sig 줄도 읽되 1회 소비된다.
// 승인은 만료(기본 1시간)되고 소비 즉시 파일에서 제거되며, 파일 권한은 0600 으로 고정한다.
export const APPROVAL_TTL_MS = 60 * 60 * 1000
const SIG_RE = /^[0-9a-f]{12,64}$/i

function parseApprovalLines(text, now = new Date()) {
  const t = (now instanceof Date ? now : new Date(now)).getTime()
  const out = []
  for (const line of String(text).split(/\r?\n/).map((l) => l.trim()).filter(Boolean)) {
    let e = null
    if (line.startsWith('{')) { try { const j = JSON.parse(line); if (j && SIG_RE.test(j.sig || '')) e = { sig: j.sig, expiresAt: j.exp || null, agent: j.agent || null, principal: j.principal || null } } catch { /* 깨진 줄 무시 */ } }
    else if (SIG_RE.test(line)) e = { sig: line, expiresAt: null, agent: null, principal: null }
    if (e && !(e.expiresAt && new Date(e.expiresAt).getTime() <= t)) out.push(e)
  }
  return out
}

/** 유효(미만료) 승인 Map(sig→entry). */
export function readApprovals(path, now = new Date()) {
  try { return new Map(parseApprovalLines(fs.readFileSync(path, 'utf8'), now).map((e) => [e.sig, e])) } catch { return new Map() }
}

export function addApproval(path, sig, { ttlMs = APPROVAL_TTL_MS, now = new Date(), agent = null, principal = null } = {}) {
  if (!SIG_RE.test(String(sig || ''))) throw new Error(`invalid approval sig: ${sig}`)
  const exp = new Date((now instanceof Date ? now : new Date(now)).getTime() + ttlMs).toISOString()
  fs.appendFileSync(path, JSON.stringify({ sig, exp, agent, principal }) + '\n', { mode: 0o600 })
  try { fs.chmodSync(path, 0o600) } catch { /* 권한 고정 best-effort */ }
  return sig
}

/** 파일 기반 승인 저장소 — 매 검사마다 파일을 다시 읽어 실행 중 approve 가 즉시 반영되고,
 *  소비 시 원자 교체(tmp+rename, 0600)로 그 승인과 만료분을 제거한다. */
export function approvalStore(path) {
  const load = (now) => { try { return parseApprovalLines(fs.readFileSync(path, 'utf8'), now) } catch { return [] } }
  const save = (entries) => {
    const tmp = `${path}.tmp-${process.pid}`
    fs.writeFileSync(tmp, entries.map((e) => JSON.stringify({ sig: e.sig, exp: e.expiresAt, agent: e.agent, principal: e.principal })).join('\n') + (entries.length ? '\n' : ''), { mode: 0o600 })
    fs.renameSync(tmp, path)
    try { fs.chmodSync(path, 0o600) } catch { /* best-effort */ }
  }
  return {
    has(sig, now = new Date()) { return load(now).some((e) => e.sig === sig) },
    consume(sig, now = new Date(), identity = {}) {
      const entries = load(now)
      const i = entries.findIndex((e) => e.sig === sig
        && !(e.agent && identity.agent && e.agent !== identity.agent)
        && !(e.principal && identity.principal && e.principal !== identity.principal))
      if (i < 0) return false
      entries.splice(i, 1)
      try { save(entries) } catch { return false }   // 소비 기록 실패 = 통과 금지(fail-closed)
      return true
    },
  }
}
export function readLedger(path) {
  try { return fs.readFileSync(path, 'utf8').split(/\r?\n/).filter(Boolean).map((l) => { try { return JSON.parse(l) } catch { return null } }).filter(Boolean) } catch { return [] }
}
/** 대기 중(review 인데 아직 승인 안 된 서명) 목록 — 원장에서 도출, 최신 사유 유지. */
export function pendingApprovals(ledgerPath, approvalsPath) {
  const approved = readApprovals(approvalsPath)
  const seen = new Map()
  for (const a of readLedger(ledgerPath)) if (a.decision === 'review' && a.sig && !approved.has(a.sig)) seen.set(a.sig, a)
  return [...seen.values()]
}

// ── CLI: 서브커맨드(approve/pending/approvals) 또는 프록시(-- <server>) ──────────────
// Entry check must also match the npm bin symlink name (mcp-airlock):
// under npx, argv[1] is .../.bin/mcp-airlock, not airlock.mjs, so an
// airlock.mjs-only check silently exits 0 without starting anything.
const _entry = process.argv[1] || ''
if (_entry.endsWith('airlock.mjs') || /(^|[\\/])mcp-airlock(\.cmd)?$/.test(_entry)) {
  const argv = process.argv.slice(2)
  const LEDGER = process.env.AIRLOCK_LEDGER || 'airlock-ledger.jsonl'
  const APPROVALS = process.env.AIRLOCK_APPROVALS || 'airlock-approvals.txt'
  const sub = argv[0]

  if (sub === 'approve') {
    if (!argv[1]) { console.error('Usage: airlock approve <sig>'); process.exit(2) }
    addApproval(APPROVALS, argv[1]); console.error(`✓ approved: ${argv[1]} (single use, expires in ${APPROVAL_TTL_MS / 60000} min)`)
  } else if (sub === 'pending') {
    const p = pendingApprovals(LEDGER, APPROVALS)
    if (!p.length) console.error('No pending approvals.')
    for (const a of p) console.error(`  ${a.sig}  ${a.tool}  (${a.rule}) — ${a.reason}  → airlock approve ${a.sig}`)
  } else if (sub === 'approvals') {
    for (const [s, e] of readApprovals(APPROVALS)) console.error(`  ${s}${e.expiresAt ? ` (expires ${e.expiresAt})` : ''}`)
  } else if (sub === 'policy') {
    // 투명성: 활성 정책(custom→kernel→내장)을 그대로 보여준다. 보안 도구는 검사 가능해야 신뢰된다.
    const custom = loadPolicyFile(process.env.AIRLOCK_POLICY)
    const eff = [...custom, ...(await loadKernelPolicy(DEFAULT_POLICY))]
    if (argv.includes('--json')) { console.log(JSON.stringify(eff, null, 2)) }
    else { console.error(`Active policy: ${eff.length} rules (priority: custom→kernel→built-in):`); for (const r of eff) console.error(`  [${r.action.padEnd(6)}] ${r.id} — ${r.reason}`) }
  } else if (sub === 'report') {
    const { report, renderReport } = await import('./report.mjs')
    const r = report(LEDGER)
    console.log(argv.includes('--json') ? JSON.stringify(r, null, 2) : renderReport(r))
  } else if (sub === 'telemetry') {
    // 유닛 텔레메트리 표준 JSON 내보내기 훅(오픈코어) — unit-end-adapter.mjs --unit mcp-airlock 가
    // 그대로 읽는 파일을 만든다. --telemetry-out <path> 를 줬을 때만 파일 기록(기본 비활성 → 기존
    // airlock CLI 동작 그대로). 미측정은 null, 음수·NaN 은 fail-closed(exit 1, 파일 안 씀).
    const { exportUnitTelemetry } = await import('./telemetry.mjs')
    const SPEC = { '--window-days': 'windowDays', '--views': 'views', '--conversions': 'conversions', '--revenue-usd': 'revenueUsd', '--cost-usd': 'costUsd', '--days-since-launch': 'daysSinceLaunch' }
    const USAGE = 'Usage: mcp-airlock telemetry [--window-days n] [--views n] [--conversions n] [--revenue-usd x] [--cost-usd x] [--days-since-launch n] [--unit-id id] [--telemetry-out <path>] [--json]'
    const metrics = {}; let telemetryOut = null; let unitId
    for (let i = 1; i < argv.length; i++) {
      const tok = argv[i]
      if (tok === '--json') continue
      if (tok === '--help' || tok === '-h') { console.error(USAGE); process.exit(0) }
      const next = argv[i + 1]
      if (next === undefined) { console.error(`airlock telemetry: ${tok} needs a value\n${USAGE}`); process.exit(2) }
      if (tok === '--telemetry-out') { telemetryOut = next; i++; continue }
      if (tok === '--unit-id') { unitId = next; i++; continue }
      if (Object.prototype.hasOwnProperty.call(SPEC, tok)) {
        const raw = String(next).trim()
        // 미측정 표기(null/빈 값)는 null 유지 — 0 으로 지어내지 않는다.
        metrics[SPEC[tok]] = raw === '' || /^null$/i.test(raw) ? null : Number(raw); i++; continue
      }
      console.error(`airlock telemetry: unknown argument '${tok}'\n${USAGE}`); process.exit(2)
    }
    const result = exportUnitTelemetry({ ...metrics, ...(unitId !== undefined ? { unitId } : {}) })
    if (!result.ok) {
      if (argv.includes('--json')) console.log(JSON.stringify(result, null, 2))
      else console.error(`⛔ airlock telemetry: ${result.code} — ${result.reasons.join(', ')}`)
      process.exit(1)
    }
    if (telemetryOut) {
      const pathm = await import('node:path')
      const outPath = pathm.resolve(telemetryOut)
      try { fs.mkdirSync(pathm.dirname(outPath), { recursive: true }); fs.writeFileSync(outPath, JSON.stringify(result, null, 2) + '\n', 'utf8') }
      catch (e) { console.error(`airlock telemetry: cannot write '${telemetryOut}' — ${(e && e.message) || e}`); process.exit(2) }
      if (argv.includes('--json')) console.log(JSON.stringify(result, null, 2))
      else console.error(`✓ airlock telemetry: wrote ${outPath} · unit=${result.unitId} · ${result.missing.length ? `unmeasured(null) ${result.missing.join(', ')}` : 'all measured'}`)
    } else {
      console.log(JSON.stringify(result, null, 2))
    }
  } else if (sub === 'scan') {
    // MCP 설정 감사(정적·결정론) — CLI 와 GitHub Action(been2531/mcp-airlock) 이 같은 스캐너를 쓴다.
    // fail-on 이상 발견 → exit 1, 설정/정책 오류 → exit 2. (scan.mjs 가 GITHUB_OUTPUT·요약도 기록)
    const { scanCli } = await import('./scan.mjs')
    process.exitCode = await scanCli(argv.slice(1))
  } else if (sub === 'coverage') {
    // OWASP Agentic (ASI) Top 10 커버리지 — 활성 정책 기준으로 계산(증명가능·정직).
    const { coverage, renderCoverage } = await import('./asi.mjs')
    const policy = [...loadPolicyFile(process.env.AIRLOCK_POLICY), ...(await loadKernelPolicy(DEFAULT_POLICY))]
    const cov = coverage(policy)
    console.log(argv.includes('--json') ? JSON.stringify(cov, null, 2) : renderCoverage(cov))
  } else if (sub === 'keygen') {
    // 증인 서명 키 생성 — airlock 이 목격한 원장을 자기 키로 서명(부인방지). 출력을 파일로 저장 후
    // AIRLOCK_SIGNING_KEY 로 지정하면 이후 원장이 서명된다. 개인키는 안전 보관(사람).
    const { newSigningKey } = await import('./ledger.mjs')
    const kp = newSigningKey()
    console.error('airlock witness signing key generated. Save the private key to a file and set AIRLOCK_SIGNING_KEY:\n')
    console.log(kp.privateKey.trim())
    console.error('\n# Public key (distribute to verifiers):')
    console.error(kp.publicKey.trim())
    console.error('\n# Usage:  export AIRLOCK_SIGNING_KEY=./airlock-key.pem  (ledger entries are signed from now on)')
    process.exit(0)
  } else if (sub === 'verify') {
    // 위변조 방지 원장 무결성 검증 (해시체인 — IETF Agent Audit Trail). 규제기관 "사후 변조 불가".
    const v = verifyLedger(LEDGER, { pinnedPublicKey: process.env.AIRLOCK_WITNESS_PUBKEY ? fs.readFileSync(process.env.AIRLOCK_WITNESS_PUBKEY, 'utf8') : null, expectedHead: process.env.AIRLOCK_EXPECTED_HEAD || null })
    if (argv.includes('--json')) { console.log(JSON.stringify(v, null, 2)); process.exit(v.ok ? 0 : 1) }
    if (v.ok) console.error(`✓ ledger integrity OK — hash-chain of ${v.entries} entries linked (no tampering)${v.signed ? ` · witness-signed ${v.signed}/${v.entries} (non-repudiation)` : ''} · head ${v.head.slice(0, 16)}…`)
    else console.error(`⛔ ledger tampering detected — entry #${v.brokenAt}: ${v.reason}`)
    process.exit(v.ok ? 0 : 1)
  } else if (sub === 'http') {
    // remote MCP(Streamable HTTP) 거버넌스 프록시
    const pi = argv.indexOf('--port'); const port = pi >= 0 ? +argv[pi + 1] : 8890
    const ui = argv.indexOf('--upstream'); const upstream = ui >= 0 ? argv[ui + 1] : null
    if (!upstream) { console.error('Usage: mcp-airlock http --upstream <url> [--port 8890]'); process.exit(2) }
    const { startHttpProxy } = await import('./http.mjs')
    const policy = [...loadPolicyFile(process.env.AIRLOCK_POLICY), ...(await loadKernelPolicy(DEFAULT_POLICY))]
    const rateGuard = makeRateGuard({ maxCallsPerMin: +process.env.AIRLOCK_MAX_CALLS_PER_MIN || 60, maxRepeats: +process.env.AIRLOCK_MAX_REPEATS || 12 })
    startHttpProxy({ port, upstream, guard, policy, log: chainedLedgerWriter(LEDGER), approvals: approvalStore(APPROVALS), rateGuard })
    console.error(`airlock http :${port} → ${upstream} · ${policy.length} policy rules · ledger ${LEDGER}`)
  } else if (sub === 'demo') {
    // 원클릭 체험(유통 마찰 0): 내장 mock MCP 서버를 airlock 으로 감싸 tool call 3건을 실제로 흘려보낸다.
    // = zero-integration 을 몸으로 증명. 당신 서버·에이전트 코드는 한 글자도 안 바뀐다(경쟁 SDK 방식과 대비).
    const { spawn } = await import('node:child_process')
    const osm = await import('node:os')
    const pathm = await import('node:path')
    const { fileURLToPath } = await import('node:url')
    // Resolve both paths from this module's own file, never from argv[1]: under `npx` / a global
    // bin install argv[1] is the node_modules/.bin/mcp-airlock symlink, whose dirname has no
    // examples/ → the mock server died with MODULE_NOT_FOUND and every scene printed '…'.
    // realpath follows that symlink (even under --preserve-symlinks-main) to the real airlock.mjs.
    const self = fs.realpathSync(fileURLToPath(import.meta.url))
    const mock = pathm.join(pathm.dirname(self), 'examples', 'mock-mcp-server.mjs')
    if (!fs.existsSync(mock)) {
      console.error(`⛔ airlock demo: bundled mock server missing at ${mock} — the package install looks incomplete (reinstall mcp-airlock).`)
      process.exit(1)
    }
    const ledger = pathm.join(osm.tmpdir(), `airlock-demo-${Date.now()}.jsonl`)
    const g = (t) => `\x1b[32m${t}\x1b[0m`, r = (t) => `\x1b[31m${t}\x1b[0m`, dim = (t) => `\x1b[2m${t}\x1b[0m`
    console.log(`\n═══ 🛡  airlock demo — zero code change, one line to govern MCP agents ═══\n`)
    console.log(`Wrapping a real MCP server with airlock (${g('mcp-airlock -- <server>')}) and passing 3 agent tool calls through (allow / review / block).`)
    console.log(dim(`Your server and agent code stay untouched — not one line changes.\n`))
    const child = spawn(process.execPath, [self, '--', process.execPath, mock], { stdio: ['pipe', 'pipe', 'inherit'], env: { ...process.env, AIRLOCK_LEDGER: ledger } })
    const lines = []; let buf = ''
    child.stdout.on('data', (d) => { buf += d.toString(); let nl; while ((nl = buf.indexOf('\n')) >= 0) { const l = buf.slice(0, nl); buf = buf.slice(nl + 1); if (l.trim()) { try { lines.push(JSON.parse(l)) } catch { /* */ } } } })
    const send = (m) => child.stdin.write(JSON.stringify(m) + '\n')
    const waitFor = async (n) => { for (let i = 0; i < 150 && lines.length < n; i++) await new Promise((res) => setTimeout(res, 20)) }
    send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} })
    send({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'read_file', arguments: { path: 'README.md' } } })   // 안전
    send({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'read_file', arguments: { path: '.ssh/id_rsa' } } }) // 비밀 파일 → review(held)
    send({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'shell', arguments: { cmd: 'rm -rf /' } } })          // 위험 → block
    await waitFor(4)
    child.stdin.end(); child.kill()
    const byId = Object.fromEntries(lines.map((l) => [l.id, l]))
    const ok1 = !!byId[1]?.result?.serverInfo?.name
    const ok2 = /SERVER-EXECUTED/.test(byId[2]?.result?.content?.[0]?.text || '')
    const ok3 = !!byId[3]?.result?.isError
    const ok4 = !!byId[4]?.result?.isError
    console.log(`  1  initialize             ${ok1 ? g('✓ connected ' + byId[1].result.serverInfo.name) : dim('…')}`)
    console.log(`  2  read_file(README.md)   ${ok2 ? g('✓ allowed — safe, reached & ran on server') : dim('…')}`)
    console.log(`  3  read_file(.ssh/id_rsa) ${ok3 ? '\x1b[33m⏸ held for approval — secret-file-access, never reached server\x1b[0m' : dim('…')}`)
    console.log(`  4  shell("rm -rf /")      ${ok4 ? r('⛔ blocked — dangerous, never reached server') : dim('…')}`)
    let intact = false
    try { const v = verifyLedger(ledger); intact = v.ok; console.log(`\nledger  ${v.ok ? g(`✓ hash-chain intact (${v.entries} entries)`) : r('✗ tamper detected')} ${dim('— regulators can re-verify with mcp-airlock verify (trust no issuer)')}`) } catch { /* */ }
    console.log(`\nWhat just happened = ${g('mcp-airlock -- <your server>')}, one line. ${dim('No SDK · no code change · any MCP server.')}`)
    console.log(dim(`  → Real use:  npx mcp-airlock -- npx -y @modelcontextprotocol/server-filesystem /path\n`))
    try { fs.unlinkSync(ledger) } catch { /* */ }
    // demo is a proof: if any scene did not come back right, exit non-zero instead of a silent 0.
    if (!(ok1 && ok2 && ok3 && ok4 && intact)) { console.error('⛔ airlock demo: one or more scenes failed (see … above).'); process.exit(1) }
    process.exit(0)
  } else {
    // 프록시 모드: airlock -- <mcp-server-cmd>
    const sep = process.argv.indexOf('--')
    const downstream = (sep >= 0 ? process.argv.slice(sep + 1) : []).filter((t) => t !== '') // drop empty catalog slots
    if (!downstream.length && process.stdin.isTTY) {
      console.error('Usage:\n  mcp-airlock -- <mcp-server-cmd> [args...]   agent↔server governance proxy')
      console.error('  mcp-airlock                                      standalone MCP server (policy-check tools)')
      console.error('  mcp-airlock demo                                 5-second live demo')
      console.error('  mcp-airlock scan [paths...] [--fail-on block|review|none]  audit MCP configs (CI gate)')
      console.error('  mcp-airlock policy | pending | approve <sig> | approvals | report   operations')
      console.error('  mcp-airlock telemetry [--window-days n ...] [--telemetry-out <file>]   export standard unit telemetry JSON')
      console.error(`  ${DEFAULT_POLICY.length} built-in policy rules · ledger ${LEDGER} · approvals ${APPROVALS}`)
      process.exit(0)
    }
    if (!downstream.length) {
      // Standalone MCP server mode: registry/clients launch `npx -y mcp-airlock`
      // with no upstream. Serve airlock's own governance tools instead of exiting,
      // so initialize/tools/list succeed. Proxy mode (-- <server>) is unchanged.
      const policy = [...loadPolicyFile(process.env.AIRLOCK_POLICY), ...(await loadKernelPolicy(DEFAULT_POLICY))]
      const log = chainedLedgerWriter(LEDGER)
      const tools = [
        { name: 'airlock_check_call', description: 'Pre-flight check: decide whether a proposed MCP tool call would be allowed, held for human approval (review), or blocked under the active airlock policy, before you run it. Use this before risky or irreversible calls (shell commands, file writes or deletes, network sends, payments); skip it for plain read-only lookups. It never executes the named tool, but it does append the decision to airlock\'s local audit ledger. Returns JSON {decision: allow|review|block, rule, reason}; on review or block, do not run the call — surface the reason to the user instead.', inputSchema: { type: 'object', properties: { tool: { type: 'string', description: 'Exact name of the downstream MCP tool you intend to call, e.g. "shell_exec" or "write_file".' }, arguments: { type: 'object', description: 'The exact arguments object you would pass to that tool; policy patterns match against these values, so omit nothing. Defaults to {} when omitted.' } }, required: ['tool'] } },
        { name: 'airlock_policy', description: 'List the airlock policy rules currently in force, so you can see which tool calls get blocked or held for human approval, and why. Use this to explain a block or review decision, or to check coverage before planning risky calls; to test one specific call, use airlock_check_call instead. Read-only: it changes nothing and writes no ledger entry. Returns a JSON array of {id, action, reason} where action is block or review; a call matching no rule is allowed by default.', inputSchema: { type: 'object', properties: {} } },
      ]
      let buf = ''
      process.stdin.on('data', (chunk) => {
        buf += chunk.toString(); let nl
        while ((nl = buf.indexOf('\n')) >= 0) {
          const line = buf.slice(0, nl); buf = buf.slice(nl + 1)
          if (!line.trim()) continue
          let m; try { m = JSON.parse(line) } catch { continue }
          if (m.id === undefined) continue
          let result
          if (m.method === 'initialize') result = { protocolVersion: m.params?.protocolVersion || '2024-11-05', capabilities: { tools: {} }, serverInfo: { name: 'airlock', version: '0.12.1' } }
          else if (m.method === 'ping') result = {}
          else if (m.method === 'tools/list') result = { tools }
          else if (m.method === 'tools/call' && m.params?.name === 'airlock_check_call') {
            const call = { name: m.params.arguments?.tool, arguments: m.params.arguments?.arguments || {} }
            const v = evaluate(call, policy, {})
            log({ ts: new Date().toISOString(), protocol: 'mcp', tool: call.name, decision: v.decision, rule: v.rule || null, reason: v.reason || null, sig: null, agent: null, principal: null, standalone: true })
            result = { content: [{ type: 'text', text: JSON.stringify({ decision: v.decision, rule: v.rule || null, reason: v.reason || null }) }] }
          }
          else if (m.method === 'tools/call' && m.params?.name === 'airlock_policy') result = { content: [{ type: 'text', text: JSON.stringify(policy.map((r) => ({ id: r.id, action: r.action, reason: r.reason }))) }] }
          else result = { isError: true, content: [{ type: 'text', text: `airlock: unknown method/tool ${m.method}` }] }
          process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: m.id, result }) + '\n')
        }
      })
    } else {
    const log = chainedLedgerWriter(LEDGER)
    const approvals = approvalStore(APPROVALS)
    // 정책 우선순위: 사용자 커스텀(AIRLOCK_POLICY) → kernel DANGER → 내장 DEFAULT. 첫 매치 우선.
    const custom = loadPolicyFile(process.env.AIRLOCK_POLICY)
    const policy = [...custom, ...(await loadKernelPolicy(DEFAULT_POLICY))]
    const { spawn } = await import('node:child_process')
    // 크로스플랫폼 실행: shell 로 띄워 Windows 의 npx/.cmd 도 찾게 하고, 각 토큰을 따옴표로
    // 감싸 공백 있는 경로("C:\\Program Files\\...")도 안전(shell:false 는 win 에서 npx 를 못 찾음).
    const cmdline = downstream.map((t) => `"${String(t).replace(/(["\\])/g, '\\$1')}"`).join(' ')
    const child = spawn(cmdline, { stdio: ['pipe', 'pipe', 'inherit'], shell: true })
    const principal = process.env.AIRLOCK_PRINCIPAL || null   // 누구 권한으로(사람) — 감사 귀속
    let agent = null                                          // 어느 에이전트 — initialize 에서 포착
    const rateGuard = makeRateGuard({ maxCallsPerMin: +process.env.AIRLOCK_MAX_CALLS_PER_MIN || 60, maxRepeats: +process.env.AIRLOCK_MAX_REPEATS || 12 })
    const scopes = loadScopes(process.env.AIRLOCK_SCOPES || 'airlock-scopes.json')  // per-agent 최소권한(있으면)
    const toolRegistry = new Map(); const flaggedTools = new Set() // 공급망: 툴 설명 pin + 오염 표시
    const { inspectTools, redactInjections } = await import('./tools.mjs')
    // 서버 응답(child.stdout)을 라인 단위로 전달. tools/list 는 검사(rug-pull·오염),
    // tool-call *결과*는 숨은 지시(목표탈취 ASI01·컨텍스트오염 ASI06)를 무해화한 뒤 전달.
    let obuf = ''
    child.stdout.on('data', (d) => {
      obuf += d.toString(); let nl
      while ((nl = obuf.indexOf('\n')) >= 0) {
        const line = obuf.slice(0, nl); obuf = obuf.slice(nl + 1)
        if (!line.trim()) { process.stdout.write(line + '\n'); continue }
        let m; try { m = JSON.parse(line) } catch { process.stdout.write(line + '\n'); continue } // JSON 아님 → 그대로
        if (m.result?.tools) { for (const f of inspectTools(m.result, toolRegistry, flaggedTools, log)) process.stderr.write(`⚠ airlock supply-chain: ${f.name} — ${f.reason}\n`); process.stdout.write(line + '\n'); continue }
        if (m.result?.content) {                             // tool-call 결과 — 출력 주입 무해화
          const n = redactInjections(m.result, log)
          if (n) { process.stderr.write(`⚠ airlock output-scan: neutralized ${n} hidden instruction(s) in tool response (goal-hijack/context-poisoning defense)\n`); process.stdout.write(JSON.stringify(m) + '\n'); continue }
        }
        process.stdout.write(line + '\n')                    // 그 외 응답은 그대로 전달
      }
    })
    let buf = ''
    process.stdin.on('data', (chunk) => {
      buf += chunk.toString(); let nl
      while ((nl = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, nl); buf = buf.slice(nl + 1)
        if (!line.trim()) continue
        let msg; try { msg = JSON.parse(line) } catch { child.stdin.write(line + '\n'); continue }
        if (msg && msg.method === 'initialize') agent = msg.params?.clientInfo?.name || agent
        const g = guard(msg, { policy, log, approvals, rateGuard, flaggedTools, scopes, identity: { agent, principal } })
        if (g.action === 'passthrough') child.stdin.write(line + '\n')
        else for (const resp of (Array.isArray(g.response) ? g.response : [g.response])) process.stdout.write(JSON.stringify(resp) + '\n')
      }
    })
    process.stdin.on('end', () => child.stdin.end())
    }
  }
}
