// ─── airlock/ledger — 위변조 방지 해시체인 원장 (IETF Agent Audit Trail 정렬) ────────────────
// 사냥(2026): IETF draft-sharif-agent-audit-trail(AAT) = 자율 AI 로그 표준 — 엔트리를 SHA-256
// 해시체인(RFC 8785 JCS 정규화)으로 연결해 위변조 방지, 선택적 서명으로 부인방지. 규제기관은
// "사후 변조 불가 포맷"을 요구한다. airlock 의 원장을 평범한 append-only 에서 *검증 가능한 체인*
// 으로 올린다: 각 엔트리가 이전 엔트리의 해시를 담아, 삭제·삽입·수정이 체인을 끊어 탐지된다.
// 결정론 · zero-dep(node 내장) · no-LLM. attest 가 이 무결성을 Art.12 증거로 실어나른다.
import * as fs from 'node:fs'
import { createHash, sign as edSign, verify as edVerify, createPrivateKey, createPublicKey, generateKeyPairSync } from 'node:crypto'

export const GENESIS = '0'.repeat(64)

// ─── 증인 서명(2026 부인방지): airlock 은 에이전트↔서버를 프록시하며 실 tool call/응답을 *목격*한다.
// 각 원장 항목을 airlock 자기 키로 Ed25519 서명 = 독립 증인의 증언(에이전트 자기보고가 아님).
// opt-in(AIRLOCK_SIGNING_KEY=PEM 경로) · 없으면 서명 안 함(하위호환). zero-dep(node:crypto).
export function loadSigningKey() {
  const p = process.env.AIRLOCK_SIGNING_KEY
  if (!p) return null
  try { return fs.readFileSync(p, 'utf8') } catch { return null }
}
export function newSigningKey() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519')
  return { publicKey: publicKey.export({ type: 'spki', format: 'pem' }), privateKey: privateKey.export({ type: 'pkcs8', format: 'pem' }) }
}
// 증인 서명은 wsig/wpub 로(airlock 감사의 데이터 필드 `sig`(approve-once)와 충돌 방지).
function signBody(body, privateKeyPem) {
  const priv = createPrivateKey(privateKeyPem)
  const pub = createPublicKey(priv).export({ type: 'spki', format: 'pem' })
  return { wsig: edSign(null, Buffer.from(canonicalJson(body)), priv).toString('base64'), wpub: pub }
}

// RFC 8785(JCS) 근사 — 키 정렬·공백 없는 결정론 직렬화. 같은 내용 → 같은 해시(검증 재현 가능).
export function canonicalJson(x) {
  if (x === null || typeof x !== 'object') return JSON.stringify(x === undefined ? null : x)
  if (Array.isArray(x)) return '[' + x.map(canonicalJson).join(',') + ']'
  return '{' + Object.keys(x).sort().map((k) => JSON.stringify(k) + ':' + canonicalJson(x[k])).join(',') + '}'
}
/** 엔트리 본문(hash 필드 제외)의 SHA-256. */
export function hashEntry(body) { return createHash('sha256').update(canonicalJson(body)).digest('hex') }

function readEntries(path) {
  try { return fs.readFileSync(path, 'utf8').split(/\r?\n/).filter(Boolean).map((l) => { try { return JSON.parse(l) } catch { return { __parseError: true } } }) }
  catch { return [] }
}

/** 위변조 방지 해시체인 원장 writer — 각 엔트리에 seq·prevHash·hash 부여. 기존 파일이 있으면 체인을 이어간다. */
export function chainedLedgerWriter(path, { signingKey = loadSigningKey() } = {}) {
  const es = readEntries(path)
  let prevHash = es[es.length - 1]?.hash || GENESIS
  let seq = es.length
  if (es.some((e) => e.__parseError)) throw new Error('ledger corrupt — refusing to extend (fail-closed)')
  return (audit) => {
    const body = { ...audit, seq, prevHash }
    const hash = hashEntry(body)
    let entry = { ...body, hash }
    if (signingKey) { const { wsig, wpub } = signBody(entry, signingKey); entry = { ...entry, wsig, wpub } }
    // 쓰기 실패는 fail-closed: 성공 후에만 seq/prevHash 전진, 예외를 호출자(guard)가 deny 로 전환.
    fs.appendFileSync(path, JSON.stringify(entry) + '\n', { mode: 0o600 })
    seq++; prevHash = hash
    return hash
  }
}

/** 원장 무결성 검증 — 체인을 걸어 위변조/삭제/삽입/순서변경을 탐지. IETF AAT: 누구든 replay 로 검증.
 *  return { ok, entries, head?, brokenAt?, reason? }. 평범한(비체인) 원장은 ok:false(정직 — 검증 불가). */
export function verifyLedger(path, { pinnedPublicKey = null, expectedHead = null } = {}) {
  const es = readEntries(path)
  if (!es.length) return expectedHead && expectedHead !== GENESIS ? { ok: false, entries: 0, head: GENESIS, reason: 'ledger empty but anchored head exists — deleted' } : { ok: true, entries: 0, head: GENESIS }
  let prev = GENESIS; let signed = 0
  for (let i = 0; i < es.length; i++) {
    const { hash, wsig, wpub, ...body } = es[i]   // wsig/wpub = 증인 서명 메타(데이터 sig 는 body 에 유지)
    if (body.prevHash !== prev) return { ok: false, entries: es.length, brokenAt: i, reason: 'prevHash mismatch — entry deleted/inserted/reordered' }
    if (!hash || hashEntry(body) !== hash) return { ok: false, entries: es.length, brokenAt: i, reason: 'hash mismatch — entry content tampered' }
    if (es[i].__parseError) return { ok: false, entries: es.length, brokenAt: i, reason: 'unparseable ledger line — corrupt/truncated' }
    if (pinnedPublicKey && (!wsig || !wpub || wpub.trim() !== pinnedPublicKey.trim())) return { ok: false, entries: es.length, brokenAt: i, reason: 'witness key mismatch/missing — pinned key required (forged self-signed ledger rejected)' }
    if (wsig && wpub) {   // 증인 서명 검증(opt-in)
      let ok = false; try { ok = edVerify(null, Buffer.from(canonicalJson({ ...body, hash })), createPublicKey(wpub), Buffer.from(wsig, 'base64')) } catch { ok = false }
      if (!ok) return { ok: false, entries: es.length, brokenAt: i, reason: 'signature invalid — witness forged or tampered' }
      signed++
    }
    prev = hash
  }
  if (expectedHead && prev !== expectedHead) return { ok: false, entries: es.length, head: prev, reason: 'head mismatch vs anchored head — tail truncation/rewrite suspected' }
  return { ok: true, entries: es.length, head: prev, signed }
}
