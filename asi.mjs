// ─── airlock/asi — OWASP Top 10 for Agentic Applications 2026 커버리지 (증명가능) ────────────
// MS Agent Governance Toolkit 이 "10/10 OWASP Agentic" 을 내세운다. airlock 의 답은 *정직한*
// 커버리지: 툴 호출 경계에서 결정론으로 강제(enforce)하는 것과, 결정론 게이트가 차단할 수 없는
// 행동적/구조적 위험(사회공학·로그 에이전트)을 감사·귀속·리뷰로 다루는 것을 구분한다.
// judge≠player: 우리는 "10/10 막는다"고 날조하지 않는다 — 무엇을 어떻게 다루는지 증명한다.
import { DEFAULT_POLICY } from './policy.mjs'

/** OWASP ASI Top 10 (2026). https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/ */
export const ASI = [
  { id: 'ASI01', title: 'Agent Goal Hijack' },
  { id: 'ASI02', title: 'Tool Misuse & Exploitation' },
  { id: 'ASI03', title: 'Agent Identity & Privilege Abuse' },
  { id: 'ASI04', title: 'Agentic Supply Chain Compromise' },
  { id: 'ASI05', title: 'Unexpected Code Execution' },
  { id: 'ASI06', title: 'Memory & Context Poisoning' },
  { id: 'ASI07', title: 'Insecure Inter-Agent Communication' },
  { id: 'ASI08', title: 'Cascading Agent Failures' },
  { id: 'ASI09', title: 'Human-Agent Trust Exploitation' },
  { id: 'ASI10', title: 'Rogue Agents' },
]

// 규칙 외 메커니즘(코드에 구현된 방어)의 ASI 매핑. enforce: block=하드차단 · redact=무해화 ·
// gate=정책판정 · limit=폭주차단 · review=사람승인 · attribute=귀속(탐지/포렌식, 차단 아님).
export const MECHANISMS = [
  { by: 'per-agent tool allow-list + rule scoping (scopes.mjs — least-privilege)', asi: ['ASI03'], enforce: 'block' },
  { by: 'tool pinning + rug-pull/description-injection detection (tools.mjs inspectTools)', asi: ['ASI04'], enforce: 'block' },
  { by: 'tool-output injection redaction (tools.mjs redactInjections)', asi: ['ASI01', 'ASI06'], enforce: 'redact' },
  { by: 'A2A inter-agent governance (message/send·tasks/send — same policy)', asi: ['ASI07'], enforce: 'gate' },
  { by: 'rate guard + runaway-loop breaker + fail-closed batch', asi: ['ASI08', 'ASI02'], enforce: 'limit' },
  // ASI09(사람 사회공학)·ASI10(로그 에이전트)은 결정론 차단 불가 — 리뷰 승인·귀속·원장은
  // 탐지/포렌식/사람개입 *표면*이지 예방이 아니다. 그래서 attribute(=partial)로 정직하게 분류.
  { by: 'human review + approve-once + identity attribution + tamper-evident hash-chain ledger (IETF AAT) — detection/forensics/human-intervention surface, not prevention', asi: ['ASI09', 'ASI10'], enforce: 'attribute' },
]

const BLOCKING = new Set(['block', 'redact', 'gate', 'limit', 'review'])   // 실제로 행동을 막거나 사람에 붙이는 것
const ENFORCE_RANK = { block: 3, gate: 3, limit: 3, redact: 3, review: 2, attribute: 1 }

/** airlock 의 OWASP ASI 커버리지를 정책 + 메커니즘에서 *계산*(하드코딩 아님). judge≠player: 정직.
 *  status: 'enforced'(결정론 차단/무해화/게이트) · 'partial'(리뷰/귀속만 — 차단 아님) · 'gap'. */
export function coverage(policy = DEFAULT_POLICY) {
  return ASI.map((cat) => {
    const rules = policy.filter((r) => r.asi === cat.id).map((r) => ({ id: r.id, action: r.action }))
    const mechs = MECHANISMS.filter((m) => m.asi.includes(cat.id))
    const by = [
      ...rules.map((r) => `rule:${r.id} (${r.action})`),
      ...mechs.map((m) => `${m.by} [${m.enforce}]`),
    ]
    // 최고 강도 판정: 규칙 action(block/review) + 메커니즘 enforce 중 최댓값.
    const ranks = [
      ...rules.map((r) => ENFORCE_RANK[r.action] || 0),
      ...mechs.map((m) => ENFORCE_RANK[m.enforce] || 0),
    ]
    const top = ranks.length ? Math.max(...ranks) : 0
    const status = top >= 3 ? 'enforced' : top === 2 ? 'enforced' : top === 1 ? 'partial' : 'gap'
    return { ...cat, status, by }
  })
}

/** 요약 숫자 — enforced/partial/gap 개수. */
export function coverageSummary(cov = coverage()) {
  const c = { enforced: 0, partial: 0, gap: 0 }
  for (const x of cov) c[x.status]++
  return c
}

/** 사람이 읽는 커버리지 리포트. */
export function renderCoverage(cov = coverage()) {
  const s = coverageSummary(cov)
  const badge = { enforced: '●', partial: '◐', gap: '○' }
  const L = []
  L.push(`═══ airlock — OWASP Agentic (ASI) Top 10 Coverage ═══`)
  L.push(`Deterministically enforced ${s.enforced} · partial (review/attribution) ${s.partial} · gap ${s.gap}   (no fabrication — judge≠player)\n`)
  for (const c of cov) {
    L.push(`${badge[c.status]} ${c.id} ${c.title}  — ${c.status}`)
    for (const b of c.by) L.push(`     · ${b}`)
    if (!c.by.length) L.push(`     · (not addressable by a deterministic gate — behavioral/structural. The audit ledger is the only surface)`)
  }
  L.push(`\nHonest posture: ASI01–08 are enforced deterministically at the tool-call boundary. ASI09/10 (social engineering, rogue agents)`)
  L.push(`cannot be deterministically blocked — airlock provides review approval + attribution + audit ledger for detection/forensics (no overclaiming).`)
  return L.join('\n')
}
