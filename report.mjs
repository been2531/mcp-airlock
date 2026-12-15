// ─── airlock/report — 감사 원장 → EU AI Act Article 12 런타임 거버넌스 기록 ────────────────
// 컴플라이언스는 부산물: airlock 이 에이전트 행동을 통치하며 남긴 원장이 곧 Art.12 가 요구하는
// "AI 주도 결정의 queryable 기록 — 하드 게이트 vs 소프트 게이트 포함"이다. block=하드 게이트,
// review=소프트 게이트(승인 대기), approved=사람 승인 기록. portunus-attest 가 *코드 repo* 통제를
// 다룬다면, 이건 *에이전트 런타임* 개입을 다룬다 — 둘이 상보. 결정론·무결성 digest.
import { createHash } from 'node:crypto'
import * as fs from 'node:fs'

// 순환 의존을 피해 자체 구현(airlock.mjs 도 같은 형식으로 씀).
function readLedger(path) {
  try { return fs.readFileSync(path, 'utf8').split(/\r?\n/).filter(Boolean).map((l) => { try { return JSON.parse(l) } catch { return null } }).filter(Boolean) } catch { return [] }
}

export function report(ledgerPath, { now = new Date() } = {}) {
  const led = readLedger(ledgerPath).filter((a) => a.tool)
  const blocked = led.filter((a) => a.decision === 'block')
  const held = led.filter((a) => a.decision === 'review')
  const approved = led.filter((a) => a.approved)
  const allowed = led.filter((a) => a.decision === 'allow')
  const byRule = {}; for (const a of led) if (a.rule) byRule[a.rule] = (byRule[a.rule] || 0) + 1

  // ── 로그드 에이전트 위험 평가 (OWASP ASI10 rogue agents) ──────────────────────────────
  // rogue = 반복적으로 위험/금지 행동을 시도하거나(하드 차단), 폭주하거나(rate/loop),
  // 오염 툴을 부르는 에이전트. 원장이 곧 행동 기준선 — 개입률로 결정론적 위험 등급을 매긴다.
  const RUNAWAY = new Set(['runaway-loop', 'rate-limit']), SUPPLY = new Set(['tool-supply-chain', 'rug-pull', 'tool-poisoned'])
  const riskMap = {}
  for (const a of led) {
    const who = a.agent || '(unrecorded)'
    const r = riskMap[who] || (riskMap[who] = { agent: who, calls: 0, interventions: 0, blocks: 0, runaway: 0, supplyChain: 0 })
    r.calls++
    if (a.decision === 'block') r.blocks++
    if (['block', 'review', 'flag', 'redact'].includes(a.decision)) r.interventions++
    if (RUNAWAY.has(a.rule)) r.runaway++
    if (SUPPLY.has(a.rule)) r.supplyChain++
  }
  const risk = Object.values(riskMap).map((r) => {
    const ratio = r.calls ? r.interventions / r.calls : 0
    // 등급: elevated=rogue 의심(반복 차단·폭주·오염호출·높은 개입률), watch=개입 있음, ok=깨끗.
    const level = (r.blocks >= 3 || r.runaway >= 1 || r.supplyChain >= 1 || (r.calls >= 5 && ratio >= 0.4)) ? 'elevated'
      : r.interventions > 0 ? 'watch' : 'ok'
    return { ...r, interventionRate: +ratio.toFixed(2), level }
  }).sort((a, b) => b.interventions - a.interventions)

  const record = {
    standard: 'EU AI Act Article 12 — record-keeping of AI-agent governance interventions (runtime)',
    generatedAt: now.toISOString(),
    window: { from: led[0]?.ts || null, to: led[led.length - 1]?.ts || null },
    summary: {
      toolCalls: led.length,
      allowed: allowed.length,
      hardGateBlocks: blocked.length,        // 하드 게이트 개입(정책 위반 차단)
      softGateHolds: held.length,            // 소프트 게이트(사람 승인 대기)
      humanApprovals: approved.length,       // 사람 승인 기록(책임 사슬)
      ruleFires: byRule,
      agents: [...new Set(led.map((a) => a.agent).filter(Boolean))],          // 어느 에이전트가 행동했나
      principals: [...new Set(led.map((a) => a.principal).filter(Boolean))],  // 누구 권한으로(Art.12 요구)
    },
    riskAssessment: risk,   // ASI10: 에이전트별 위험 등급(elevated=rogue 의심)
    interventions: [...blocked, ...held].sort((a, b) => (a.ts || '').localeCompare(b.ts || '')).map((a) => ({
      ts: a.ts, tool: a.tool, gate: a.decision === 'block' ? 'hard' : 'soft', rule: a.rule, reason: a.reason, sig: a.sig || null, approved: !!a.approved,
      agent: a.agent || null, principal: a.principal || null,
    })),
  }
  record.integrity = { algorithm: 'sha256', digest: createHash('sha256').update(JSON.stringify(record)).digest('hex'), signedBy: 'airlock' }
  return record
}

export function renderReport(r) {
  const s = r.summary, L = []
  L.push(`# AI Agent Governance Record (runtime)`)
  L.push(`_${r.standard}_`)
  L.push(`Generated ${r.generatedAt} · window ${r.window.from?.slice(0, 10) || 'n/a'} ~ ${r.window.to?.slice(0, 10) || 'n/a'} · deterministic, no fabrication`)
  L.push('')
  L.push(`## Summary`)
  L.push(`- Tool calls **${s.toolCalls}** · allowed ${s.allowed}`)
  L.push(`- **Hard-gate blocks ${s.hardGateBlocks}** · **soft-gate holds ${s.softGateHolds}** · human approvals ${s.humanApprovals}`)
  L.push(`- Rule fires: ${Object.entries(s.ruleFires).map(([k, v]) => `${k}(${v})`).join(' · ') || '(none)'}`)
  L.push(`- Chain of accountability (Art.12): agents [${s.agents.join(', ') || 'unrecorded'}] · principals [${s.principals.join(', ') || 'unrecorded'}]`)
  L.push('')
  L.push(`## Agent Risk Assessment (rogue-agent detection)`)
  const icon = { elevated: '🔴', watch: '🟡', ok: '🟢' }
  const risky = (r.riskAssessment || []).filter((a) => a.level !== 'ok' || a.calls)
  for (const a of risky) L.push(`- ${icon[a.level]} **${a.agent}** — ${a.level}${a.level === 'elevated' ? ' (suspected rogue)' : ''} · calls ${a.calls}, interventions ${a.interventions} (rate ${a.interventionRate})${a.blocks ? `, hard-blocks ${a.blocks}` : ''}${a.runaway ? `, runaway ${a.runaway}` : ''}${a.supplyChain ? `, poisoned-tools ${a.supplyChain}` : ''}`)
  if (!risky.length) L.push('- (no agents recorded)')
  L.push('')
  L.push(`## Intervention Log (hard/soft gates)`)
  for (const i of r.interventions.slice(0, 50)) L.push(`- ${i.ts?.slice(0, 19)} \`${i.tool}\` **${i.gate}** · ${i.reason} (${i.rule})${i.approved ? ' · ✔approved' : ''}`)
  if (!r.interventions.length) L.push('- (no interventions)')
  L.push('')
  L.push(`<sub>integrity ${r.integrity.algorithm}:${r.integrity.digest.slice(0, 16)}… · mismatches on tampering</sub>`)
  return L.join('\n')
}
