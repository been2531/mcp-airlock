// ─── airlock/scopes — per-agent 정책 스코프 + 툴 allow-list (최소권한) ──────────────────────
// 사냥(2026): IETF AIMS(SPIFFE+OAuth)·MintMCP role-based endpoints = "정책을 에이전트 신원별로
// 스코프, 최소 필요 능력만 노출". airlock 은 이미 에이전트 신원(initialize clientInfo)을 잡는다.
// 여기에 per-agent allow/deny 툴 리스트를 얹어 최소권한을 강제한다 — 신뢰 낮은 에이전트는 읽기만,
// 높은 에이전트는 더. 전역 위험 정책(파괴·시크릿)은 여전히 모두에게 적용. OWASP ASI03(권한 남용).
// 결정론 · zero-dep · no-LLM. 스코프 없는 에이전트 = 전역 정책만(하위호환).
import * as fs from 'node:fs'

/** 스코프 설정 로드. 형식: { agents: { "<name>": { allowTools:[...], denyTools:[...] } } }. 없으면 null. */
export function loadScopes(path) {
  if (!path) return null
  try {
    const j = JSON.parse(fs.readFileSync(path, 'utf8'))
    return (j && typeof j.agents === 'object') ? { agents: j.agents } : null
  } catch { return null }
}

/** 이 에이전트가 이 툴을 부를 수 있나(최소권한). null=허용 · {rule,reason}=거부.
 *  denyTools 우선 → allowTools 있으면 그 밖은 전부 거부(least-privilege). 스코프 없으면 허용(전역 정책만). */
export function scopeCheck(scopes, agent, toolName) {
  const s = scopes?.agents?.[agent]
  if (!s || !toolName) return null                       // 스코프 미지정 에이전트 = 제약 없음(전역 정책만)
  if (Array.isArray(s.denyTools) && s.denyTools.includes(toolName)) {
    return { rule: 'agent-scope-deny', reason: `Agent '${agent}' forbidden from tool '${toolName}' (scope deny-list)` }
  }
  if (Array.isArray(s.allowTools) && !s.allowTools.includes(toolName)) {
    return { rule: 'agent-scope', reason: `Agent '${agent}' not permitted for tool '${toolName}' — outside least-privilege allow-list` }
  }
  return null
}
