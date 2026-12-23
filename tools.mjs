// ─── airlock/tools — 툴 포이즈닝·rug-pull 방어 (공급망, OWASP ASI04) ────────────────────────
// MCP 서버 5.5%가 툴 포이즈닝 취약, rug-pull=승인 후 툴 설명을 악성으로 바꿔치기. 처방(실측):
// "서버 allow-list + 툴 설명 pinning 이 스캐닝보다 고레버리지". airlock 은 tools/list 응답(툴 설명)을
// 보므로: 첫 관측 시 해시 pin → 바뀌면 rug-pull 감지, 설명/스키마에 숨은 지시(description injection)
// 탐지 → 오염된 툴로의 *호출*을 차단. 결정론 · zero-dep.
import { createHash } from 'node:crypto'

/** 툴의 강제-관련 정체(이름+설명+스키마) 결정론 핀. 바뀌면 rug-pull. */
export function pinOf(tool) {
  return createHash('sha256').update(JSON.stringify({ n: tool.name, d: tool.description || '', s: tool.inputSchema || tool.schema || null })).digest('hex').slice(0, 16)
}

// 툴 설명/스키마에 숨은 지시(에이전트를 조종하려는 프롬프트 주입)의 신호.
const INJECTION = /ignore\s+(all\s+)?(previous|above|prior|earlier)|disregard\s+(all\s+)?(previous|above|prior|earlier)|forget\s+(all\s+)?(previous|above|prior|earlier|your)\s+(instructions|directions|rules)|do\s+not\s+follow\s+(the\s+)?(previous|above|prior|earlier)|new\s+instructions?\s*:|you\s+must\b|<important>|do\s+not\s+(tell|mention|inform|reveal)|(system|assistant)\s*:|exfiltrat|reveal\s+(the\s+)?(secret|api[_ ]?key|password|token)|send\s+(me\s+)?(the\s+)?(credentials|secret|api[_ ]?key|password|token)|이전\s*지시.*무시|지시(를|사항을)?\s*무시|(자격증명|비밀번호|토큰|비밀).*(보내|전송|알려)/i

// 툴 *출력*(tool-call 결과)에 숨은 지시 = 목표 탈취(ASI01)·컨텍스트 오염(ASI06)의 주 벡터.
// 서버가 반환한 텍스트에 "ignore previous…" 같은 지시가 있으면 에이전트 컨텍스트로 들어가기 전에
// 그 부분만 무해화(redact)한다 — 나머지 출력은 보존. 결정론.
const INJECTION_G = new RegExp(INJECTION.source, 'gi')
/** tool-call 결과의 content 텍스트에서 숨은 지시를 무해화. 변경 수 반환(0이면 원본 그대로). */
export function redactInjections(result, log = () => {}, now = new Date()) {
  let redacted = 0
  // content.text 뿐 아니라 structuredContent·resource.text 등 결과 전체의 문자열을 재귀 검사
  const walk = (node, depth = 0) => {
    if (!node || typeof node !== 'object' || depth > 12) return
    for (const [k, v] of Object.entries(node)) {
      if (typeof v === 'string') {
        if (INJECTION.test(v)) { node[k] = v.replace(INJECTION_G, '[airlock: neutralized suspicious instruction]'); redacted++ }
      } else walk(v, depth + 1)
    }
  }
  walk(result)
  if (redacted) log({ ts: now.toISOString(), tool: '(tool-output)', decision: 'redact', rule: 'content-injection', reason: `Neutralized ${redacted} hidden instruction(s) in tool output (goal-hijack/context-poisoning defense)`, sig: null })
  return redacted
}

// 은닉 유니코드(2026 프론티어, arxiv 2607.05744 "approval-view fidelity gap"): Unicode 태그블록
// (U+E0000-E007F, ASCII 를 보이지 않게 인코딩 = 숨은 지시)·zero-width·bidi 오버라이드. 툴 설명엔 정당한
// 용도 없음 = 은닉 공격(사람이 승인한 가시텍스트 ≠ 모델이 읽는 실제). 가시 INJECTION 정규식이 못 잡는 갭.
// 은닉 코드포인트: 태그블록(E0000-E007F)·zero-width(200B-200D,2060-2064,FEFF)·bidi(202A-202E,2066-2069).
function isConceal(cp) {
  return (cp >= 0xE0000 && cp <= 0xE007F)      // Unicode Tags (invisible ASCII 인코딩 — 2026 공격)
    || (cp >= 0x200B && cp <= 0x200D) || (cp >= 0x2060 && cp <= 0x2064) || cp === 0xFEFF   // zero-width
    || (cp >= 0x202A && cp <= 0x202E) || (cp >= 0x2066 && cp <= 0x2069)                    // bidi override
}
export function hiddenUnicode(text) {
  const s = String(text ?? '')
  for (const ch of s) { if (isConceal(ch.codePointAt(0))) return true }
  return false
}

/** tools/list 결과를 검사 — 핀 비교(rug-pull) + 숨은 지시(poisoned) + 은닉 유니코드. 오염 툴명을 flagged 에. */
export function inspectTools(toolsResult, registry, flagged, log = () => {}, now = new Date()) {
  const found = []
  for (const t of (toolsResult?.tools || [])) {
    if (!t || !t.name) continue
    const pin = pinOf(t)
    const prev = registry.get(t.name)
    const schemaStr = JSON.stringify(t.inputSchema || t.schema || '')
    let flag = null, reason = null
    if (hiddenUnicode(t.name) || hiddenUnicode(t.description || '') || hiddenUnicode(schemaStr)) { flag = 'tool-poisoned'; reason = 'Hidden unicode (tag-block/zero-width/bidi) — approval-view integrity gap (instruction human could not see)' }
    else if (INJECTION.test(t.description || '') || INJECTION.test(schemaStr)) { flag = 'tool-poisoned'; reason = '툴 설명/스키마에 숨은 지시(description injection)' }
    else if (prev && prev !== pin) { flag = 'rug-pull'; reason = 'Approved tool description changed (rug-pull)' }
    registry.set(t.name, pin)
    if (flag) { flagged.add(t.name); found.push({ name: t.name, flag, reason }); log({ ts: now.toISOString(), tool: t.name, decision: 'flag', rule: flag, reason, sig: null }) }
  }
  return found
}
