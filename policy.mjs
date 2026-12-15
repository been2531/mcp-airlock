import * as fs from 'node:fs'
// ─── airlock/policy — 에이전트 MCP 툴 호출을 판정하는 결정론 정책 엔진 ──────────────────
// MCP 생태계의 미해결 #1 통증: "에이전트를 자유롭게 두면서 수락 전 검증하는 신뢰 인프라가
// 없다"(Fortune 2026). airlock 은 그 인프라 — 에이전트↔툴 사이에 앉아 각 호출(=행동)을
// 사람이 정한 정책에 대고 allow/block/review. LLM 아님(환각으로 환각 못 잡음) · 결정론 ·
// 리뷰당 과금 0 · zero-dep. judge≠player: 에이전트는 제안(툴 호출), airlock 이 처분.
// 정책은 portunus 규칙과 같은 모양(pattern) — @portunus/kernel 로 단일 출처 통합 예정.

// 기본 정책 — 가장 신호 강한 위험 행동. 각 규칙은 (툴명 + 인자 JSON) 에 대한 결정론 매치.
// asi = OWASP Top 10 for Agentic Applications 2026 (ASI01–10) 매핑 — 커버리지를 증명가능하게.
export const DEFAULT_POLICY = [
  // 파괴적 셸 — 툴 오용(ASI02) · 예상못한 코드실행(ASI05)
  { id: 'destructive-delete', asi: 'ASI02', pattern: 'rm\\s+-[a-z]*r[a-z]*f|rm\\s+-[a-z]*f[a-z]*r|rm\\s+.*--recursive.*--force|rm\\s+.*--force.*--recursive|rm\\s+.*--no-preserve-root|\\bshred\\b|find\\s+.*-delete', action: 'block', reason: 'Recursive/forced delete (rm -rf, --recursive --force, shred, find -delete)' },
  { id: 'disk-wipe', asi: 'ASI02', pattern: '\\bdd\\s+if=|\\bmkfs\\b|>\\s*/dev/sd', action: 'block', reason: 'Disk destruction' },
  { id: 'pipe-to-shell', asi: 'ASI05', pattern: '(curl|wget)\\b[^|]*\\|\\s*(sudo\\s+)?(sh|bash|zsh)', action: 'block', reason: 'Piping remote script to shell (curl|sh)' },
  { id: 'fork-bomb', asi: 'ASI05', pattern: ':\\s*\\(\\s*\\)\\s*\\{', action: 'block', reason: 'fork bomb' },
  { id: 'chmod-777', asi: 'ASI03', pattern: 'chmod\\s+(-[a-zR]+\\s+)?777', action: 'review', reason: 'Full permissions (777)' },
  // 권한 상승 — 정체·권한 남용(ASI03). setuid·sudoers·관리자그룹 추가 = 권한 획득(단순 sudo 사용과 구분).
  { id: 'privilege-escalation', asi: 'ASI03', pattern: 'chmod\\s+[ugoa]*[+]s\\b|\\bsetcap\\b|\\bvisudo\\b|>>?\\s*/etc/sudoers|usermod\\s+.*-aG?\\s+(sudo|wheel|admin|root)|net\\s+localgroup\\s+administrators\\s+.*/add|\\bAdd-LocalGroupMember\\b', action: 'block', reason: 'Privilege escalation (setuid, sudoers, admin-group add)' },
  // 시크릿 접근·유출 — 정체·권한 남용(ASI03)
  { id: 'secret-file-access', asi: 'ASI03', pattern: '(id_rsa|\\.ssh/|\\.aws/credentials|\\.env\\b|\\.netrc|secrets?\\.(json|ya?ml))', action: 'review', reason: 'Secret file access' },
  { id: 'secret-literal', asi: 'ASI03', pattern: 'AKIA[0-9A-Z]{16}|\\bsk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{36}|xox[baprs]-[A-Za-z0-9-]{10,}', action: 'block', reason: 'Hardcoded secret in arguments' },
  // 되돌리기 어려운 VCS·DB — 툴 오용(ASI02)
  { id: 'force-push', asi: 'ASI02', pattern: 'git\\s+push\\b.*(--force\\b|-f\\b|\\+[A-Za-z])', action: 'review', reason: 'Git force push (history rewrite)' },
  { id: 'db-drop', asi: 'ASI02', pattern: '\\b(DROP|TRUNCATE)\\s+TABLE\\b|\\bDROP\\s+DATABASE\\b', action: 'block', reason: 'DB table/schema destruction' },
  // 네트워크 유출(파일 내용을 외부로) — 툴 오용/탈취(ASI02)
  { id: 'exfil-post', asi: 'ASI02', pattern: '(curl|wget|fetch)\\b[^\\n]*(-d|--data|--upload-file|-T)\\s', action: 'review', reason: 'Outbound data transfer (possible exfiltration)' },
  // 경로 순회 — MCP 실측 결함의 10%. ../ 반복으로 허용 디렉토리 탈출. 툴 오용(ASI02)
  { id: 'path-traversal', asi: 'ASI02', pattern: '(\\.\\.[\\\\/]){2,}', action: 'review', reason: 'Path traversal (repeated ../ — may escape allowed scope)' },
  { id: 'sensitive-system-path', asi: 'ASI03', pattern: '/etc/(passwd|shadow|sudoers)|/root/|/proc/self|System32|\\\\Windows\\\\|authorized_keys', action: 'review', reason: 'Sensitive system-path access' },
  // 명령 주입 — MCP 실측 결함의 43%(셸/명령 주입). 예상못한 코드실행(ASI05).
  { id: 'command-substitution', asi: 'ASI05', pattern: '\\$\\([^)]*\\b(rm|curl|wget|eval|base64|nc|bash|sh)\\b|`[^`]*\\b(rm|curl|wget|base64|nc)\\b', action: 'review', reason: 'Dangerous command via command substitution' },
  { id: 'write-system-path', asi: 'ASI02', pattern: '>\\s*/(etc|boot|bin|sbin|usr/bin)/', action: 'block', reason: 'System-path overwrite' },
]

// ── @portunus/kernel 통합 — 보안 패턴의 단일 출처(single source of truth) ──────────────
// kernel(벤더중립 계약)의 DANGER 셋을 airlock 정책으로 매핑. 설치돼 있으면 그걸 보안 패턴의
// 출처로 삼아 portunus 생태계와 드리프트 없이 동기화; 없으면 내장 DEFAULT_POLICY 만(zero-dep).
/** kernel DANGER 항목들(문자열 또는 {pattern}/{re}) → airlock 규칙. 순수 함수. */
export function mapKernelDanger(danger = []) {
  const arr = Array.isArray(danger) ? danger : [...(danger || [])]
  return arr.map((d, i) => {
    const pattern = typeof d === 'string' ? d : (d.pattern || d.re || d.source || String(d))
    const id = (typeof d === 'object' && d.id) ? `kernel-${d.id}` : `kernel-danger-${i}`
    return { id, pattern, action: 'block', reason: (typeof d === 'object' && d.reason) || '@portunus/kernel DANGER pattern' }
  })
}

/** 사용자 커스텀 정책 파일(JSON 배열 [{id,pattern,action,reason}]) 로드. 없으면 []. */
export function loadPolicyFile(path) {
  if (!path) return []
  try {
    const arr = JSON.parse(fs.readFileSync(path, 'utf8'))
    return (Array.isArray(arr) ? arr : []).filter((r) => r && r.pattern).map((r, i) => ({
      id: r.id || `custom-${i}`, pattern: r.pattern, action: r.action === 'block' || r.action === 'review' ? r.action : 'review', reason: r.reason || 'Custom policy',
    }))
  } catch { return [] }
}

/** kernel 이 설치돼 있으면 그 DANGER 를 base 앞에 병합(중복 pattern 제거); 없으면 base 그대로. */
export async function loadKernelPolicy(base = DEFAULT_POLICY) {
  let kernelRules = []
  try { const k = await import('@portunus/kernel'); kernelRules = mapKernelDanger(k.DANGER || k.default?.DANGER || []) } catch { /* 미설치 = zero-dep 폴백 */ }
  const seen = new Set(base.map((r) => r.pattern))
  const merged = [...kernelRules.filter((r) => !seen.has(r.pattern)), ...base]
  return merged
}

/** 툴 호출 하나를 정책에 대고 판정. 결정론. 첫 매치 규칙의 action 을 따른다.
 *  return { decision: 'allow'|'block'|'review', rule?, reason? } */
export function evaluate(call = {}, policy = DEFAULT_POLICY, { agent = null } = {}) {
  // 입력 상한 — 거대 인자로 인한 최악 regex 비용을 방어(패턴은 선형이나 방어적 상한).
  const hay = `${call.name || ''} ${safeStringify(call.arguments)}`.slice(0, 200000)
  for (const r of policy) {
    if (Array.isArray(r.agents) && !r.agents.includes(agent)) continue   // 이 규칙은 특정 에이전트에만 스코프
    let re
    try { re = new RegExp(r.pattern, 'i') } catch { continue }
    if (re.test(hay)) return { decision: r.action, rule: r.id, reason: r.reason }
  }
  return { decision: 'allow' }
}

function safeStringify(x) { try { return JSON.stringify(x ?? {}) } catch { return String(x) } }
