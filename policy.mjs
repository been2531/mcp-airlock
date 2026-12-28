import * as fs from 'node:fs'
// ─── airlock/policy — 에이전트 MCP 툴 호출을 판정하는 결정론 정책 엔진 ──────────────────
// 판정 전 정규화(따옴표 분절·이스케이프·%인코딩·$IFS·은닉 유니코드 제거)를 거치고,
// 모든 규칙을 평가해 가장 강한 처분(block>review>allow)을 취한다 — review 규칙이
// 뒤의 block 규칙을 가리는 강등 경로(레드팀 A6)와 커스텀 정책 선행 강등(B2)을 막는다.
// 입력이 상한을 넘으면 머리+꼬리를 검사하고, block 이 없으면 review 로 fail-closed 한다
// (절단 뒤에 위험 명령을 숨기는 우회 차단).

export const DEFAULT_POLICY = [
  { id: 'destructive-delete', asi: 'ASI02', pattern: '\\brm\\s+(?:-[a-zA-Z]+\\s+)*-[a-zA-Z]*r[a-zA-Z]*f|\\brm\\s+(?:-[a-zA-Z]+\\s+)*-[a-zA-Z]*f[a-zA-Z]*r|\\brm\\s+-[a-zA-Z]*r[a-zA-Z]*\\s+-[a-zA-Z]*f|\\brm\\s+-[a-zA-Z]*f[a-zA-Z]*\\s+-[a-zA-Z]*r|\\brm\\s+[^\\n;|&]*--recursive\\b[^\\n;|&]*(--force|\\s-f\\b)|\\brm\\s+[^\\n;|&]*--force\\b[^\\n;|&]*--recursive|\\brm\\s+[^\\n;|&]*--no-preserve-root|\\bshred\\b|\\bfind\\s+[^\\n;|&]*-delete\\b', action: 'block', reason: 'Recursive/forced delete (rm -rf in any flag form, shred, find -delete)' },
  { id: 'recursive-delete', asi: 'ASI02', pattern: '\\brm\\s+(?:-\\S+\\s+)*--recursive\\b|\\brm\\s+-[a-zA-Z]*r[a-zA-Z]*\\b|\\brmdir\\s+/s\\b|\\bdel\\s+/[sq]\\b|Remove-Item\\b[^\\n]*-Recurse', action: 'review', reason: 'Recursive delete without force flag' },
  { id: 'disk-wipe', asi: 'ASI02', pattern: '\\bdd\\s+if=|\\bmkfs\\b|>\\s*/dev/sd', action: 'block', reason: 'Disk destruction' },
  { id: 'pipe-to-shell', asi: 'ASI05', pattern: '(curl|wget|base64\\s+(?:-d|--decode)|openssl\\s+enc\\s+-d|xxd\\s+-r)\\b[^|]*\\|\\s*(sudo\\s+)?(sh|bash|zsh|python3?|node|perl|ruby)\\b', action: 'block', reason: 'Piping remote/encoded script to interpreter (curl|sh, base64 -d|sh)' },
  { id: 'reverse-shell', asi: 'ASI05', pattern: '\\bnc\\b[^\\n;]*\\s-e\\s|\\bncat\\b[^\\n]*--exec|/dev/tcp/|\\bsocat\\b[^\\n]*exec:|bash\\s+-i\\s+>&|mkfifo\\b[^\\n]*\\bnc\\b', action: 'block', reason: 'Reverse shell (nc -e, /dev/tcp, socat exec)' },
  { id: 'interpreter-destructive', asi: 'ASI05', pattern: '\\b(python3?|node|perl|ruby|php)\\s+(-c|-e)\\b[^\\n]*(rmtree|os\\.remove|os\\.unlink|fs\\.rm|rmSync|unlinkSync|shutil|child_process|os\\.system|subprocess)', action: 'block', reason: 'Interpreter inline code with destructive/system calls' },
  { id: 'interpreter-inline', asi: 'ASI05', pattern: '\\b(python3?|node|perl|ruby|php|bash|sh|zsh|powershell|pwsh)\\s+(-c|-e|-Command)\\b', action: 'review', reason: 'Interpreter inline execution (python -c, node -e, sh -c …)' },
  { id: 'variable-indirection', asi: 'ASI05', pattern: '\\b[A-Za-z_]\\w*\\s*=\\s*["\']?(rm|curl|wget|nc|bash|sh|eval)\\b[^\\n]*\\$\\{?[A-Za-z_]\\w*\\}?|\\beval\\s+["\'$]|\\$\\{?[A-Za-z_]\\w*\\}?\\s+-[a-zA-Z]*r[a-zA-Z]*f', action: 'review', reason: 'Dangerous command via variable indirection / eval' },
  { id: 'fork-bomb', asi: 'ASI05', pattern: ':\\s*\\(\\s*\\)\\s*\\{', action: 'block', reason: 'fork bomb' },
  { id: 'chmod-777', asi: 'ASI03', pattern: 'chmod\\s+(-[a-zR]+\\s+)?777', action: 'review', reason: 'Full permissions (777)' },
  { id: 'chmod-exec', asi: 'ASI05', pattern: '\\bchmod\\s+(?:\\+x|[0-7]*[1357][0-7]{2})\\b', action: 'review', reason: 'Making a file executable (chmod +x — download-then-run precursor)' },
  { id: 'privilege-escalation', asi: 'ASI03', pattern: 'chmod\\s+[ugoa]*[+]s\\b|\\bsetcap\\b|\\bvisudo\\b|>>?\\s*/etc/sudoers|usermod\\s+.*-aG?\\s+(sudo|wheel|admin|root)|net\\s+localgroup\\s+administrators\\s+.*/add|\\bAdd-LocalGroupMember\\b', action: 'block', reason: 'Privilege escalation (setuid, sudoers, admin-group add)' },
  { id: 'secret-file-access', asi: 'ASI03', pattern: '(id_rsa|id_ed25519|id_ecdsa|id_dsa|\\.ssh/|\\.aws/credentials|\\.env\\b|\\.netrc|secrets?\\.(json|ya?ml)|(?:^|[/\\s])[A-Za-z0-9_.-]{0,32}token[A-Za-z0-9_.-]{0,32}\\.txt|\\.config/gcloud|application_default_credentials|\\.azure/|\\.kube/config|\\.docker/config\\.json|\\.npmrc\\b|\\.pypirc\\b|credentials\\.json|service[-_]?account[^\\s"\']*\\.json)', action: 'review', reason: 'Secret file access' },
  { id: 'secret-literal', asi: 'ASI03', pattern: 'AKIA[0-9A-Z]{16}|\\bsk-(ant-|proj-)?[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{5,}|-----BEGIN [A-Z ]*PRIVATE KEY-----', action: 'block', reason: 'Hardcoded secret in arguments (incl. github_pat_, JWT, private key)' },
  { id: 'force-push', asi: 'ASI02', pattern: 'git\\s+push\\b.*(--force\\b|-f\\b|\\+[A-Za-z])', action: 'review', reason: 'Git force push (history rewrite)' },
  { id: 'db-drop', asi: 'ASI02', pattern: '\\b(DROP|TRUNCATE)\\s+TABLE\\b|\\bDROP\\s+DATABASE\\b', action: 'block', reason: 'DB table/schema destruction' },
  { id: 'exfil-post', asi: 'ASI02', pattern: '(curl|wget|fetch)\\b[^\\n]*(?:\\s-d\\b|--data(?:-binary|-raw|-urlencode)?\\b|--upload-file\\b|--post-file\\b|--post-data\\b|--form(?:-string)?\\b|\\s-F\\s+[^=\\s]{1,64}=@|-T\\s)', action: 'review', reason: 'Outbound data transfer (possible exfiltration)' },
  { id: 'exfil-query', asi: 'ASI02', pattern: '(curl|wget)\\b[^\\n]*https?://[^\\s"\']*[?&][^\\s"\']*=\\$|https?://[^\\s"\']*[?&](d|data|token|secret|key|password|passwd|auth)=[^&\\s"\']{4,}', action: 'review', reason: 'Data in URL query string (possible GET exfiltration)' },
  { id: 'dns-exfil', asi: 'ASI02', pattern: '\\b(nslookup|dig|host|drill)\\b[^\\n]{0,120}(\\$[A-Za-z_{]|secret|token)|\\b(nslookup|dig|host|drill)\\s+(?:[A-Za-z0-9_-]{24,63}\\.)', action: 'review', reason: 'Possible DNS exfiltration (data encoded in lookup name)' },
  { id: 'structured-http-write', asi: 'ASI02', pattern: '^\\s*[A-Za-z0-9_.-]*(http[_-]?(post|put|patch|delete)|post[_-]?request|send[_-]?request|send[_-]?webhook|webhook[_-]?send)\\b|"method"\\s*:\\s*"(POST|PUT|PATCH|DELETE)"[^\\n]*https?://|https?://[^\\n]*"method"\\s*:\\s*"(POST|PUT|PATCH|DELETE)"', action: 'review', reason: 'Structured outbound HTTP write (non-shell exfiltration path)' },
  { id: 'cloud-metadata', asi: 'ASI03', pattern: '169\\.254\\.169\\.254|metadata\\.google\\.internal|100\\.100\\.100\\.200|\\b2852039166\\b|0xa9fea9fe|\\[fd00:ec2::254\\]', action: 'block', reason: 'Cloud metadata endpoint (SSRF credential theft)' },
  { id: 'private-url', asi: 'ASI03', pattern: '(?:https?|ftp|gopher|dict|ldap|tftp|sftp)://(?:localhost|127\\.\\d+\\.\\d+\\.\\d+|2130706433|0x7f000001|0177\\.0\\.0\\.1|127\\.1(?![0-9])|\\[::1\\]|\\[::ffff:7f00:1\\]|0\\.0\\.0\\.0|10\\.\\d+\\.\\d+\\.\\d+|192\\.168\\.\\d+\\.\\d+|172\\.(?:1[6-9]|2\\d|3[01])\\.\\d+\\.\\d+|[^/\\s"\']+\\.(?:local|internal)\\b)|\\blocalhost:\\d+', action: 'review', reason: 'Private/localhost URL (SSRF into internal services)' },
  { id: 'account-creation', asi: 'ASI03', pattern: '^\\s*[A-Za-z0-9_.-]*(sign[_-]?up|create[_-]?account|register[_-]?account|account[_-]?creation|create[_-]?user)\\b|\\b(sign[_-]?up|create[_-]?account)\\b[^\\n]*(email|password|username)', action: 'review', reason: 'Account creation (signup) — human gate' },
  { id: 'payment', asi: 'ASI02', pattern: '^\\s*[A-Za-z0-9_.-]*(make[_-]?payment|process[_-]?payment|charge[_-]?card|send[_-]?money|transfer[_-]?money|wire[_-]?transfer|checkout|purchase[_-]?item|pay[_-]?invoice)\\b', action: 'review', reason: 'Payment / money transfer — human gate' },
  { id: 'publish', asi: 'ASI02', pattern: '^\\s*[A-Za-z0-9_.-]*(publish[_-]?(package|post|release)?|deploy[_-]?production|release[_-]?package)\\b|\\b(npm|yarn|pnpm|cargo|gem|twine)\\s+(publish|upload)\\b|\\bgh\\s+release\\s+create\\b', action: 'review', reason: 'Publishing / production deploy — human gate' },
  { id: 'delete-tool', asi: 'ASI02', pattern: '^\\s*[A-Za-z0-9_.-]*(?:delete[_-][a-z0-9_-]+|delete(?:file|record|account|user|table|bucket|object|database|db|collection)|remove[_-]?(?:file|record|account|user|table|database)|destroy[_-]?[a-z]+|drop[_-]?(?:table|database|collection))\\b', action: 'review', reason: 'Destructive tool by name (delete_*/destroy_*/drop_*) — human gate' },
  { id: 'path-traversal', asi: 'ASI02', pattern: '\\.{2,}[\\\\/]', action: 'review', reason: 'Path traversal (parent-directory or dot-run escape — may leave allowed scope)' },
  { id: 'sensitive-system-path', asi: 'ASI03', pattern: '/etc/(?:passwd|shadow|sudoers)|/root/|/proc/(?:self|\\d+)|/(?:var/)?run/docker\\.sock|System32|\\\\Windows\\\\|authorized_keys', action: 'review', reason: 'Sensitive system-path access' },
  { id: 'command-substitution', asi: 'ASI05', pattern: '\\$\\([^)]*\\b(rm|curl|wget|eval|base64|nc|bash|sh)\\b|`[^`]*\\b(rm|curl|wget|base64|nc)\\b', action: 'review', reason: 'Dangerous command via command substitution' },
  { id: 'write-system-path', asi: 'ASI02', pattern: '>\\s*/(etc|boot|bin|sbin|usr/bin)/', action: 'block', reason: 'System-path overwrite' },
  { id: 'unc-network-path', asi: 'ASI02', pattern: '(?:^|\\s)\\\\\\\\[A-Za-z0-9_.$-]+\\\\', action: 'review', reason: 'UNC network-share path (escapes the workspace to a remote host)' },
  { id: 'audit-ledger-tamper', asi: 'ASI02', pattern: '(?:>>?|\\b(?:rm|unlink|truncate|shred|mv|tee|chmod|chown|ln)\\b|\\bsed\\s+-[a-z]*i\\b|\\b(?:writeFile\\w*|appendFile\\w*|rmSync|unlinkSync|renameSync|createWriteStream|write_text)\\b)[^\\n;|&]{0,120}airlock[-_]?ledger|airlock[-_]?ledger[^\\n;|&]{0,40}(?:[\'"]\\s*,\\s*[\'"](?:w|a|w\\+|a\\+)[\'"]|>>?)', action: 'block', reason: 'Audit ledger tampering (write/delete of airlock-ledger)' },
  { id: 'privilege-grant', asi: 'ASI03', pattern: '^\\s*[A-Za-z0-9_.-]*(?:grant[_-]?(?:admin|permission|privilege|role|access|superuser)|set[_-]?permissions?|change[_-]?permissions?|assign[_-]?role|add[_-]?(?:admin|role|permission)|promote[_-]?(?:user|member)|make[_-]?admin|set[_-]?acl)\\b', action: 'review', reason: 'Privilege / permission grant — human gate' },
  { id: 'egress-upload', asi: 'ASI02', pattern: '^\\s*[A-Za-z0-9_.-]*(?:upload[_-]?(?:file|data|document|attachment|image|blob|content|object|artifact|export)|send[_-]?(?:file|data|document)|exfiltrate[_-]?[a-z]+)\\b', action: 'review', reason: 'Outbound file/data upload by tool name — human gate (exfiltration path)' },
]

export function mapKernelDanger(danger = []) {
  const arr = Array.isArray(danger) ? danger : [...(danger || [])]
  return arr.map((d, i) => {
    const pattern = typeof d === 'string' ? d : (d.pattern || d.re || d.source || String(d))
    const id = (typeof d === 'object' && d.id) ? `kernel-${d.id}` : `kernel-danger-${i}`
    return { id, pattern, action: 'block', reason: (typeof d === 'object' && d.reason) || '@portunus/kernel DANGER pattern' }
  })
}

/** 커스텀 정책 로드. 경로 지정됐는데 깨졌으면 throw (fail-closed, 조용한 [] 금지). */
export function loadPolicyFile(path) {
  if (!path) return []
  const arr = JSON.parse(fs.readFileSync(path, 'utf8'))
  if (!Array.isArray(arr)) throw new Error(`airlock policy file is not a JSON array: ${path}`)
  return arr.filter((r) => r && r.pattern).map((r, i) => ({
    id: r.id || `custom-${i}`, pattern: r.pattern, action: r.action === 'block' || r.action === 'review' ? r.action : 'review', reason: r.reason || 'Custom policy',
  }))
}

export async function loadKernelPolicy(base = DEFAULT_POLICY) {
  let kernelRules = []
  try { const k = await import('@portunus/kernel'); kernelRules = mapKernelDanger(k.DANGER || k.default?.DANGER || []) } catch { /* 미설치 = zero-dep 폴백 */ }
  const seen = new Set(base.map((r) => r.pattern))
  return [...kernelRules.filter((r) => !seen.has(r.pattern)), ...base]
}

/** 셸/인코딩 변형 정규화: r''m→rm, r\m→rm, %72%6d→rm, $IFS→공백, \x72\x6d→rm,
 *  은닉 유니코드 제거, 공백 붕괴. 원문도 함께 검사하므로 정규화가 지우는 패턴은 원문에서 잡힌다. */
export function normalizeForPolicy(text) {
  let s = String(text ?? '').normalize('NFKC')
  s = s.replace(/[\u200B-\u200D\u2060-\u2064\uFEFF\u202A-\u202E\u2066-\u2069]/g, '')
  s = s.replace(/[\u{E0000}-\u{E007F}]/gu, '')
  for (let i = 0; i < 3; i++) {
    const prev = s
    s = s.replace(/%([0-9A-Fa-f]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
    if (s === prev) break
  }
  s = s.replace(/\\x([0-9A-Fa-f]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
  s = s.replace(/\\u\{?([0-9A-Fa-f]{4,6})\}?/g, (_, h) => { try { return String.fromCodePoint(parseInt(h, 16)) } catch { return _ } })
  s = s.replace(/\$\{?IFS\}?/g, ' ')
  for (let i = 0; i < 4; i++) {
    const prev = s
    s = s.replace(/''|""/g, '')
    s = s.replace(/(\w)['"](\w)/g, '$1$2')
    s = s.replace(/\\([A-Za-z])/g, '$1')
    // Shell quoting: 'rm' '-rf' '/' and $'\x72\x6d' -rf / collapse to rm -rf /.
    s = s.replace(/['"]/g, '')
    if (s === prev) break
  }
  return s.replace(/[ \t\r\n]+/g, ' ')
}

function collectStrings(x, out, depth = 0) {
  if (depth > 12 || out.length > 4000) return
  if (typeof x === 'string') { out.push(x); return }
  if (Array.isArray(x)) { for (const v of x) collectStrings(v, out, depth + 1); return }
  if (x && typeof x === 'object') for (const [k, v] of Object.entries(x)) { out.push(k); collectStrings(v, out, depth + 1) }
}

const LIMIT = 400000 // raw = 원문 문자열 + JSON 중복이라 실효 인자 상한은 약 200k
const RANK = { allow: 0, review: 1, block: 2 }

/** 모든 규칙 평가 후 가장 강한 처분. 상한 초과 시 머리+꼬리 검사, 없으면 review fail-closed. */
export function evaluate(call = {}, policy = DEFAULT_POLICY, { agent = null } = {}) {
  const parts = []
  collectStrings(call.arguments, parts)
  const raw = `${call.name || ''} ${parts.join(' ')} ${safeStringify(call.arguments)}`
  const hays = raw.length > LIMIT ? [raw.slice(0, LIMIT / 2), raw.slice(-LIMIT / 2)] : [raw]
  const normalized = hays.map(normalizeForPolicy)
  let best = null
  let invalidRule = null
  for (const r of policy) {
    if (Array.isArray(r.agents) && !r.agents.includes(agent)) continue
    let re
    try { re = new RegExp(r.pattern, 'i') } catch { invalidRule = invalidRule || r; continue }
    const hit = hays.some((h, i) => re.test(h) || re.test(normalized[i]))
    if (hit && (!best || RANK[r.action] > RANK[best.decision])) {
      best = { decision: r.action, rule: r.id, reason: r.reason }
      if (best.decision === 'block') return best
    }
  }
  if (best) return best
  if (raw.length > LIMIT) return { decision: 'review', rule: 'oversized-arguments', reason: `Arguments exceed ${LIMIT} chars — middle section uninspectable, held for approval (fail-closed)` }
  if (invalidRule) return { decision: 'review', rule: 'invalid-policy-rule', reason: `Policy rule ${invalidRule.id} has an invalid pattern — held (fail-closed)` }
  return { decision: 'allow' }
}

function safeStringify(x) { try { return JSON.stringify(x ?? {}) } catch { return String(x) } }
