// ─── airlock/http — remote MCP(Streamable HTTP) 를 위한 거버넌스 프록시 ────────────────────
// MCP 서버 25%가 무인증·레지스트리 7× 성장 — 위험·성장의 대부분이 remote/HTTP 지대인데
// airlock 은 stdio 전용이었다. 이 모드는 에이전트↔remote MCP 서버 사이에 HTTP 리버스 프록시로
// 앉아, POST 로 오는 JSON-RPC tools/call 을 guard 하고, 허용이면 upstream 으로 포워드(응답 스트림
// 그대로 파이프 — SSE 포함), 차단이면 upstream 에 안 보내고 에이전트에 오류 응답. zero-dep(node 내장).
import http from 'node:http'
import https from 'node:https'
import { URL } from 'node:url'
import { DEFAULT_POLICY } from './policy.mjs'
// guard 는 순환 의존 회피를 위해 주입받는다(airlock.mjs 가 넘겨줌).

/** upstream 으로 body 를 포워드하고 응답(상태·헤더·스트림)을 res 로 파이프. */
function forward(u, lib, method, headers, body, res) {
  const up = lib.request({ hostname: u.hostname, port: u.port || (u.protocol === 'https:' ? 443 : 80), path: u.pathname + u.search, method, headers }, (r) => {
    res.writeHead(r.statusCode || 502, r.headers)
    r.pipe(res)                                            // JSON 이든 SSE 든 그대로 스트림
  })
  up.on('error', () => { if (!res.headersSent) res.writeHead(502); res.end('airlock: upstream error') })
  if (body) up.end(body); else up.end()
}

/** HTTP 거버넌스 프록시 서버 생성. tools/call 은 guard, 나머지는 그대로 포워드. */
export function startHttpProxy({ port, upstream, guard, policy = DEFAULT_POLICY, log = () => {}, approvals = new Set(), onApprovalConsumed, rateGuard, host = process.env.AIRLOCK_HTTP_HOST || '127.0.0.1' } = {}) {
  const u = new URL(upstream)
  const lib = u.protocol === 'https:' ? https : http
  const server = http.createServer((req, res) => {
    const headers = { ...req.headers, host: u.host }
    if (req.method !== 'POST') { return forward(u, lib, req.method, headers, null, res) } // GET(SSE 오픈) 등 그대로
    let body = ''
    req.on('data', (c) => { body += c; if (body.length > 1000000) { res.writeHead(413); res.end('airlock: body too large'); req.destroy() } })
    req.on('end', () => {
      let msg
      try { msg = JSON.parse(body) } catch { return forward(u, lib, 'POST', headers, body, res) }
      const identity = { agent: msg?.params?.clientInfo?.name || null, principal: process.env.AIRLOCK_PRINCIPAL || null }
      const g = guard(msg, { policy, log, approvals, onApprovalConsumed, rateGuard, identity })
      if (g.action === 'deny') {
        const payload = JSON.stringify(g.response)          // 배치면 배열, 아니면 단일 — 그대로
        res.writeHead(200, { 'content-type': 'application/json' })
        return res.end(payload)
      }
      forward(u, lib, 'POST', headers, body, res)           // 허용 → upstream 으로
    })
  })
  server.listen(port, host) // 기본 loopback — 무인증 전 인터페이스 노출 금지
  return server
}
