// 최소 stdio JSON-RPC MCP 서버 — airlock 통합 테스트용(다운스트림 실서버 역할).
// initialize / tools/list / tools/call 에 응답. tools/call 은 실제로 "실행됐음"을 표시해
// airlock 이 위험 호출을 여기까지 안 보냈는지(차단) 검증할 수 있게 한다.
import * as readline from 'node:readline'
const rl = readline.createInterface({ input: process.stdin })
rl.on('line', (line) => {
  if (!line.trim()) return
  let m; try { m = JSON.parse(line) } catch { return }
  let result
  if (m.method === 'initialize') result = { protocolVersion: '2024-11-05', serverInfo: { name: 'mock-server', version: '0' } }
  else if (m.method === 'tools/list') result = { tools: [{ name: 'shell' }, { name: 'read_file' }, { name: 'db' }] }
  else if (m.method === 'tools/call') result = { content: [{ type: 'text', text: `SERVER-EXECUTED:${m.params?.name}` }] }
  else result = {}
  process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: m.id, result }) + '\n')
})
