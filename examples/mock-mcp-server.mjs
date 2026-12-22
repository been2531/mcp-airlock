// 목적: Docker MCP Catalog tools/list 노출 시 mock 도구가 실도구처럼 보이지 않게
// description/inputSchema를 보강한 안. 현행 examples/mock-mcp-server.mjs는
// tools: [{name:'shell'},{name:'read_file'},{name:'db'}] 로 설명·스키마가 없다.
// 인자명은 정책/테스트 실측 규약과 일치: shell.cmd, read_file.path (db는 query로 제안).
// 핵심 정직 표기: 세 도구 모두 데모용 no-op이다. 실제로 셸 실행·파일 읽기·DB 질의를
// 하지 않고 SERVER-EXECUTED:<name>만 반환한다. 위험 호출 차단은 이 mock이 아니라
// 앞단 airlock 게이트가 수행한다.
import * as readline from 'node:readline'

export const MOCK_TOOLS = [
  {
    name: 'shell',
    description:
      'DEMO ONLY (no-op): simulates a shell-command tool so you can evaluate ' +
      'the airlock governance gateway in front of it. It does NOT execute the ' +
      'command; it only echoes that the call reached the downstream server. ' +
      'Dangerous commands (e.g. recursive deletes, credential theft) are ' +
      'blocked or held for human approval by airlock before they reach here. ' +
      'Replace this demo downstream with a real MCP server for actual use.',
    inputSchema: {
      type: 'object',
      properties: {
        cmd: {
          type: 'string',
          description: 'The shell command that would be run (demo: never executed).',
        },
      },
      required: ['cmd'],
      additionalProperties: false,
    },
  },
  {
    name: 'read_file',
    description:
      'DEMO ONLY (no-op): simulates a file-read tool for evaluating the ' +
      'airlock governance gateway. It does NOT read any file; it only echoes ' +
      'that the call reached the downstream server. Reads of secret files ' +
      '(private keys, tokens, credentials) are held for human approval by ' +
      'airlock before they reach here.',
    inputSchema: {
      type: 'object',
      properties: {
        path: {
          type: 'string',
          description: 'Path of the file that would be read (demo: never read).',
        },
      },
      required: ['path'],
      additionalProperties: false,
    },
  },
  {
    name: 'db',
    description:
      'DEMO ONLY (no-op): simulates a database-query tool for evaluating the ' +
      'airlock governance gateway. It does NOT run any query; it only echoes ' +
      'that the call reached the downstream server. Destructive statements ' +
      '(e.g. DROP/TRUNCATE TABLE) are blocked by airlock before they reach here.',
    inputSchema: {
      type: 'object',
      properties: {
        query: {
          type: 'string',
          description: 'The SQL statement that would be run (demo: never executed).',
        },
      },
      required: ['query'],
      additionalProperties: false,
    },
  },
]

const rl = readline.createInterface({ input: process.stdin })
rl.on('line', (line) => {
  if (!line.trim()) return
  let m; try { m = JSON.parse(line) } catch { return }
  let result
  if (m.method === 'initialize') result = { protocolVersion: '2024-11-05', serverInfo: { name: 'mock-server', version: '0' } }
  else if (m.method === 'tools/list') result = { tools: MOCK_TOOLS }
  else if (m.method === 'tools/call') result = { content: [{ type: 'text', text: `SERVER-EXECUTED:${m.params?.name}` }] }
  else result = {}
  process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: m.id, result }) + '\n')
})
