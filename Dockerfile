# mcp-airlock — deterministic governance gateway for MCP tool calls.
# Zero dependencies: the image is just Node + the published source files.
#
# airlock is a proxy, not a tool server: it governs calls to a downstream
# stdio MCP server (`mcp-airlock -- <server command>`). The default CMD wraps
# the bundled demo mock server so the container answers initialize/tools/list
# out of the box (Docker MCP Catalog validation + first-run evaluation).
# Point it at a real server by overriding the command, e.g.:
#   docker run -i mcp/mcp-airlock -- npx -y @modelcontextprotocol/server-filesystem /data
FROM node:22-alpine

WORKDIR /app

# Only the runtime sources (mirrors package.json "files"); no install step,
# airlock has zero dependencies.
COPY airlock.mjs policy.mjs asi.mjs scopes.mjs ledger.mjs report.mjs http.mjs tools.mjs telemetry.mjs scan.mjs package.json LICENSE ./
COPY examples/mock-mcp-server.mjs ./examples/

# Ledger/approvals default to the working directory; in a container that is
# /app (owned by root), so point them at a writable, ephemeral location.
# Mount a volume and override AIRLOCK_LEDGER to persist the audit ledger.
ENV AIRLOCK_LEDGER=/tmp/airlock-ledger.jsonl \
    AIRLOCK_APPROVALS=/tmp/airlock-approvals.txt \
    NODE_ENV=production

USER node

ENTRYPOINT ["node", "airlock.mjs"]
CMD ["--", "node", "examples/mock-mcp-server.mjs"]
