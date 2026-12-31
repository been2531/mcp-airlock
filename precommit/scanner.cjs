// Lightweight 6-pattern commit-time subset. The full 34-rule policy lives
// in policy.mjs (mcp-airlock 0.12.0 gateway/Action); this hook is not a copy of it.
const RULES = [
  { id: 'pipe-to-shell', severity: 'high', re: /\b(curl|wget)\b[^|\n]*\|\s*(sh|bash|zsh)\b/i, msg: 'Download piped directly into a shell' },
  { id: 'recursive-force-delete', severity: 'high', re: /\brm\s+-[a-z]*r[a-z]*f\b|\brm\s+-[a-z]*f[a-z]*r\b/i, msg: 'Recursive force delete in config/command' },
  { id: 'root-filesystem-scope', severity: 'high', re: /["']\/(["']|\s*[,}\]])/, msg: 'Filesystem scope appears to be the root directory' },
  { id: 'wildcard-env-passthrough', severity: 'medium', re: /["']env["']\s*:\s*["']\*["']|envPassthrough\s*[:=]\s*true/i, msg: 'All environment variables passed through to a tool/server' },
  { id: 'auto-approve-all', severity: 'medium', re: /["']?(autoApprove|alwaysAllow|auto_approve)["']?\s*[:=]\s*(\[?\s*["']\*["']|true)/i, msg: 'Tools auto-approved without per-action review' },
  { id: 'plain-http-endpoint', severity: 'low', re: /["']http:\/\/(?!localhost|127\.0\.0\.1)/i, msg: 'Non-local endpoint over plain http' },
];
function scanText(text, file = '<text>') {
  const findings = [];
  String(text).split('\n').forEach((line, i) => {
    for (const r of RULES) if (r.re.test(line)) findings.push({ file, line: i + 1, rule: r.id, severity: r.severity, msg: r.msg });
  });
  return findings;
}
module.exports = { RULES, scanText };
