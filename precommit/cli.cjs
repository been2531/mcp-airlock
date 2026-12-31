#!/usr/bin/env node
// airlock-check: pre-commit entry. Files arrive as argv; exit 1 on any
// finding (pre-commit contract: nonzero exit = hook failure), 0 when clean.
// No network calls. Lightweight 6-pattern subset for commit time; the
// gateway/Action in mcp-airlock 0.12.0 run the full 34-rule policy.
const fs = require('fs');
const { scanText } = require('./scanner.cjs');

function main(argv) {
  const files = argv.filter((a) => !a.startsWith('-'));
  let findings = [];
  for (const f of files) {
    let text;
    try { text = fs.readFileSync(f, 'utf8'); } catch { continue; }
    findings = findings.concat(scanText(text, f));
  }
  for (const x of findings) {
    console.log(`${x.file}:${x.line} [${x.severity}] ${x.rule}: ${x.msg}`);
  }
  if (findings.length) {
    console.log(`airlock-check: ${findings.length} finding(s). Full audit pack: see README.`);
    return 1;
  }
  return 0;
}
if (require.main === module) process.exit(main(process.argv.slice(2)));
module.exports = { main };
