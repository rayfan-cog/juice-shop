/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { readFileSync } from 'node:fs'
import { basename } from 'node:path'

const severities = ['critical', 'high', 'moderate', 'low', 'info']

const summarize = (file) => {
  let report
  try {
    report = JSON.parse(readFileSync(file, 'utf8'))
  } catch {
    return `### ${basename(file)}\n\nNo parsable audit report found.\n`
  }
  const vulnerabilities = Object.values(report.vulnerabilities ?? {})
  const counts = report.metadata?.vulnerabilities ?? {}
  const lines = [
    `### ${basename(file)}`,
    '',
    `Total advisories: **${vulnerabilities.length}** (` +
      severities.map((severity) => `${severity}: ${counts[severity] ?? 0}`).join(', ') + ')',
    ''
  ]
  const direct = vulnerabilities.filter((vulnerability) => vulnerability.isDirect)
  if (direct.length > 0) {
    lines.push('| Direct dependency | Severity | Advisories |', '|---|---|---|')
    for (const vulnerability of direct.sort((a, b) => severities.indexOf(a.severity) - severities.indexOf(b.severity))) {
      const titles = (vulnerability.via ?? [])
        .filter((via) => typeof via === 'object')
        .map((via) => via.title)
        .join('; ')
      lines.push(`| \`${vulnerability.name}\` | ${vulnerability.severity} | ${titles || 'transitive only'} |`)
    }
    lines.push('')
  }
  return lines.join('\n')
}

console.log('## SCA: `npm audit` summary')
console.log('')
console.log('Report-only: Juice Shop deliberately ships outdated and vulnerable dependencies for its "Vulnerable Components" challenges, so findings here never fail the build. See `SECURITY_SCANNING.md` for triage guidance.')
console.log('')
for (const file of process.argv.slice(2)) {
  console.log(summarize(file))
}
