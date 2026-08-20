/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

/*
 * Converts a ZAP JSON report into SARIF 2.1.0 and prints a Markdown summary.
 *
 *   node scripts/zapToSarif.mjs <zap-report.json> <output.sarif> <tool-suffix>
 *
 * DAST findings have URLs instead of source locations, so the SARIF is archived
 * as a build artifact for downstream vulnerability management instead of being
 * uploaded to GitHub code scanning (see SECURITY_SCANNING.md).
 */

import { readFileSync, writeFileSync } from 'node:fs'

const [reportFile, sarifFile, toolSuffix = 'zap'] = process.argv.slice(2)

if (!reportFile || !sarifFile) {
  console.error('Usage: node scripts/zapToSarif.mjs <zap-report.json> <output.sarif> [tool-suffix]')
  process.exit(1)
}

// ZAP riskcode: 0 informational, 1 low, 2 medium, 3 high
const sarifLevels = ['note', 'note', 'warning', 'error']
const riskNames = ['Informational', 'Low', 'Medium', 'High']

const stripHtml = (text) => (text ?? '').replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim()

let report
try {
  report = JSON.parse(readFileSync(reportFile, 'utf8'))
} catch (error) {
  console.log(`## DAST: \`${reportFile}\``)
  console.log('')
  console.log(`No parsable ZAP report found (${error.message}). The scan probably did not complete.`)
  process.exit(0)
}

const alerts = (report.site ?? []).flatMap((site) =>
  (site.alerts ?? []).map((alert) => ({ ...alert, host: `${site['@name']}` }))
)

const rules = new Map()
const results = []

for (const alert of alerts) {
  const ruleId = `zap-${alert.pluginid}`
  const riskcode = Number(alert.riskcode ?? 0)
  if (!rules.has(ruleId)) {
    rules.set(ruleId, {
      id: ruleId,
      name: alert.alert ?? alert.name ?? ruleId,
      shortDescription: { text: alert.name ?? alert.alert ?? ruleId },
      fullDescription: { text: stripHtml(alert.desc) },
      help: {
        text: [stripHtml(alert.solution), stripHtml(alert.reference)].filter(Boolean).join('\n\n') || 'See https://www.zaproxy.org/docs/alerts/'
      },
      properties: {
        tags: ['dast', 'zap', ...(alert.cweid && alert.cweid !== '-1' ? [`CWE-${alert.cweid}`] : [])],
        'security-severity': String(riskcode * 3),
        precision: (alert.confidence ?? '2') >= '3' ? 'high' : 'medium'
      }
    })
  }
  for (const instance of alert.instances ?? [{ uri: alert.host }]) {
    results.push({
      ruleId,
      level: sarifLevels[riskcode] ?? 'note',
      message: {
        text: [
          `${alert.name}: ${instance.method ?? 'GET'} ${instance.uri}`,
          instance.param ? `parameter: ${instance.param}` : null,
          instance.evidence ? `evidence: ${instance.evidence}` : null
        ].filter(Boolean).join(' | ')
      },
      locations: [{
        physicalLocation: { artifactLocation: { uri: instance.uri } },
        properties: { httpMethod: instance.method ?? 'GET' }
      }],
      partialFingerprints: { zapAlertRef: `${alert.pluginid}:${alert.alertRef ?? alert.pluginid}` }
    })
  }
}

writeFileSync(sarifFile, JSON.stringify({
  version: '2.1.0',
  $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json',
  runs: [{
    tool: {
      driver: {
        name: `OWASP ZAP (${toolSuffix})`,
        version: report['@version'] ?? 'unknown',
        informationUri: 'https://www.zaproxy.org',
        rules: [...rules.values()]
      }
    },
    results
  }]
}, null, 2) + '\n')

const countsByRisk = riskNames.map((risk, riskcode) =>
  [risk, alerts.filter((alert) => Number(alert.riskcode ?? 0) === riskcode).length]
)

console.log(`## DAST: ZAP ${toolSuffix} scan`)
console.log('')
console.log(`Alerts: **${alerts.length}** (${countsByRisk.map(([risk, count]) => `${risk}: ${count}`).join(', ')}), instances: **${results.length}**. Report-only.`)
console.log('')
if (alerts.length > 0) {
  console.log('| Risk | Alert | Plugin | Instances | CWE |')
  console.log('|---|---|---|---|---|')
  for (const alert of alerts.sort((a, b) => Number(b.riskcode) - Number(a.riskcode))) {
    console.log(`| ${riskNames[Number(alert.riskcode ?? 0)]} | ${alert.name} | ${alert.pluginid} | ${(alert.instances ?? []).length} | ${alert.cweid ?? '-'} |`)
  }
  console.log('')
  console.log('Triage every Medium/High alert against `data/static/challenges.yml` before filing an issue - see `SECURITY_SCANNING.md`.')
}
