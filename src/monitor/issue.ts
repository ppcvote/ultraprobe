/**
 * ultraprobe — GitHub issue body and optional create/update
 * Posts only when asked. Tests mock fetch.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import type { FindingDiff, MonitorSnapshot, NormalizedFinding } from './types.js'

export const ISSUE_MARKER = '<!-- ultraprobe-monitor -->'
export const ISSUE_TITLE = '[UltraProbe] New monitoring findings'

function line(finding: NormalizedFinding): string {
  const loc = finding.path ? ` (${finding.path}${finding.line ? `:${finding.line}` : ''})` : ''
  return `- **${finding.severity}** \`${finding.id}\` ${finding.title}${loc}`
}

export function formatIssueBody(snapshot: MonitorSnapshot, diff: FindingDiff): string {
  const kevNote = snapshot.kev?.note ?? ''
  return [
    ISSUE_MARKER,
    '',
    'UltraProbe found new monitoring findings compared with the previous baseline.',
    '',
    `Scan time: ${snapshot.timestamp}`,
    `New: ${diff.added.length}  Resolved: ${diff.resolved.length}  Unchanged: ${diff.unchanged.length}`,
    '',
    '## New findings',
    ...(diff.added.length ? diff.added.map(line) : ['- none']),
    '',
    '## Resolved findings',
    ...(diff.resolved.length ? diff.resolved.map(line) : ['- none']),
    '',
    kevNote ? `KEV: ${kevNote}` : '',
    '',
    '_This issue is updated in place. It is a monitoring signal, not a certification._',
  ].filter((row, i, arr) => row !== '' || arr[i - 1] !== '').join('\n')
}

interface GitHubIssue {
  number: number
  title: string
  body?: string
  state: string
  pull_request?: unknown
}

async function listOpenIssues(fetchImpl: typeof fetch, repo: string, token: string): Promise<GitHubIssue[]> {
  const issues: GitHubIssue[] = []
  for (let page = 1; page <= 50; page++) {
    const listUrl = `https://api.github.com/repos/${repo}/issues?state=open&per_page=100&page=${page}`
    const listed = await fetchImpl(listUrl, {
      headers: {
        Accept: 'application/vnd.github+json',
        Authorization: `Bearer ${token}`,
        'User-Agent': 'UltraProbe-monitor',
        'X-GitHub-Api-Version': '2022-11-28',
      },
    })
    if (!listed.ok) throw new Error(`GitHub API list issues returned HTTP ${listed.status}`)
    const batch = await listed.json() as GitHubIssue[]
    for (const item of batch) {
      if (item.pull_request) continue
      issues.push(item)
    }
    if (batch.length < 100) break
  }
  return issues
}

/** Create or update the single open monitor issue. */
export async function upsertMonitorIssue(options: {
  repo: string
  token: string
  snapshot: MonitorSnapshot
  diff: FindingDiff
  fetchImpl?: typeof fetch
}): Promise<{ action: 'created' | 'updated' | 'skipped'; number?: number }> {
  if (options.diff.added.length === 0) return { action: 'skipped' }
  const fetchImpl = options.fetchImpl ?? fetch
  const body = formatIssueBody(options.snapshot, options.diff)
  const issues = await listOpenIssues(fetchImpl, options.repo, options.token)
  const existing = issues.find(issue => (issue.body ?? '').includes(ISSUE_MARKER))

  if (existing) {
    const updated = await fetchImpl(`https://api.github.com/repos/${options.repo}/issues/${existing.number}`, {
      method: 'PATCH',
      headers: {
        Accept: 'application/vnd.github+json',
        Authorization: `Bearer ${options.token}`,
        'User-Agent': 'UltraProbe-monitor',
        'Content-Type': 'application/json',
        'X-GitHub-Api-Version': '2022-11-28',
      },
      body: JSON.stringify({ title: ISSUE_TITLE, body }),
    })
    if (!updated.ok) throw new Error(`GitHub API update issue returned HTTP ${updated.status}`)
    return { action: 'updated', number: existing.number }
  }

  const created = await fetchImpl(`https://api.github.com/repos/${options.repo}/issues`, {
    method: 'POST',
    headers: {
      Accept: 'application/vnd.github+json',
      Authorization: `Bearer ${options.token}`,
      'User-Agent': 'UltraProbe-monitor',
      'Content-Type': 'application/json',
      'X-GitHub-Api-Version': '2022-11-28',
    },
    body: JSON.stringify({ title: ISSUE_TITLE, body }),
  })
  if (!created.ok) throw new Error(`GitHub API create issue returned HTTP ${created.status}`)
  const issue = await created.json() as GitHubIssue
  return { action: 'created', number: issue.number }
}
