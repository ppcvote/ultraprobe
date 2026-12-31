/**
 * Sticky pull-request comment for the UltraProbe Action summary.
 * Posts only on pull_request. Fork tokens and HTTP 403 skip without failing.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { ACTION_SUMMARY_MARKER } from './action-summary.js'

export const ACTION_COMMENT_MARKER = ACTION_SUMMARY_MARKER

const REPO = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/
const PR_NUMBER = /^[1-9][0-9]{0,9}$/

export interface ActionCommentEnv {
  eventName?: string
  prComment?: string
  token?: string
  repo?: string
  prNumber?: string
  headRepo?: string
}

export interface ActionCommentResult {
  action: 'created' | 'updated' | 'skipped'
  reason?: string
  number?: number
}

interface GitHubComment {
  id: number
  body?: string
}

export function commentSkipReason(env: ActionCommentEnv): string | null {
  if (env.prComment !== 'true') return 'pr-comment is off'
  if (env.eventName === 'pull_request_target') {
    return 'refusing pull_request_target: that event can run with a write token while checking out untrusted fork code'
  }
  if (env.eventName !== 'pull_request') return 'PR comments run on pull_request only'
  if (!env.token) return 'GITHUB_TOKEN is missing'
  if (!env.repo || !REPO.test(env.repo)) return 'GITHUB_REPOSITORY is missing or invalid'
  if (!env.prNumber || !PR_NUMBER.test(env.prNumber)) return 'pull request number is missing'
  if (env.headRepo && env.repo && env.headRepo !== env.repo) {
    return 'fork pull request: GITHUB_TOKEN is read-only, so the sticky comment was skipped'
  }
  return null
}

function headers(token: string): Record<string, string> {
  return {
    Accept: 'application/vnd.github+json',
    Authorization: `Bearer ${token}`,
    'User-Agent': 'UltraProbe-action',
    'X-GitHub-Api-Version': '2022-11-28',
  }
}

async function listComments(
  fetchImpl: typeof fetch,
  repo: string,
  prNumber: string,
  token: string,
): Promise<{ comments: GitHubComment[]; status: number }> {
  const comments: GitHubComment[] = []
  for (let page = 1; page <= 20; page++) {
    const url = `https://api.github.com/repos/${repo}/issues/${prNumber}/comments?per_page=100&page=${page}`
    const listed = await fetchImpl(url, { headers: headers(token) })
    if (!listed.ok) return { comments, status: listed.status }
    const batch = await listed.json() as GitHubComment[]
    if (!Array.isArray(batch)) return { comments, status: 500 }
    comments.push(...batch)
    if (batch.length < 100) break
  }
  return { comments, status: 200 }
}

export function findStickyComment(comments: Array<{ id: number; body?: string }>): { id: number } | undefined {
  return comments.find(comment => (comment.body ?? '').includes(ACTION_COMMENT_MARKER))
}

/** Create or update one sticky comment. Never throws for HTTP 403 or a read-only fork token. */
export async function upsertActionComment(options: {
  body: string
  env?: ActionCommentEnv
  fetchImpl?: typeof fetch
}): Promise<ActionCommentResult> {
  const env = options.env ?? {
    eventName: process.env.GITHUB_EVENT_NAME,
    prComment: process.env.INPUT_PR_COMMENT,
    token: process.env['GITHUB_TOKEN'],
    repo: process.env.GITHUB_REPOSITORY,
    prNumber: process.env.PR_NUMBER,
    headRepo: process.env.PR_HEAD_REPO,
  }
  const skip = commentSkipReason(env)
  if (skip) return { action: 'skipped', reason: skip }

  const token = env.token as string
  const repo = env.repo as string
  const prNumber = env.prNumber as string
  const fetchImpl = options.fetchImpl ?? fetch
  const body = options.body.includes(ACTION_COMMENT_MARKER)
    ? options.body
    : `${ACTION_COMMENT_MARKER}\n\n${options.body}`

  try {
    const listed = await listComments(fetchImpl, repo, prNumber, token)
    if (listed.status === 403 || listed.status === 401) {
      return { action: 'skipped', reason: `GitHub API returned HTTP ${listed.status}; sticky comment skipped` }
    }
    if (listed.status !== 200) {
      return { action: 'skipped', reason: `GitHub API list comments returned HTTP ${listed.status}` }
    }

    const existing = findStickyComment(listed.comments)
    if (existing) {
      const updated = await fetchImpl(`https://api.github.com/repos/${repo}/issues/comments/${existing.id}`, {
        method: 'PATCH',
        headers: { ...headers(token), 'Content-Type': 'application/json' },
        body: JSON.stringify({ body }),
      })
      if (updated.status === 403 || updated.status === 401) {
        return { action: 'skipped', reason: `GitHub API returned HTTP ${updated.status}; sticky comment skipped` }
      }
      if (!updated.ok) {
        return { action: 'skipped', reason: `GitHub API update comment returned HTTP ${updated.status}` }
      }
      return { action: 'updated', number: existing.id }
    }

    const created = await fetchImpl(`https://api.github.com/repos/${repo}/issues/${prNumber}/comments`, {
      method: 'POST',
      headers: { ...headers(token), 'Content-Type': 'application/json' },
      body: JSON.stringify({ body }),
    })
    if (created.status === 403 || created.status === 401) {
      return { action: 'skipped', reason: `GitHub API returned HTTP ${created.status}; sticky comment skipped` }
    }
    if (!created.ok) {
      return { action: 'skipped', reason: `GitHub API create comment returned HTTP ${created.status}` }
    }
    const comment = await created.json() as GitHubComment
    return { action: 'created', number: comment.id }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err)
    return { action: 'skipped', reason: `sticky comment skipped: ${message}` }
  }
}
