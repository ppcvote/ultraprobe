/**
 * ultraprobe — AAO (Agent Accessibility Optimization) Scanner
 * Checks whether a website is accessible and usable by AI agents.
 * Pure HTML parsing, zero dependencies, $0 cost.
 *
 * MIT License — Copyright (c) 2026 Ultra Creation Co., Ltd.
 */

import type { AaoResult, WebCheck, WebCategory, Grade } from '../types.js'

function scoreToGrade(score: number): Grade {
  if (score >= 90) return 'A'
  if (score >= 75) return 'B'
  if (score >= 60) return 'C'
  if (score >= 45) return 'D'
  if (score >= 30) return 'E'
  return 'F'
}

function calcScore(checks: WebCheck[]): number {
  const scorable = checks.filter(c => c.status !== 'info')
  if (scorable.length === 0) return 100
  const total = scorable.reduce((s, c) => s + c.weight, 0)
  const passed = scorable.filter(c => c.status === 'pass').reduce((s, c) => s + c.weight, 0)
  const partial = scorable.filter(c => c.status === 'warn').reduce((s, c) => s + c.weight * 0.5, 0)
  return Math.round(((passed + partial) / total) * 100)
}

function checkApiDiscoverability(html: string): WebCategory {
  const checks: WebCheck[] = []

  const hasOpenApi = /swagger|openapi|api-docs|\/docs|\/api\/v/i.test(html)
  checks.push({ id: 'openapi', name: 'OpenAPI / Swagger', weight: 3, status: hasOpenApi ? 'pass' : 'fail', value: hasOpenApi ? 'API documentation link detected' : undefined, recommendation: hasOpenApi ? undefined : 'Add a link to your API documentation (OpenAPI/Swagger).' })

  const hasGraphQL = /graphql|\/graphql/i.test(html)
  checks.push({ id: 'graphql', name: 'GraphQL endpoint', weight: 1, status: hasGraphQL ? 'pass' : 'info', value: hasGraphQL ? 'GraphQL detected' : 'Not found (optional)' })

  const apiLinks = (html.match(/<a[^>]*href=["'][^"']*(?:api|developer|docs|integrate)[^"']*["'][^>]*>/gi) || []).length
  checks.push({ id: 'api-links', name: 'API/Developer links', weight: 2, status: apiLinks > 0 ? 'pass' : 'warn', value: `${apiLinks} API/developer link(s)`, recommendation: apiLinks > 0 ? undefined : 'Add visible links to API documentation or developer resources.' })

  return { id: 'api-discover', name: 'API Discoverability', checks, score: calcScore(checks) }
}

function checkDataStructure(html: string): WebCategory {
  const checks: WebCheck[] = []

  const hasProduct = /Product|Service|Offer|PriceSpecification/i.test(html)
  checks.push({ id: 'structured-products', name: 'Product/Service structured data', weight: 3, status: hasProduct ? 'pass' : 'fail', recommendation: hasProduct ? undefined : 'Add Product or Service JSON-LD so agents can read your offerings.' })

  const hasPrice = /price|cost|pricing|NT\$|USD|\$\d|¥|€/i.test(html)
  checks.push({ id: 'price-data', name: 'Price information', weight: 2, status: hasPrice ? 'pass' : 'warn', recommendation: hasPrice ? undefined : 'Include clear pricing information.' })

  const tables = (html.match(/<table/gi) || []).length
  const lists = (html.match(/<ul|<ol/gi) || []).length
  checks.push({ id: 'data-tables', name: 'Structured data tables', weight: 2, status: tables > 0 ? 'pass' : lists > 2 ? 'pass' : 'warn', value: `${tables} table(s), ${lists} list(s)`, recommendation: tables === 0 && lists < 3 ? 'Use HTML tables or lists to organize data for agent extraction.' : undefined })

  const hasMicrodata = /itemscope|itemprop|itemtype/i.test(html)
  checks.push({ id: 'microdata', name: 'Microdata attributes', weight: 1, status: hasMicrodata ? 'pass' : 'info', value: hasMicrodata ? 'Microdata detected' : 'Not found (optional)' })

  return { id: 'data-structure', name: 'Data Structure', checks, score: calcScore(checks) }
}

function checkActionEndpoints(html: string): WebCategory {
  const checks: WebCheck[] = []

  const forms = (html.match(/<form/gi) || []).length
  checks.push({ id: 'action-forms', name: 'Action forms', weight: 3, status: forms > 0 ? 'pass' : 'fail', value: `${forms} form(s) detected`, recommendation: forms > 0 ? undefined : 'Add HTML forms for key actions (contact, subscribe, purchase).' })

  const hasBuyAction = /add.to.cart|buy.now|purchase|checkout|subscribe|sign.up|register|book.now|reserve/i.test(html)
  checks.push({ id: 'buy-actions', name: 'Purchase/booking actions', weight: 2, status: hasBuyAction ? 'pass' : 'info', value: hasBuyAction ? 'Transaction action(s) detected' : 'No purchase/booking actions found' })

  const hasContact = /contact|email|phone|tel:|mailto:|line\.me|wa\.me/i.test(html)
  checks.push({ id: 'contact-actions', name: 'Contact methods', weight: 2, status: hasContact ? 'pass' : 'fail', recommendation: hasContact ? undefined : 'Add clear contact information (email, phone, messaging).' })

  return { id: 'action-endpoints', name: 'Action Endpoints', checks, score: calcScore(checks) }
}

function checkAgentProtocols(html: string): WebCategory {
  const checks: WebCheck[] = []

  const hasLlmsTxt = /llms\.txt/i.test(html)
  checks.push({ id: 'llms-txt-aao', name: 'llms.txt', weight: 3, status: hasLlmsTxt ? 'pass' : 'fail', recommendation: hasLlmsTxt ? undefined : 'Create a /llms.txt file so AI agents can understand your site. See llmstxt.org.' })

  const hasAiPlugin = /ai-plugin\.json|\.well-known\/ai-plugin/i.test(html)
  checks.push({ id: 'ai-plugin', name: 'AI plugin manifest', weight: 2, status: hasAiPlugin ? 'pass' : 'info', value: hasAiPlugin ? 'AI plugin manifest detected' : 'Not found (optional)' })

  const hasMcp = /mcp|model.context.protocol|agent.skill/i.test(html)
  checks.push({ id: 'mcp-support', name: 'MCP / Agent skill', weight: 2, status: hasMcp ? 'pass' : 'info', value: hasMcp ? 'MCP/Agent skill reference detected' : 'Not found (emerging standard)' })

  const hasFeed = /<link[^>]+type=["']application\/(rss|atom)\+xml["']/i.test(html)
  checks.push({ id: 'feed', name: 'RSS/Atom feed', weight: 1, status: hasFeed ? 'pass' : 'warn', recommendation: hasFeed ? undefined : 'Add an RSS/Atom feed so agents can monitor content updates.' })

  return { id: 'agent-protocols', name: 'Agent Protocols', checks, score: calcScore(checks) }
}

function checkMachineReadability(html: string): WebCategory {
  const checks: WebCheck[] = []

  const semanticTags = ['main', 'article', 'section', 'nav', 'aside', 'header', 'footer']
  const foundTags = semanticTags.filter(tag => new RegExp(`<${tag}[\\s>]`, 'i').test(html))
  checks.push({ id: 'semantic-html-aao', name: 'Semantic HTML5', weight: 2, status: foundTags.length >= 3 ? 'pass' : foundTags.length >= 1 ? 'warn' : 'fail', value: `Found: ${foundTags.join(', ') || 'none'}`, recommendation: foundTags.length < 3 ? 'Use semantic HTML5 elements (<main>, <article>, <nav>) for page structure.' : undefined })

  const ariaCount = (html.match(/aria-label|aria-describedby|role=/gi) || []).length
  checks.push({ id: 'aria-labels', name: 'ARIA accessibility labels', weight: 1, status: ariaCount >= 3 ? 'pass' : ariaCount >= 1 ? 'warn' : 'fail', value: `${ariaCount} ARIA attribute(s)`, recommendation: ariaCount < 3 ? 'Add ARIA labels to interactive elements.' : undefined })

  const hasCleanUrls = !/jsessionid|phpsessid|sid=|token=/i.test(html)
  checks.push({ id: 'clean-urls', name: 'Clean URLs', weight: 2, status: hasCleanUrls ? 'pass' : 'fail', recommendation: hasCleanUrls ? undefined : 'Remove session IDs from URLs.' })

  const hasLang = /<html[^>]+lang=/i.test(html)
  checks.push({ id: 'lang-attr-aao', name: 'Language declaration', weight: 1, status: hasLang ? 'pass' : 'fail', recommendation: hasLang ? undefined : 'Add lang attribute to <html> for agent language detection.' })

  return { id: 'machine-readable', name: 'Machine Readability', checks, score: calcScore(checks) }
}

function checkAuthClarity(html: string): WebCategory {
  const checks: WebCheck[] = []

  const hasAuthLinks = /login|sign.in|register|sign.up|create.account/i.test(html)
  checks.push({ id: 'auth-links', name: 'Authentication links', weight: 2, status: hasAuthLinks ? 'pass' : 'info', value: hasAuthLinks ? 'Auth flow detected' : 'No auth links (public site)' })

  const hasOAuth = /oauth|openid|sso|google.*sign|facebook.*login|apple.*sign/i.test(html)
  checks.push({ id: 'oauth-support', name: 'OAuth/SSO support', weight: 1, status: hasOAuth ? 'pass' : 'info', value: hasOAuth ? 'OAuth/SSO detected' : 'Not found (optional)' })

  const hasApiKey = /api.key|access.token|bearer|authorization/i.test(html)
  checks.push({ id: 'api-key-docs', name: 'API key documentation', weight: 2, status: hasApiKey ? 'pass' : 'info', value: hasApiKey ? 'API auth docs detected' : 'Not found' })

  const hasFreeTier = /free|no.sign.up|no.registration|public.api|open.access/i.test(html)
  checks.push({ id: 'free-access', name: 'Free/public access', weight: 2, status: hasFreeTier ? 'pass' : 'info', value: hasFreeTier ? 'Free/public access indicated' : 'Access level unclear' })

  return { id: 'auth-clarity', name: 'Authentication Clarity', checks, score: calcScore(checks) }
}

export function runAaoScan(html: string, url: string): AaoResult {
  const categories = [
    checkApiDiscoverability(html),
    checkDataStructure(html),
    checkActionEndpoints(html),
    checkAgentProtocols(html),
    checkMachineReadability(html),
    checkAuthClarity(html),
  ]

  const totalScore = categories.reduce((s, c) => s + c.score, 0)
  const score = Math.round(totalScore / categories.length)
  const grade = scoreToGrade(score)
  const failCount = categories.reduce((s, cat) => s + cat.checks.filter(c => c.status === 'fail').length, 0)

  const summary = score >= 90
    ? 'Excellent agent accessibility! Your site is well-prepared for AI agent interactions.'
    : score >= 75
    ? `Good agent readiness. ${failCount} issue(s) could improve agent compatibility.`
    : score >= 60
    ? `Moderate agent accessibility. ${failCount} issue(s) limiting agent interactions.`
    : `Low agent accessibility. ${failCount} issue(s) make it difficult for AI agents to use your site.`

  return { score, grade, summary, categories }
}
