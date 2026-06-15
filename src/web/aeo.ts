/**
 * ultraprobe — AEO (Answer Engine Optimization) Scanner
 * Pure HTML parsing, zero dependencies, $0 cost.
 *
 * MIT License — Copyright (c) 2026 Ultra Creation Co., Ltd.
 */

import type { AeoResult, WebCheck, WebCategory, Grade } from '../types.js'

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
  const total = scorable.reduce((s, c) => s + c.weight, 0)
  if (total === 0) return 100
  const passed = scorable.filter(c => c.status === 'pass').reduce((s, c) => s + c.weight, 0)
  const partial = scorable.filter(c => c.status === 'warn').reduce((s, c) => s + c.weight * 0.5, 0)
  return Math.round(((passed + partial) / total) * 100)
}

function stripHtml(html: string): string {
  return html.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim()
}

function getJsonLdTypes(html: string): string[] {
  const types: string[] = []
  const blocks = [...html.matchAll(/<script[^>]+type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi)]
  for (const b of blocks) {
    for (const m of b[1].matchAll(/"@type"\s*:\s*"([^"]+)"/g)) types.push(m[1])
  }
  return types
}

function checkFaqSchema(html: string): WebCategory {
  const checks: WebCheck[] = []
  const types = getJsonLdTypes(html)

  checks.push({ id: 'faq-schema', name: 'FAQPage schema', weight: 3, status: types.includes('FAQPage') ? 'pass' : 'fail', recommendation: types.includes('FAQPage') ? undefined : 'Add FAQPage JSON-LD schema — AI engines strongly favor structured Q&A.' })

  checks.push({ id: 'howto-schema', name: 'HowTo schema', weight: 2, status: types.includes('HowTo') ? 'pass' : 'info', value: types.includes('HowTo') ? 'Present' : 'Not found (recommended for tutorials)', recommendation: types.includes('HowTo') ? undefined : 'Add HowTo schema for step-by-step content.' })

  const hasQA = types.includes('QAPage') || types.includes('Question') || types.includes('Answer')
  checks.push({ id: 'qa-schema', name: 'Q&A schema', weight: 2, status: hasQA ? 'pass' : 'info', value: hasQA ? 'Present' : 'Not found (optional)' })

  return { id: 'faq-schema', name: 'FAQ Schema', checks, score: calcScore(checks) }
}

function checkAnswerReady(html: string): WebCategory {
  const checks: WebCheck[] = []

  // Q&A headings
  const qaHeadings = [...html.matchAll(/<h[2-3][^>]*>([^<]*)/gi)]
  const qaPatterns = qaHeadings.filter(m => /^(what|how|why|when|where|who|can|does|is|will|should|which)/i.test(m[1].trim()))
  checks.push({ id: 'qa-headings', name: 'Q&A pattern headings', weight: 3, status: qaPatterns.length >= 3 ? 'pass' : qaPatterns.length >= 1 ? 'warn' : 'fail', value: `${qaPatterns.length} question-style headings`, recommendation: qaPatterns.length < 3 ? 'Use question-format headings (What is..., How to...) — AI engines extract these as answers.' : undefined })

  // Lists
  const uls = html.match(/<ul[\s>]/gi) || []
  const ols = html.match(/<ol[\s>]/gi) || []
  const listCount = uls.length + ols.length
  checks.push({ id: 'list-usage', name: 'Structured lists', weight: 2, status: listCount >= 3 ? 'pass' : listCount >= 1 ? 'warn' : 'fail', value: `${listCount} lists`, recommendation: listCount < 3 ? 'Use bullet/numbered lists — AI engines prefer structured, scannable content.' : undefined })

  // Short paragraphs
  const paragraphs = [...html.matchAll(/<p[^>]*>([\s\S]*?)<\/p>/gi)]
  if (paragraphs.length > 0) {
    const avgLen = paragraphs.reduce((s, m) => s + stripHtml(m[1]).length, 0) / paragraphs.length
    checks.push({ id: 'short-paragraphs', name: 'Concise paragraphs', weight: 2, status: avgLen <= 150 ? 'pass' : avgLen <= 250 ? 'warn' : 'fail', value: `Avg ${Math.round(avgLen)} chars/paragraph`, recommendation: avgLen > 150 ? 'Keep paragraphs under 150 chars for better AI extraction.' : undefined })
  } else {
    checks.push({ id: 'short-paragraphs', name: 'Concise paragraphs', status: 'warn', value: 'No <p> tags found', weight: 2 })
  }

  // Definition patterns
  const defPatterns = html.match(/<(strong|b)>[^<]+<\/\1>\s*[:\u2014\u2013-]/g) || []
  checks.push({ id: 'definitions', name: 'Definition patterns', weight: 1, status: defPatterns.length >= 2 ? 'pass' : defPatterns.length >= 1 ? 'warn' : 'info', value: `${defPatterns.length} definition-style patterns`, recommendation: defPatterns.length < 2 ? 'Use "**Term** \u2014 definition" patterns for AI-extractable definitions.' : undefined })

  return { id: 'answer-ready', name: 'Answer-Ready Content', checks, score: calcScore(checks) }
}

function checkStructuredRichness(html: string): WebCategory {
  const checks: WebCheck[] = []
  const types = getJsonLdTypes(html)

  checks.push({ id: 'breadcrumb-schema', name: 'BreadcrumbList schema', weight: 2, status: types.includes('BreadcrumbList') ? 'pass' : 'warn', recommendation: types.includes('BreadcrumbList') ? undefined : 'Add BreadcrumbList schema for navigation context.' })

  const hasArticle = types.includes('Article') || types.includes('BlogPosting') || types.includes('NewsArticle') || types.includes('TechArticle')
  const hasPageType = hasArticle || types.includes('ProfessionalService') || types.includes('LocalBusiness') || types.includes('Product') || types.includes('SoftwareApplication')
  checks.push({ id: 'article-schema', name: 'Content type schema', weight: 3, status: hasPageType ? 'pass' : 'fail', recommendation: hasPageType ? undefined : 'Add Article, ProfessionalService, or content type schema — critical for AI citation.' })

  checks.push({ id: 'org-schema', name: 'Organization schema', weight: 2, status: types.includes('Organization') ? 'pass' : 'warn', recommendation: types.includes('Organization') ? undefined : 'Add Organization schema to establish entity identity.' })

  return { id: 'structured-rich', name: 'Structured Data Richness', checks, score: calcScore(checks) }
}

function checkContentClarity(html: string): WebCategory {
  const checks: WebCheck[] = []
  const text = stripHtml(html)
  const wordCount = text.split(/\s+/).filter(w => w.length > 0).length
  const cjkChars = (text.match(/[\u4e00-\u9fff]/g) || []).length
  const totalWords = wordCount + cjkChars

  // Heading density
  const headings = html.match(/<h[1-6][\s>]/gi) || []
  const headingsPer500 = totalWords > 0 ? (headings.length / totalWords) * 500 : 0
  checks.push({ id: 'heading-density', name: 'Heading density', weight: 2, status: headingsPer500 >= 1 && headingsPer500 <= 5 ? 'pass' : headingsPer500 > 0 ? 'warn' : 'fail', value: `${headings.length} headings / ${totalWords} words`, recommendation: headingsPer500 < 1 ? 'Add more headings — AI engines use headings to understand structure.' : undefined })

  // Content length
  checks.push({ id: 'content-length', name: 'Content length', weight: 2, status: totalWords >= 300 && totalWords <= 5000 ? 'pass' : totalWords > 5000 ? 'warn' : 'fail', value: `~${totalWords} words`, recommendation: totalWords < 300 ? 'Aim for 300+ words for AI engines to consider your page.' : totalWords > 5000 ? 'Consider splitting into focused pages.' : undefined })

  // Direct answer patterns
  const directAnswers = text.match(/(is|are|means|refers to|involves|consists of|includes)\s/gi) || []
  checks.push({ id: 'direct-answers', name: 'Direct answer patterns', weight: 2, status: directAnswers.length >= 5 ? 'pass' : directAnswers.length >= 2 ? 'warn' : 'fail', value: `${directAnswers.length} direct answer sentences`, recommendation: directAnswers.length < 5 ? 'Use direct answer patterns (e.g., "X is..." or "X means...").' : undefined })

  return { id: 'clarity', name: 'Content Clarity', checks, score: calcScore(checks) }
}

function checkCitationFriendly(html: string): WebCategory {
  const checks: WebCheck[] = []

  const hasAuthor = /<meta[^>]+name=["']author["']/i.test(html) || /["']author["']\s*:/i.test(html) || /<a[^>]+rel=["']author["']/i.test(html)
  checks.push({ id: 'author-info', name: 'Author information', weight: 3, status: hasAuthor ? 'pass' : 'fail', recommendation: hasAuthor ? undefined : 'Add author meta tag or JSON-LD author for AI citation.' })

  const hasDate = /datePublished/i.test(html) || /dateModified/i.test(html) || /<time[^>]+datetime/i.test(html) || /<meta[^>]+article:published_time/i.test(html)
  checks.push({ id: 'date-info', name: 'Publication date', weight: 3, status: hasDate ? 'pass' : 'fail', recommendation: hasDate ? undefined : 'Add datePublished/dateModified — AI engines prioritize dated content.' })

  return { id: 'citation', name: 'Citation-Friendliness', checks, score: calcScore(checks) }
}

function checkAiCrawlerAccess(html: string): WebCategory {
  const checks: WebCheck[] = []

  const robotsMeta = html.match(/<meta[^>]+name=["']robots["'][^>]*content=["']([^"']*)["']/i)
  const robotsContent = robotsMeta ? robotsMeta[1] : ''
  const generallyBlocked = robotsContent.includes('noindex') || robotsContent.includes('none')
  checks.push({ id: 'general-indexable', name: 'Page indexable by AI', weight: 3, status: generallyBlocked ? 'fail' : 'pass', value: generallyBlocked ? 'noindex — AI engines cannot read this page' : 'Page is indexable', recommendation: generallyBlocked ? 'Remove noindex if you want AI engines to cite your content.' : undefined })

  const aiBots = ['GPTBot', 'ClaudeBot', 'PerplexityBot', 'Google-Extended', 'CCBot', 'anthropic-ai']
  const blockedBots: string[] = []
  for (const bot of aiBots) {
    const botMeta = html.match(new RegExp(`<meta[^>]+name=["']${bot}["'][^>]*content=["']([^"']*)["']`, 'i'))
    if (botMeta && (botMeta[1].includes('noindex') || botMeta[1].includes('none'))) {
      blockedBots.push(bot)
    }
  }
  checks.push({ id: 'ai-bots-access', name: 'AI crawler access', weight: 2, status: blockedBots.length > 0 ? 'warn' : 'pass', value: blockedBots.length > 0 ? `Blocked: ${blockedBots.join(', ')}` : 'No AI-specific blocks detected' })

  // llms.txt
  const hasLlmsTxt = /llms\.txt/i.test(html) || /llms-full\.txt/i.test(html)
  checks.push({ id: 'llms-txt', name: 'llms.txt reference', weight: 3, status: hasLlmsTxt ? 'pass' : 'fail', recommendation: hasLlmsTxt ? undefined : 'Add llms.txt — the emerging standard for AI-readable site context. See llmstxt.org.' })

  // Semantic HTML5
  const hasMain = /<main[\s>]/i.test(html)
  const hasArticle = /<article[\s>]/i.test(html)
  const hasNav = /<nav[\s>]/i.test(html)
  const semanticCount = [hasMain, hasArticle, hasNav].filter(Boolean).length
  checks.push({ id: 'semantic-html', name: 'Semantic HTML5 elements', weight: 2, status: semanticCount >= 2 ? 'pass' : semanticCount >= 1 ? 'warn' : 'fail', value: `Found: ${[hasMain && '<main>', hasArticle && '<article>', hasNav && '<nav>'].filter(Boolean).join(', ') || 'none'}`, recommendation: semanticCount < 2 ? 'Use semantic HTML5 elements (<main>, <article>, <nav>) for AI content extraction.' : undefined })

  return { id: 'ai-crawler', name: 'AI Crawler Access', checks, score: calcScore(checks) }
}

export function runAeoScan(html: string, url: string): AeoResult {
  const categories = [
    checkFaqSchema(html),
    checkAnswerReady(html),
    checkStructuredRichness(html),
    checkContentClarity(html),
    checkCitationFriendly(html),
    checkAiCrawlerAccess(html),
  ]

  const scorable = categories.flatMap(cat => cat.checks).filter(c => c.status !== 'info')
  const totalWeight = scorable.reduce((s, c) => s + c.weight, 0)
  const passedWeight = scorable.filter(c => c.status === 'pass').reduce((s, c) => s + c.weight, 0)
  const warnWeight = scorable.filter(c => c.status === 'warn').reduce((s, c) => s + c.weight * 0.5, 0)

  const score = totalWeight > 0 ? Math.round(((passedWeight + warnWeight) / totalWeight) * 100) : 0
  const grade = scoreToGrade(score)
  const failCount = categories.reduce((s, cat) => s + cat.checks.filter(c => c.status === 'fail').length, 0)

  const summary = score >= 90
    ? 'Excellent AEO! Your content is highly optimized for AI search engines.'
    : score >= 75
    ? `Good AEO foundation. ${failCount} improvement(s) to boost AI search visibility.`
    : score >= 60
    ? `Moderate AEO readiness. ${failCount} issue(s) limiting AI search visibility.`
    : `Poorly optimized for AI search engines. ${failCount} critical issue(s) need attention.`

  return { score, grade, summary, categories }
}
