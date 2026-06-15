/**
 * ultraprobe — SEO Scanner
 * Pure HTML parsing, zero dependencies, $0 cost.
 *
 * MIT License — Copyright (c) 2026 Ultra Creation Co., Ltd.
 */

import type { SeoResult, WebCheck, WebCategory, Grade } from '../types.js'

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

function extractMeta(html: string, name: string): string | null {
  const re = new RegExp(`<meta[^>]+(?:name|property)=["']${name}["'][^>]*content=["']([^"']*)["']`, 'i')
  const m = html.match(re)
  if (m) return m[1]
  const re2 = new RegExp(`<meta[^>]+content=["']([^"']*)["'][^>]*(?:name|property)=["']${name}["']`, 'i')
  const m2 = html.match(re2)
  return m2 ? m2[1] : null
}

function extractTag(html: string, tag: string): string | null {
  const re = new RegExp(`<${tag}[^>]*>([\\s\\S]*?)</${tag}>`, 'i')
  const m = html.match(re)
  return m ? m[1].replace(/<[^>]+>/g, '').trim() : null
}

function checkMetaTags(html: string, url: string): WebCategory {
  const checks: WebCheck[] = []

  // Title
  const title = extractTag(html, 'title')
  if (title) {
    const len = title.length
    if (len >= 30 && len <= 60) {
      checks.push({ id: 'title-length', name: 'Title tag', status: 'pass', value: `${len} chars`, weight: 3 })
    } else if (len > 0) {
      checks.push({ id: 'title-length', name: 'Title tag', status: 'warn', value: `${len} chars (ideal: 30-60)`, recommendation: len < 30 ? 'Title is too short, add more descriptive keywords.' : 'Title is too long, search engines may truncate it.', weight: 3 })
    }
  } else {
    checks.push({ id: 'title-length', name: 'Title tag', status: 'fail', recommendation: 'Add a <title> tag with 30-60 characters.', weight: 3 })
  }

  // Meta description
  const desc = extractMeta(html, 'description')
  if (desc) {
    const len = desc.length
    if (len >= 120 && len <= 160) {
      checks.push({ id: 'meta-desc', name: 'Meta description', status: 'pass', value: `${len} chars`, weight: 3 })
    } else if (len > 0) {
      checks.push({ id: 'meta-desc', name: 'Meta description', status: 'warn', value: `${len} chars (ideal: 120-160)`, recommendation: len < 120 ? 'Description is too short, add more detail.' : 'Description is too long, may be truncated.', weight: 3 })
    }
  } else {
    checks.push({ id: 'meta-desc', name: 'Meta description', status: 'fail', recommendation: 'Add <meta name="description"> with 120-160 characters.', weight: 3 })
  }

  // Canonical
  const hasCanonical = /<link[^>]+rel=["']canonical["'][^>]*>/i.test(html)
  checks.push({ id: 'canonical', name: 'Canonical URL', weight: 2, status: hasCanonical ? 'pass' : 'fail', recommendation: hasCanonical ? undefined : 'Add <link rel="canonical"> to prevent duplicate content issues.' })

  // Viewport
  const hasViewport = /<meta[^>]+name=["']viewport["'][^>]*>/i.test(html)
  checks.push({ id: 'viewport', name: 'Viewport meta', weight: 2, status: hasViewport ? 'pass' : 'fail', recommendation: hasViewport ? undefined : 'Add <meta name="viewport"> for mobile responsiveness.' })

  // Charset
  const hasCharset = /<meta[^>]+charset/i.test(html)
  checks.push({ id: 'charset', name: 'Charset declaration', weight: 1, status: hasCharset ? 'pass' : 'warn', recommendation: hasCharset ? undefined : 'Add <meta charset="UTF-8">.' })

  return { id: 'meta', name: 'Meta Tags', checks, score: calcScore(checks) }
}

function checkHeadings(html: string): WebCategory {
  const checks: WebCheck[] = []

  const h1Matches = html.match(/<h1[\s>]/gi) || []
  if (h1Matches.length === 1) {
    checks.push({ id: 'h1-count', name: 'Single H1 tag', status: 'pass', value: '1 H1 found', weight: 3 })
  } else if (h1Matches.length === 0) {
    checks.push({ id: 'h1-count', name: 'Single H1 tag', status: 'fail', recommendation: 'Add exactly one <h1> tag as the main heading.', weight: 3 })
  } else {
    checks.push({ id: 'h1-count', name: 'Single H1 tag', status: 'warn', value: `${h1Matches.length} H1 tags`, recommendation: 'Use only one <h1> per page.', weight: 3 })
  }

  // Heading hierarchy
  const headingLevels = [...html.matchAll(/<h([1-6])[\s>]/gi)].map(m => parseInt(m[1]))
  let hierarchyOk = true
  for (let i = 1; i < headingLevels.length; i++) {
    if (headingLevels[i] > headingLevels[i - 1] + 1) { hierarchyOk = false; break }
  }
  checks.push({ id: 'heading-hierarchy', name: 'Heading hierarchy', weight: 2, status: hierarchyOk ? 'pass' : 'warn', value: hierarchyOk ? 'No skipped levels' : 'Skipped heading levels detected', recommendation: hierarchyOk ? undefined : 'Avoid skipping heading levels (e.g. H1 -> H3).' })

  return { id: 'headings', name: 'Headings', checks, score: calcScore(checks) }
}

function checkImages(html: string): WebCategory {
  const checks: WebCheck[] = []
  const imgs = [...html.matchAll(/<img\s[^>]*>/gi)]

  if (imgs.length === 0) {
    checks.push({ id: 'img-alt', name: 'Image alt attributes', status: 'info', value: 'No images found', weight: 2 })
  } else {
    const withAlt = imgs.filter(m => /alt=["'][^"']+["']/i.test(m[0]))
    const pct = Math.round((withAlt.length / imgs.length) * 100)
    checks.push({ id: 'img-alt', name: 'Image alt attributes', weight: 2, status: pct >= 90 ? 'pass' : pct >= 50 ? 'warn' : 'fail', value: `${withAlt.length}/${imgs.length} have alt text (${pct}%)`, recommendation: pct < 90 ? 'Add descriptive alt text to all images.' : undefined })
  }

  return { id: 'images', name: 'Images', checks, score: calcScore(checks) }
}

function checkSocialTags(html: string): WebCategory {
  const checks: WebCheck[] = []

  const ogTitle = extractMeta(html, 'og:title')
  checks.push({ id: 'og-title', name: 'og:title', weight: 2, status: ogTitle ? 'pass' : 'fail', recommendation: ogTitle ? undefined : 'Add <meta property="og:title"> for social sharing.' })

  const ogDesc = extractMeta(html, 'og:description')
  checks.push({ id: 'og-desc', name: 'og:description', weight: 2, status: ogDesc ? 'pass' : 'fail', recommendation: ogDesc ? undefined : 'Add <meta property="og:description"> for social previews.' })

  const ogImage = extractMeta(html, 'og:image')
  checks.push({ id: 'og-image', name: 'og:image', weight: 2, status: ogImage ? 'pass' : 'fail', recommendation: ogImage ? undefined : 'Add <meta property="og:image"> — pages with images get 2x more shares.' })

  const twitterCard = extractMeta(html, 'twitter:card')
  checks.push({ id: 'twitter-card', name: 'Twitter card', weight: 1, status: twitterCard ? 'pass' : 'warn', recommendation: twitterCard ? undefined : 'Add <meta name="twitter:card" content="summary_large_image">.' })

  return { id: 'social', name: 'Social / Open Graph', checks, score: calcScore(checks) }
}

function checkTechnical(html: string, url: string): WebCategory {
  const checks: WebCheck[] = []

  // HTTPS
  const isHttps = url.startsWith('https://')
  checks.push({ id: 'https', name: 'HTTPS', weight: 3, status: isHttps ? 'pass' : 'fail', recommendation: isHttps ? undefined : 'Switch to HTTPS.' })

  // Indexable
  const robotsMeta = extractMeta(html, 'robots')
  const isIndexable = !robotsMeta || (!robotsMeta.includes('noindex') && !robotsMeta.includes('none'))
  checks.push({ id: 'indexable', name: 'Page is indexable', weight: 2, status: isIndexable ? 'pass' : 'warn', value: robotsMeta || 'No robots meta (indexable by default)', recommendation: isIndexable ? undefined : 'Page has noindex — will not appear in search results.' })

  // Language attribute
  const hasLang = /<html[^>]+lang=["']/i.test(html)
  checks.push({ id: 'html-lang', name: 'HTML lang attribute', weight: 2, status: hasLang ? 'pass' : 'fail', recommendation: hasLang ? undefined : 'Add lang attribute to <html> tag.' })

  return { id: 'technical', name: 'Technical', checks, score: calcScore(checks) }
}

function checkStructuredData(html: string): WebCategory {
  const checks: WebCheck[] = []

  const jsonLdMatches = [...html.matchAll(/<script[^>]+type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi)]
  checks.push({ id: 'jsonld', name: 'JSON-LD structured data', weight: 3, status: jsonLdMatches.length > 0 ? 'pass' : 'fail', value: jsonLdMatches.length > 0 ? `${jsonLdMatches.length} block(s)` : undefined, recommendation: jsonLdMatches.length === 0 ? 'Add JSON-LD structured data for rich search results.' : undefined })

  if (jsonLdMatches.length > 0) {
    const allJsonLd = jsonLdMatches.map(m => m[1]).join(' ')
    const types: string[] = []
    for (const m of allJsonLd.matchAll(/"@type"\s*:\s*"([^"]+)"/g)) types.push(m[1])
    checks.push({ id: 'schema-types', name: 'Schema.org types', weight: 2, status: types.length > 0 ? 'pass' : 'warn', value: types.length > 0 ? types.join(', ') : 'No @type detected' })

    let allValid = true
    for (const m of jsonLdMatches) { try { JSON.parse(m[1]) } catch { allValid = false } }
    checks.push({ id: 'jsonld-valid', name: 'JSON-LD is valid', weight: 2, status: allValid ? 'pass' : 'fail', recommendation: allValid ? undefined : 'Fix JSON-LD syntax errors.' })
  } else {
    checks.push({ id: 'schema-types', name: 'Schema.org types', status: 'fail', weight: 2, recommendation: 'Add schema.org types (Article, Organization, WebPage, etc.).' })
  }

  return { id: 'structured', name: 'Structured Data', checks, score: calcScore(checks) }
}

export function runSeoScan(html: string, url: string): SeoResult {
  const categories = [
    checkMetaTags(html, url),
    checkHeadings(html),
    checkImages(html),
    checkSocialTags(html),
    checkTechnical(html, url),
    checkStructuredData(html),
  ]

  const scorable = categories.flatMap(cat => cat.checks).filter(c => c.status !== 'info')
  const totalWeight = scorable.reduce((s, c) => s + c.weight, 0)
  const passedWeight = scorable.filter(c => c.status === 'pass').reduce((s, c) => s + c.weight, 0)
  const warnWeight = scorable.filter(c => c.status === 'warn').reduce((s, c) => s + c.weight * 0.5, 0)

  const score = totalWeight > 0 ? Math.round(((passedWeight + warnWeight) / totalWeight) * 100) : 0
  const grade = scoreToGrade(score)
  const failCount = categories.reduce((s, cat) => s + cat.checks.filter(c => c.status === 'fail').length, 0)

  const summary = score >= 90
    ? 'Excellent SEO! Your site follows best practices.'
    : score >= 75
    ? `Good SEO fundamentals. ${failCount} issue(s) to address.`
    : score >= 60
    ? `Decent SEO foundation. ${failCount} issue(s) need attention.`
    : `Significant SEO issues. ${failCount} critical problem(s) detected.`

  return { score, grade, summary, categories }
}
