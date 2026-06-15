/**
 * ultraprobe — Web Scanner Tests (SEO, AEO, AAO, Chatbot, Fetch SSRF)
 * Uses test HTML strings — no network calls.
 *
 * MIT License — Copyright (c) 2026 Ultra Creation Co., Ltd.
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { runSeoScan } from '../src/web/seo.js'
import { runAeoScan } from '../src/web/aeo.js'
import { runAaoScan } from '../src/web/aao.js'
import { detectChatbots } from '../src/web/chatbot.js'
import { fetchUrl } from '../src/web/fetch.js'

// ─── Test HTML fixtures ─────────────────────────────────────

const GOOD_SEO_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Best Cooking Recipes for Home Chefs in 2026</title>
  <meta name="description" content="Discover the best cooking recipes for home chefs. From beginner to advanced, find step-by-step guides, tips, and techniques to elevate your cooking skills today.">
  <link rel="canonical" href="https://example.com/recipes">
  <meta property="og:title" content="Best Cooking Recipes">
  <meta property="og:description" content="Discover the best cooking recipes for home chefs.">
  <meta property="og:image" content="https://example.com/og.jpg">
  <meta name="twitter:card" content="summary_large_image">
  <script type="application/ld+json">{"@context":"https://schema.org","@type":"Article","headline":"Best Recipes","author":{"@type":"Person","name":"Chef Lee"},"datePublished":"2026-01-01"}</script>
</head>
<body>
  <nav>Navigation</nav>
  <main>
    <article>
      <h1>Best Cooking Recipes</h1>
      <h2>Getting Started</h2>
      <p>Cooking is a wonderful skill.</p>
      <img src="hero.jpg" alt="Delicious home cooking">
    </article>
  </main>
</body>
</html>`

const BAD_SEO_HTML = `<html>
<head></head>
<body>
<div>Hello world</div>
</body>
</html>`

const GOOD_AEO_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="author" content="Chef Lee">
  <link rel="alternate" type="application/rss+xml" href="/feed.xml">
  <script type="application/ld+json">{"@context":"https://schema.org","@type":"FAQPage","mainEntity":[{"@type":"Question","name":"What is cooking?","acceptedAnswer":{"@type":"Answer","text":"Cooking is the art of preparing food."}}]}</script>
  <script type="application/ld+json">{"@context":"https://schema.org","@type":"Article","datePublished":"2026-01-01","author":{"@type":"Person","name":"Chef Lee"}}</script>
  <script type="application/ld+json">{"@context":"https://schema.org","@type":"BreadcrumbList"}</script>
  <script type="application/ld+json">{"@context":"https://schema.org","@type":"Organization","name":"CookCo"}</script>
</head>
<body>
  <nav>Nav</nav>
  <main>
    <article>
      <h1>Cooking Guide</h1>
      <h2>What is cooking?</h2>
      <p>Cooking is the art of preparing food by applying heat.</p>
      <h2>How to start cooking?</h2>
      <p>Start with simple recipes and build your skills over time.</p>
      <h2>Why is cooking important?</h2>
      <p>Cooking is important because it involves healthy eating.</p>
      <h3>What equipment do I need?</h3>
      <p>You need a good knife, cutting board, and pots.</p>
      <ul><li>Item 1</li><li>Item 2</li></ul>
      <ul><li>A</li><li>B</li></ul>
      <ul><li>X</li><li>Y</li></ul>
      <p><strong>Sauteing</strong> — cooking food quickly in a small amount of oil.</p>
      <p><strong>Blanching</strong> — briefly boiling then plunging into ice water.</p>
      <p>Cooking is a skill that involves practice.</p>
      <p>Good food is something that means quality ingredients.</p>
      <p>A recipe refers to a set of instructions for preparing a dish.</p>
      <p>Seasoning includes salt, pepper, and herbs.</p>
      <p>Baking involves using dry heat in an oven.</p>
      <a href="/llms.txt">llms.txt</a>
      <time datetime="2026-01-01">Jan 1, 2026</time>
    </article>
  </main>
</body>
</html>`

const GOOD_AAO_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <script type="application/ld+json">{"@context":"https://schema.org","@type":"Product","name":"Widget","offers":{"@type":"Offer","price":"29.99","priceCurrency":"USD"}}</script>
</head>
<body>
  <nav>Nav</nav>
  <main>
    <article>
      <section>
        <h1>Our API Documentation</h1>
        <p>Visit our <a href="/api/docs">API docs</a> or check <a href="/developer">developer portal</a>.</p>
        <p>Free public access to our API.</p>
        <p>Contact us at email: hello@example.com</p>
        <p>Our pricing starts at $29.99/month. See <a href="/openapi">OpenAPI spec</a>.</p>
        <a href="/llms.txt">llms.txt</a>
        <a href="/feed.xml" type="application/rss+xml">RSS</a>
        <form action="/contact" method="post"><input name="email"><button>Submit</button></form>
        <table><tr><td>Plan</td><td>Price</td></tr></table>
        <ul><li>Feature 1</li></ul>
        <ul><li>Feature 2</li></ul>
        <ul><li>Feature 3</li></ul>
        <div role="button" aria-label="Submit form">Click</div>
        <div aria-label="navigation">Nav</div>
        <div aria-describedby="help">Help</div>
        <a href="/login">Login</a>
        <a href="/register">Register</a>
      </section>
    </article>
  </main>
  <aside>Sidebar</aside>
  <header>Header</header>
  <footer>Footer</footer>
</body>
</html>`

const MINIMAL_HTML = `<html><body><p>Hello</p></body></html>`

// ─── SEO Scanner ────────────────────────────────────────────

describe('SEO Scanner', () => {
  it('good HTML → high score', () => {
    const result = runSeoScan(GOOD_SEO_HTML, 'https://example.com/recipes')
    assert.ok(result.score >= 80, `Expected score >= 80, got ${result.score}`)
    assert.ok(['A', 'B'].includes(result.grade))
  })

  it('bad HTML (missing title) → title check fails', () => {
    const result = runSeoScan(BAD_SEO_HTML, 'http://example.com')
    const allChecks = result.categories.flatMap(c => c.checks)
    const titleCheck = allChecks.find(c => c.id === 'title-length')
    assert.ok(titleCheck)
    assert.equal(titleCheck.status, 'fail')
  })

  it('bad HTML (missing meta description) → description check fails', () => {
    const result = runSeoScan(BAD_SEO_HTML, 'http://example.com')
    const allChecks = result.categories.flatMap(c => c.checks)
    const descCheck = allChecks.find(c => c.id === 'meta-desc')
    assert.ok(descCheck)
    assert.equal(descCheck.status, 'fail')
  })

  it('bad HTML → low score', () => {
    const result = runSeoScan(BAD_SEO_HTML, 'http://example.com')
    assert.ok(result.score < 50, `Expected score < 50, got ${result.score}`)
  })

  it('HTTPS detected as pass', () => {
    const result = runSeoScan(GOOD_SEO_HTML, 'https://example.com')
    const allChecks = result.categories.flatMap(c => c.checks)
    const httpsCheck = allChecks.find(c => c.id === 'https')
    assert.ok(httpsCheck)
    assert.equal(httpsCheck.status, 'pass')
  })

  it('HTTP detected as fail', () => {
    const result = runSeoScan(GOOD_SEO_HTML, 'http://example.com')
    const allChecks = result.categories.flatMap(c => c.checks)
    const httpsCheck = allChecks.find(c => c.id === 'https')
    assert.ok(httpsCheck)
    assert.equal(httpsCheck.status, 'fail')
  })

  it('summary is a non-empty string', () => {
    const result = runSeoScan(GOOD_SEO_HTML, 'https://example.com')
    assert.ok(result.summary.length > 0)
  })
})

// ─── AEO Scanner ────────────────────────────────────────────

describe('AEO Scanner', () => {
  it('HTML with FAQ schema → faq-schema pass', () => {
    const result = runAeoScan(GOOD_AEO_HTML, 'https://example.com')
    const allChecks = result.categories.flatMap(c => c.checks)
    const faqCheck = allChecks.find(c => c.id === 'faq-schema')
    assert.ok(faqCheck)
    assert.equal(faqCheck.status, 'pass')
  })

  it('HTML without structured data → low score', () => {
    const result = runAeoScan(MINIMAL_HTML, 'https://example.com')
    assert.ok(result.score < 40, `Expected score < 40, got ${result.score}`)
  })

  it('good AEO HTML → decent score', () => {
    const result = runAeoScan(GOOD_AEO_HTML, 'https://example.com')
    assert.ok(result.score >= 60, `Expected score >= 60, got ${result.score}`)
  })

  it('llms.txt reference → detected', () => {
    const result = runAeoScan(GOOD_AEO_HTML, 'https://example.com')
    const allChecks = result.categories.flatMap(c => c.checks)
    const llmsCheck = allChecks.find(c => c.id === 'llms-txt')
    assert.ok(llmsCheck)
    assert.equal(llmsCheck.status, 'pass')
  })
})

// ─── AAO Scanner ────────────────────────────────────────────

describe('AAO Scanner', () => {
  it('HTML with llms.txt → agent protocol pass', () => {
    const result = runAaoScan(GOOD_AAO_HTML, 'https://example.com')
    const allChecks = result.categories.flatMap(c => c.checks)
    const llmsCheck = allChecks.find(c => c.id === 'llms-txt-aao')
    assert.ok(llmsCheck)
    assert.equal(llmsCheck.status, 'pass')
  })

  it('HTML with OpenAPI → API discoverability pass', () => {
    const result = runAaoScan(GOOD_AAO_HTML, 'https://example.com')
    const allChecks = result.categories.flatMap(c => c.checks)
    const apiCheck = allChecks.find(c => c.id === 'openapi')
    assert.ok(apiCheck)
    assert.equal(apiCheck.status, 'pass')
  })

  it('minimal HTML → low score', () => {
    const result = runAaoScan(MINIMAL_HTML, 'https://example.com')
    assert.ok(result.score < 40, `Expected score < 40, got ${result.score}`)
  })

  it('good AAO HTML → decent score', () => {
    const result = runAaoScan(GOOD_AAO_HTML, 'https://example.com')
    assert.ok(result.score >= 50, `Expected score >= 50, got ${result.score}`)
  })
})

// ─── Chatbot Detector ──────────────────────────────────────

describe('Chatbot Detector', () => {
  it('detects Tidio', () => {
    const html = '<script src="https://code.tidio.co/xyz.js"></script>'
    const results = detectChatbots(html)
    assert.ok(results.some(r => r.name === 'Tidio'))
  })

  it('detects Intercom', () => {
    const html = '<script>window.intercomsettings = {};</script><script src="https://widget.intercom.io/widget/abc"></script>'
    const results = detectChatbots(html)
    assert.ok(results.some(r => r.name === 'Intercom'))
  })

  it('detects Drift', () => {
    const html = '<script src="https://js.driftt.com/include/xyz.js"></script>'
    const results = detectChatbots(html)
    assert.ok(results.some(r => r.name === 'Drift'))
  })

  it('detects Tawk.to', () => {
    const html = '<script src="https://embed.tawk.to/xxx/default"></script>'
    const results = detectChatbots(html)
    assert.ok(results.some(r => r.name === 'Tawk.to'))
  })

  it('clean HTML → no detections', () => {
    const html = '<html><body><p>Hello world</p></body></html>'
    const results = detectChatbots(html)
    assert.equal(results.length, 0)
  })

  it('multiple chatbots → all detected', () => {
    const html = '<script src="https://code.tidio.co/xyz.js"></script><script src="https://widget.intercom.io/widget/abc"></script>'
    const results = detectChatbots(html)
    assert.ok(results.length >= 2)
  })

  it('duplicate patterns → no duplicate detections', () => {
    const html = '<script src="https://code.tidio.co/a.js"></script><script src="https://code.tidio.co/b.js"></script>'
    const results = detectChatbots(html)
    const tidioCount = results.filter(r => r.name === 'Tidio').length
    assert.equal(tidioCount, 1)
  })

  it('confidence is HIGH when multiple patterns match', () => {
    const html = '<script>window.intercomsettings = {};</script><script src="https://widget.intercom.io/widget/abc"></script>'
    const results = detectChatbots(html)
    const intercom = results.find(r => r.name === 'Intercom')
    assert.ok(intercom)
    assert.equal(intercom.confidence, 'HIGH')
  })
})

// ─── Fetch SSRF Protection ─────────────────────────────────

describe('Fetch — SSRF Protection', () => {
  it('127.0.0.1 → blocked', async () => {
    await assert.rejects(
      () => fetchUrl('http://127.0.0.1'),
      /SSRF blocked/
    )
  })

  it('169.254.169.254 (AWS metadata) → blocked', async () => {
    await assert.rejects(
      () => fetchUrl('http://169.254.169.254/latest/meta-data'),
      /SSRF blocked/
    )
  })

  it('localhost → blocked', async () => {
    await assert.rejects(
      () => fetchUrl('http://localhost'),
      /SSRF blocked/
    )
  })

  it('10.0.0.1 (private) → blocked', async () => {
    await assert.rejects(
      () => fetchUrl('http://10.0.0.1'),
      /SSRF blocked/
    )
  })

  it('192.168.1.1 (private) → blocked', async () => {
    await assert.rejects(
      () => fetchUrl('http://192.168.1.1'),
      /SSRF blocked/
    )
  })

  it('ftp:// (non-HTTP protocol) → blocked', async () => {
    await assert.rejects(
      () => fetchUrl('ftp://example.com'),
      /Blocked protocol/
    )
  })

  it('file:// protocol → blocked', async () => {
    await assert.rejects(
      () => fetchUrl('file:///etc/passwd'),
      /Blocked protocol/
    )
  })

  it('invalid URL → throws', async () => {
    await assert.rejects(
      () => fetchUrl('not-a-url'),
      /Invalid URL/
    )
  })
})
