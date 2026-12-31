import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { runReportCli } from '../src/report/cli.js'
import { buildMonthlyReport, formatMonthlyMarkdown } from '../src/report/monthly.js'
import { buildOwnerReport } from '../src/report/owner.js'
import { formatOwnerHtml, formatOwnerMarkdown } from '../src/report/owner-format.js'

const fixture = fileURLToPath(new URL('./fixtures/monitor/history', import.meta.url))
function withHistory(run: (dir: string) => void) {
  const dir = mkdtempSync(join(tmpdir(), 'up-owner-'))
  try { run(dir) } finally { rmSync(dir, { recursive: true, force: true }) }
}

function save(dir: string, date: string, items: [string, string][]) {
  const findings = items.map(([id, severity], i) => ({
    fingerprint: `${id}-${i}`, id, severity, source: 'scan', title: 'Example <script> & "quotes"',
    path: 'code/<img onerror=bad>.ts', line: i + 1, detail: 'private excerpt',
  }))
  writeFileSync(join(dir, date + '.json'), JSON.stringify({
    kind: 'ultraprobe-monitor', timestamp: date + 'T01:00:00.000Z', findings, notes: [], dependencies: [],
  }))
}

describe('monthly owner reports', () => {
  for (const lang of ['zh', 'en'] as const) {
    for (const format of ['md', 'html'] as const) {
      it(`${lang} ${format} separates the owner brief from the evidence`, () => withHistory(dir => {
        const zh = lang === 'zh'
        const file = join(dir, 'report.' + format)
        runReportCli(['monthly', '--history', fixture, '--audience', 'owner', '--lang', lang,
          '--format', format, '--out', file, '--brand-name', 'ACME & <script> "A"'])
        const output = readFileSync(file, 'utf8')
        const [first, appendix] = output.split(zh ? '技術附錄' : 'Technical appendix')
        assert.match(first, /ACME &amp; &lt;script&gt; &quot;A&quot;/)
        assert.match(first, zh ? /比上個月變差/ : /Worse than last month/)
        assert.match(first, zh ? /負責人.*AI 工具/ : /Owner.*AI application/)
        assert.match(first, zh ? /初查.*分鐘/ : /Initial review.*min/)
        assert.match(first, zh ? /自動檢查.*人工複核.*不是認證.*不保證/ : /automated.*human review.*not a certification.*cannot guarantee/)
        assert.doesNotMatch(first, /supply-prompt-injection|SKILL\.md|role-escape/)
        assert.match(appendix, /supply-prompt-injection.*SKILL\.md:4/)
        if (format === 'html') {
          assert.match(output, /name="viewport"/)
          assert.match(output, /@media print/)
          assert.match(output, /break-before: page/)
          assert.doesNotMatch(output, /<script|<link|https?:\/\/|<pre>/)
        }
      }))
    }
  }

  it('uses calendar months across years and gives critical changes priority over totals', () => withHistory(dir => {
    save(dir, '2026-12-01', [])
    save(dir, '2026-12-31', [['a', 'high'], ['b', 'high']])
    save(dir, '2027-01-01', [['a', 'critical']])
    save(dir, '2027-01-31', [['b', 'critical']])
    save(dir, '2027-02-01', [])
    const jan = buildOwnerReport(dir, 'en', '2027-01')
    assert.match(jan.current!, /01-31/)
    assert.match(jan.previous!, /12-31/)
    assert.match(jan.comparison, /Worse.*0 to 1/)
    assert.equal(jan.resolved.length, 2)
    const feb = buildOwnerReport(dir, 'zh')
    assert.match(feb.comparison, /改善/)
    assert.match(feb.summary, /沒有發現/)
    assert.equal(feb.actions.length, 0)
    assert.match(formatOwnerHtml(feb, 'Example'), /未再出現/)
  }))

  it('distinguishes a missing scan from a clean scan, gaps, and the first month', () => withHistory(dir => {
    assert.match(buildOwnerReport(dir, 'en').summary, /No scan/)
    save(dir, '2026-08-01', [['a', 'high']])
    save(dir, '2026-08-31', [])
    save(dir, '2026-10-31', [])
    assert.match(buildOwnerReport(dir, 'zh', '2026-08').comparison, /上個月沒有/)
    assert.match(buildOwnerReport(dir, 'zh', '2026-09').summary, /沒有檢查紀錄/)
    const oct = buildOwnerReport(dir, 'en')
    assert.match(oct.summary, /no issues/)
    assert.match(oct.comparison, /baseline/)
    assert.equal(oct.delta, '')
    save(dir, '2026-11-30', [['supply-fake-setup', 'note']])
    const nov = buildOwnerReport(dir, 'en')
    assert.match(nov.comparison, /Steady/)
    assert.equal(nov.actions.length, 0)
    assert.equal(nov.rows.length, 1)
  }))

  it('groups duplicates, caps priorities at three and keeps every item in the appendix', () => withHistory(dir => {
    const items: [string, string][] = Array.from({ length: 50 }, () => ['pii-email', 'high'])
    save(dir, '2026-11-01', [...items, ['role-escape', 'high'], ['supply-install-hooks', 'critical'], ['custom', 'low']])
    const r = buildOwnerReport(dir, 'en')
    assert.deepEqual(r.actions.map(a => a.count), [1, 50, 1])
    assert.match(r.actions[0].what, /setup/)
    assert.match(r.summary, /53 items/)
    const html = formatOwnerHtml(r, 'Example')
    assert.equal(html.match(/<li>/g)?.length, 3)
    assert.equal(html.match(/<article>/g)?.length, 53)
    assert.match(html, /custom.*\.ts:53/)
    assert.doesNotMatch(html, /<script>|<img|private excerpt/)
    assert.match(html, /&lt;img onerror=bad&gt;/)
    assert.doesNotMatch(formatOwnerMarkdown(r, '![x](url)\n# A'), /!\[x\]|<script>|\n# A/)
  }))

  it('embeds a local image by content and rejects active content', () => withHistory(dir => {
    const path = join(dir, 'my logo.png')
    const png = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jRZkAAAAASUVORK5CYII='
    writeFileSync(path, Buffer.from(png, 'base64'))
    const file = join(dir, 'report.html')
    const args = ['monthly', '--history', fixture, '--format', 'html', '--out', file, '--audience', 'owner', '--brand-logo', path]
    runReportCli(args)
    const output = readFileSync(file, 'utf8')
    assert.ok(output.includes('data:image/png;base64,' + png))
    assert.ok(!output.includes(path))
    writeFileSync(path, '<svg onload="bad()"/>')
    assert.throws(() => runReportCli(args), /PNG/)
  }))

  it('leaves the default output intact and rejects unsupported combinations', () => withHistory(dir => {
    const file = join(dir, 'report.md')
    const args = ['monthly', '--history', fixture, '--period', '2026-11', '--out', file]
    runReportCli(args)
    assert.equal(readFileSync(file, 'utf8'), formatMonthlyMarkdown(buildMonthlyReport(fixture, 'zh', '2026-11')))
    assert.throws(() => runReportCli([...args, '--audience', 'other']), /audience/)
    assert.throws(() => runReportCli([...args, '--audience', 'owner', '--format', 'json']), /md and html/)
    assert.throws(() => runReportCli([...args, '--brand-name', 'Example']), /audience/)
    assert.throws(() => buildOwnerReport(fixture, 'zh', '2026-00'), /YYYY-MM/)
  }))
})
