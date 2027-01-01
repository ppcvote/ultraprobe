import { readFileSync, statSync } from 'node:fs'
import type { NormalizedFinding } from '../monitor/types.js'
import type { OwnerReport } from './owner.js'
import { ownerStyle } from './owner-style.js'

// Only embed raster data. Never interpolate the path, file extension or SVG markup.
export function loadLogo(path: string): string {
  const info = statSync(path)
  if (!info.isFile() || info.size > 1024 * 1024) throw new Error('--brand-logo requires a file up to 1 MiB.')
  const bytes = readFileSync(path)
  const starts = (hex: string) => bytes.subarray(0, hex.length / 2).toString('hex') === hex
  let type: string
  if (starts('89504e470d0a1a0a')) type = 'png'
  else if (starts('ffd8ff')) type = 'jpeg'
  else if (starts('52494646') && bytes.toString('ascii', 8, 12) === 'WEBP') type = 'webp'
  else throw new Error('--brand-logo requires a PNG, JPEG or WebP image.')
  return `data:image/${type};base64,${bytes.toString('base64')}`
}

export function html(value: string): string {
  return String(value).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;')
}

function md(value: string): string {
  return html(value.replace(/[\r\n\t]+/g, ' ').replace(/[\\`*_[\]{}()#+!|~]/g, '\\$&'))
}

function appendix(r: OwnerReport) {
  const { zh } = r
  const level = { critical: '嚴重', high: '高', medium: '中', low: '低', note: '提示' }
  function entry(f: NormalizedFinding, priority = 0, isNew = false) {
    const label = [
      priority ? (zh ? `待辦 ${priority}` : `Action ${priority}`) : '',
      isNew ? (zh ? '新增' : 'New') : '',
      zh ? level[f.severity] : f.severity, f.title,
    ].filter(Boolean).join(' · ')
    const location = [f.path, f.line].filter(Boolean).join(':')
    return { label, detail: [f.id, location].filter(Boolean).join(' · ') }
  }
  const dates = [
    r.current && `${zh ? '本月' : 'Current'} ${r.current}`,
    r.previous && `${zh ? '上月' : 'Previous'} ${r.previous}`,
  ].filter(Boolean).join(' · ')
  return {
    notes: [dates, r.method, r.delta].filter(Boolean),
    groups: [
      { title: zh ? '本月發現' : 'Current findings', items: r.rows.map(row => entry(row.finding, row.priority, row.isNew)) },
      { title: zh ? '未再出現' : 'No longer detected', items: r.resolved.map(f => entry(f)) },
    ].filter(group => group.items.length),
  }
}

export function formatOwnerMarkdown(r: OwnerReport, brand: string, logo?: string): string {
  const { zh } = r
  const lines = [
    ...(logo ? [`![](${logo})`, ''] : []),
    `# ${md(brand)} · ${r.title} · ${r.period}`, '',
    `**${r.summary}**`, '', r.comparison, '', `## ${r.heading}`, '',
  ]
  for (const [i, a] of r.actions.entries()) {
    lines.push(`### ${i + 1}. ${a.what}`, '', a.impact, '',
      `- ${zh ? '負責人' : 'Owner'} · ${a.who}`,
      `- ${zh ? '初查' : 'Initial review'} · ${a.time}`,
      `- ${zh ? '相關項目' : 'Related findings'} · ${a.count}`, '')
  }
  lines.push(r.actions.length ? r.estimate : r.next, '')
  if (r.connectivity) {
    lines.push('## ' + r.connectivity.title, '')
    for (const line of r.connectivity.lines) lines.push(md(line), '')
  }
  lines.push(`> ${r.disclaimer}`, '', '---', '', `## ${r.appendix}`, '')
  const { notes, groups } = appendix(r)
  for (const note of notes) lines.push(md(note), '')
  for (const group of groups) {
    lines.push(`### ${group.title}`, '')
    for (const item of group.items) lines.push(`- **${md(item.label)}** · ${md(item.detail)}`)
    lines.push('')
  }
  return lines.join('\n')
}

export function formatOwnerHtml(r: OwnerReport, brand: string, logo?: string, color?: string): string {
  if (color !== undefined && !/^#[0-9a-f]{6}$/i.test(color)) throw new Error('Use #RRGGBB for --brand-color.')
  const { zh } = r
  const { notes, groups } = appendix(r)
  const actions = r.actions.map((a, i) => `
    <li>
      <span class="number">0${i + 1}</span>
      <div>
        <h3>${html(a.what)}</h3>
        <p>${html(a.impact)}</p>
        <div class="meta">
          <span>${zh ? '負責人' : 'Owner'} · ${html(a.who)}</span>
          <span>${zh ? '初查' : 'Initial review'} · ${html(a.time)}</span>
          <span>${zh ? '相關項目' : 'Related findings'} · ${a.count}</span>
        </div>
      </div>
    </li>`).join('')
  return `<!DOCTYPE html>
<html lang="${zh ? 'zh-Hant' : 'en'}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
  <title>${html(brand)} · ${r.title} · ${r.period}</title>
  <style>${color ? ownerStyle.replaceAll('#096860', color).replaceAll('#08645e', color) : ownerStyle}</style>
</head>
<body>
<main>
<section>
  <header>
    <div class="brand">${logo ? `<img src="${html(logo)}" alt="">` : ''}<span>${html(brand)}</span></div>
    <time datetime="${r.period}">${r.period}</time>
  </header>
  <h1>${r.title}</h1>
  <p class="lead">${r.summary}</p>
  <p class="change">${r.comparison}</p>
  <h2>${r.heading}</h2>
  ${actions ? `<ol>${actions}
  </ol>
  <p class="small">${r.estimate}</p>` : `<p>${r.next}</p>`}
  ${r.connectivity ? `<h2>${r.connectivity.title}</h2>
  ${r.connectivity.lines.map(line => `<p>${html(line)}</p>`).join('\n  ')}
  ` : ''}<footer>${r.disclaimer}</footer>
</section>
<section class="appendix">
  <h2>${r.appendix}</h2>
  ${notes.map(note => `<p>${html(note)}</p>`).join('\n  ')}
  ${groups.map(group => `<h3>${group.title} · ${group.items.length}</h3>
  ${group.items.map(item => `<article><strong>${html(item.label)}</strong><code>${html(item.detail)}</code></article>`).join('\n  ')}`).join('\n  ')}
</section>
</main>
</body>
</html>
`
}
