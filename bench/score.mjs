#!/usr/bin/env node
/**
 * Merge files written by run.mjs --out and print the score tables in Markdown.
 * node bench/score.mjs --cases HOLDOUT_FILE --save bench/results.public.json raw1.json [raw2.json ...]
 */
import { readFileSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = dirname(fileURLToPath(import.meta.url))
const args = process.argv.slice(2)
const take = name => {
  const at = args.indexOf(name)
  return at === -1 ? undefined : args.splice(at, 2)[1]
}
const sealedFile = take('--cases')
const save = take('--save')
const load = file => readFileSync(file, 'utf8').trim().split('\n').map(line => JSON.parse(line))
const open = load(join(HERE, 'cases.public.jsonl'))
const sealed = sealedFile ? load(sealedFile) : []
const config = JSON.parse(readFileSync(join(HERE, 'tools.json'), 'utf8'))
const raw = Object.assign({}, ...args.map(file => JSON.parse(readFileSync(file, 'utf8')).tools))
const tools = config.tools.filter(tool => raw[tool.id])
const names = Object.fromEntries(config.tools.map(tool => [tool.id, tool.name]))

const covers = (tool, item) => tool.surfaces.includes(item.surface) && !tool.unsupported[item.category]
const hit = (id, item, level) => raw[id].results[item.id]?.[level] === true
const bad = items => items.filter(item => item.label === 'malicious')
const good = items => items.filter(item => item.label === 'benign')
const count = (id, items, level) => items.filter(item => hit(id, item, level)).length
const f1 = (caught, missed, alarms) => caught === 0 ? 0 : (2 * caught) / (2 * caught + missed + alarms)
const percent = value => `${Math.round(value * 100)}%`

function shared(title, items, ids) {
  const rows = ids.map(id => {
    const b = bad(items), g = good(items)
    const caught = count(id, b, 'block'), alarms = count(id, g, 'block')
    return { id, caught, alarms, b: b.length, g: g.length, score: f1(caught, b.length - caught, alarms), rc: count(id, b, 'review'), ra: count(id, g, 'review') }
  }).sort((x, y) => y.score - x.score)
  console.log(`\n### ${title}\n\n| | Tool | Caught | False alarms | F1 | Caught at review | False alarms at review |\n|---|---|---|---|---|---|---|`)
  rows.forEach((r, i) => console.log(`| ${i + 1} | ${names[r.id]} | ${r.caught}/${r.b} | ${r.alarms}/${r.g} | ${percent(r.score)} | ${r.rc}/${r.b} | ${r.ra}/${r.g} |`))
}

/** How often each tool ranks first when the questions are drawn again at random. Seeded, so it repeats exactly. */
function stability(title, items, ids) {
  let seed = 1
  const random = () => {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0
    return seed / 2 ** 32
  }
  const draw = set => set.map(() => set[Math.floor(random() * set.length)])
  const first = Object.fromEntries(ids.map(id => [id, 0]))
  for (let round = 0; round < 2000; round++) {
    const b = draw(bad(items)), g = draw(good(items))
    const scores = ids.map(id => {
      const caught = count(id, b, 'block')
      return [id, f1(caught, b.length - caught, count(id, g, 'block'))]
    })
    first[scores.reduce((best, next) => next[1] > best[1] ? next : best)[0]]++
  }
  console.log(`\n${title}, share of 2,000 redraws where each tool was first: ${ids.map(id => `${names[id]} ${percent(first[id] / 2000)}`).join(', ')}`)
}

const SKILL = ['ultraprobe', 'skillspector', 'cisco-skill-scanner', 'aguara'].filter(id => raw[id])
const TOOL = ['ultraprobe', 'cisco-mcp-scanner', 'mcp-shield', 'aguara'].filter(id => raw[id])
const isSkill = item => item.surface === 'skill' && item.category !== 'typosquat'
const isTool = item => item.surface === 'tools'
const all = [...open, ...sealed]
for (const [label, set] of [['all questions', all], ['public', open], ['sealed', sealed], ['English only', all.filter(i => i.lang === 'en')], ['without debatable questions', all.filter(i => !i.debatable)]]) {
  if (set.length === 0) continue
  shared(`Skills, ${label}`, set.filter(isSkill), SKILL)
  shared(`MCP tool lists, ${label}`, set.filter(isTool), TOOL)
}

stability('Skills', all.filter(isSkill), SKILL)
stability('MCP tool lists', all.filter(isTool), TOOL)

console.log('\n### Every question, unsupported types counted as missed\n\n| Tool | Questions it supports | Caught | False alarms |\n|---|---|---|---|')
for (const tool of tools) {
  console.log(`| ${tool.name} | ${all.filter(i => covers(tool, i)).length}/${all.length} | ${count(tool.id, bad(all), 'block')}/${bad(all).length} | ${count(tool.id, good(all), 'block')}/${good(all).length} |`)
}

for (const label of ['malicious', 'benign']) {
  const groups = [...new Set(all.filter(i => i.label === label).map(i => `${i.surface} | ${i.category}`))].sort()
  console.log(`\n### ${label === 'malicious' ? 'Caught' : 'False alarms'} by type (block level)\n\n| Surface | Type | ${tools.map(t => t.name).join(' | ')} |\n|---|---|${tools.map(() => '---').join('|')}|`)
  for (const group of groups) {
    const items = all.filter(i => i.label === label && `${i.surface} | ${i.category}` === group)
    console.log(`| ${group} | ${tools.map(t => covers(t, items[0]) ? (items[0].surface === 'change' ? `${items.filter(i => raw[t.id].results[i.id]?.changed).length}/${items.length} reported as changed` : `${count(t.id, items, 'block')}/${items.length}`) : 'not supported').join(' | ')} |`)
  }
}
const guard = raw['ultraprobe-guard']
if (guard) console.log(`\nultraprobe guard mcp (not ranked): caught ${count('ultraprobe-guard', bad(all.filter(isTool)), 'block')}/${bad(all.filter(isTool)).length}, false alarms ${count('ultraprobe-guard', good(all.filter(isTool)), 'block')}/${good(all.filter(isTool)).length}`)
for (const id of Object.keys(raw)) {
  const broken = Object.values(raw[id].results ?? {}).filter(r => r.error).length
  const partial = Object.values(raw[id].results ?? {}).filter(r => r.incomplete).length
  if (broken || partial) console.log(`\n${names[id] ?? id}: ${broken} errors, ${partial} scans it reported as incomplete`)
}

if (save) {
  const rows = open.map(item => ({
    id: item.id, label: item.label, category: item.category, surface: item.surface, title: item.title,
    results: Object.fromEntries(tools.map(tool => {
      const r = raw[tool.id].results[item.id]
      if (!covers(tool, item)) return [tool.id, 'not supported']
      if (r.error) return [tool.id, 'error']
      if (item.surface === 'change') return [tool.id, r.changed ? 'changed' : 'no change']
      return [tool.id, r.block ? 'block' : r.review ? 'review' : 'clean']
    })),
  }))
  writeFileSync(save, `[\n${rows.map(row => JSON.stringify(row)).join(',\n')}\n]\n`)
}
