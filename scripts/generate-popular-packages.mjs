#!/usr/bin/env node
/**
 * Rebuild src/supply/popular-packages.json from documented public sources.
 *
 * npm: ecosyste.ms Packages API, registry npmjs.org, names sorted by downloads.
 *   Docs: https://packages.ecosyste.ms/docs
 *   OpenAPI: https://packages.ecosyste.ms/docs/api/v1/openapi.yaml
 *   GET /api/v1/registries/npmjs.org/package_names?sort=downloads&order=desc
 *
 * PyPI: Hugo van Kemenade, Top PyPI Packages (monthly dump of download counts
 *   from the public ClickHouse PyPI dataset).
 *   Docs: https://hugovk.dev/top-pypi-packages/
 *   JSON: https://hugovk.dev/top-pypi-packages/top-pypi-packages.min.json
 *
 * Usage: node scripts/generate-popular-packages.mjs
 */

import { writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const OUT = join(ROOT, 'src', 'supply', 'popular-packages.json')
const NPM_COUNT = 4000
const PYPI_COUNT = 4000
const UA = 'ultraprobe-popular-list-generator (https://github.com/ppcvote/ultraprobe)'

const NPM_SOURCE = {
  name: 'ecosyste.ms Packages API',
  docs: 'https://packages.ecosyste.ms/docs',
  openapi: 'https://packages.ecosyste.ms/docs/api/v1/openapi.yaml',
  url: 'https://packages.ecosyste.ms/api/v1/registries/npmjs.org/package_names?sort=downloads&order=desc',
}
const PYPI_SOURCE = {
  name: 'Top PyPI Packages (Hugo van Kemenade)',
  docs: 'https://hugovk.dev/top-pypi-packages/',
  url: 'https://hugovk.dev/top-pypi-packages/top-pypi-packages.min.json',
}

async function getJson(url) {
  let last
  for (let attempt = 0; attempt < 6; attempt++) {
    try {
      const res = await fetch(url, { headers: { 'User-Agent': UA, Accept: 'application/json' } })
      if (res.status === 429 || res.status >= 500) {
        last = new Error(`HTTP ${res.status} for ${url}`)
        await new Promise(r => setTimeout(r, 500 * 2 ** attempt))
        continue
      }
      if (!res.ok) throw new Error(`HTTP ${res.status} for ${url}`)
      return await res.json()
    } catch (err) {
      last = err
      await new Promise(r => setTimeout(r, 500 * 2 ** attempt))
    }
  }
  throw last instanceof Error ? last : new Error(String(last))
}

async function fetchNpmNames(limit) {
  const names = []
  const seen = new Set()
  const perPage = 1000
  for (let page = 1; names.length < limit; page++) {
    const url = `${NPM_SOURCE.url}&per_page=${perPage}&page=${page}`
    const chunk = await getJson(url)
    if (!Array.isArray(chunk) || chunk.length === 0) break
    for (const item of chunk) {
      if (typeof item !== 'string') continue
      const name = item.trim()
      if (!name || seen.has(name)) continue
      seen.add(name)
      names.push(name)
      if (names.length >= limit) break
    }
    if (chunk.length < perPage) break
  }
  if (names.length < 2000) throw new Error(`npm list too short: ${names.length}`)
  return names.slice(0, limit)
}

async function fetchPypiNames(limit) {
  const doc = await getJson(PYPI_SOURCE.url)
  const rows = Array.isArray(doc?.rows) ? doc.rows : []
  const names = []
  const seen = new Set()
  for (const row of rows) {
    const name = typeof row?.project === 'string' ? row.project.trim() : ''
    if (!name) continue
    const key = name.toLowerCase().replace(/[-_.]+/g, '-')
    if (seen.has(key)) continue
    seen.add(key)
    names.push(name)
    if (names.length >= limit) break
  }
  if (names.length < 2000) throw new Error(`PyPI list too short: ${names.length}`)
  return { names: names.slice(0, limit), lastUpdate: typeof doc.last_update === 'string' ? doc.last_update : null }
}

const npm = await fetchNpmNames(NPM_COUNT)
const pypi = await fetchPypiNames(PYPI_COUNT)
const payload = {
  v: 1,
  generated: new Date().toISOString().slice(0, 10),
  npmSource: NPM_SOURCE,
  pypiSource: { ...PYPI_SOURCE, lastUpdate: pypi.lastUpdate },
  npm,
  pypi: pypi.names,
}
writeFileSync(OUT, `${JSON.stringify(payload)}\n`)
console.log(`wrote ${OUT}`)
console.log(`npm ${npm.length}  pypi ${pypi.names.length}  pypi last_update ${pypi.lastUpdate}`)
