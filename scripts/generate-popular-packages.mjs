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
 * A few look-alike tests need popular names that sit outside those download
 * snapshots. CURATED_EXTRA_NPM and CURATED_EXTRA_PYPI are merged after the
 * ranked lists and recorded in the JSON `curatedExtra` field so a later
 * regeneration cannot silently drop them.
 *
 * Usage:
 *   node scripts/generate-popular-packages.mjs
 *   node scripts/generate-popular-packages.mjs --from-existing
 *
 * --from-existing rebuilds the file from the ranked lists already stored in
 * src/supply/popular-packages.json, without fetching the download sources.
 */

import { readFileSync, writeFileSync } from 'node:fs'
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

/** Names kept even when they fall outside the download snapshot. */
const CURATED_EXTRA_NPM = [
  {
    name: 'discord.js',
    why: 'discordjs is a de-hyphenated squat of discord.js, which is outside the current top-4,000 npm download snapshot.',
  },
  {
    name: 'express-validator',
    why: 'expressvalidator is a de-hyphenated squat of express-validator, which is outside the current top-4,000 npm download snapshot.',
  },
]
const CURATED_EXTRA_PYPI = [
  // No PyPI extras yet. Keep the list so a later addition is merged and recorded the same way.
]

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

function curatedNames(entries) {
  return entries.map(entry => entry.name)
}

function mergeCurated(ranked, extras, keyOf) {
  const seen = new Set(ranked.map(name => keyOf(name)))
  const merged = [...ranked]
  for (const name of curatedNames(extras)) {
    const key = keyOf(name)
    if (!name || seen.has(key)) continue
    seen.add(key)
    merged.push(name)
  }
  return merged
}

function rankedFromExisting(existing, field, limit, extras, keyOf) {
  const curated = new Set(curatedNames(extras).map(name => keyOf(name)))
  const ranked = []
  const seen = new Set()
  for (const item of existing[field] ?? []) {
    if (typeof item !== 'string') continue
    const name = item.trim()
    if (!name) continue
    const key = keyOf(name)
    if (seen.has(key)) continue
    // Drop a previously merged extra so the ranked snapshot stays at `limit`.
    if (curated.has(key) && ranked.length >= limit) continue
    seen.add(key)
    ranked.push(name)
    if (ranked.length >= limit) break
  }
  if (ranked.length < limit) {
    throw new Error(`${field} ranked list too short in existing file: ${ranked.length}`)
  }
  return ranked
}

const fromExisting = process.argv.includes('--from-existing')
const existing = fromExisting ? JSON.parse(readFileSync(OUT, 'utf8')) : null
const npmRanked = fromExisting
  ? rankedFromExisting(existing, 'npm', NPM_COUNT, CURATED_EXTRA_NPM, name => name.trim().toLowerCase())
  : await fetchNpmNames(NPM_COUNT)
const pypiFetched = fromExisting
  ? {
      names: rankedFromExisting(
        existing,
        'pypi',
        PYPI_COUNT,
        CURATED_EXTRA_PYPI,
        name => name.trim().toLowerCase().replace(/[-_.]+/g, '-'),
      ),
      lastUpdate: typeof existing?.pypiSource?.lastUpdate === 'string' ? existing.pypiSource.lastUpdate : null,
    }
  : await fetchPypiNames(PYPI_COUNT)
const npm = mergeCurated(npmRanked, CURATED_EXTRA_NPM, name => name.trim().toLowerCase())
const pypiNames = mergeCurated(
  pypiFetched.names,
  CURATED_EXTRA_PYPI,
  name => name.trim().toLowerCase().replace(/[-_.]+/g, '-'),
)
const payload = {
  v: 1,
  generated: fromExisting && typeof existing.generated === 'string'
    ? existing.generated
    : new Date().toISOString().slice(0, 10),
  npmSource: NPM_SOURCE,
  pypiSource: { ...PYPI_SOURCE, lastUpdate: pypiFetched.lastUpdate },
  curatedExtra: {
    npm: CURATED_EXTRA_NPM,
    pypi: CURATED_EXTRA_PYPI,
  },
  npm,
  pypi: pypiNames,
}
writeFileSync(OUT, `${JSON.stringify(payload)}\n`)
console.log(`wrote ${OUT}`)
console.log(`npm ${npm.length}  pypi ${pypiNames.length}  pypi last_update ${pypiFetched.lastUpdate}`)
