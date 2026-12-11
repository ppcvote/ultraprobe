/**
 * Writes the package.json version into src/version.ts. `npm run build` runs it.
 * The version is a plain constant so the SDK reads no files at run time and
 * can be bundled for any platform.
 */

import { readFileSync, writeFileSync } from 'node:fs'

const { version } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf-8'))
const target = new URL('../src/version.ts', import.meta.url)
const source = readFileSync(target, 'utf-8')
const updated = source.replace(/(?<=VERSION = ')[^']*/, () => version)

if (!updated.includes(`VERSION = '${version}'`)) throw new Error('src/version.ts has no VERSION constant to update')
if (updated !== source) writeFileSync(target, updated)
