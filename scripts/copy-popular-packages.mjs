#!/usr/bin/env node
/** Copy the bundled popular-package list next to the compiled scanner. */

import { copyFileSync, mkdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const from = join(root, 'src', 'supply', 'popular-packages.json')
const toDir = join(root, 'dist', 'supply')
mkdirSync(toDir, { recursive: true })
copyFileSync(from, join(toDir, 'popular-packages.json'))
