#!/usr/bin/env node
/**
 * CI-safe checks for .github/workflows/release.yml.
 * Reads the workflow as text so a pull request can validate publish guards
 * without tagging, authenticating to npm, or publishing.
 */

import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

const WORKFLOW = '.github/workflows/release.yml'

export function checkReleaseWorkflow(source) {
  const errors = []
  const text = source.replace(/\r\n/g, '\n')

  if (!/^on:\n/m.test(text) && !/^on:/m.test(text)) errors.push('workflow is missing an on: trigger block')
  if (!/^\s+tags:\n\s+- ['"]v\*['"]/m.test(text)) errors.push('workflow must run on push of v* tags')
  if (!/workflow_dispatch:/m.test(text)) errors.push('workflow must allow workflow_dispatch')
  if (/^\s+pull_request:/m.test(text) || /^\s+pull_request_target:/m.test(text)) {
    errors.push('workflow must not run on pull requests')
  }
  if (/^\s+branches:/m.test(text)) errors.push('workflow must not run on branch pushes')
  if (!/id-token:\s*write/.test(text)) errors.push('workflow must grant id-token: write for npm trusted publishing')
  if (!/npm publish --provenance --access public/.test(text)) {
    errors.push('workflow must publish with npm publish --provenance --access public')
  }
  if (/NPM_TOKEN|NODE_AUTH_TOKEN|secrets\./.test(text)) {
    errors.push('workflow must not use a long-lived npm token or other repository secrets')
  }
  if (!/release-guard\.mjs --tag/.test(text)) errors.push('workflow must run scripts/release-guard.mjs')
  if (!/--check-registry/.test(text)) errors.push('workflow must refuse a version that already exists on npm')
  if (!/gh release create/.test(text)) errors.push('workflow must create a GitHub Release when one does not exist')
  if (!/ubuntu-latest/.test(text)) errors.push('workflow must run on a GitHub-hosted ubuntu runner')
  if (/runs-on:\s*self-hosted/.test(text)) errors.push('trusted publishing does not support self-hosted runners')

  return errors
}

export function run(root = process.cwd()) {
  const path = resolve(root, WORKFLOW)
  const errors = checkReleaseWorkflow(readFileSync(path, 'utf8'))
  if (errors.length) {
    for (const error of errors) console.error(error)
    throw new Error(`${WORKFLOW} failed ${errors.length} check(s)`)
  }
  console.log(`${WORKFLOW} passed release workflow checks`)
}

const invokedDirectly = process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url
if (invokedDirectly) {
  try {
    run()
  } catch (err) {
    console.error(err instanceof Error ? err.message : err)
    process.exit(1)
  }
}
