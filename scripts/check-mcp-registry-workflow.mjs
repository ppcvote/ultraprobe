#!/usr/bin/env node
/**
 * CI-safe checks for .github/workflows/mcp-registry.yml.
 * Reads the workflow as text so a pull request can validate publish guards
 * without logging in or publishing to the MCP Registry.
 */

import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

const WORKFLOW = '.github/workflows/mcp-registry.yml'

export function checkMcpRegistryWorkflow(source) {
  const errors = []
  const text = source.replace(/\r\n/g, '\n')

  if (!/^on:\n/m.test(text) && !/^on:/m.test(text)) errors.push('workflow is missing an on: trigger block')
  if (!/workflow_dispatch:/m.test(text)) errors.push('workflow must allow workflow_dispatch')
  if (/^\s+push:/m.test(text) || /^\s+tags:/m.test(text)) {
    errors.push('workflow must not run on tag or branch pushes')
  }
  if (/^\s+pull_request:/m.test(text) || /^\s+pull_request_target:/m.test(text)) {
    errors.push('workflow must not run on pull requests')
  }
  if (/^\s+branches:/m.test(text)) errors.push('workflow must not run on branch pushes')
  if (!/id-token:\s*write/.test(text)) errors.push('workflow must grant id-token: write for GitHub OIDC')
  if (!/mcp-publisher login github-oidc/.test(text)) {
    errors.push('workflow must log in with mcp-publisher login github-oidc')
  }
  if (!/mcp-publisher publish/.test(text)) errors.push('workflow must run mcp-publisher publish')
  if (!/mcp-publisher wait-for-npm/.test(text)) {
    errors.push('workflow must wait for the npm version that contains mcpName')
  }
  if (!/validate-server-json\.mjs/.test(text)) errors.push('workflow must validate server.json')
  if (!/release-guard\.mjs/.test(text)) errors.push('workflow must run scripts/release-guard.mjs')
  if (!/mcpName/.test(text)) errors.push('workflow must check that npm already serves mcpName')
  if (/NPM_TOKEN|NODE_AUTH_TOKEN|MCP_GITHUB_TOKEN|secrets\./.test(text)) {
    errors.push('workflow must not use a long-lived token or other repository secrets')
  }
  if (!/MCP_PUBLISHER_VERSION:\s*v[0-9]+\.[0-9]+\.[0-9]+/.test(text)) {
    errors.push('workflow must pin MCP_PUBLISHER_VERSION to a release tag')
  }
  if (!/cosign verify-blob/.test(text)) errors.push('workflow must verify mcp-publisher with cosign')
  if (!/ubuntu-latest/.test(text)) errors.push('workflow must run on a GitHub-hosted ubuntu runner')
  if (/runs-on:\s*self-hosted/.test(text)) errors.push('OIDC publishing does not support self-hosted runners')
  if (!/github\.repository == 'ppcvote\/ultraprobe'/.test(text)) {
    errors.push('workflow must refuse to run outside ppcvote/ultraprobe')
  }

  return errors
}

export function run(root = process.cwd()) {
  const path = resolve(root, WORKFLOW)
  const errors = checkMcpRegistryWorkflow(readFileSync(path, 'utf8'))
  if (errors.length) {
    for (const error of errors) console.error(error)
    throw new Error(`${WORKFLOW} failed ${errors.length} check(s)`)
  }
  console.log(`${WORKFLOW} passed MCP Registry workflow checks`)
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
