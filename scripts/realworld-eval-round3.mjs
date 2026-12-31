#!/usr/bin/env node
/**
 * Real-world eval round 3: offline supply scanners on 30 pinned public repos.
 * Clones stay outside the git tree. Fetch is a read-only shallow checkout.
 *
 * Usage:
 *   npm run build
 *   node scripts/realworld-eval-round3.mjs [--clone-dir DIR] [--out FILE]
 */
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { performance } from 'node:perf_hooks'
import { scanWorkflows } from '../dist/supply/workflows-scan.js'
import { scanDockerfiles } from '../dist/supply/dockerfiles-scan.js'
import { scanPrecommit } from '../dist/supply/precommit-scan.js'
import { collectDeclaredDeps } from '../dist/supply/deps-manifest.js'
import { readWorkingManifests } from '../dist/supply/deps-git.js'
import { isCappedLockfilePath } from '../dist/supply/deps-lockfiles.js'
import { findTyposquat, typosquatSeverity } from '../dist/supply/typosquat.js'

/** Unused in eval PRs #54 and #62. Default-branch heads pinned on 2026-12-31. */
export const EVAL_REPOS = [
  { repo: 'babel/babel', sha: '7b85a57a3649f39b98bb024b200e3f42c6dc4de1', mix: 'js-monorepo' },
  { repo: 'webpack/webpack', sha: 'b9d388afec4cd00e395c877f48696dd5f94c5216', mix: 'js-monorepo' },
  { repo: 'angular/angular', sha: 'cc84d0dcd204001988a4ff0214d71c4066f46199', mix: 'js-monorepo' },
  { repo: 'nrwl/nx', sha: '930e4e5bc0c4138bd95d61b042ff635ae72a9cbf', mix: 'js-monorepo' },
  { repo: 'remix-run/remix', sha: '28ad6c994d52a862484341a0626d96fe1bef71fc', mix: 'js-monorepo' },
  { repo: 'electron/electron', sha: '54b8578b4db6f629df14f2ee884235863ef710c8', mix: 'js-monorepo' },
  { repo: 'pytorch/pytorch', sha: '24d2b9a829895deb33cc5af5c4c9baff3a9727b8', mix: 'python-ml' },
  { repo: 'tensorflow/tensorflow', sha: '2aa03b2749c3afcbc43de5ff7b68eac9183b1fc5', mix: 'python-ml' },
  { repo: 'scikit-learn/scikit-learn', sha: '344c53725ef4d2fe1b58431a0f2ace52895fa1fe', mix: 'python-ml' },
  { repo: 'jax-ml/jax', sha: 'c356359ccc431762c2a5b764495160b0e498b7a3', mix: 'python-ml' },
  { repo: 'keras-team/keras', sha: '0394b2f2b4727a615785bc4bb2a59cf94c1dfdb9', mix: 'python-ml' },
  { repo: 'huggingface/diffusers', sha: 'a3159a156ea2e7de15ec981de18517ead8ba8a36', mix: 'python-ml' },
  { repo: 'kubernetes/kubernetes', sha: '3d1b70f3f7e760cedf88d855849d48dfcde72bcf', mix: 'go' },
  { repo: 'golang/go', sha: '371ba8d4f3f1af045923d00f53984f48568b7818', mix: 'go' },
  { repo: 'etcd-io/etcd', sha: 'ebc79446e22b1771bc940bc5833cb7f5ecf01383', mix: 'go' },
  { repo: 'containerd/containerd', sha: '304ee0bcce0dbba6dde8ac632e985b05bdd71a44', mix: 'go' },
  { repo: 'gin-gonic/gin', sha: '151065a00ee345545a7017968d1eedcf3c4cd8dc', mix: 'go' },
  { repo: 'tokio-rs/tokio', sha: 'a5f315c9d0f1b2ab1e382e5db2bcfbf680f964b7', mix: 'rust' },
  { repo: 'rust-lang/cargo', sha: '85385455fb1dc2081665f7846ebbcdb5d9ae00a9', mix: 'rust' },
  { repo: 'BurntSushi/ripgrep', sha: '496a9db8afade4e21334133af92fabff15f7cf4e', mix: 'rust' },
  { repo: 'clap-rs/clap', sha: '275db34ea9ac56b0f07bba784ab77a535bb492cc', mix: 'rust' },
  { repo: 'serde-rs/serde', sha: '8efca92505350244fc238dedb719d9d28b00bb21', mix: 'rust' },
  { repo: 'ansible/ansible', sha: '89219f0982e82dfcdc2b47c58cd5d3f49ac37c44', mix: 'infra' },
  { repo: 'argoproj/argo-cd', sha: '127ddaa51241b8b8c574d8b5e0d56b46fdfd3cb1', mix: 'infra' },
  { repo: 'pulumi/pulumi', sha: '3d18064e7dc2ffbc15a5bc99e6fab78878960991', mix: 'infra' },
  { repo: 'cilium/cilium', sha: 'b68c4b60c610c685b75d17bc7cb87441502f087c', mix: 'infra' },
  { repo: 'aquasecurity/trivy', sha: 'acbef9ad6efb213b8e1851a54dc71d1418af9c92', mix: 'security' },
  { repo: 'gitleaks/gitleaks', sha: '5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c', mix: 'security' },
  { repo: 'Homebrew/brew', sha: '5ca2793db53b1ba526c332a76e9d0220a09cfb75', mix: 'incident' },
  { repo: 'tj-actions/changed-files', sha: '1254cca6ac8b9c3047ba83a11b20c9dd8d9b0572', mix: 'incident' },
]

function argValue(flag, fallback) {
  const index = process.argv.indexOf(flag)
  if (index === -1 || index + 1 >= process.argv.length) return fallback
  return process.argv[index + 1]
}

function git(cwd, args) {
  const result = spawnSync('git', args, {
    cwd,
    encoding: 'utf8',
    env: { ...process.env, GIT_TERMINAL_PROMPT: '0' },
  })
  if (result.status !== 0) {
    throw new Error(`git ${args.join(' ')} failed: ${result.stderr || result.stdout}`)
  }
  return result.stdout.trim()
}

function ensureClone(cloneDir, repo, sha) {
  const dest = join(cloneDir, repo.replace('/', '__'))
  mkdirSync(cloneDir, { recursive: true })
  if (!existsSync(join(dest, '.git'))) {
    mkdirSync(dest, { recursive: true })
    git(dest, ['init', '--quiet'])
    git(dest, ['remote', 'add', 'origin', `https://github.com/${repo}.git`])
  }
  const head = spawnSync('git', ['rev-parse', 'HEAD'], { cwd: dest, encoding: 'utf8' }).stdout.trim()
  if (head !== sha) {
    git(dest, ['fetch', '--depth', '1', '--quiet', 'origin', sha])
    git(dest, ['checkout', '--quiet', '--detach', 'FETCH_HEAD'])
  }
  const checked = git(dest, ['rev-parse', 'HEAD'])
  if (checked !== sha) throw new Error(`${repo} checked out ${checked}, expected ${sha}`)
  return dest
}

function serious(findings) {
  return findings.filter(finding => finding.severity === 'high' || finding.severity === 'critical')
}

function countBy(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 }
  for (const finding of findings) counts[finding.severity] = (counts[finding.severity] ?? 0) + 1
  return counts
}

function compactFinding(finding) {
  return {
    ruleId: finding.ruleId,
    severity: finding.severity,
    file: finding.evidence?.file,
    line: finding.evidence?.line,
    snippet: finding.evidence?.snippet,
  }
}

function scanLockfileTyposquat(repoPath) {
  const files = readWorkingManifests(repoPath)
  const lockfiles = new Map()
  for (const [file, text] of files) {
    if (isCappedLockfilePath(file)) lockfiles.set(file, text)
  }
  const deps = collectDeclaredDeps(lockfiles)
  const findings = []
  const seen = new Set()
  let names = 0
  for (const dep of deps) {
    if (dep.skip) continue
    const key = `${dep.ecosystem}:${dep.name.toLowerCase()}`
    if (seen.has(key)) continue
    seen.add(key)
    names++
    const hit = findTyposquat(dep.ecosystem, dep.name)
    if (!hit) continue
    findings.push({
      ruleId: 'supply-package-typosquat',
      severity: typosquatSeverity([], hit),
      evidence: {
        file: dep.file,
        line: 1,
        snippet: `${hit.name} ~ ${hit.popular} (${hit.reason})`,
      },
    })
  }
  return { findings, names, lockfiles: lockfiles.size }
}

function timeScan(fn) {
  const started = performance.now()
  const value = fn()
  return { value, ms: performance.now() - started }
}

function main() {
  if (EVAL_REPOS.length !== 30) {
    throw new Error(`EVAL_REPOS must list 30 pinned repos, found ${EVAL_REPOS.length}`)
  }
  const cloneDir = resolve(argValue('--clone-dir', join('/tmp', 'ultraprobe-eval-r3')))
  const outFile = resolve(argValue('--out', join(cloneDir, 'eval-r3-results.json')))
  mkdirSync(cloneDir, { recursive: true })

  const scanners = ['workflows', 'dockerfiles', 'precommit', 'deps-typosquat']
  const totals = Object.fromEntries(scanners.map(name => [name, 0]))
  const slow = []
  const repos = []

  for (const entry of EVAL_REPOS) {
    const path = ensureClone(cloneDir, entry.repo, entry.sha)
    const workflows = timeScan(() => scanWorkflows(path))
    const dockerfiles = timeScan(() => scanDockerfiles(path))
    const precommit = timeScan(() => scanPrecommit(path))
    const typosquat = timeScan(() => scanLockfileTyposquat(path))
    const timed = {
      workflows: workflows.ms,
      dockerfiles: dockerfiles.ms,
      precommit: precommit.ms,
      'deps-typosquat': typosquat.ms,
    }
    for (const name of scanners) {
      totals[name] += timed[name]
      if (timed[name] > 5000) slow.push({ repo: entry.repo, scanner: name, ms: Math.round(timed[name]) })
    }
    const row = {
      repo: entry.repo,
      sha: entry.sha,
      mix: entry.mix,
      ms: Object.fromEntries(Object.entries(timed).map(([key, value]) => [key, Math.round(value)])),
      workflows: {
        counts: countBy(workflows.value.findings),
        files: workflows.value.workflows?.files ?? workflows.value.items.length,
        high: serious(workflows.value.findings).map(compactFinding),
        findings: workflows.value.findings.map(compactFinding),
      },
      dockerfiles: {
        counts: countBy(dockerfiles.value.findings),
        files: dockerfiles.value.dockerfiles?.files ?? dockerfiles.value.items.length,
        high: serious(dockerfiles.value.findings).map(compactFinding),
        findings: dockerfiles.value.findings.map(compactFinding),
      },
      precommit: {
        counts: countBy(precommit.value.findings),
        files: precommit.value.precommit?.files ?? precommit.value.items.length,
        high: serious(precommit.value.findings).map(compactFinding),
        findings: precommit.value.findings.map(compactFinding),
      },
      typosquat: {
        counts: countBy(typosquat.value.findings),
        names: typosquat.value.names,
        lockfiles: typosquat.value.lockfiles,
        hits: typosquat.value.findings.map(compactFinding),
      },
    }
    repos.push(row)
    const highs = row.workflows.high.length + row.dockerfiles.high.length + row.precommit.high.length
    console.log(`${entry.repo} high=${highs} typo=${row.typosquat.hits.length} wf=${row.ms.workflows}ms df=${row.ms.dockerfiles}ms pc=${row.ms.precommit}ms dep=${row.ms['deps-typosquat']}ms`)
  }

  const report = {
    generatedAt: new Date().toISOString(),
    scannerTotalsMs: Object.fromEntries(Object.entries(totals).map(([key, value]) => [key, Math.round(value)])),
    slow,
    repos,
  }
  writeFileSync(outFile, JSON.stringify(report, null, 2) + '\n')
  console.log(`wrote ${outFile}`)
  console.log('totals_ms', report.scannerTotalsMs)
  if (slow.length) console.log('slow', slow)
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main()
}
