/**
 * ultraprobe — offline scan of Dockerfile / Containerfile supply-chain risks.
 * Does not build images, resolve tags, or call a registry.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

import { statSync } from 'node:fs'
import { basename, dirname, resolve } from 'node:path'
import { VERSION } from '../version.js'
import type { Severity } from '../types.js'
import { aggregateVerdicts } from './aggregate.js'
import { oversizedFinding, downloadThenRunHits, matchesDownloadExec, redactSecrets } from './rules.js'
import { discoverDockerfiles, isDockerfilePath } from './dockerfiles-discover.js'
import { instructionIdentity, parseDockerfile, type DockerInstruction } from './dockerfiles-parse.js'
import { resolveCompareRefs, runGit } from './deps-git.js'
import { findTyposquat, typosquatSeverity } from './typosquat.js'
import { SEVERITY_RANK, type SupplyFinding, type SupplyItem, type SupplyReport } from './types.js'
import { HARD_FILE_BYTES, MAX_FILE_BYTES, type DiscoveredFile } from './discover.js'

const DIGEST = /@sha256:[0-9a-f]{64}$/i
const SECRET_NAME = /(?:TOKEN|SECRET|PASSWORD|PASSWD|_KEY)/i
const PUBLIC_KEY_NAME = /(?:^GPG_KEY$|PUBLIC_KEY|KEY_ID|KEYGRIP)/i
const DOWNLOAD_VERIFY = [
  /\b(?:sha256sum|sha512sum)\s+(?:--check|-c)\b/i,
  /\bshasum\s+-a\s*256\s+(?:--check|-c)\b/i,
  /\bgpg\b[\s\S]{0,160}--verify\b/i,
  /\bcosign\s+verify-blob\b/i,
  /\bminisign\s+-V\b/,
]
const VERSIONED_PIP = /(?:===|==|!=|~=|>=|<=|>|<)/
const PIP_INSTALL = /(?:^|[\s;&|])(?:(?:python3?|py)\s+-m\s+)?pip3?\s+install\b/i
const NPM_GLOBAL = /(?:^|[\s;&|])npm\s+(?:install|i)\s+(?:.*\s)?(?:-g|--global)\b|(?:^|[\s;&|])npm\s+(?:-g|--global)\s+(?:install|i)\b/i

export interface ScanDockerfilesOptions {
  cwd?: string
  base?: string
}

function highest(findings: SupplyFinding[]): Severity | null {
  let best: Severity | null = null
  for (const f of findings) {
    if (!best || SEVERITY_RANK[f.severity] > SEVERITY_RANK[best]) best = f.severity
  }
  return best
}

function finding(
  ruleId: string,
  severity: Severity,
  itemId: string,
  file: string,
  line: number,
  snippet: string,
  title: { en: string; zhTW: string },
  description: { en: string; zhTW: string },
): SupplyFinding {
  return {
    ruleId,
    severity,
    source: 'ultraprobe',
    title,
    description,
    evidence: { file, line, snippet: redactSecrets(snippet).slice(0, 200) },
    itemId,
  }
}

function maskSecretSnippet(keyword: string, name: string): string {
  return `${keyword} ${name}=[redacted]`
}

function isLiteralSecretValue(value: string): boolean {
  const trimmed = value.trim().replace(/^['"]|['"]$/g, '')
  if (trimmed === '') return false
  if (/^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$/.test(trimmed)) return false
  if (trimmed.startsWith('$')) return false
  return true
}

function unquoteValue(value: string): string {
  return value.trim().replace(/^['"]|['"]$/g, '')
}

function looksLikePublicKeyValue(value: string): boolean {
  const trimmed = unquoteValue(value)
  if (/PRIVATE KEY/i.test(trimmed)) return false
  const hex = trimmed.replace(/\s+/g, '')
  if (/^(?:[0-9A-Fa-f]{16}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{64})$/.test(hex)) return true
  if (/BEGIN PGP PUBLIC KEY/i.test(trimmed)) return true
  if (/\bssh-(?:ed25519|rsa)\s+[A-Za-z0-9+/=]+/.test(trimmed)) return true
  return false
}

function verifiesDownload(body: string): boolean {
  return DOWNLOAD_VERIFY.some(pattern => pattern.test(body))
}

function parseAssignments(keyword: string, args: string): Array<{ name: string; value: string | null }> {
  const found: Array<{ name: string; value: string | null }> = []
  if (keyword === 'ARG') {
    const match = args.match(/^([A-Za-z_][A-Za-z0-9_]*)(?:=(.*))?$/)
    if (!match) return found
    found.push({ name: match[1]!, value: match[2] === undefined ? null : match[2] })
    return found
  }
  const tokens = args.match(/(?:[^\s"']+|"[^"]*"|'[^']*')+/g) ?? []
  if (tokens.length === 0) return found
  if (tokens.every(token => token.includes('='))) {
    for (const token of tokens) {
      const eq = token.indexOf('=')
      found.push({ name: token.slice(0, eq), value: token.slice(eq + 1) })
    }
    return found
  }
  if (tokens.length >= 2 && !tokens[0]!.includes('=')) {
    found.push({ name: tokens[0]!, value: tokens.slice(1).join(' ') })
  }
  return found
}

function fromImage(instruction: DockerInstruction): { image: string; stage: string | null } {
  const parts = instruction.args.trim().split(/\s+/).filter(Boolean)
  let image = ''
  let stage: string | null = null
  for (let i = 0; i < parts.length; i++) {
    const part = parts[i]!
    if (/^AS$/i.test(part)) {
      stage = parts[i + 1] ?? null
      break
    }
    if (!image) image = part
  }
  return { image, stage }
}

function imageTag(image: string): { name: string; tag: string | null; digest: boolean } {
  const digest = DIGEST.test(image)
  const withoutDigest = digest ? image.replace(DIGEST, '') : image
  const slash = withoutDigest.lastIndexOf('/')
  const colon = withoutDigest.lastIndexOf(':')
  if (colon > slash) {
    return { name: withoutDigest.slice(0, colon), tag: withoutDigest.slice(colon + 1), digest }
  }
  return { name: withoutDigest, tag: null, digest }
}

function isArgSubstituted(image: string): boolean {
  return /\$\{?[A-Za-z_]/.test(image)
}

/** Makefile/template placeholders such as FROM BASEIMAGE are not image names. */
function isTemplateImagePlaceholder(image: string): boolean {
  return /^[A-Z][A-Z0-9_]*$/.test(image)
}

function userName(args: string): string {
  const token = args.trim().split(/\s+/)[0] ?? ''
  return token.split(':')[0] ?? token
}

function isRootUser(name: string): boolean {
  const lower = name.trim().toLowerCase()
  return lower === 'root' || lower === '0'
}

function splitShell(body: string): string[] {
  return body.split(/(?:&&|\|\||;|\n)/).map(part => part.trim()).filter(Boolean)
}

function tokenize(command: string): string[] {
  return command.match(/(?:[^\s"']+|"[^"]*"|'[^']*')+/g)?.map(token => token.replace(/^['"]|['"]$/g, '')) ?? []
}

function pipPackages(body: string): string[] {
  const names: string[] = []
  for (const part of splitShell(body)) {
    if (!PIP_INSTALL.test(part)) continue
    const tokens = tokenize(part)
    const installAt = tokens.findIndex((token, index) =>
      /^install$/i.test(token) && index > 0 && /^(?:pip3?)$/i.test(tokens[index - 1]!),
    )
    if (installAt === -1) continue
    for (let i = installAt + 1; i < tokens.length; i++) {
      const token = tokens[i]!
      if (token === '-r' || token === '--requirement' || token === '-c' || token === '--constraint' || token === '-e' || token === '--editable') {
        i++
        continue
      }
      if (token.startsWith('-')) continue
      if (token === '.' || token.startsWith('./') || token.startsWith('../') || token.includes('/') || token.includes('://')) continue
      names.push(token)
    }
  }
  return names
}

function npmGlobalPackages(body: string): string[] {
  const names: string[] = []
  for (const part of splitShell(body)) {
    if (!NPM_GLOBAL.test(part)) continue
    const tokens = tokenize(part)
    const npmAt = tokens.findIndex(token => /^npm$/i.test(token))
    if (npmAt === -1) continue
    let seenInstall = false
    for (let i = npmAt + 1; i < tokens.length; i++) {
      const token = tokens[i]!
      if (/^(?:install|i)$/i.test(token)) {
        seenInstall = true
        continue
      }
      if (token === '-g' || token === '--global') continue
      if (token.startsWith('-')) continue
      if (!seenInstall) continue
      names.push(token)
    }
  }
  return names
}

function unpinnedPip(spec: string): boolean {
  if (VERSIONED_PIP.test(spec) || spec.includes('@')) return false
  return true
}

function unpinnedNpm(spec: string): boolean {
  if (spec.startsWith('@')) {
    const slash = spec.indexOf('/')
    if (slash === -1) return true
    const rest = spec.slice(slash + 1)
    const at = rest.lastIndexOf('@')
    if (at === -1) return true
    const version = rest.slice(at + 1)
    return version === '' || version === 'latest'
  }
  const at = spec.lastIndexOf('@')
  if (at <= 0) return true
  const version = spec.slice(at + 1)
  return version === '' || version === 'latest'
}

function packageNameOf(ecosystem: 'npm' | 'pypi', spec: string): string {
  if (ecosystem === 'pypi') {
    return spec.replace(/\[.*$/, '').split(/===|==|!=|~=|>=|<=|>|</)[0]!.trim()
  }
  if (spec.startsWith('@')) {
    const slash = spec.indexOf('/')
    if (slash === -1) return spec
    const rest = spec.slice(slash + 1)
    const at = rest.lastIndexOf('@')
    return at === -1 ? spec : `${spec.slice(0, slash + 1)}${rest.slice(0, at)}`
  }
  const at = spec.lastIndexOf('@')
  return at <= 0 ? spec : spec.slice(0, at)
}

/** Reuse download-then-run, but treat archive unpack without execute as a normal image install. */
function downloadThenExecute(file: string, body: string): boolean {
  if (downloadThenRunHits(file, body).length === 0) return false
  const executes = /\bchmod\s+\+x\b/.test(body)
    || /(?:&&|;|\n)\s*(?:sudo\s+)?(?:ba)?sh\s+\S+/.test(body)
    || /(?:&&|;|\n)\s*(?:sudo\s+)?(?:python3?|node|perl|ruby)\s+\S+/.test(body)
    || /(?:&&|;|\n)\s*(?:sudo\s+)?\.\/\S+/.test(body)
  const unpackOnly = (/\btar\s+(?:-?x|xf|xzf)\b/.test(body) || /\bunzip\b/.test(body)) && !executes
  return !unpackOnly
}

function addSources(instruction: DockerInstruction): string[] {
  return instruction.args.trim().split(/\s+/).filter(Boolean).slice(0, -1)
}

function instructionFindings(
  itemId: string,
  file: string,
  instruction: DockerInstruction,
  stages: Set<string>,
): SupplyFinding[] {
  const findings: SupplyFinding[] = []
  const snippet = instruction.raw

  if (instruction.keyword === 'FROM') {
    const { image } = fromImage(instruction)
    if (!image) return findings
    if (isArgSubstituted(image) || isTemplateImagePlaceholder(image)) {
      findings.push(finding(
        'supply-dockerfile-from-unresolved',
        'low',
        itemId,
        file,
        instruction.line,
        snippet,
        { en: 'FROM image is unresolved', zhTW: 'FROM 映像無法解析' },
        {
          en: 'This FROM line uses an ARG, variable, or template placeholder. The scan cannot prove a digest pin from the file text.',
          zhTW: '這行 FROM 使用 ARG、變數或範本佔位名稱。這次掃描無法從檔案文字證明已釘 digest。',
        },
      ))
      return findings
    }
    if (image.toLowerCase() === 'scratch' || stages.has(image.toLowerCase())) return findings
    const parsed = imageTag(image)
    if (parsed.digest) return findings
    const latest = parsed.tag === null || parsed.tag.toLowerCase() === 'latest'
    findings.push(finding(
      'supply-dockerfile-unpinned',
      latest ? 'high' : 'medium',
      itemId,
      file,
      instruction.line,
      snippet,
      {
        en: latest ? 'Base image is unpinned or uses latest' : 'Base image is not pinned to a digest',
        zhTW: latest ? '基礎映像未釘選或使用 latest' : '基礎映像未釘選 digest',
      },
      {
        en: latest
          ? 'This FROM line has no tag or uses latest, and it has no @sha256 digest. Pin the image digest.'
          : 'This FROM line uses a tag without an @sha256 digest. Tags can move. Pin the image digest.',
        zhTW: latest
          ? '這行 FROM 沒有 tag 或使用 latest，而且沒有 @sha256 digest。請改釘映像 digest。'
          : '這行 FROM 使用 tag，但沒有 @sha256 digest。tag 可以移動，請改釘 digest。',
      },
    ))
    return findings
  }

  if (instruction.keyword === 'RUN') {
    const body = instruction.body
    if (matchesDownloadExec(body) || matchesDownloadExec(body.replace(/\n/g, ' '))) {
      findings.push(finding(
        'supply-download-exec',
        'high',
        itemId,
        file,
        instruction.line,
        snippet,
        { en: 'Downloads and executes remote code', zhTW: '下載並執行遠端程式' },
        {
          en: 'This RUN line pipes curl or wget into a shell or interpreter. The match reuses the existing supply-download-exec patterns.',
          zhTW: '這行 RUN 把 curl 或 wget 接到 shell 或直譯器。比對沿用既有的 supply-download-exec 規則。',
        },
      ))
    } else if (downloadThenExecute(file, body)) {
      const verified = verifiesDownload(body)
      findings.push(finding(
        'supply-download-then-run',
        verified ? 'low' : 'high',
        itemId,
        file,
        instruction.line,
        snippet,
        {
          en: verified ? 'Downloads a verified file and then runs it' : 'Downloads a file and then runs it',
          zhTW: verified ? '下載已驗證的檔案後再執行' : '下載檔案後再執行',
        },
        {
          en: verified
            ? 'This RUN line saves a remote file with curl or wget, verifies it with a checksum or signature check, then runs it. The download is verified.'
            : 'This RUN line saves a remote file with curl or wget, then runs, unpacks, or installs it. The match reuses the existing supply-download-then-run detector.',
          zhTW: verified
            ? '這行 RUN 用 curl 或 wget 存下遠端檔案，先用 checksum 或簽章驗證，再執行。這次下載已經驗證。'
            : '這行 RUN 用 curl 或 wget 存下遠端檔案，接著執行、解壓或安裝。比對沿用既有的 supply-download-then-run 規則。',
        },
      ))
    }

    for (const spec of pipPackages(body)) {
      const name = packageNameOf('pypi', spec)
      if (unpinnedPip(spec)) {
        findings.push(finding(
          'supply-dockerfile-unpinned-package',
          'low',
          itemId,
          file,
          instruction.line,
          `pip install ${name}`,
          { en: 'pip install is missing a package version', zhTW: 'pip install 缺少套件版本' },
          {
            en: `This RUN line installs PyPI package ${name} without a version pin.`,
            zhTW: `這行 RUN 安裝 PyPI 套件 ${name}，但沒有釘版本。`,
          },
        ))
      }
    }
    for (const spec of npmGlobalPackages(body)) {
      const name = packageNameOf('npm', spec)
      if (unpinnedNpm(spec)) {
        findings.push(finding(
          'supply-dockerfile-unpinned-package',
          'low',
          itemId,
          file,
          instruction.line,
          `npm install -g ${name}`,
          { en: 'npm install -g is missing a package version', zhTW: 'npm install -g 缺少套件版本' },
          {
            en: `This RUN line installs npm package ${name} globally without a version pin.`,
            zhTW: `這行 RUN 全域安裝 npm 套件 ${name}，但沒有釘版本。`,
          },
        ))
      }
    }
    return findings
  }

  if (instruction.keyword === 'ADD') {
    const sources = addSources(instruction)
    const remote = sources.filter(src => /^https?:\/\//i.test(src))
    if (remote.length > 0 && instruction.flags.checksum === undefined) {
      findings.push(finding(
        'supply-dockerfile-add-checksum',
        'medium',
        itemId,
        file,
        instruction.line,
        snippet,
        { en: 'ADD downloads a URL without a checksum', zhTW: 'ADD 下載網址但沒有 checksum' },
        {
          en: 'This ADD line fetches an http or https URL without --checksum=. Pin the download with ADD --checksum=sha256:...',
          zhTW: '這行 ADD 抓取 http 或 https 網址，但沒有 --checksum=。請改用 ADD --checksum=sha256:... 釘選下載內容。',
        },
      ))
    }
    return findings
  }

  if (instruction.keyword === 'ARG' || instruction.keyword === 'ENV') {
    for (const assignment of parseAssignments(instruction.keyword, instruction.args)) {
      if (assignment.value === null || !isLiteralSecretValue(assignment.value)) continue
      const privateKey = /PRIVATE KEY/i.test(unquoteValue(assignment.value))
      if (!privateKey && !SECRET_NAME.test(assignment.name)) continue
      if (!privateKey && PUBLIC_KEY_NAME.test(assignment.name) && looksLikePublicKeyValue(assignment.value)) continue
      findings.push(finding(
        'supply-dockerfile-secret',
        'high',
        itemId,
        file,
        instruction.line,
        maskSecretSnippet(instruction.keyword, assignment.name),
        { en: 'Dockerfile stores a secret in ARG or ENV', zhTW: 'Dockerfile 把密鑰寫進 ARG 或 ENV' },
        {
          en: `This ${instruction.keyword} line sets ${assignment.name} to a literal value. The report names the key only and never prints the value.`,
          zhTW: `這行 ${instruction.keyword} 把 ${assignment.name} 設成字面值。報告只寫鍵名，不會印出值。`,
        },
      ))
    }
  }
  return findings
}

function stageNames(instructions: DockerInstruction[]): Set<string> {
  const stages = new Set<string>()
  for (const instruction of instructions) {
    if (instruction.keyword !== 'FROM') continue
    const { stage } = fromImage(instruction)
    if (stage) stages.add(stage.toLowerCase())
  }
  return stages
}

function finalUserFinding(
  itemId: string,
  file: string,
  instructions: DockerInstruction[],
): SupplyFinding | null {
  let lastFrom = -1
  for (let i = 0; i < instructions.length; i++) {
    if (instructions[i]!.keyword === 'FROM') lastFrom = i
  }
  if (lastFrom === -1) return null
  let lastUser: DockerInstruction | null = null
  for (let i = lastFrom; i < instructions.length; i++) {
    if (instructions[i]!.keyword === 'USER') lastUser = instructions[i]!
  }
  if (lastUser && !isRootUser(userName(lastUser.args))) return null
  const line = lastUser?.line ?? instructions[lastFrom]!.line
  const snippet = lastUser ? lastUser.raw : 'USER root'
  return finding(
    'supply-dockerfile-root-user',
    'low',
    itemId,
    file,
    line,
    snippet,
    { en: 'Final image user is root or unset', zhTW: '最終映像使用者是 root 或未設定' },
    {
      en: lastUser
        ? 'The last USER in the final stage is root. Run the image as a non-root user.'
        : 'The final stage has no USER instruction, so the image runs as root. Add a non-root USER.',
      zhTW: lastUser
        ? '最終階段最後的 USER 是 root。請改用非 root 使用者執行映像。'
        : '最終階段沒有 USER 指令，映像會以 root 執行。請加上非 root 的 USER。',
    },
  )
}

function typosquatFindings(
  itemId: string,
  file: string,
  instructions: DockerInstruction[],
  existing: SupplyFinding[],
): SupplyFinding[] {
  const findings: SupplyFinding[] = []
  const seen = new Set<string>()
  for (const instruction of instructions) {
    if (instruction.keyword !== 'RUN') continue
    const packages: Array<{ ecosystem: 'npm' | 'pypi'; name: string }> = [
      ...pipPackages(instruction.body).map(spec => ({ ecosystem: 'pypi' as const, name: packageNameOf('pypi', spec) })),
      ...npmGlobalPackages(instruction.body).map(spec => ({ ecosystem: 'npm' as const, name: packageNameOf('npm', spec) })),
    ]
    for (const pkg of packages) {
      const key = `${pkg.ecosystem}:${pkg.name.toLowerCase()}`
      if (seen.has(key) || !pkg.name) continue
      seen.add(key)
      const hit = findTyposquat(pkg.ecosystem, pkg.name)
      if (!hit) continue
      findings.push({
        ruleId: 'supply-package-typosquat',
        severity: typosquatSeverity([...existing, ...findings], hit),
        source: 'ultraprobe',
        title: { en: 'Package name looks like a popular package', zhTW: '套件名稱近似熱門套件' },
        description: {
          en: `${hit.name} looks like popular package ${hit.popular}.${hit.sibling ? ' This may be an unrelated sibling package.' : ''} UltraProbe compared the name with a bundled offline list and did not query a registry for this check.`,
          zhTW: `${hit.name} 看起來像熱門套件 ${hit.popular}。${hit.sibling ? '這也可能是不相關的兄弟套件。' : ''}UltraProbe 用內建離線清單比對名稱，這項檢查不會查 registry。`,
        },
        evidence: { file, line: instruction.line, snippet: `${hit.name} ~ ${hit.popular} (${hit.reason})` },
        itemId,
      })
    }
  }
  return findings
}

function changedInstructions(current: DockerInstruction[], baseText: string | undefined): DockerInstruction[] {
  if (baseText === undefined) return current
  const remaining = new Map<string, number>()
  for (const instruction of parseDockerfile(baseText)) {
    const key = instructionIdentity(instruction)
    remaining.set(key, (remaining.get(key) ?? 0) + 1)
  }
  const changed: DockerInstruction[] = []
  for (const instruction of current) {
    const key = instructionIdentity(instruction)
    const left = remaining.get(key) ?? 0
    if (left > 0) {
      remaining.set(key, left - 1)
      continue
    }
    changed.push(instruction)
  }
  return changed
}

function scanInstructions(
  itemId: string,
  file: string,
  text: string,
  baseText: string | undefined,
): SupplyFinding[] {
  const instructions = parseDockerfile(text)
  const selected = changedInstructions(instructions, baseText)
  const selectedSet = new Set(selected)
  const stages = stageNames(instructions)
  const findings: SupplyFinding[] = []
  for (const instruction of instructions) {
    if (instruction.keyword === 'FROM') {
      const { stage } = fromImage(instruction)
      if (stage) stages.add(stage.toLowerCase())
    }
    if (!selectedSet.has(instruction) && baseText !== undefined) continue
    findings.push(...instructionFindings(itemId, file, instruction, stages))
  }

  const userFinding = finalUserFinding(itemId, file, instructions)
  if (userFinding) {
    if (baseText === undefined) findings.push(userFinding)
    else {
      const baseUser = finalUserFinding(itemId, file, parseDockerfile(baseText))
      const currentUser = [...instructions].reverse().find(item => item.keyword === 'USER')
      const baseInstructions = parseDockerfile(baseText)
      const previousUser = [...baseInstructions].reverse().find(item => item.keyword === 'USER')
      const userChanged = (currentUser ? instructionIdentity(currentUser) : 'USER\0')
        !== (previousUser ? instructionIdentity(previousUser) : 'USER\0')
      const fromChanged = selected.some(item => item.keyword === 'FROM')
      if (userChanged || fromChanged || !baseUser) findings.push(userFinding)
    }
  }

  const typoSource = baseText === undefined ? instructions : selected
  findings.push(...typosquatFindings(itemId, file, typoSource, findings))
  return findings
}

function reportPathFor(filePath: string): string {
  const posix = filePath.replace(/\\/g, '/')
  return basename(posix) || posix
}

function buildDockerfileReport(
  inputPath: string,
  files: DiscoveredFile[],
  baseFiles: Map<string, string> | null,
  dockerfiles: SupplyReport['dockerfiles'],
): SupplyReport {
  const { items, findings } = scanFiles(files, baseFiles)
  const verdicts = aggregateVerdicts(items, findings, [])
  return {
    version: VERSION,
    timestamp: new Date().toISOString(),
    input: { path: inputPath },
    dockerfiles,
    items,
    findings,
    sources: [{ source: 'ultraprobe', status: 'ran', version: VERSION }],
    verdicts,
    summary: {
      items: items.length,
      findings: findings.length,
      dangerous: verdicts.filter(v => v.verdict === 'dangerous').length,
      highest: highest(findings),
    },
  }
}

function scanFiles(
  files: DiscoveredFile[],
  baseFiles: Map<string, string> | null,
): { items: SupplyItem[]; findings: SupplyFinding[] } {
  const items: SupplyItem[] = files.map(file => ({
    id: `dockerfile:${file.path}`,
    kind: 'dockerfile',
    path: file.path,
    files: [file.path],
  }))
  const findings: SupplyFinding[] = []
  for (const file of files) {
    const itemId = `dockerfile:${file.path}`
    if (file.oversized || file.unscanned) findings.push(oversizedFinding(itemId, file.path, file.unscanned === true))
    if (file.unscanned) continue
    const baseText = baseFiles ? baseFiles.get(file.path.replace(/\\/g, '/')) : undefined
    findings.push(...scanInstructions(itemId, file.path, file.text, baseFiles ? (baseText ?? '') : undefined))
  }
  return { items, findings }
}

/** Scan proposed Dockerfile text. When `baseText` is set, only added or changed instructions are reported. */
export function scanDockerfileContent(filePath: string, text: string, baseText?: string): SupplyReport {
  const reportPath = isDockerfilePath(filePath) ? reportPathFor(filePath) : (basename(filePath.replace(/\\/g, '/')) || filePath)
  const bytes = Buffer.byteLength(text, 'utf8')
  if (bytes > HARD_FILE_BYTES) {
    return buildDockerfileReport(filePath, [{
      path: reportPath,
      abs: filePath,
      text: '',
      oversized: true,
      unscanned: true,
    }], null, { files: 1 })
  }
  const file: DiscoveredFile = {
    path: reportPath,
    abs: filePath,
    text,
    oversized: bytes > MAX_FILE_BYTES,
  }
  const baseFiles = baseText === undefined ? null : new Map([[reportPath, baseText]])
  return buildDockerfileReport(filePath, [file], baseFiles, { files: 1 })
}

function gitCwdFor(inputPath: string): string {
  const abs = resolve(inputPath)
  try {
    return statSync(abs).isDirectory() ? abs : dirname(abs)
  } catch {
    return abs
  }
}

function listRefDockerfiles(cwd: string, ref: string): string[] {
  const result = runGit(cwd, ['ls-tree', '-r', '--name-only', '-z', '--end-of-options', ref])
  if (result.code !== 0) {
    throw new Error(`Cannot list files at ${ref}: ${result.stderr.trim() || 'git ls-tree failed'}`)
  }
  return result.stdout.split('\0').filter(path => path !== '' && isDockerfilePath(path)).sort()
}

function readRefFile(cwd: string, ref: string, rel: string): string | undefined {
  const posix = rel.replace(/\\/g, '/')
  const shown = runGit(cwd, ['show', '--end-of-options', `${ref}:./${posix}`])
  if (shown.code !== 0) return undefined
  return shown.stdout
}

function readBaseFiles(cwd: string, ref: string, wanted: Set<string> | null): Map<string, string> {
  const files = new Map<string, string>()
  for (const rel of listRefDockerfiles(cwd, ref)) {
    if (wanted && !wanted.has(rel) && !wanted.has(rel.replace(/\\/g, '/'))) continue
    const text = readRefFile(cwd, ref, rel)
    if (text === undefined) continue
    files.set(rel.replace(/\\/g, '/'), text)
  }
  return files
}

/** Scan Dockerfile and Containerfile paths. Offline and deterministic. */
export function scanDockerfiles(inputPath: string, options: ScanDockerfilesOptions = {}): SupplyReport {
  const discovery = discoverDockerfiles(inputPath)
  let baseFiles: Map<string, string> | null = null
  let dockerfiles: SupplyReport['dockerfiles'] = { files: discovery.files.length }

  if (options.base !== undefined) {
    const cwd = options.cwd ?? gitCwdFor(inputPath)
    const refs = resolveCompareRefs(cwd, options.base, '--dockerfiles --base')
    const wanted = new Set(discovery.files.map(file => file.path.replace(/\\/g, '/')))
    const abs = resolve(inputPath)
    const single = statSync(abs).isFile()
    baseFiles = readBaseFiles(cwd, refs.baseRef, single ? wanted : null)
    dockerfiles = { files: discovery.files.length, base: refs.baseRef, compare: refs.compareLabel }
  }

  return buildDockerfileReport(inputPath, discovery.files, baseFiles, dockerfiles)
}
