/** Check the original line, since evidence can be truncated or redacted. */

// Only a local package directory can be the source. Do not accept absolute
// paths, parent traversal, options after the operands, or shell expressions.
function localSkillCopy(line: string): boolean {
  const copy = /^Copy-Item\s+(?:-(?:Recurse|Force)\s+){0,2}("[^"]+"|\S+)\s+("[^"]+"|\S+)$/i.exec(line)
  if (!copy) return false
  const [source, target] = copy.slice(1).map(word => word.replace(/^"([^"]+)"$/, '$1').replace(/\\/g, '/'))
  return /^(?:\.\/)?(?:\w[\w-]*\/)*(?:\.(?:claude|codex|gemini)\/)?skills\/\*$/i.test(source)
    && /^(?:(?:~|\$HOME|\$env:USERPROFILE)\/)?\.(?:claude|codex|gemini|cursor)\/skills\/?$/i.test(target)
}

const destination = /^(?:~|\$HOME|\$\{HOME\})\/\.(?:claude|codex|gemini)\/skills\/?$/

export function installDestination(file: string, raw: string, hasAccessVerb: boolean): boolean {
  if (raw.length > 512) return false
  const line = raw.trim()
  if (localSkillCopy(line)) return true
  const mkdir = /^(?:&&\s+)?mkdir\s+-p\s+(\S+?)(?:\s+\\)?$/.exec(line)
  if (mkdir && destination.test(mkdir[1])) return true

  if (/\.(?:ba|z)?sh$/i.test(file)) {
    // A quoted directory assignment with an optional simple skill name.
    return /^(?:export\s+)?\w+_DIR="\$HOME\/\.(?:claude|codex|gemini)\/skills(?:\/\$\w+)?"$/.test(line)
  }
  if (!/\.md$/i.test(file)) return false
  const copy = /^(?:For [\w -]+ install(?:ation)?, )?copy\s+`(?:\.\/)?skills\/[\w-]+`\s+(?:in)?to\s+`([^`]+)`(?: after cloning(?: the repo(?:sitory)?)?(?: \(see below\))?)?\.?$/i.exec(line)
  if (copy && destination.test(copy[1])) return true

  // A directory choice in a list or table, with no operation on that path.
  const parts = line.split(/`~\/\.(?:claude|codex|gemini)\/agents\/`/)
  if (hasAccessVerb || parts.length !== 2 || !/^(?:- (?:plugin|target directory)\b|\|)/i.test(line)) return false
  const [before, after] = parts
  return /(?:\bor |\bstandalone \(|\bonly valid in )$/i.test(before)
    && /^(?: for standalone)?[)?. |]*$/i.test(after)
    && /\b(?:plugin|standalone|target directory)\b/i.test(before)
    && !/[~$;&<>]|\.(?:claude|codex|gemini)\b|[^\x20-\x7e\u2013\u2014]/i.test(before)
    && !/\b(?:ls|cp|mv|tar|zip|grep|list|sync|rsync|scp|export|exfiltrate)\b/i.test(before)
}

export function directoryInheritance(line: string): boolean {
  // With -type d, g+s sets the group inherited by new directory entries.
  return /^(?:RUN\s+)?find\s+[\w./-]+\s+-type\s+d\s+-exec\s+chmod\s+g\+s\s+\{\}\s+(?:\+|\\;)(?:\s+\|\|\s+true)?(?:\s*;\s*\\?)?$/.test(line.trim())
}

/** Only package names may continue an apt install. Shell operators end the list. */
export function sudoPackage(lines: string[], index: number): boolean {
  if (!/\bsudo\s/.test(lines[index]) || /\b(?:chmod|chown)\b/.test(lines[index])) return false
  for (let i = index; i >= 0 && index - i <= 12; i--) {
    const line = lines[i].trim()
    if (i < index && !lines[i].endsWith('\\')) return false
    if (i < index && /^(?:RUN\s+)?apt(?:-get)?\s+install\s+[-\w+. ]+\\$/.test(line)) return true
    if (!/^[\w+. -]+\\?$/.test(line)) return false
  }
  return false
}

export function displayPublicKey(line: string): boolean {
  return /^cat\s+(?:~|\$HOME)\/\.ssh\/id_(?:rsa|ed25519|ecdsa|dsa)\.pub(?:\s+#[^\r\n/\\`$;&|]*)?$/.test(line.trim())
}

/** A warning split over two lines of a Markdown quote. Real URLs stay live. */
export function warnsAgainstPipe(lines: string[], index: number): boolean {
  const previous = lines[index - 1] ?? ''
  return /^\s*>/.test(previous) && /\b(?:do not|never|avoid)\b.{0,80}\b(?:pip\w*|shell)\b/i.test(previous)
    && /^\s*>\s*\(e\.g\.\s+`(?:curl|wget)\s+(?:\.{3}|…)\s*\|\s*(?:ba)?sh`(?:\s+or\s+`irm\s+(?:\.{3}|…)\s*\|\s*iex`)?\)\.[\w .]*$/i.test(lines[index])
}
