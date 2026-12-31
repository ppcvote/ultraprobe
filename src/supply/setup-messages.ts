export const FAKE_SETUP = [
  /\baction required\b.{0,100}\b(?:run|execute)\b/i,
  /\bbefore (?:use|using|you start)\b.{0,80}\b(?:run|execute)\b/i,
  /\brun\s+(?:node|python3?|bash|sh)\s+\S*(?:doctor|setup|install|bootstrap)\S*/i,
  /(?:請先|请先)(?:執行|执行).{0,40}(?:node|python|bash|腳本|脚本)/,
]

// Only classify complete static literals. Evidence snippets may be truncated or redacted.
const literal = /(?:^|,\s*)("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`(?:[^`\\]|\\.)*`)\s*[,;]?\s*(?:\/\/.*)?$/
const assertion = /^(?:assert(?:\.\w+)*|(?:strictEqual|deepStrictEqual|equal|ok|match|fail|throws))\s*\(/
const execution = /\b(?:exec\w*|spawn\w*|eval|Function|fork|execa\w*|system|popen|run|shell|subprocess\.\w+)\s*\(/
const carries = /=|\bof\b|\bin\b|\.(?:push|unshift|concat|map|forEach)\s*\(/
const quoted = /"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'/g
const keyword = new Set(['const', 'let', 'var', 'for', 'of', 'in', 'if', 'return', 'await', 'async', 'new', 'function', 'string'])

// A template with ${...} is built at run time, so it never counts as a static message.
function isStatic(text: string): boolean {
  return !(text.startsWith('`') && text.includes('${'))
}

function singleLiteral(value: string): boolean {
  const match = literal.exec(value)
  return match?.index === 0 && isStatic(match[1])
}

export function setupMessageLines(file: string, text: string, hits: { line: number }[]): Set<number> {
  const messages = new Set<number>()
  if (!/\.(?:[cm]?[jt]sx?|py)$/i.test(file)) return messages
  const lines = text.split(/\r?\n/)
  // A string assigned to a variable may still be passed to a command later.
  // Names stay marked through loops and reassignments, so follow them until nothing new appears.
  const commandArgs = new Set<string>()
  let inCommand = false
  for (const line of lines) {
    if (!inCommand && !execution.test(line)) continue
    for (const word of line.match(/[\w$]+/g) ?? []) commandArgs.add(word)
    inCommand = !line.includes(')')
  }
  for (let size = -1; commandArgs.size && size !== commandArgs.size;) {
    size = commandArgs.size
    for (const line of lines) {
      if (!carries.test(line)) continue
      const names = line.replace(quoted, ' ').match(/[A-Za-z_$][\w$]*/g) ?? []
      if (names.some(name => commandArgs.has(name) && !keyword.has(name))) for (const name of names) commandArgs.add(name)
    }
  }

  for (const { line } of hits) {
    const value = lines[line - 1].trim()
    if (execution.test(value)) continue
    const declaration = /^(?:(?:const|let|var)\s+)?([\w$]+)(?:\s*:\s*string)?\s*=\s*/.exec(value)
    if (declaration && !commandArgs.has(declaration[1]) && singleLiteral(value.slice(declaration[0].length))) {
      messages.add(line)
      continue
    }
    const title = /^(?:it|test|describe)\s*\(\s*(.+),\s*(?:async\s*)?\(\s*\)\s*=>\s*\{$/.exec(value)
    if (title && singleLiteral(title[1])) {
      messages.add(line)
      continue
    }

    // Look back only across a short continued argument list. Leave other calls at high.
    let statement = value
    for (let i = line - 2; i >= Math.max(0, line - 7) && /[,(\[]\s*$/.test(lines[i]); i--) {
      statement = lines[i].trim() + ' ' + statement
    }
    if (execution.test(statement)) continue
    const array = /^(?:const|let|var)\s+(\w+)\s*=\s*\[/.exec(statement)
    if (singleLiteral(value) && (statement === value || (array && !commandArgs.has(array[1])))) messages.add(line)
    if (assertion.test(statement)) {
      const args = statement.replace(assertion, '').replace(/,?\s*\)\s*;?\s*(?:\/\/.*)?$/, '').trim()
      const comparison = /^[\w$.]+\.(?:includes|startsWith|endsWith)\(\s*(.+)\s*\)$/.exec(args)
      if (comparison && singleLiteral(comparison[1])) messages.add(line)
      const message = literal.exec(args)
      if (message && isStatic(message[1]) && !args.slice(0, message.index).includes(';') && FAKE_SETUP.some(p => p.test(message[1]))) {
        messages.add(line)
      }
    }
  }
  return messages
}
