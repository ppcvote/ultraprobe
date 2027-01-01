import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { aibomOutput } from '../dist/aibom/cli.js'
import { scanAibom } from '../dist/aibom/scan.js'
import { validateAgainstSchema } from '../scripts/validate-server-json.mjs'

function project(t: TestContext, files: Record<string, string>) {
  const root = mkdtempSync(join(process.cwd(), 'aibom-test-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [file, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, file)), { recursive: true })
    writeFileSync(join(root, file), text)
  }
  return root
}

const nodeProject = {
  'package.json': [
    '{ "description": "openai", "scripts": {"test":"ignored"},',
    '"dependencies": {',
    '  "openai": "^4.0.0",',
    '  "@pinecone-database/pinecone": "2.0.1",',
    '  "openai-helper": "3.0.0" }}',
  ].join('\r\n'),
  'package-lock.json': '{"packages": {\n "node_modules/openai": {"version":"4.8.0"}}}',
  'src/main.ts': [
    '// model: "gpt-4"',
    '/* model: "gpt-4.1"',
    'openai("gpt-4o") */',
    'const docs = "model: \'claude-3\'"',
    'client.responses.create({',
    '  model: "gpt-4o-mini",',
    '})',
    'const selected = anthropic("claude-sonnet-4-6")',
  ].join('\r\n'),
  'node_modules/pkg/file.js': 'const model = "gpt-4"',
  'README.md': 'model: "gpt-4"',
}

test('Node finds declarations, lock pins and calls, excluding comments, docs and dependencies on disk', t => {
  const { items, skipped } = scanAibom(project(t, nodeProject))
  assert.deepEqual(skipped, [])
  assert.deepEqual(items.map(i => [i.kind, i.name, i.line, i.version, i.provider]), [
    ['sdk', 'openai', 2, '4.8.0', 'unknown'],
    ['sdk', 'openai', 3, '^4.0.0', 'unknown'],
    ['vector-db', '@pinecone-database/pinecone', 4, '2.0.1', 'unknown'],
    ['model', 'gpt-4o-mini', 6, undefined, 'OpenAI'],
    ['model', 'claude-sonnet-4-6', 8, undefined, 'Anthropic'],
  ])
  assert.equal(items[3].file, 'src/main.ts')
  assert.ok(items.every(i => i.confidence === 'high' && i.destination === 'unknown'))
})

test('Python ignores docstrings, commented requirements and strings inside prose', t => {
  const root = project(t, {
    'app.py': [
      '"""Example:',
      'model="gpt-4"',
      '"""',
      '# model="claude-3"',
      'doc = \'model="gpt-4"\'',
      'client.messages.create(model = "claude-3-haiku-20240307")',
      'model = genai.GenerativeModel("gemini-2.5-pro")',
    ].join('\n'),
    'requirements.txt': '# openai==9\nAnthropic==0.20.0\nqdrant_client>=1.2.3 # openai\n',
    'pyproject.toml': '[project]\ndependencies = [\n # "openai==9",\n "google-genai==1.2.3"]',
  })
  const { items } = scanAibom(root)
  assert.deepEqual(items.map(i => [i.name, i.line, i.version]), [
    ['claude-3-haiku-20240307', 6, undefined],
    ['gemini-2.5-pro', 7, undefined],
    ['google-genai', 4, '1.2.3'],
    ['anthropic', 2, '0.20.0'],
    ['qdrant-client', 3, '>=1.2.3'],
  ])
  assert.equal(items[1].provider, 'Google')
  assert.equal(items[4].kind, 'vector-db')
})

test('A skill-only project records front matter and ignores model names in instructions', t => {
  const root = project(t, {
    '.agents/skills/check/SKILL.md': '---\r\nname: check\r\n---\r\nUse model: "gpt-4".',
    '.agents/skills/check/README.md': 'model: "gpt-4"',
    'docs/skills.md': 'model: "gpt-4"',
  })
  assert.deepEqual(scanAibom(root).items.map(i => [i.kind, i.name, i.file, i.line]),
    [['skill', 'check', '.agents/skills/check/SKILL.md', 2]])
})

const mcpProject = {
  '.mcp.json': [
    '{ /* "local": {},',
    '"ignored": {} */',
    '"mcpServers": {',
    '"local": {"command":"C:\\\\Tools\\\\server.cmd","env":{"NOTE":"private text"}},',
    '"notConfigured": {},',
    '"remote": {"url":"https://example.invalid/service","headers":{"label":"do not print"}},',
    '}}',
  ].join('\r\n'),
  '.vscode/mcp.json': '{ "servers": {\n "third": {"command":"placeholder"} } }',
}

test('MCP-only JSONC uses real key lines, handles Windows paths, and omits config values', t => {
  const root = project(t, mcpProject)
  const { items } = scanAibom(root)
  assert.deepEqual(items.map(i => [i.kind, i.name, i.line]), [['mcp', 'local', 4], ['mcp', 'remote', 6], ['mcp', 'third', 2]])
  for (const format of ['markdown', 'html', 'json', 'cyclonedx']) {
    assert.doesNotMatch(aibomOutput([root, '-o', format]), /private text|server\.cmd|do not print|example\.invalid/)
  }
})

test('A non-AI project stays empty despite model mentions in docs and comments', t => {
  const root = project(t, {
    'README.md': 'client.responses.create({model: "gpt-4o"})',
    'src/index.js': 'console.log("gpt-4") // model: "gpt-4o"\nconst model = "compact"',
    'src/app.py': '# model="gpt-4"',
    'package.json': '{"description":"openai","dependencies":{"express":"1.2.3","ai-helper":"1.0.0"}}',
    'requirements.txt': '# langchain\nrequests\n',
    'prompts/README.md': 'model="gpt-4"',
  })
  assert.deepEqual(scanAibom(root), { items: [], skipped: [] })
  assert.match(aibomOutput([root]), /No AI items found/)
})

test('Instructions and prompt files are inventory, their contents are not code', t => {
  const root = project(t, {
    'AGENTS.md': '\nUse model: "gpt-4".',
    '.cursor/rules/check.mdc': 'model: "gpt-4"',
    'prompts/support.txt': 'model: "claude-3"',
    'review.prompt.md': 'Example prompt',
    'promptly.md': 'not a prompt',
    'empty.prompt': '',
  })
  assert.deepEqual(scanAibom(root).items.map(i => [i.kind, i.line]),
    [['instruction', 1], ['instruction', 2], ['prompt', 1], ['prompt', 1]])
})

test('Empty, oversized, binary and malformed files are handled independently', t => {
  const root = project(t, {})
  assert.deepEqual(scanAibom(root), { items: [], skipped: [] })
  writeFileSync(join(root, 'huge.ts'), ' '.repeat(8_000_001) + 'model="gpt-4"')
  writeFileSync(join(root, '.mcp.json'), '{')
  writeFileSync(join(root, 'package.json'), '')
  writeFileSync(join(root, 'binary.py'), '\0')
  writeFileSync(join(root, 'config.json'), '\uFEFF{"model":"gpt-4o","baseURL":"https://example.invalid"}')
  const { items, skipped } = scanAibom(root)
  assert.deepEqual(skipped.map(s => s.reason), ['invalid', 'invalid', 'size', 'invalid'])
  assert.equal(items.length, 1)
  assert.equal(items[0].destination, 'unknown')
  assert.match(aibomOutput([root, '--lang', 'zh-TW']), /檔案過大/)
})

test('Both table formats localize labels and escape untrusted names', t => {
  const root = project(t, { '.mcp.json': '{"mcpServers":{"<book>|[link](text)&":{"command":"example"}}}' })
  for (const lang of ['en', 'zh-TW']) {
    const md = aibomOutput([root, '--lang', lang, '--format', 'markdown'])
    const html = aibomOutput([root, '--lang', lang, '-o', 'html'])
    for (const output of [md, html]) {
      assert.match(output, lang === 'en' ? /Unknown/ : /看不出來/)
      assert.match(output, /&lt;book&gt;/)
      assert.doesNotMatch(output, /<book>/)
    }
    assert.doesNotMatch(md, /\[link\]|\|\[link/)
    assert.ok(html.includes('<html lang="' + lang + '">') && html.includes('<table>'))
  }
})

// A strict local profile of the CycloneDX 1.7 fields emitted here. The existing
// schema helper supports this subset of JSON Schema without any runtime packages.
const string = { type: 'string', minLength: 1 }
const properties = {
  type: 'array',
  items: {
    type: 'object', additionalProperties: false, required: ['name', 'value'],
    properties: { name: string, value: string },
  },
}
const serviceFields = { 'bom-ref': string, name: string, properties }
const profile = {
  type: 'object', additionalProperties: false,
  required: ['$schema', 'bomFormat', 'specVersion', 'version', 'components', 'services', 'properties'],
  properties: {
    $schema: { const: 'http://cyclonedx.org/schema/bom-1.7.schema.json' },
    bomFormat: { const: 'CycloneDX' }, specVersion: { const: '1.7' }, version: { const: 1 }, properties,
    components: {
      type: 'array', items: {
        type: 'object', additionalProperties: false, required: ['type', ...Object.keys(serviceFields)],
        properties: {
          ...serviceFields, type: { enum: ['machine-learning-model', 'library', 'file'] }, version: string,
          manufacturer: { type: 'object', required: ['name'], additionalProperties: false, properties: { name: string } },
        },
      },
    },
    services: {
      type: 'array', items: {
        type: 'object', additionalProperties: false, required: Object.keys(serviceFields), properties: serviceFields,
      },
    },
  },
}

test('CycloneDX 1.7 validates component, service and evidence structure and rejects mutations', t => {
  const root = project(t, { ...nodeProject, ...mcpProject, 'AGENTS.md': 'Review changes.' })
  const bom = JSON.parse(aibomOutput([root, '-o', 'cyclonedx']))
  assert.deepEqual(validateAgainstSchema(bom, profile), [])
  assert.deepEqual(new Set(bom.components.map(c => c.type)), new Set(['machine-learning-model', 'library', 'file']))
  assert.equal(bom.services.length, 3)
  const entries = [...bom.components, ...bom.services]
  assert.equal(new Set(entries.map(e => e['bom-ref'])).size, entries.length)
  for (const entry of entries) {
    const props = Object.fromEntries(entry.properties.map(p => [p.name, p.value]))
    for (const key of ['kind', 'file', 'line', 'confidence', 'provider', 'destination']) assert.ok(props['ultraprobe:aibom:' + key])
    assert.match(props['ultraprobe:aibom:line'], /^[1-9]\d*$/)
  }
  bom.components[0].type = 'service'
  delete bom.services[0].name
  bom.properties[0].value = 1
  assert.equal(validateAgainstSchema(bom, profile).length, 3)
})

test('Diff reads both snapshots, ignores line moves and separates model changes from additions', t => {
  for (const format of ['json', 'cyclonedx']) {
    const root = project(t, { ...mcpProject, 'src/run.py': 'model="gpt-4o"', 'old.prompt': 'Hello' })
    const previous = join(root, 'previous.json')
    const snapshot = aibomOutput([root, '-o', format])
    writeFileSync(previous, '\uFEFF' + snapshot.replaceAll('src/run.py', 'src\\\\run.py'))
    writeFileSync(join(root, 'src/run.py'), '\r\nmodel="gpt-4o"')
    const args = [root, '--diff', previous]
    assert.match(aibomOutput(args), /No changes/)
    writeFileSync(join(root, 'src/run.py'), 'model="claude-3-haiku"')
    rmSync(join(root, 'old.prompt'))
    writeFileSync(join(root, 'AGENTS.md'), 'Review changes.')
    const { diff } = JSON.parse(aibomOutput([...args, '-o', 'json']))
    assert.deepEqual(diff.added.map(i => i.name), ['AGENTS.md'])
    assert.deepEqual(diff.removed.map(i => i.name), ['old.prompt'])
    assert.deepEqual(diff.changedModels.map(c => [c.before.name, c.after.name]), [['gpt-4o', 'claude-3-haiku']])
    assert.match(aibomOutput([...args, '-o', 'html', '--lang', 'zh-TW']), /更換後的模型/)
    const bom = JSON.parse(aibomOutput([...args, '-o', 'cyclonedx']))
    assert.deepEqual(validateAgainstSchema(bom, profile), [])
    assert.deepEqual(JSON.parse(bom.properties.find(p => p.name.endsWith(':diff')).value), diff)
  }
})

test('Multiple unmatched models in one file remain separate additions and removals', t => {
  const root = project(t, { 'main.py': 'model="gpt-4"\nmodel="gpt-4o"' })
  const previous = join(root, 'previous.json')
  writeFileSync(previous, aibomOutput([root, '-o', 'json']))
  writeFileSync(join(root, 'main.py'), 'model="gemini-2.5-pro"\nmodel="claude-3"')
  const { diff } = JSON.parse(aibomOutput([root, '-o', 'json', '--diff', previous]))
  assert.deepEqual([diff.changedModels.length, diff.added.length, diff.removed.length], [0, 2, 2])
})

test('Usage and malformed snapshots fail cleanly without echoing file contents', t => {
  const root = project(t, {})
  assert.match(aibomOutput(['--help']), /--diff/)
  for (const args of [['-o', 'text'], ['--lang', 'de'], ['--diff'], [root, root], [join(root, 'missing')]]) {
    assert.throws(() => aibomOutput(args))
  }
  const previous = join(root, 'previous.json')
  for (const content of ['bad text', '{}', '{"format":"ultraprobe-aibom","version":1,"items":[{}]}']) {
    writeFileSync(previous, content)
    assert.throws(() => aibomOutput([root, '--diff', previous]), /^Error: Cannot read the previous inventory/)
  }
})

test('Routing evidence stays in the same object, and a custom endpoint overrides it', t => {
  const root = project(t, {
    'config.json': JSON.stringify([
      { model: 'openai/gpt-4o', apiProvider: 'openrouter' },
      { model: 'gpt-4o', apiProvider: 'openai', baseURL: 'https://example.invalid' },
      { model: 'gpt-4o-mini', metadata: { apiProvider: 'openai' } },
      { model: 'gpt-4o-mini', provider: 'OpenAI' },
    ], null, 2),
    'app.py': 'client.generate(model="claude-3", api_provider="openrouter")',
  })
  assert.deepEqual(scanAibom(root).items.map(i => [i.provider, i.destination]), [
    ['Anthropic', 'OpenRouter'], ['OpenAI', 'OpenRouter'], ['OpenAI', 'unknown'],
    ['OpenAI', 'unknown'], ['OpenAI', 'unknown'],
  ])
})

test('Imports fill gaps only, without turning comments or local imports into dependencies', t => {
  const root = project(t, {
    'main.py': '# import chromadb\nfrom openai import OpenAI\nimport qdrant_client\nimport helpers',
    'main.js': '// require("openai")\nimport { google } from "@ai-sdk/google"\nconst c = require("chromadb")',
    'requirements.txt': 'openai==1.0.0',
  })
  assert.deepEqual(scanAibom(root).items.map(i => [i.name, i.line, i.confidence]), [
    ['@ai-sdk/google', 2, 'low'], ['chromadb', 3, 'low'], ['qdrant-client', 3, 'low'], ['openai', 1, 'high'],
  ])
})

test('Pin evidence comes from the package section in Python and Node lockfiles', t => {
  const root = project(t, {
    'uv.lock': 'version = 1\n[[package]]\nname = "openai"\nversion = "1.0.0"\n',
    'pnpm-lock.yaml': "lockfileVersion: '9.0'\npackages:\n  openai@4.5.6: {}\n",
    'yarn.lock': '# yarn lockfile v1\n\nchromadb@^1.2.0:\n  version "1.2.1"\n',
    'poetry.lock': '[[package]]\nname = "anthropic"\nversion = "0.20.0"\n[metadata]\nlock-version = "2.0"\n',
  })
  assert.deepEqual(scanAibom(root).items.map(i => [i.name, i.line, i.version]), [
    ['openai', 3, '4.5.6'], ['anthropic', 2, '0.20.0'], ['openai', 3, '1.0.0'], ['chromadb', 3, '1.2.1'],
  ])
})

test('Skipped paths never become apparent additions or removals', t => {
  for (const format of ['json', 'cyclonedx']) {
    const root = project(t, { 'config.json': '{', 'settings.json': '{"model":"gpt-4o"}' })
    const previous = join(root, 'old.json')
    writeFileSync(previous, aibomOutput([root, '-o', format]))
    writeFileSync(join(root, 'config.json'), '{"model":"gpt-4o"}')
    writeFileSync(join(root, 'settings.json'), '{')
    const { diff, skipped } = JSON.parse(aibomOutput([root, '--diff', previous, '-o', 'json']))
    assert.deepEqual(diff, { added: [], removed: [], changedModels: [], previouslySkipped: ['config.json'] })
    assert.deepEqual(skipped, [{ file: 'settings.json', reason: 'invalid' }])
  }
})

test('Templates and YAML prose do not set models, dynamic endpoints stay unknown', t => {
  const root = project(t, {
    '.env.example': 'OPENAI_MODEL=gpt-4',
    'settings.yaml': 'notes: |\n  model: gpt-4\n# model: gpt-4o\nmodel: gemini-2.5-flash',
    'client.ts': 'const opts = {model: "gpt-4o-mini", apiProvider: "openai", baseUrl: process.env.URL}',
  })
  assert.deepEqual(scanAibom(root).items.map(i => [i.name, i.line, i.destination]), [
    ['gpt-4o-mini', 1, 'unknown'], ['gemini-2.5-flash', 4, 'unknown'],
  ])
})
