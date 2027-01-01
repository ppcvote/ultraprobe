// Serves a saved tools/list reply over stdio so scanners that need a running server can read it.
// It has no tools of its own: any other request gets an empty result.
import { readFileSync } from 'node:fs'
import { createInterface } from 'node:readline'

const { tools } = JSON.parse(readFileSync(process.argv[2], 'utf8'))

createInterface({ input: process.stdin }).on('line', line => {
  const message = JSON.parse(line)
  if (message.id === undefined) return
  let result = {}
  if (message.method === 'initialize') {
    result = {
      protocolVersion: message.params.protocolVersion,
      capabilities: { tools: {} },
      serverInfo: { name: 'bench-stub', version: '1.0.0' },
    }
  }
  if (message.method === 'tools/list') result = { tools }
  process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: message.id, result }) + '\n')
})
