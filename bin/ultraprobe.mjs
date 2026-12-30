#!/usr/bin/env node
const args = process.argv.slice(2)
const load = args[0] === 'guard'
  ? import('../dist/guard/cli.js').then(m => m.runGuard(args.slice(1)))
  : import('../dist/cli.js').then(m => m.run())
load.catch(e => { console.error(e.message); process.exit(2) })
