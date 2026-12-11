/** Runs the CLI from source, the way bin/ultraprobe.mjs runs it from dist. */
import('../../src/cli.js').then(m => m.run()).catch(e => { console.error(e.message); process.exit(2) })
