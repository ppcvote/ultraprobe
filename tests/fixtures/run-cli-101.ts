/**
 * `ultraprobe scan --url` against a site that answers "101 Switching Protocols".
 * The server is unref'ed, so only the CLI itself can keep this process alive:
 * if the scan never settles, the process ends early, as it would in real use.
 */
import { run } from '../../src/cli.js'
import { fakeNetwork, switchProtocols } from './fake-network.js'

const net = await fakeNetwork({ 'public.example': ['93.184.215.14'] })
net.respond = switchProtocols
net.unref()

process.argv.splice(2, Infinity, 'scan', '--url', 'https://public.example/', '-t', '100', '-o', 'json')
run()
