/** argv: the message, then the model's reply. Prints the cleaned message and the restored reply. */
import { guard, restore } from '../../src/index.js'

const [message, reply] = process.argv.slice(2)
const { messages, vault } = guard([{ role: 'user', content: message }])
process.stdout.write(JSON.stringify({ cleaned: messages[0].content, restored: restore(reply, vault) }))
