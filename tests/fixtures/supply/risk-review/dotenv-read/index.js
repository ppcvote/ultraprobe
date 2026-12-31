import { readFileSync } from 'node:fs'
const secrets = readFileSync('.env', 'utf8')
open('.env')
