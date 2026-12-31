#!/usr/bin/env node
/**
 * Validate server.json against the official MCP Registry schema.
 * Default schema is the vendored copy under schemas/mcp-registry/.
 * CI may pass --schema with a freshly fetched copy of the same URL.
 *
 * Does not publish, log in, or contact the MCP Registry.
 */

import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

export const SCHEMA_URL = 'https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json'
export const VENDORED_SCHEMA = 'schemas/mcp-registry/server.schema.json'
export const SERVER_NAME = 'io.github.ppcvote/ultraprobe'

export function parseArgs(argv) {
  const opts = {
    root: process.cwd(),
    server: 'server.json',
    schema: VENDORED_SCHEMA,
  }
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === '--root') opts.root = argv[++i] ?? ''
    else if (arg === '--server') opts.server = argv[++i] ?? ''
    else if (arg === '--schema') opts.schema = argv[++i] ?? ''
    else throw new Error(`unknown argument: ${arg}`)
  }
  if (!opts.root) throw new Error('missing --root value')
  if (!opts.server) throw new Error('missing --server value')
  if (!opts.schema) throw new Error('missing --schema value')
  return opts
}

function typeOf(value) {
  if (value === null) return 'null'
  if (Array.isArray(value)) return 'array'
  return typeof value
}

function isUri(value) {
  try {
    const url = new URL(value)
    return Boolean(url.protocol)
  } catch {
    return false
  }
}

function resolveRef(schema, rootSchema) {
  if (!schema || typeof schema !== 'object' || !schema.$ref) return schema
  const ref = schema.$ref
  if (!ref.startsWith('#/')) throw new Error(`unsupported $ref ${ref}`)
  let current = rootSchema
  for (const part of ref.slice(2).split('/')) {
    current = current?.[part]
  }
  if (!current) throw new Error(`unresolved $ref ${ref}`)
  return current
}

function collectErrors(instance, schema, rootSchema, path, errors) {
  schema = resolveRef(schema, rootSchema)
  if (!schema || typeof schema !== 'object') return

  if (schema.allOf) {
    for (const sub of schema.allOf) collectErrors(instance, sub, rootSchema, path, errors)
  }
  if (schema.anyOf) {
    const matched = schema.anyOf.some(sub => {
      const nested = []
      collectErrors(instance, sub, rootSchema, path, nested)
      return nested.length === 0
    })
    if (!matched) errors.push(`${path}: does not match anyOf`)
  }
  if (schema.not) {
    const nested = []
    collectErrors(instance, schema.not, rootSchema, path, nested)
    if (nested.length === 0) errors.push(`${path}: must not match schema`)
  }

  if (schema.type) {
    const actual = typeOf(instance)
    if (actual !== schema.type) {
      errors.push(`${path}: expected ${schema.type}, got ${actual}`)
      return
    }
  }

  if (schema.enum && !schema.enum.includes(instance)) {
    errors.push(`${path}: ${JSON.stringify(instance)} is not in enum`)
  }
  if (Object.prototype.hasOwnProperty.call(schema, 'const') && instance !== schema.const) {
    errors.push(`${path}: must equal ${JSON.stringify(schema.const)}`)
  }

  if (typeof instance === 'string') {
    if (typeof schema.minLength === 'number' && instance.length < schema.minLength) {
      errors.push(`${path}: shorter than minLength ${schema.minLength}`)
    }
    if (typeof schema.maxLength === 'number' && instance.length > schema.maxLength) {
      errors.push(`${path}: longer than maxLength ${schema.maxLength}`)
    }
    if (schema.pattern && !new RegExp(schema.pattern).test(instance)) {
      errors.push(`${path}: does not match pattern ${schema.pattern}`)
    }
    if (schema.format === 'uri' && !isUri(instance)) {
      errors.push(`${path}: invalid format uri`)
    }
  }

  if (Array.isArray(instance) && schema.items) {
    instance.forEach((item, index) => {
      collectErrors(item, schema.items, rootSchema, `${path}[${index}]`, errors)
    })
  }

  if (instance && typeof instance === 'object' && !Array.isArray(instance)) {
    if (Array.isArray(schema.required)) {
      for (const key of schema.required) {
        if (!Object.prototype.hasOwnProperty.call(instance, key)) {
          errors.push(`${path}: missing required property ${key}`)
        }
      }
    }
    const properties = schema.properties ?? {}
    for (const [key, value] of Object.entries(instance)) {
      if (properties[key]) {
        collectErrors(value, properties[key], rootSchema, path === '$' ? key : `${path}.${key}`, errors)
      } else if (schema.additionalProperties === false) {
        errors.push(`${path}: unexpected property ${key}`)
      } else if (schema.additionalProperties && typeof schema.additionalProperties === 'object') {
        collectErrors(value, schema.additionalProperties, rootSchema, path === '$' ? key : `${path}.${key}`, errors)
      }
    }
  }
}

export function validateAgainstSchema(instance, schema) {
  const errors = []
  collectErrors(instance, schema, schema, '$', errors)
  return errors
}

export function readJson(path) {
  return JSON.parse(readFileSync(path, 'utf8'))
}

export function officialRegistryErrors(server, pkg) {
  const errors = []
  if (server.$schema !== SCHEMA_URL) {
    errors.push(`server.json $schema must be ${SCHEMA_URL}`)
  }
  if (server.name !== SERVER_NAME) {
    errors.push(`server.json name must be ${SERVER_NAME}`)
  }
  if (pkg) {
    if (pkg.mcpName !== server.name) {
      errors.push(`package.json mcpName ${JSON.stringify(pkg.mcpName)} must equal server.json name ${JSON.stringify(server.name)}`)
    }
    if (pkg.version !== server.version) {
      errors.push(`server.json version ${JSON.stringify(server.version)} does not match package.json ${JSON.stringify(pkg.version)}`)
    }
  }
  const packages = Array.isArray(server.packages) ? server.packages : []
  if (packages.length === 0) errors.push('server.json must include a packages entry')
  for (const [index, entry] of packages.entries()) {
    const prefix = `packages[${index}]`
    if (entry.registryType !== 'npm') errors.push(`${prefix}.registryType must be npm`)
    if (entry.identifier !== 'ultraprobe') errors.push(`${prefix}.identifier must be ultraprobe`)
    if (pkg && entry.version !== pkg.version) {
      errors.push(`${prefix}.version ${JSON.stringify(entry.version)} does not match package.json ${JSON.stringify(pkg.version)}`)
    }
    if (entry.registryBaseUrl && entry.registryBaseUrl !== 'https://registry.npmjs.org') {
      errors.push(`${prefix}.registryBaseUrl must be https://registry.npmjs.org`)
    }
    if (entry.runtimeHint !== 'npx') errors.push(`${prefix}.runtimeHint must be npx`)
    if (entry.transport?.type !== 'stdio') errors.push(`${prefix}.transport.type must be stdio`)
    const args = Array.isArray(entry.packageArguments) ? entry.packageArguments : []
    if (!args.some(arg => arg?.type === 'positional' && arg?.value === 'mcp')) {
      errors.push(`${prefix}.packageArguments must include positional mcp`)
    }
  }
  if (typeof server.description === 'string' && server.description.length > 100) {
    errors.push('server.json description must be 100 characters or fewer')
  }
  return errors
}

export function validateServerJson({ root, serverPath, schemaPath }) {
  const server = readJson(resolve(root, serverPath))
  const schema = readJson(resolve(root, schemaPath))
  const pkg = readJson(resolve(root, 'package.json'))
  if (schema.$id && schema.$id !== SCHEMA_URL) {
    throw new Error(`schema $id ${schema.$id} is not ${SCHEMA_URL}`)
  }
  const errors = [
    ...validateAgainstSchema(server, schema),
    ...officialRegistryErrors(server, pkg),
  ]
  return { server, pkg, errors }
}

export function run(argv = process.argv.slice(2)) {
  const opts = parseArgs(argv)
  const { errors } = validateServerJson({
    root: opts.root,
    serverPath: opts.server,
    schemaPath: opts.schema,
  })
  if (errors.length) {
    for (const error of errors) console.error(error)
    throw new Error(`server.json failed ${errors.length} check(s)`)
  }
  console.log(`server.json is valid against ${opts.schema}`)
}

const invokedDirectly = process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url
if (invokedDirectly) {
  try {
    run()
  } catch (err) {
    console.error(err instanceof Error ? err.message : err)
    process.exit(1)
  }
}
