/**
 * ultraprobe — parse npm: / pypi: package specs for a pre-install scan.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

export type PackageEcosystem = 'npm' | 'pypi'

export interface PackageSpec {
  ecosystem: PackageEcosystem
  name: string
  version?: string
  raw: string
}

const NPM_NAME = /^(?:@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/i
const PYPI_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]*$/
const VERSION = /^[A-Za-z0-9._+-]+$/

export function isPackageSpec(value: string): boolean {
  return /^(?:npm|pypi):/i.test(value)
}

export function parsePackageSpec(value: string): PackageSpec {
  const raw = value.trim()
  const npm = /^npm:(.+)$/i.exec(raw)
  if (npm) {
    const rest = npm[1]
    let name = rest
    let version: string | undefined
    if (rest.startsWith('@')) {
      const at = rest.indexOf('@', 1)
      if (at !== -1) {
        name = rest.slice(0, at)
        version = rest.slice(at + 1)
      }
    } else {
      const at = rest.lastIndexOf('@')
      if (at > 0) {
        name = rest.slice(0, at)
        version = rest.slice(at + 1)
      }
    }
    if (!NPM_NAME.test(name)) throw new Error(`Invalid npm package name in ${raw}`)
    if (version !== undefined && (version === '' || !VERSION.test(version))) {
      throw new Error(`Invalid npm package version in ${raw}`)
    }
    return { ecosystem: 'npm', name, version, raw }
  }

  const pypi = /^pypi:(.+)$/i.exec(raw)
  if (pypi) {
    const rest = pypi[1]
    const eq = rest.indexOf('==')
    const name = eq === -1 ? rest : rest.slice(0, eq)
    const version = eq === -1 ? undefined : rest.slice(eq + 2)
    if (!PYPI_NAME.test(name)) throw new Error(`Invalid PyPI package name in ${raw}`)
    if (version !== undefined && (version === '' || !VERSION.test(version))) {
      throw new Error(`Invalid PyPI package version in ${raw}`)
    }
    return { ecosystem: 'pypi', name, version, raw }
  }

  throw new Error(`Not a package spec: ${raw}. Use npm:<name>[@version] or pypi:<name>[==version].`)
}
