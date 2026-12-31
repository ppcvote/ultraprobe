import { symlinkSync } from 'node:fs'
import type { TestContext } from 'node:test'

/**
 * Create a symlink. Windows refuses without Developer Mode or admin rights, so skip there.
 * Any other failure, and every failure on other platforms, still fails the test.
 */
export function symlinkOrSkip(t: TestContext, target: string, path: string): boolean {
  try {
    symlinkSync(target, path)
    return true
  } catch (err) {
    if (process.platform !== 'win32' || (err as NodeJS.ErrnoException).code !== 'EPERM') throw err
    t.skip('Windows denied symlink creation')
    return false
  }
}
