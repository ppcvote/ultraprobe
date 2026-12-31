import { symlinkSync } from 'node:fs'
import type { TestContext } from 'node:test'

const WINDOWS_SKIP_CODES = new Set(['EPERM', 'EACCES', 'ENOSYS', 'ENOTSUP', 'UNKNOWN'])

/**
 * Create a symlink. Unprivileged Windows often refuses, so skip just that
 * assertion with a clear reason. Linux and Windows hosts that can create
 * symlinks still run the assertion. Any other failure still fails the test.
 *
 * ULTRAPROBE_TEST_DENY_SYMLINK=1 simulates a host that cannot create symlinks.
 */
export function symlinkOrSkip(t: TestContext, target: string, path: string): boolean {
  if (process.env.ULTRAPROBE_TEST_DENY_SYMLINK === '1') {
    t.skip('Symlink creation disabled to simulate a host without symlink privilege')
    return false
  }
  try {
    symlinkSync(target, path)
    return true
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code
    if (process.platform === 'win32' && code && WINDOWS_SKIP_CODES.has(code)) {
      t.skip(`Windows denied symlink creation (${code}); this assertion needs symlink privilege`)
      return false
    }
    throw err
  }
}
