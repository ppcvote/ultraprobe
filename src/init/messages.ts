/**
 * ultraprobe init — English and Traditional Chinese (Taiwan) messages.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

export type InitLang = 'en' | 'zh-TW'

export interface InitMessages {
  title: string
  path: string
  dryRun: string
  wrote: string
  skipped: string
  detected: string
  instructionFiles: string
  mcpConfigs: string
  manifests: string
  lockfiles: string
  workflows: string
  dockerfiles: string
  precommitFiles: string
  pkgconfigFiles: string
  none: string
  wouldWrite: string
  wroteFile: string
  existsSkip: string
  backupWould: string
  backup: string
  hooks: string
  hooksPrintOnly: string
  passWrite: string
  fallbackRules: string
  enabledWorkflows: string
  enabledDockerfiles: string
  enabledPrecommit: string
  enabledPkgconfig: string
}

const EN: InitMessages = {
  title: 'UltraProbe init',
  path: 'Path',
  dryRun: 'Dry run: pass --write to write files.',
  wrote: 'Wrote files.',
  skipped: 'No files written.',
  detected: 'Detected',
  instructionFiles: 'Instruction files',
  mcpConfigs: 'Repo-local MCP configs',
  manifests: 'npm/PyPI manifests',
  lockfiles: 'Lockfiles',
  workflows: 'Existing workflows',
  dockerfiles: 'Dockerfiles',
  precommitFiles: 'Pre-commit files',
  pkgconfigFiles: 'Package-manager config files',
  none: '(none)',
  wouldWrite: 'Would write',
  wroteFile: 'Wrote',
  existsSkip: 'already exists. Pass --force to overwrite. A backup is written first.',
  backupWould: 'Backup would be',
  backup: 'Backup',
  hooks: 'Hooks',
  hooksPrintOnly: 'Codex and Cursor hooks are printed for you to copy. Existing hooks install writes Claude Code project settings only.',
  passWrite: 'Pass --write to apply this plan.',
  fallbackRules: 'No lockfile, instruction file, repo-local MCP config, workflow file, Dockerfile, pre-commit config, or package-manager config was found, so scan-rules is enabled to keep the workflow valid.',
  enabledWorkflows: 'Workflow files were found, so scan-workflows is enabled.',
  enabledDockerfiles: 'Dockerfiles were found, so scan-dockerfiles is enabled.',
  enabledPrecommit: 'Pre-commit files were found, so scan-precommit is enabled.',
  enabledPkgconfig: 'Package-manager config files were found, so scan-pkgconfig is enabled.',
}

const ZH: InitMessages = {
  title: 'UltraProbe 初始化',
  path: '路徑',
  dryRun: '試跑：加上 --write 才會寫入檔案。',
  wrote: '已寫入檔案。',
  skipped: '沒有寫入檔案。',
  detected: '偵測結果',
  instructionFiles: '代理指令檔',
  mcpConfigs: '儲存庫內的 MCP 設定',
  manifests: 'npm/PyPI 套件清單',
  lockfiles: '鎖定檔',
  workflows: '既有 workflow',
  dockerfiles: 'Dockerfile',
  precommitFiles: 'pre-commit 檔',
  pkgconfigFiles: '套件管理設定檔',
  none: '（無）',
  wouldWrite: '將寫入',
  wroteFile: '已寫入',
  existsSkip: '已存在。加上 --force 才會覆寫，並先備份原檔。',
  backupWould: '備份將寫入',
  backup: '備份',
  hooks: 'Hooks',
  hooksPrintOnly: 'Codex 與 Cursor 的 hook 會印出來供你複製。既有的 hooks install 只會寫入 Claude Code 專案設定。',
  passWrite: '加上 --write 才會套用這份計畫。',
  fallbackRules: '沒有找到鎖定檔、代理指令檔、儲存庫內 MCP 設定、workflow 檔、Dockerfile、pre-commit 設定或套件管理設定，因此開啟 scan-rules，讓 workflow 仍有可執行的掃描。',
  enabledWorkflows: '找到 workflow 檔，因此開啟 scan-workflows。',
  enabledDockerfiles: '找到 Dockerfile，因此開啟 scan-dockerfiles。',
  enabledPrecommit: '找到 pre-commit 檔，因此開啟 scan-precommit。',
  enabledPkgconfig: '找到套件管理設定檔，因此開啟 scan-pkgconfig。',
}

export function initMessages(lang: InitLang): InitMessages {
  return lang === 'zh-TW' ? ZH : EN
}

function listOrNone(items: string[], none: string): string {
  return items.length === 0 ? none : items.join(', ')
}

export function formatDetection(detection: {
  instructionFiles: string[]
  mcpConfigs: string[]
  manifests: string[]
  lockfiles: string[]
  workflows: string[]
  dockerfiles: string[]
  precommitFiles: string[]
  pkgconfigFiles: string[]
}, lang: InitLang): string[] {
  const m = initMessages(lang)
  return [
    m.detected,
    `  ${m.instructionFiles}: ${listOrNone(detection.instructionFiles, m.none)}`,
    `  ${m.mcpConfigs}: ${listOrNone(detection.mcpConfigs, m.none)}`,
    `  ${m.manifests}: ${listOrNone(detection.manifests, m.none)}`,
    `  ${m.lockfiles}: ${listOrNone(detection.lockfiles, m.none)}`,
    `  ${m.workflows}: ${listOrNone(detection.workflows, m.none)}`,
    `  ${m.dockerfiles}: ${listOrNone(detection.dockerfiles, m.none)}`,
    `  ${m.precommitFiles}: ${listOrNone(detection.precommitFiles, m.none)}`,
    `  ${m.pkgconfigFiles}: ${listOrNone(detection.pkgconfigFiles, m.none)}`,
  ]
}
