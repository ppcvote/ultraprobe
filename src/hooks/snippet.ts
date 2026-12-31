/**
 * ultraprobe hooks — official config snippets for Claude Code, Codex, and Cursor.
 * Field names come from each product's current hook documentation.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

export type HookAgent = 'claude-code' | 'codex' | 'cursor'

export const HOOK_COMMAND = {
  'claude-code': 'ultraprobe hooks run --agent claude-code',
  codex: 'ultraprobe hooks run --agent codex',
  cursor: 'ultraprobe hooks run --agent cursor',
} as const

export function claudeCodeSnippet(): Record<string, unknown> {
  const handler = {
    type: 'command',
    command: HOOK_COMMAND['claude-code'],
    timeout: 60,
    statusMessage: 'UltraProbe supply check',
  }
  return {
    hooks: {
      PreToolUse: [
        { matcher: 'Bash|PowerShell', hooks: [handler] },
        { matcher: 'Write|Edit|MultiEdit', hooks: [{ ...handler, timeout: 30 }] },
      ],
      ConfigChange: [
        { matcher: 'skills', hooks: [{ ...handler, timeout: 30 }] },
      ],
      FileChanged: [
        { matcher: 'SKILL.md|.mcp.json|mcp.json|AGENTS.md|CLAUDE.md|CLAUDE.local.md|GEMINI.md|.cursorrules|.windsurfrules|.clinerules|copilot-instructions.md', hooks: [{ ...handler, timeout: 30 }] },
      ],
    },
  }
}

export function codexSnippet(): Record<string, unknown> {
  const handler = {
    type: 'command',
    command: HOOK_COMMAND.codex,
    commandWindows: HOOK_COMMAND.codex,
    timeout: 60,
    statusMessage: 'UltraProbe supply check',
  }
  return {
    description: 'UltraProbe supply-chain checks before package install, skill edits, and workflow writes',
    hooks: {
      PreToolUse: [
        { matcher: 'Bash', hooks: [handler] },
        { matcher: 'apply_patch|Edit|Write', hooks: [{ ...handler, timeout: 30 }] },
      ],
    },
  }
}

export function cursorSnippet(): Record<string, unknown> {
  return {
    version: 1,
    hooks: {
      beforeShellExecution: [
        { command: HOOK_COMMAND.cursor, timeout: 60 },
      ],
      preToolUse: [
        { command: HOOK_COMMAND.cursor, timeout: 30, matcher: 'Write|StrReplace|Edit|MultiEdit' },
      ],
      afterFileEdit: [
        { command: HOOK_COMMAND.cursor, timeout: 30 },
      ],
    },
  }
}

export function snippetFor(agent: HookAgent): Record<string, unknown> {
  if (agent === 'codex') return codexSnippet()
  if (agent === 'cursor') return cursorSnippet()
  return claudeCodeSnippet()
}

export function formatPrint(agent: HookAgent): string {
  const snippet = snippetFor(agent)
  const lines: string[] = []
  if (agent === 'claude-code') {
    lines.push('Claude Code — merge into the project settings file or the user settings file')
    lines.push('Install with: ultraprobe hooks install --agent claude-code --project')
    lines.push('Hook protocol: PreToolUse deny uses hookSpecificOutput.permissionDecision.')
    lines.push('Docs: https://code.claude.com/docs/en/hooks')
  } else if (agent === 'codex') {
    lines.push('Codex — copy into the project hooks file or the user hooks file')
    lines.push('Codex has PreToolUse hooks. Review and trust the hook with /hooks before it runs.')
    lines.push('Docs: https://learn.chatgpt.com/docs/hooks')
    lines.push('MCP scanner (optional): codex mcp add ultraprobe -- npx -y ultraprobe@latest mcp')
  } else {
    lines.push('Cursor — copy into .cursor/hooks.json or ~/.cursor/hooks.json')
    lines.push('Project hooks run from the project root; user hooks run from ~/.cursor/.')
    lines.push('Docs: https://cursor.com/docs/hooks')
    lines.push('MCP scanner (optional): add ultraprobe to .cursor/mcp.json as in docs/mcp-server.md')
  }
  lines.push('')
  lines.push(JSON.stringify(snippet, null, 2))
  lines.push('')
  return lines.join('\n')
}
