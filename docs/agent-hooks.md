# Agent hooks

`ultraprobe hooks` makes a coding agent run UltraProbe **before** it trusts a new skill, MCP config, agent instruction file, or package install.

This is separate from [`ultraprobe mcp`](./mcp-server.md) (a scanner the agent may call) and from [`ultraprobe guard`](../README.md#runtime-guard) (a runtime proxy for live tool traffic).

A clean report is not proof that a skill, MCP server, or package is safe.

## One command

Print the snippet for your agent:

```bash
ultraprobe hooks print --agent claude-code
ultraprobe hooks print --agent codex
ultraprobe hooks print --agent cursor
```

Install the Claude Code hook (dry run by default):

```bash
ultraprobe hooks install --agent claude-code --project
ultraprobe hooks install --agent claude-code --project --yes
```

`--project` writes `.claude/settings.json`. `--user` writes `~/.claude/settings.json`. Without `--yes`, UltraProbe prints a diff and does not write. A write first copies the existing file to `settings.json.ultraprobe-bak`. Existing hooks stay in place. Running install again is a no-op.

Remove only the UltraProbe hooks:

```bash
ultraprobe hooks uninstall --agent claude-code --project --yes
```

`ultraprobe` must be on `PATH` for the agent to launch `ultraprobe hooks run`.

## Claude Code

Official hook reference: [https://code.claude.com/docs/en/hooks](https://code.claude.com/docs/en/hooks).

The installed snippet uses documented fields only: `hooks`, `PreToolUse`, `ConfigChange`, `FileChanged`, `matcher`, `type`, `command`, `timeout`, and `statusMessage`.

What the hook does:

1. **PreToolUse** on `Bash|PowerShell`. If the command is `npm install|i|add`, `pnpm add`, `yarn add`, `pip install`, or `uv add`, UltraProbe scans those registry names with the same code as `ultraprobe supply npm:<name>` / `pypi:<name>`. A **high** or **critical** finding denies the tool call:

```json
{
  "hookSpecificOutput": {
    "hookEventName": "PreToolUse",
    "permissionDecision": "deny",
    "permissionDecisionReason": "UltraProbe blocked npm:example: high …"
  }
}
```

Medium, low, note, and a clean report pass through. Commands that are not installs, and commands the parser cannot read, pass through immediately.

2. **PreToolUse** on `Write|Edit` when the path is under `.claude/skills`, named `SKILL.md`, named `.mcp.json` / `mcp.json`, or is a documented agent instruction file (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `.cursor/rules`, Copilot instructions, and the rest of the `--rules` list). Skill and MCP paths use the offline supply scan (`ultraprobe supply <path>`, no `--external`). Instruction files use `ultraprobe supply --rules` on that file. High or critical findings deny the write.

3. **ConfigChange** with matcher `skills`, and **FileChanged** watching the literal names `SKILL.md`, `.mcp.json`, `mcp.json`, `AGENTS.md`, `CLAUDE.md`, `CLAUDE.local.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, and `copilot-instructions.md`. FileChanged watches those names in the working directory. Nested instruction files are still covered when Claude writes them with `Write` or `Edit`. FileChanged cannot block; it returns a `systemMessage`. ConfigChange can return `"decision": "block"` on high or critical findings.

The hook never passes the agent command through a shell. It tokenizes Bash, `cmd`, and PowerShell itself, including quotes. Anything it cannot parse is treated as pass-through.

### Fail open

If UltraProbe itself errors, the package registry is unreachable, or the hook input is not JSON, the hook **allows** the action and returns a visible `systemMessage` warning. That choice keeps a scanner outage from freezing the agent. Review the skill, MCP config, instruction file, or package yourself when you see the warning.

The hook does not set Claude Code `onFailure` to `"block"`.

## Codex

Codex has PreToolUse hooks. Print the official `hooks.json` shape:

```bash
ultraprobe hooks print --agent codex
```

Copy the snippet into `.codex/hooks.json` or `~/.codex/hooks.json`. Codex requires you to review and trust a new hook with `/hooks` before it runs. See [Codex hooks](https://learn.chatgpt.com/docs/hooks).

You can also register the MCP scanner:

```bash
codex mcp add ultraprobe -- npx -y ultraprobe@latest mcp
```

## Cursor

Cursor has `beforeShellExecution` and `afterFileEdit` hooks. Print the official `hooks.json` shape:

```bash
ultraprobe hooks print --agent cursor
```

Copy the snippet into `.cursor/hooks.json` or `~/.cursor/hooks.json`. Project hooks run from the project root. See [Cursor hooks](https://cursor.com/docs/hooks).

Cursor permission hooks treat invalid JSON as a block, so `ultraprobe hooks run --agent cursor` always prints a JSON object with `permission`. Fail-open still returns `"permission": "allow"` plus a warning.

You can also register the MCP scanner in `.cursor/mcp.json` as shown in [docs/mcp-server.md](./mcp-server.md).

## 繁體中文

`ultraprobe hooks` 讓寫程式代理在信任新的技能、MCP 設定、代理指令檔或套件安裝之前，自動跑 UltraProbe。

```bash
ultraprobe hooks print --agent claude-code
ultraprobe hooks install --agent claude-code --project
ultraprobe hooks install --agent claude-code --project --yes
```

- `install` / `uninstall` 預設只做 dry run，要加 `--yes` 才會寫入。
- 寫入前會備份原檔，合併時不刪既有 hook，重複執行不會重複加入。
- `uninstall` 只拿掉 UltraProbe 自己加的項目。
- 只在 **high / critical** 時阻擋；其餘放行。
- 指令解析不經過 shell，處理引號；解析失敗就放行。
- UltraProbe 自己出錯或連不上 registry 時 **失敗開放**，並顯示警告。掃描器故障不應卡住代理。

Codex 與 Cursor 都有官方 hook。用 `ultraprobe hooks print --agent codex` 或 `--agent cursor` 印出設定。也可以依 [docs/mcp-server.md](./mcp-server.md) 註冊 `ultraprobe mcp`。
