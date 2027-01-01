# Project setup with `ultraprobe init`

`ultraprobe init [path]` looks at a repository you already have and proposes a GitHub workflow. The default path is the current directory. The command stays offline. A clean setup is not proof that the repository is safe.

## One command

Preview what would be written. Nothing is saved until you pass `--write`:

```bash
ultraprobe init
ultraprobe init ./my-repo --lang en
ultraprobe init --lang zh-TW -o json
```

Write the workflow:

```bash
ultraprobe init --write
```

`--write` creates `.github/workflows/ultraprobe.yml`. If that file already exists, init leaves it alone and exits `2` unless you also pass `--force`. `--force` copies the existing file to `ultraprobe.yml.ultraprobe-bak` first, then writes the new workflow.

## What it detects

Init reads names and paths in the target repository only:

| What | Where it looks |
|------|----------------|
| Agent instruction files | The same documented names as `ultraprobe supply --rules` (`AGENTS.md`, `CLAUDE.md`, Cursor rules, Copilot instructions, and the rest of that list) |
| Repo-local MCP configs | `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`. Home-directory client configs are ignored |
| npm / PyPI manifests | `package.json`, `pyproject.toml`, `requirements*.txt`, and the lockfiles below |
| Lockfiles | `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`, `uv.lock`, `poetry.lock` |
| Existing workflows | `.github/workflows/*.yml` and `*.yaml` |
| Dockerfiles | `Dockerfile`, `Dockerfile.*`, `*.Dockerfile`, `Containerfile` |
| Pre-commit files | `.pre-commit-config.yaml`, `.pre-commit-config.yml`, `.pre-commit-hooks.yaml`, `.pre-commit-hooks.yml` |
| Package-manager configs | `.npmrc`, `.yarnrc`, `.yarnrc.yml`, `pip.conf`, `pip.ini`, `.pypirc`, `uv.toml`, `poetry.toml`, `pyproject.toml` |

## Proposed workflow

The generated file uses the composite Action in this repository:

- Pin: `ppcvote/ultraprobe@v2`, the current major version tag
- `scan-deps: 'true'` when a lockfile exists
- `scan-rules: 'true'` when an instruction file exists
- `scan-mcp-config: 'true'` when a repo-local MCP config exists
- `scan-workflows: 'true'` when a `.github/workflows` file exists
- `scan-dockerfiles: 'true'` when a Dockerfile or Containerfile exists
- `scan-precommit: 'true'` when a pre-commit config or hooks file exists
- `scan-pkgconfig: 'true'` when a supported package-manager config file exists
- `pr-comment: 'false'`
- `summary-lang` follows `--lang`
- Job permissions: `contents: read`, `actions: read`, `security-events: write`

When the repository has no lockfile, instruction file, repo-local MCP config, workflow file, Dockerfile, pre-commit config, or package-manager config, init still enables `scan-rules` so the Action has a valid input. `scan-deps` talks to the official npm and PyPI registries on `pull_request`. The rules, MCP, workflow, Dockerfile, pre-commit, and package-manager config scans stay offline.

Give the workflow a review before you commit it. Pin a full commit SHA later if you want a stricter supply-chain pin than the major tag.

## Optional agent hooks

Hooks stay off unless you pass `--hooks`:

```bash
ultraprobe init --hooks claude-code
ultraprobe init --write --hooks claude-code
ultraprobe init --hooks codex
ultraprobe init --hooks cursor
```

`--hooks claude-code` calls the existing `ultraprobe hooks install --agent claude-code --project` path. Dry-run prints the same diff. `--write` merges the project `.claude/settings.json` and backs up an existing file first. Codex and Cursor still use `ultraprobe hooks print`; init prints that snippet and does not invent a second installer.

Init does not write outside the target repository, except for that existing Claude Code installer when you pass `--hooks claude-code`. The installer is pointed at the target repository, so it writes project settings there.

## Flags

| Flag | Meaning |
|------|---------|
| `--write` | Write files. Default is a dry run |
| `--force` | Overwrite `.github/workflows/ultraprobe.yml` after backing it up |
| `--hooks claude-code\|codex\|cursor` | Also propose or install agent hooks |
| `--lang en\|zh-TW` | Output language |
| `--output`, `-o` | `table` (default) or `json` |

Exit `0` after a successful dry run or write. Exit `2` on a usage error, a missing path, or `--write` when the workflow already exists and `--force` was not passed.

## 繁體中文

`ultraprobe init [path]` 會查看你指定的儲存庫，提出一份 GitHub workflow。預設路徑是目前目錄。這個指令離線執行。完成設定不代表這個儲存庫是安全的。

```bash
ultraprobe init
ultraprobe init --lang zh-TW
ultraprobe init --write
ultraprobe init --write --force
ultraprobe init --hooks claude-code
```

預設只試跑，把將寫入的內容完整印出。加上 `--write` 才會寫入 `.github/workflows/ultraprobe.yml`。若檔案已存在，必須再加 `--force` 才會覆寫，而且會先備份成 `ultraprobe.yml.ultraprobe-bak`。

偵測範圍只限目標儲存庫：代理指令檔、儲存庫內的 `.mcp.json` / `.cursor/mcp.json` / `.vscode/mcp.json`、npm 與 PyPI 清單和鎖定檔、既有的 `.github/workflows`、Dockerfile / Containerfile、pre-commit 設定，以及套件管理設定檔（`.npmrc`、`.yarnrc`、`.yarnrc.yml`、`pip.conf`、`pip.ini`、`.pypirc`、`uv.toml`、`poetry.toml`、`pyproject.toml`）。不會讀家目錄裡的 MCP 設定。

產生的 workflow 會釘選 `ppcvote/ultraprobe@v2`。有鎖定檔才把 `scan-deps` 設成 `true`，有指令檔才開啟 `scan-rules`，有儲存庫內 MCP 設定才開啟 `scan-mcp-config`，有 `.github/workflows` 檔才開啟 `scan-workflows`，有 Dockerfile 才開啟 `scan-dockerfiles`，有 pre-commit 設定才開啟 `scan-precommit`，有套件管理設定檔才開啟 `scan-pkgconfig`。試跑輸出會寫明是否開啟 `scan-workflows`、`scan-dockerfiles`、`scan-precommit` 與 `scan-pkgconfig`。`pr-comment` 預設 `false`。權限只給 `contents: read`、`actions: read`、`security-events: write`。台灣使用時可加上 `--lang zh-TW`。

`--hooks` 要另外指定。Claude Code 會交給既有的 `ultraprobe hooks install --project`。Codex 與 Cursor 會印出既有的 `hooks print` 片段。沒有 `--hooks` 時，init 不會改 hook 設定，也不會寫到目標儲存庫以外的路徑。
