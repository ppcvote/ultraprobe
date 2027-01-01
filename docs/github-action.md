# GitHub Action job summary and pull request comments

The composite action in `action.yml` always writes a Markdown summary to the job summary (`GITHUB_STEP_SUMMARY`). A reviewer can read the score and the high or critical dependency, agent-instruction, MCP config, workflow pin, Dockerfile, pre-commit, and package-manager config findings without opening the job log or the code scanning tab.

The Markdown is produced by `ultraprobe report action --from <payload.json> --format markdown`. Package names, rule titles, and other scan fields are treated as untrusted: control characters are stripped, lengths are capped, secret-looking values are redacted, and Markdown plus HTML are escaped.

## Inputs

| Input | Default | Meaning |
|-------|---------|---------|
| `summary-lang` | `en` | Job summary language: `en` or `zh-TW`. Finding titles use the existing translations. |
| `pr-comment` | `false` | On `pull_request`, create or update one sticky comment with the same summary. |
| `scan-rules` | `false` | Scan agent instruction files in the workspace with `ultraprobe supply --rules`. Offline. |
| `scan-mcp-config` | `false` | Audit repo-local MCP configs with `ultraprobe supply --mcp-config <workspace> --offline`. Never reads the runner home directory. |
| `scan-workflows` | `false` | Scan GitHub Actions workflow and composite action files with `ultraprobe supply --workflows`. Offline. On `pull_request`, report only findings that are new versus the PR base. |
| `scan-dockerfiles` | `false` | Scan Dockerfile and Containerfile supply-chain risks with `ultraprobe supply --dockerfiles`. Offline. On `pull_request`, report only instructions changed versus the PR base. |
| `scan-precommit` | `false` | Scan pre-commit config pins and local hooks with `ultraprobe supply --precommit`. Offline. On `pull_request`, report only findings that are new versus the PR base. |
| `scan-pkgconfig` | `false` | Scan committed package-manager config files with `ultraprobe supply --pkgconfig`. Offline. On `pull_request`, report only findings that are new versus the PR base. |
| `check-lock` | `false` | Check `ultraprobe.lock.json` offline with `ultraprobe lock --check`. On `pull_request`, use the lock file from the PR base commit. See [lock.md](./lock.md). |
| `baseline` | empty | Path to a findings baseline. Passed through as `--baseline`. Empty still loads `.ultraprobe-baseline.json` when that file is present. On `pull_request`, the action loads this path from the base commit, not from the pull request head. See [baseline.md](./baseline.md). |

Other inputs are listed in the README Action table.

## Optional rules, MCP config, workflow, Dockerfile, pre-commit, and package-manager config scans

`scan-rules`, `scan-mcp-config`, `scan-workflows`, `scan-dockerfiles`, `scan-precommit`, and `scan-pkgconfig` stay off unless the workflow sets them to `true`. Each enabled scan runs once to JSON. The action then renders the table and SARIF from that JSON, so the scanner is not invoked a second time.

`scan-rules` runs `ultraprobe supply --rules` on the workspace. `scan-mcp-config` runs `ultraprobe supply --mcp-config <workspace> --offline` and only considers repo-local files: `.mcp.json`, `.cursor/mcp.json`, and `.vscode/mcp.json`. The action points `HOME`, `USERPROFILE`, `APPDATA`, `XDG_CONFIG_HOME`, and `CLAUDE_CONFIG_DIR` at an empty temporary directory for that scan, then refuses any config path outside the workspace.

`scan-workflows` runs `ultraprobe supply --workflows` on the workspace. On `pull_request`, it passes `--base` with the same compare ref as `scan-deps` (the PR base SHA, or `GITHUB_BASE_REF` when the SHA is missing) so only findings that are new versus the PR base are reported. On other events it scans every discovered workflow file. The scan stays offline and never resolves a tag to a commit SHA.

`scan-dockerfiles` runs `ultraprobe supply --dockerfiles` on the workspace. On `pull_request`, it passes `--base` with the same compare ref as `scan-deps` so only added or changed instructions are reported. On other events it scans every discovered instruction. The scan stays offline and never builds or pulls an image. Secret values from `ARG` or `ENV` never appear in the job log, SARIF, job summary, or sticky comment.

`scan-precommit` runs `ultraprobe supply --precommit` on the workspace. On `pull_request`, it passes `--base` with the same compare ref as `scan-deps` so only findings that are new versus the PR base are reported. On other events it scans every discovered pre-commit file. The scan stays offline and never resolves a tag or clones a hook repository.

`scan-pkgconfig` runs `ultraprobe supply --pkgconfig` on the workspace. On `pull_request`, it passes `--base` with the same compare ref as `scan-deps` so only findings that are new versus the PR base are reported. On other events it scans every discovered package-manager config file. The scan stays offline and never contacts a registry. Secret values from those files never appear in the job log, SARIF, job summary, or sticky comment. Those reports name the key and the file only.

These scans use the existing supply gate `--fail-on high`. A high or critical finding sets the action exit code to `1`. Secret values from MCP configs never appear in the job log, SARIF, job summary, or sticky comment. Those reports name the key and the file only.

On `pull_request`, `baseline` is read from the base commit. The head copy is ignored, so a pull request cannot suppress the findings it introduces by editing `.ultraprobe-baseline.json`. If that file changed, the summary says the base-branch copy was used and how many entries were added.

When the prompt scan did not run, the extra SARIF reports are copied or merged into `sarif-file`. Each extra scan also writes a sidecar file next to it (`*-rules.sarif`, `*-mcp-config.sarif`, `*-deps.sarif`, `*-workflows.sarif`, `*-dockerfiles.sarif`, `*-precommit.sarif`, `*-pkgconfig.sarif`).

Give at least one of `file`, `prompt`, or `url`, or enable `scan-deps`, `scan-rules`, `scan-mcp-config`, `scan-workflows`, `scan-dockerfiles`, `scan-precommit`, or `scan-pkgconfig`.

## Permissions

The job summary needs no extra permission.

`pr-comment: 'true'` needs:

```yaml
permissions:
  contents: read
  pull-requests: write
```

Keep `security-events: write` as well when `upload-sarif` stays `true`.

The action reads `GITHUB_TOKEN` only when `pr-comment` is `true`. Scanner processes run with that variable unset. Commenting calls the GitHub REST API with Node `fetch`. `gh` is not required.

## Fork pull requests

On a `pull_request` from a fork, GitHub gives the workflow a read-only token. The action then skips the sticky comment, writes a notice, and leaves the scan exit code unchanged. If the API returns HTTP 403 or 401, it also skips commenting and does not fail the job.

## Do not use pull_request_target for comments

The action comments only when `GITHUB_EVENT_NAME` is `pull_request`. It refuses `pull_request_target`.

`pull_request_target` runs in the context of the base repository and can receive a write token while the workflow checks out the pull request head. A comment step on that event would mix untrusted fork content with a privileged token. Use `pull_request` instead. Fork pull requests simply skip the comment.

The sticky comment is found by the hidden marker `<!-- ultraprobe-action-summary -->`. Later runs update that comment instead of adding another.

## Example summary

```markdown
## UltraProbe

### Prompt scan

- **Score:** 42 / 100
- **Grade:** D
- **Result:** FAIL (threshold 60)
- **Coverage:** 8/28
- **PII items:** 0
- **Missing defenses:** `role-escape`, `instruction-override`

### Dependency scan

- **Scanned:** 1
- **Skipped:** 1
- **Failed:** 0

| Package | Rule | Severity | Title |
| --- | --- | --- | --- |
| npm:evil@1.0.0 | supply-download-exec | critical | Downloads a script and runs it |

When `scan-rules`, `scan-mcp-config`, `scan-workflows`, `scan-dockerfiles`, `scan-precommit`, or `scan-pkgconfig` is on, the same summary adds those sections and a capped table of high or critical findings.

This summary is a scan signal, not a certification. Full results are in the SARIF report.
```

## 繁體中文

Action 每次都會把 Markdown 摘要寫進 job summary。`summary-lang` 可設 `zh-TW`。`pr-comment` 預設關閉；在 `pull_request` 上要留言時，workflow 需要 `pull-requests: write`。來自 fork 的 PR 若 token 唯讀或 API 回 403，會略過留言且不讓工作失敗。不要為了留言改用 `pull_request_target`。

`scan-rules`、`scan-mcp-config`、`scan-workflows`、`scan-dockerfiles`、`scan-precommit` 與 `scan-pkgconfig` 預設關閉。開啟後各跑一次 JSON，再從該 JSON 產出表格與 SARIF。規則掃描看工作區的代理指令檔。MCP 稽核只看儲存庫內的 `.mcp.json`、`.cursor/mcp.json`、`.vscode/mcp.json`，不會讀 runner 家目錄。`scan-workflows` 掃描工作區的 GitHub Actions `uses:` 釘選；在 `pull_request` 上會用與 `scan-deps` 相同的比較基準傳入 `--base`，只回報新增或變更的 `uses:` 行，其他事件則掃描全部。`scan-dockerfiles` 掃描工作區的 Dockerfile 與 Containerfile；在 `pull_request` 上同樣傳入 `--base`，只回報新增或變更的指令。`scan-precommit` 掃描工作區的 pre-commit 設定；在 `pull_request` 上同樣傳入 `--base`，只回報相對基準新出現的發現。`scan-pkgconfig` 掃描已提交的套件管理設定檔；在 `pull_request` 上同樣傳入 `--base`，只回報相對基準新出現的發現。這些掃描都沿用 `--fail-on high`，全程離線。MCP、Dockerfile 與套件管理設定的密鑰只寫鍵名與檔案，不寫出值。`baseline` 可指向發現基準檔；空白時若工作區有 `.ultraprobe-baseline.json` 仍會讀取。在 `pull_request` 上只讀 base commit 的基準檔，不讀 PR 分支上的版本。台灣使用時可把 `summary-lang` 設成 `zh-TW`。
