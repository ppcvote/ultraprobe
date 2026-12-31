# Scan GitHub Actions workflows

`ultraprobe supply --workflows [path]` reads GitHub Actions workflow files and composite `action.yml` files, then reports supply-chain risks in `uses:` references and offline workflow hardening issues. The default path is the current directory. The scan is offline. It never resolves a tag to a commit SHA and never downloads an action.

A clean report is not proof that a workflow is safe.

```bash
ultraprobe supply --workflows
ultraprobe supply --workflows . --lang en
ultraprobe supply --workflows .github/workflows/ci.yml -o json
ultraprobe supply --workflows --base origin/main --fail-on high -o sarif
```

`--output` / `-o` accepts `table` (default), `json`, and `sarif`. `--lang en` and `--lang zh-TW` work as on other supply commands. `--fail-on` and `--baseline` / `--update-baseline` work as on other supply commands. Exit `0` means nothing at or above `--fail-on` (default `high`). Exit `1` means a finding at or above that gate. Exit `2` is a usage or read error.

## Files it looks for

- `.github/workflows/*.yml` and `.github/workflows/*.yaml`
- Composite `action.yml` and `action.yaml` files (`runs.using: composite`)

Nested copies under a repository prefix are included. `node_modules`, `.git`, and vendor directories are skipped. JavaScript and Docker `action.yml` files are skipped. Pointing `--workflows` at one workflow or composite action file scans that file.

Local actions (`uses: ./...` and the repository-root form `uses: $/...`) are ignored for pin checks.

Coding agents can run the same scan through MCP `scan_workflows` (`docs/mcp-server.md`). The path must stay inside the allowed root. The tool is read-only and stays available when the server is started with `--offline`.

`ultraprobe hooks` also runs this scan when Claude Code, Codex, or Cursor writes or edits a workflow or composite `action.yml`. The hook scans the proposed new content, compares findings with the file already on disk when it exists, denies only high or critical findings, reports medium and low findings as warnings where the client supports it, and fails open on errors, timeouts, or malformed YAML. See [agent-hooks.md](./agent-hooks.md).

## GitHub Action

The composite action accepts `scan-workflows`. The default is `false`. When it is `true`, the action runs `ultraprobe supply --workflows` on the workspace once to JSON, then renders the table and SARIF from that JSON. On `pull_request`, it passes `--base` with the same compare ref as `scan-deps`, so only findings that are new versus the PR base are reported. Other events scan every discovered workflow file. The scan stays offline. The job summary lists the workflow-file count and a capped table of high or critical findings. The same Markdown is reused for the optional sticky PR comment. The gate is `--fail-on high`. On `pull_request`, `baseline` is read from the base commit. Scanner processes run with `GITHUB_TOKEN` and `GH_TOKEN` unset. See [github-action.md](./github-action.md).

## Findings

| Rule | Severity | What it means |
|------|----------|----------------|
| `supply-workflow-unpinned` | medium, or high | `uses:` names a mutable tag or branch instead of a full 40-character commit SHA. High when the workflow has a `pull_request_target` or `workflow_run` trigger, the job has a write permission, or the job references secrets. |
| `supply-workflow-branch` | high | `uses:` points at a branch such as `main` or `master`. |
| `supply-workflow-docker` | medium | `uses: docker://...` has no `@sha256:` digest. |
| `supply-workflow-sha-comment` | low | The action is pinned to a full SHA, but the trailing comment that names the tag is missing. Informational. |
| `supply-workflow-untrusted-checkout` | high, or critical | A `pull_request_target`, `workflow_run`, `issue_comment`, or `pull_request_review_comment` job checks out untrusted pull request code and then runs a build, install, or test step. Checkout includes `actions/checkout` with `ref:` pointing at `github.event.pull_request.head.*`, `github.head_ref`, a `workflow_run` head, or `refs/pull/.../head` or `refs/pull/.../merge`, plus `gh pr checkout` and `git fetch ... pull/` followed by checkout. Critical when that job also has secrets or write permissions. |
| `supply-workflow-script-injection` | high | A `run:` step or `actions/github-script` `script:` interpolates attacker-controlled `${{ github.event.* }}` text such as an issue or pull request title or body, a comment or review body, `head_ref`, or a commit message. |
| `supply-workflow-permissions-missing` | low | Neither the workflow nor the job sets `permissions:`. The default `GITHUB_TOKEN` may still be write. |
| `supply-workflow-permissions-broad` | medium, or high | A `pull_request_target`, `issue_comment`, `pull_request_review_comment`, or `workflow_run` workflow grants `permissions: write-all` or write on `contents`, `packages`, `id-token`, or `actions`. High when the same workflow also has an untrusted checkout finding. |
| `supply-workflow-secrets-inherit` | medium | A job passes `secrets: inherit` to a reusable workflow that is not pinned to a full commit SHA. |

A full SHA pin with a trailing comment such as `# v4`, `# v4.1.1`, or `#v4` is clean. This scan does not check whether that comment matches the SHA. YAML anchors on a `uses:` line are resolved inside the same file. A `uses:` value that is only a `${{ }}` expression is reported as unpinned, because the scan cannot prove a SHA pin.

`${{ github.event.pull_request.number }}` and other non-string-controlled fields are not treated as script injection. Passing an untrusted value through `env:` and then reading the environment variable in `run:` is also treated as safe. A `pull_request_target` or `issue_comment` workflow that only labels or comments, and does not check out the pull request head, is not an untrusted-checkout finding. A `pull_request` workflow that checks out `refs/pull/.../head` is not flagged, because that event uses a fork token.

## `--base`

Without `--base`, every discovered workflow file is scanned.

With `--base <git-ref>`, UltraProbe reuses the same git comparison as `ultraprobe supply --deps`: the working tree is compared with the merge base of `HEAD` and that ref. A `--base` value that starts with `-` is a usage error. Git refs are passed after `--end-of-options`. If the checkout is too shallow for `git merge-base`, UltraProbe compares against the fetched base commit instead. Only newly introduced findings are reported: added or changed `uses:` pins, and hardening findings whose rule and evidence snippet were not already present on the base.

`--offline` is accepted. This mode does not use the network.

## Limits

- Tag and branch names are judged from the workflow text. The scan does not ask GitHub what a tag currently points at.
- YAML is read as text. Unusual quoting or generated workflow files can hide a finding. Trigger names are read with two-space, four-space, or other child indentation, a quoted `"on"` key, and list, map, or string forms of `on`.
- A finding is a reason to pin or review the workflow, not a proof of malice.

## 繁體中文

`ultraprobe supply --workflows [path]` 會讀取 GitHub Actions 工作流程檔與 composite `action.yml`，檢查 `uses:` 的供應鏈風險，以及離線的工作流程強化問題。預設路徑是目前目錄。全程離線，不會把 tag 解析成 SHA，也不會下載 action。

台灣使用方式：

```bash
ultraprobe supply --workflows --lang zh-TW
ultraprobe supply --workflows . --lang zh-TW -o json
ultraprobe supply --workflows --base origin/main --lang zh-TW
```

- 會找 `.github/workflows/*.yml`、`.yaml`，以及 `runs.using: composite` 的 `action.yml`。
- 本機 `./` 與儲存庫根目錄 `$/` action 在釘選檢查會略過。
- 可變 tag 或分支預設為 medium；若 workflow 使用 `pull_request_target` 或 `workflow_run`、job 有 write 權限、或 job 引用 secrets，則升為 high。四格縮排或 `"on"` 引號寫法仍會辨識這些觸發條件。
- `main` / `master` 這類分支釘選為 high。沒有 digest 的 `docker://` 為 medium。SHA 釘選但缺少後方版本註解為 low。
- `pull_request_target`、`workflow_run`、`issue_comment` 或 `pull_request_review_comment` 若簽出 PR head（`actions/checkout` 的 `ref:` 指向 `github.event.pull_request.head.*`、`github.head_ref`、`workflow_run` head，或 `refs/pull/.../head|merge`；或 `run:` 使用 `gh pr checkout`、`git fetch ... pull/` 再 checkout），接著執行建置、安裝或測試，為 high；同一 job 若有 secrets 或 write 權限則為 critical。`pull_request`（不是 `_target`）簽出 `refs/pull` 不算，因為 fork token 是唯讀的。
- 在 `run:` 或 `actions/github-script` 的 `script:` 直接插入 `${{ github.event.issue.title }}`、留言內文、`head_ref`、commit message 這類可被外人控制的欄位，為 high。`${{ github.event.pull_request.number }}` 這類非字串控制欄位不算。先放到 `env:` 再於 `run:` 讀環境變數，視為安全。
- workflow 與 job 都沒寫 `permissions:` 為 low。`pull_request_target`、`issue_comment`、`pull_request_review_comment`、`workflow_run` 若給 `write-all` 或 contents/packages/id-token/actions write，為 medium；若同時有未受信任簽出則為 high。
- 對未釘選完整 SHA 的 reusable workflow 使用 `secrets: inherit` 為 medium。
- 只做標籤或留言、沒有簽出 PR head 的 `pull_request_target` 或 `issue_comment`，不會被當成未受信任簽出。
- `--base` 的 git 比對規則與 `--deps` 相同：拒絕以 `-` 開頭的 ref、使用 `--end-of-options`、淺層 clone 無法 merge-base 時改比對已取得的 base commit。只回報相對基準新出現的發現，包含新增或變更的 `uses:`，以及基準上還沒有的強化項目。
- 寫程式代理可呼叫 MCP 工具 `scan_workflows`。路徑必須落在伺服器根目錄內；此工具離線且唯讀，`--offline` 時仍可使用。
- `ultraprobe hooks` 也會在 Claude Code、Codex、Cursor 寫入或編輯工作流程或 composite `action.yml` 時跑同一套掃描。它檢查即將寫入的內容；若磁碟上已有該檔，只計算新增的發現。只在 high / critical 時阻擋，medium / low 改以警告回報。掃描出錯、逾時或 YAML 格式錯誤時失敗開放。台灣使用方式見 [agent-hooks.md](./agent-hooks.md)。
- 輸出可用表格、JSON、SARIF，以及 `--lang en` / `zh-TW`、`--fail-on`、`--baseline`。結束碼與其他 supply 指令相同。
- GitHub Action 的 `scan-workflows` 預設關閉。設成 `true` 時，會對工作區跑一次 `ultraprobe supply --workflows` JSON，再從該 JSON 產出表格與 SARIF，並寫進 job summary。在 `pull_request` 上會用與 `scan-deps` 相同的比較基準傳入 `--base`，只回報相對 PR 基準新出現的發現。閘門是 `--fail-on high`。掃描程序不會拿到 `GITHUB_TOKEN` 或 `GH_TOKEN`。台灣使用時可把 Action 的 `summary-lang` 設成 `zh-TW`。
