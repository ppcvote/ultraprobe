# Scan pre-commit configuration

`ultraprobe supply --precommit [path]` reads `.pre-commit-config.yaml`, `.pre-commit-config.yml`, and `.pre-commit-hooks.yaml` files, then reports supply-chain risks in hook repository pins, local hook entries, and `additional_dependencies`. The default path is the current directory. The scan is offline. It never resolves a tag to a commit SHA, never clones a hook repository, and never executes a hook.

A clean report is not proof that a pre-commit config is safe.

```bash
ultraprobe supply --precommit
ultraprobe supply --precommit . --lang en
ultraprobe supply --precommit .pre-commit-config.yaml -o json
ultraprobe supply --precommit --base origin/main --fail-on high -o sarif
```

`--output` / `-o` accepts `table` (default), `json`, and `sarif`. `--lang en` and `--lang zh-TW` work as on other supply commands. `--fail-on` and `--baseline` / `--update-baseline` work as on other supply commands. Exit `0` means nothing at or above `--fail-on` (default `high`). Exit `1` means a finding at or above that gate. Exit `2` is a usage or read error.

## Files it looks for

- `.pre-commit-config.yaml` and `.pre-commit-config.yml`
- `.pre-commit-hooks.yaml` and `.pre-commit-hooks.yml`

Nested copies under a repository prefix are included. `node_modules`, `.git`, and vendor directories are skipped. Pointing `--precommit` at one of those files scans that file.

`repo: meta` entries are ignored. `repo: local` entries are not pin-checked; their hooks are still read for download-and-exec and `additional_dependencies`.

Coding agents can run the same scan through MCP `scan_precommit` (`docs/mcp-server.md`). The path must stay inside the allowed root. The tool is read-only and stays available when the server is started with `--offline`.

## Findings

| Rule | Severity | What it means |
|------|----------|----------------|
| `supply-precommit-unpinned` | medium | `rev:` names a mutable tag or branch instead of a full 40-character commit SHA. |
| `supply-precommit-branch` | high | `rev:` is `main`, `master`, or `HEAD`, or a remote `repo:` has no `rev:`. |
| `supply-precommit-sha-comment` | low | `rev:` is a full SHA, but the trailing comment is not `# frozen: vX` from `pre-commit autoupdate --freeze`. Informational. |
| `supply-precommit-repo-url` | medium | `repo:` is not an `https://` GitHub or GitLab URL. `http://` URLs are included. |
| `supply-precommit-download-exec` | high | A `repo: local` hook with `language: system` or `language: script` has an `entry:` that downloads and executes remote code. Detection reuses `supply-download-exec`, `supply-base64-shell`, `supply-download-then-run`, and `supply-obfuscation` from the supply rules. |
| `supply-precommit-unpinned-dep` | low | A `language: python` or `language: node` hook lists `additional_dependencies` without an exact pin (`name==1.2.3` or `name@1.2.3`). |
| `supply-package-typosquat` | medium, or high | An `additional_dependencies` name looks like a popular npm or PyPI package. The check reuses the offline `findTyposquat` list. |

A full SHA pin with a trailing comment such as `# frozen: v4.5.0` is clean. A SHA with `# v4.5.0` and no `frozen:` marker is still the low comment finding. This scan does not check whether that comment matches the SHA.

YAML anchors, aliases, flow maps and lists, quoted keys, and comments are read in the same file. `pre-commit autoupdate` indent (`repos:` then `-   repo:`) is accepted.

## `--base`

Without `--base`, every discovered pre-commit file is scanned.

With `--base <git-ref>`, UltraProbe reuses the same git comparison as `ultraprobe supply --deps` and `--workflows`: the working tree is compared with the merge base of `HEAD` and that ref. A `--base` value that starts with `-` is a usage error. Git refs are passed after `--end-of-options`. If the checkout is too shallow for `git merge-base`, UltraProbe compares against the fetched base commit instead. Only newly introduced findings are reported.

`--offline` is accepted. This mode does not use the network.

## Limits

- Tag and branch names are judged from the config text. The scan does not ask GitHub or GitLab what a tag currently points at.
- Consumer configs often omit `language:` because the remote hook definition supplies it. Unpinned `additional_dependencies` are reported only when the hook in this file sets `language: python` or `language: node`.
- Local hook `entry:` values are scanned as text. A path such as `./scripts/lint.sh` is not opened.
- A finding is a reason to pin or review the config, not a proof of malice.

## 繁體中文

`ultraprobe supply --precommit [path]` 會讀取 `.pre-commit-config.yaml`、`.pre-commit-config.yml` 與 `.pre-commit-hooks.yaml`，檢查 hook 儲存庫釘選、本機 hook 指令，以及 `additional_dependencies` 的供應鏈風險。預設路徑是目前目錄。全程離線，不會把 tag 解析成 SHA，不會 clone hook 儲存庫，也不會執行 hook。

台灣使用方式：

```bash
ultraprobe supply --precommit --lang zh-TW
ultraprobe supply --precommit . --lang zh-TW -o json
ultraprobe supply --precommit --base origin/main --lang zh-TW
```

- 會找 `.pre-commit-config.yaml`、`.yml`，以及 `.pre-commit-hooks.yaml`。
- `repo: meta` 會略過。`repo: local` 不做 rev 釘選檢查，但仍會看 download-and-exec 與 `additional_dependencies`。
- 可變 tag 或分支為 medium。`main` / `master` / `HEAD`，或遠端 repo 沒寫 `rev:`，為 high。
- SHA 釘選但缺少 `# frozen: vX` 註解為 low。`pre-commit autoupdate --freeze` 產生的 SHA 加 frozen 註解視為乾淨。
- 非 GitHub / GitLab 的 `https://` 網址，或任何 `http://` 網址，為 medium。
- `repo: local` 且 `language: system` 或 `script` 的 `entry:` 若下載並執行遠端程式，為 high。偵測沿用既有的 download-exec 與 base64 shell 規則。
- `language: python` 或 `node` 的 `additional_dependencies` 若未精確釘選，為 low。名稱會再送進離線的 `findTyposquat`，近似熱門套件會被標出。
- 本機 hook 若只是 `./scripts/lint.sh` 這類無害 entry，不會告警。
- `--base` 的 git 比對規則與 `--deps`、`--workflows` 相同：拒絕以 `-` 開頭的 ref、使用 `--end-of-options`、淺層 clone 無法 merge-base 時改比對已取得的 base commit。只回報相對基準新出現的發現。
- 寫程式代理可呼叫 MCP 工具 `scan_precommit`。路徑必須落在伺服器根目錄內；此工具離線且唯讀，`--offline` 時仍可使用。
- 輸出可用表格、JSON、SARIF，以及 `--lang en` / `zh-TW`、`--fail-on`、`--baseline`。結束碼與其他 supply 指令相同。
- 消費者設定常省略 `language:`，因為遠端 hook 定義會提供。只有這個檔案裡寫了 `language: python` 或 `node` 時，才會檢查未釘選的 `additional_dependencies`。
