# Scan committed package-manager config files

`ultraprobe supply --pkgconfig [path]` reads committed npm, Yarn, pip, uv, and Poetry config files, then reports credential, registry, and TLS risks. The default path is the current directory. The scan is offline. It never contacts a registry, never runs an install, and never prints a secret value.

A clean report is not proof that a package-manager config is safe.

```bash
ultraprobe supply --pkgconfig
ultraprobe supply --pkgconfig . --lang en
ultraprobe supply --pkgconfig .npmrc -o json
ultraprobe supply --pkgconfig --base origin/main --fail-on high -o sarif
```

`--output` / `-o` accepts `table` (default), `json`, and `sarif`. `--lang en` and `--lang zh-TW` work as on other supply commands. `--fail-on` and `--baseline` / `--update-baseline` work as on other supply commands. Exit `0` means nothing at or above `--fail-on` (default `high`). Exit `1` means a finding at or above that gate. Exit `2` is a usage or read error.

## Files it looks for

- `.npmrc`
- `.yarnrc` and `.yarnrc.yml`
- `pip.conf` and `pip.ini`
- `.pypirc`
- `uv.toml`
- `poetry.toml`
- `pyproject.toml` (`[tool.uv]` index settings only)

Nested copies under a repository prefix are included. `node_modules`, `.git`, and vendor directories are skipped. Pointing `--pkgconfig` at one of those files scans that file.

Coding agents can run the same scan through MCP `scan_pkgconfig` (`docs/mcp-server.md`). The path must stay inside the allowed root, with the same `realpath` confinement as `scan_workflows`. The tool is read-only and stays available when the server is started with `--offline`. Secret values are never returned.

The composite action accepts `scan-pkgconfig`. The default is `false`. When it is `true`, the action runs `ultraprobe supply --pkgconfig` on the workspace once to JSON, then renders the table and SARIF from that JSON. On `pull_request`, it passes `--base` with the same compare ref as `scan-deps`, so only findings that are new versus the PR base are reported. Other events scan every discovered config file. The scan stays offline. The job summary lists the config-file count and a capped table of high or critical findings. The gate is `--fail-on high`. Secret values never appear in the job log, SARIF, job summary, or sticky comment. See [github-action.md](./github-action.md).

`ultraprobe init` sets `scan-pkgconfig: 'true'` when a supported package-manager config file exists. See [init.md](./init.md).

## Findings

| Rule | Severity | What it means |
|------|----------|----------------|
| `supply-pkgconfig-auth-token` | critical | A literal `_authToken=`, `_auth=`, `npmAuthToken:`, `.pypirc` `password =`, or `//registry/:_password` value is present. `${ENV}` references are ignored. The report names the key and masks the value. |
| `supply-pkgconfig-http-registry` | high | `registry=http://`, `index-url = http://`, or `npmRegistryServer: "http://..."` uses plain HTTP. |
| `supply-pkgconfig-strict-ssl` | medium | `strict-ssl=false` or `enableStrictSsl: false`. |
| `supply-pkgconfig-trusted-host` | medium | pip `trusted-host` skips certificate checks for that host. |
| `supply-pkgconfig-cert-outside` | medium | `cert=` or `cafile` points outside the repository. |
| `supply-pkgconfig-extra-index` | medium | `extra-index-url` mixes a private index with PyPI, which is a dependency-confusion risk. |
| `supply-pkgconfig-ignore-scripts` | low | `ignore-scripts=false` is set explicitly, so install scripts run. |
| `supply-pkgconfig-enable-scripts` | low | Yarn Berry `enableScripts: true`. |

`${NPM_TOKEN}` and other `${ENV}` references are clean. `https://` registries are clean. Comment lines are ignored. A `cert` or `cafile` path that stays inside the repository is clean.

## `--base`

Without `--base`, every discovered config file is scanned.

With `--base <git-ref>`, UltraProbe reuses the same git comparison as `ultraprobe supply --deps`: the working tree is compared with the merge base of `HEAD` and that ref. A `--base` value that starts with `-` is a usage error. Git refs are passed after `--end-of-options`. If the checkout is too shallow for `git merge-base`, UltraProbe compares against the fetched base commit instead. Only newly introduced findings are reported.

`--offline` is accepted. This mode does not use the network.

## Limits

- The scan reads file text. It does not ask a registry whether a token is live.
- `pyproject.toml` is read only for `[tool.uv]` index settings.
- A finding is a reason to rotate a credential or review the registry setting, not a proof of malice.

## 繁體中文

`ultraprobe supply --pkgconfig [path]` 會讀取已提交的 npm、Yarn、pip、uv、Poetry 設定檔，檢查權杖、registry 與 TLS 風險。預設路徑是目前目錄。全程離線，不會連 registry、不會執行安裝，也不會印出密鑰值。

台灣使用方式：

```bash
ultraprobe supply --pkgconfig --lang zh-TW
ultraprobe supply --pkgconfig . --lang zh-TW -o json
ultraprobe supply --pkgconfig --base origin/main --lang zh-TW
```

- 會找 `.npmrc`、`.yarnrc`、`.yarnrc.yml`、`pip.conf`、`pip.ini`、`.pypirc`、`uv.toml`、`poetry.toml`，以及 `pyproject.toml` 裡的 `[tool.uv]` index 設定。
- `node_modules`、`.git`、`vendor` 會略過。
- 明文 `_authToken=`、`_auth=`、`npmAuthToken:`、`.pypirc` 的 `password =`、`//registry/:_password` 為 critical。`${NPM_TOKEN}` 這類環境變數參照不會告警。報告只寫鍵名並遮罩值。
- `registry=http://`、`index-url = http://`、`npmRegistryServer: "http://..."` 為 high。`https://` registry 視為乾淨。
- `strict-ssl=false`、`enableStrictSsl: false`、`trusted-host`、指向儲存庫外的 `cert=` / `cafile` 為 medium。
- `extra-index-url` 混用私有 index 與 PyPI 為 medium，屬於依賴混淆風險。
- 明確寫 `ignore-scripts=false`，或 Yarn Berry 的 `enableScripts: true`，為 low，表示安裝腳本會執行。
- 註解列會略過。
- `--base` 的 git 比對規則與 `--deps` 相同：拒絕以 `-` 開頭的 ref、使用 `--end-of-options`、淺層 clone 無法 merge-base 時改比對已取得的 base commit。只回報相對基準新出現的發現。
- 寫程式代理可呼叫 MCP 工具 `scan_pkgconfig`。路徑必須落在伺服器根目錄內，限制與 `scan_workflows` 相同；此工具離線且唯讀，`--offline` 時仍可使用。報告不寫出密鑰值。
- GitHub Action 的 `scan-pkgconfig` 預設關閉。設成 `true` 時，會對工作區跑一次 JSON，再從該 JSON 產出表格與 SARIF。在 `pull_request` 上會傳入 `--base`，只回報相對基準新出現的發現。`ultraprobe init` 在已有套件管理設定檔時會開啟它。台灣使用時可把 Action 的 `summary-lang` 設成 `zh-TW`。
- 輸出可用表格、JSON、SARIF，以及 `--lang en` / `zh-TW`、`--fail-on`、`--baseline`。結束碼與其他 supply 指令相同。
