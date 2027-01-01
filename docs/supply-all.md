# Run every applicable repo scanner

`ultraprobe supply --all [path]` runs the offline repo scanners that apply to one path, then writes one merged report. The default path is the current directory.

A clean report is not proof that a repository is safe.

```bash
ultraprobe supply --all
ultraprobe supply --all . --lang en
ultraprobe supply --all . -o json
ultraprobe supply --all --base origin/main --fail-on high -o sarif
```

`--output` / `-o` accepts `table` (default), `json`, and `sarif`. `--lang en` and `--lang zh-TW` work as on other supply commands. `--fail-on` and `--baseline` / `--update-baseline` work as on other supply commands. The exit code follows `--fail-on` over the merged finding list (default `high`). Exit `2` is a usage or read error.

## Scanners

| Scanner | Runs when | Notes |
|---------|-----------|--------|
| `--deps` | `--base <git-ref>` is set | Same online scan as `ultraprobe supply --deps`. Skipped with a note when `--base` is missing. `--offline` skips this networked part. |
| `--workflows` | A workflow or composite `action.yml` exists | Same offline scan as `--workflows`. `--base` reports only added or changed findings. |
| `--dockerfiles` | A Dockerfile or Containerfile exists | Same offline scan as `--dockerfiles`. `--base` reports only added or changed instructions. |
| `--precommit` | A pre-commit config or hooks file exists | Same offline scan as `--precommit`. `--base` reports only newly introduced findings. |
| `--pkgconfig` | A package-manager config file exists | Same offline scan as `--pkgconfig`. `--base` reports only newly introduced findings. Missing files are skipped. |
| `--rules` | An agent instruction file exists | Same offline scan as `--rules`. Includes are never fetched. |
| MCP config audit | `.mcp.json`, `.cursor/mcp.json`, or `.vscode/mcp.json` exists in the scan path | Repo-local files only. Never reads a home-directory client config. Package entries stay local: `--all` does not download published packages. |

Each scanner is skipped when its files are absent. The table lists every scanner as ran or skipped, with the skip reason. JSON includes a `scanners` array with the same status. Findings from every scanner that ran are merged and de-duplicated by the existing baseline fingerprint (rule id + path + snippet hash).

`--base <ref>` is passed to scanners that support diff mode: `--deps`, `--workflows`, `--dockerfiles`, `--precommit`, and `--pkgconfig`. A `--base` value that starts with `-` is a usage error.

Coding agents can run the same scan through MCP `scan_all` (`docs/mcp-server.md`). The path must stay inside the allowed root. The tool stays available when the server is started with `--offline`; the networked `--deps` part is then skipped.

## Limits

- `--all` reuses the existing scanners. It does not add new rules.
- Home-directory MCP configs are out of scope. Use `ultraprobe supply --mcp-config` with no path to audit those files.
- `--all` does not download packages named in a repo-local MCP config. Use `ultraprobe supply --mcp-config` when you want that download.
- `ultraprobe init` still writes the GitHub Action with the existing per-scanner inputs. The Action already runs those scanners separately.

## 繁體中文

`ultraprobe supply --all [path]` 會對同一個路徑跑所有適用的離線儲存庫掃描，再合成一份報告。預設路徑是目前目錄。

台灣使用方式：

```bash
ultraprobe supply --all --lang zh-TW
ultraprobe supply --all . --lang zh-TW -o json
ultraprobe supply --all --base origin/main --lang zh-TW
```

- `--deps` 只有加上 `--base` 才會跑；沒有 `--base` 會略過並寫明原因。這一段仍要連網。`--offline` 會略過這段連網掃描。
- `--workflows`、`--dockerfiles`、`--precommit`、`--pkgconfig`、`--rules` 在對應檔案存在時才跑；沒有檔案就略過。
- MCP 設定只稽核掃描路徑裡的 `.mcp.json`、`.cursor/mcp.json`、`.vscode/mcp.json`，不會讀家目錄裡的用戶端設定，也不會下載設定裡的套件。
- 表格會列出每個掃描器是已執行或已略過。JSON 有 `scanners` 陣列。發現會依既有指紋（規則 + 路徑 + 片段雜湊）去重。
- `--base` 會傳給支援差異模式的掃描器，包含 `--pkgconfig`。
- 寫程式代理可呼叫 MCP 工具 `scan_all`。路徑必須落在伺服器根目錄內。`--offline` 時這個工具仍可使用，但會略過連網的 `--deps`。
- 輸出可用表格、JSON、SARIF，以及 `--lang en` / `zh-TW`、`--fail-on`、`--baseline`。結束碼看合併後的發現是否達到 `--fail-on`。
- `ultraprobe init` 產生的 workflow 仍使用既有的 Action 分項輸入，沒有改成 `--all`。
