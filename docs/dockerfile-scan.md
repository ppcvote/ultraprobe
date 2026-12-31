# Scan Dockerfile and Containerfile supply-chain risks

`ultraprobe supply --dockerfiles [path]` reads Dockerfile and Containerfile paths, then reports supply-chain risks in the instructions. The default path is the current directory. The scan is offline. It never builds an image, never pulls a tag, and never talks to a registry.

A clean report is not proof that an image is safe.

```bash
ultraprobe supply --dockerfiles
ultraprobe supply --dockerfiles . --lang en
ultraprobe supply --dockerfiles Dockerfile -o json
ultraprobe supply --dockerfiles --base origin/main --fail-on high -o sarif
```

`--output` / `-o` accepts `table` (default), `json`, and `sarif`. `--lang en` and `--lang zh-TW` work as on other supply commands. `--fail-on` and `--baseline` / `--update-baseline` work as on other supply commands. Exit `0` means nothing at or above `--fail-on` (default `high`). Exit `1` means a finding at or above that gate. Exit `2` is a usage or read error.

## Files it looks for

- `Dockerfile`
- `Dockerfile.*`
- `*.Dockerfile`
- `Containerfile`

Nested copies under a repository prefix are included. `node_modules`, `.git`, and `vendor` directories are skipped. Pointing `--dockerfiles` at one matching file scans that file.

Coding agents can run the same scan through MCP `scan_dockerfiles` (`docs/mcp-server.md`). The path must stay inside the allowed root. The tool is read-only and stays available when the server is started with `--offline`. Secret values are never returned.

## Findings

| Rule | Severity | What it means |
|------|----------|----------------|
| `supply-dockerfile-unpinned` | medium, or high | `FROM image:tag` has no `@sha256:` digest. High when the tag is missing or is `latest`. |
| `supply-dockerfile-from-unresolved` | low | `FROM` uses an ARG or other variable, so the scan cannot prove a digest pin. |
| `supply-download-exec` | high | `RUN` pipes `curl` or `wget` into `sh`, `bash`, or `python`. Reuses the existing download-exec patterns. |
| `supply-download-then-run` | high, or low | `RUN` downloads a file with `curl` or `wget`, then executes it. Reuses the existing download-then-run detector. Low when the same `RUN` verifies the file with `sha256sum -c`, `sha512sum -c`, `shasum -a 256 -c`, `gpg --verify`, `cosign verify-blob`, or `minisign -V`. |
| `supply-dockerfile-add-checksum` | medium | `ADD https://...` has no `--checksum=`. |
| `supply-dockerfile-unpinned-package` | low | `RUN pip install` or `npm install -g` names a package without a version. |
| `supply-package-typosquat` | medium, or high | A package name from those install lines looks like a popular package. Reuses the offline look-alike check. |
| `supply-dockerfile-root-user` | low | The final stage ends as `USER root`, or has no `USER` instruction. |
| `supply-dockerfile-secret` | high | `ARG` or `ENV` sets a name like `*TOKEN*`, `*SECRET*`, `*PASSWORD*`, or `*_KEY` to a literal value. The report names the key and masks the value. Names such as `GPG_KEY` are skipped only when the value looks like a public fingerprint or public key. A `PRIVATE KEY` value is always high. |

`FROM scratch` and `FROM` of an earlier build-stage name are ignored. A digest pin such as `image:tag@sha256:...` is clean. `ADD --checksum=sha256:... https://...` is clean. Package names with a version pin are not reported as unpinned. `ARG` or `ENV` values that only expand another variable are not treated as literals. `GPG_KEY` and similar names are skipped only when the value is a 16/40/64-hex fingerprint, a PGP public key block, or an `ssh-rsa` / `ssh-ed25519` public key. A `PRIVATE KEY` value is always high. A `RUN` that downloads an archive and only unpacks it is not treated as download-then-execute. A verified download-then-run is low. `curl | sh` stays high even if another instruction runs `sha256sum -c`.

The parser accepts line continuations, heredocs (`RUN <<EOF`), JSON-form `RUN`, parser directives, case-insensitive instructions, and multi-stage builds. Text inside a heredoc is scanned as the owning `RUN` body, not as extra Dockerfile instructions.

## `--base`

Without `--base`, every instruction in the discovered files is scanned.

With `--base <git-ref>`, UltraProbe reuses the same git comparison as `ultraprobe supply --deps`: the working tree is compared with the merge base of `HEAD` and that ref. A `--base` value that starts with `-` is a usage error. Git refs are passed after `--end-of-options`. If the checkout is too shallow for `git merge-base`, UltraProbe compares against the fetched base commit instead. Only instructions that were added or whose text changed are reported.

`--offline` is accepted. This mode does not use the network.

## GitHub Action

The composite action accepts `scan-dockerfiles`. The default is `false`. When it is `true`, the action runs `ultraprobe supply --dockerfiles` on the workspace once to JSON, then renders the table and SARIF from that JSON. On `pull_request`, it passes `--base` with the same compare ref as `scan-deps`, so only instructions added or changed versus the PR base are reported. Other events scan every discovered instruction. The scan stays offline. The job summary lists the Dockerfile count and a capped table of high or critical findings. The gate is `--fail-on high`. See [github-action.md](./github-action.md).

`ultraprobe init` sets `scan-dockerfiles: 'true'` when a Dockerfile or Containerfile exists. See [init.md](./init.md).

## Limits

- Tags and ARG values are judged from the file text. The scan does not ask a registry what a tag currently points at.
- Unusual generated Dockerfiles can hide an instruction. A finding is a reason to pin or review the file, not a proof of malice.

## 繁體中文

`ultraprobe supply --dockerfiles [path]` 會讀取 Dockerfile 與 Containerfile，檢查指令裡的供應鏈風險。預設路徑是目前目錄。全程離線，不會建置映像、不會拉取 tag，也不會查 registry。

台灣使用方式：

```bash
ultraprobe supply --dockerfiles --lang zh-TW
ultraprobe supply --dockerfiles . --lang zh-TW -o json
ultraprobe supply --dockerfiles --base origin/main --lang zh-TW
```

- 會找 `Dockerfile`、`Dockerfile.*`、`*.Dockerfile`、`Containerfile`。
- `node_modules`、`.git`、`vendor` 會略過。
- `FROM image:tag` 沒有 `@sha256:` digest 為 medium；沒有 tag 或使用 `latest` 為 high。
- `FROM scratch` 與先前建置階段名稱會略過。ARG 代入的 `FROM` 為 low，並標成無法解析。
- `RUN curl|wget ... | sh/bash/python` 為 high。下載後再執行沿用既有檢查，預設 high；同一行若用 `sha256sum -c`、`gpg --verify`、`cosign verify-blob` 或 `minisign -V` 驗證，則降為 low。`curl | sh` 即使別處有 checksum 仍為 high。
- 沒有 `--checksum=` 的 `ADD https://...` 為 medium。
- 沒有版本的 `pip install` 或 `npm install -g` 為 low，套件名稱會再跑離線近似名稱檢查。
- 最終階段是 `USER root` 或沒有 `USER` 為 low。
- `ARG` / `ENV` 若名稱像權杖、密鑰、密碼，且值是字面值，為 high。`GPG_KEY` 這類名稱只有在值看起來是公開指紋或公開金鑰時才略過。值含 `PRIVATE KEY` 一律 high。報告只寫鍵名，值會遮罩。
- 解析支援行接續、heredoc、JSON 形式 `RUN`、parser directive、不分大小寫的指令，以及多階段建置。
- `--base` 的 git 比對規則與 `--deps` 相同，只回報新增或變更的指令。
- 寫程式代理可呼叫 MCP 工具 `scan_dockerfiles`。路徑必須落在伺服器根目錄內；此工具離線且唯讀，`--offline` 時仍可使用。密鑰值不會回傳。
- 輸出可用表格、JSON、SARIF，以及 `--lang en` / `zh-TW`、`--fail-on`、`--baseline`。結束碼與其他 supply 指令相同。
- GitHub Action 的 `scan-dockerfiles` 預設關閉。設成 `true` 時，會對工作區跑一次 JSON，再從該 JSON 產出表格與 SARIF。在 `pull_request` 上會傳入 `--base`，只回報新增或變更的指令。`ultraprobe init` 在已有 Dockerfile 時會開啟它。台灣使用時可把 Action 的 `summary-lang` 設成 `zh-TW`。
