# Scan packages a change adds or bumps

`ultraprobe supply --deps` reads dependency manifests in the working tree, compares them with git, and scans only the npm or PyPI packages that were added or whose version changed. It reuses the published-package scanner: official registry JSON, HTTPS download from the registry CDN, integrity check, safe extract, and the offline supply rules. Nothing is installed or executed.

```bash
ultraprobe supply --deps
ultraprobe supply --deps --base origin/main --lang en
ultraprobe supply --deps --max-packages 10 -o json
```

Coding agents can run the same scan through MCP `scan_deps` (`docs/mcp-server.md`). The MCP path must stay inside the server root, an optional `base` ref uses the same merge-base rules as `--base`, and `ultraprobe mcp --offline` turns the tool off.

## What it reads

- `package.json`, `package-lock.json`, `npm-shrinkwrap.json`
- `pnpm-lock.yaml` (lockfile versions 6 and 9: `importers` and `packages`)
- `yarn.lock` (classic v1, and Berry files with `__metadata` versions 4 through 10)
- `requirements*.txt`, `pyproject.toml`, `uv.lock`, `poetry.lock`

A lockfile pin wins over a `package.json`, `pyproject.toml`, or `requirements*.txt` range. Transitive lockfile packages stay in the inventory. Without `--base`, the working tree is compared with `HEAD`. With `--base <git-ref>`, the comparison uses the merge base of `HEAD` and that ref. A `--base` value that starts with `-` is a usage error. If the checkout is too shallow for `git merge-base`, UltraProbe compares against the fetched base commit instead.

Only registry packages are scanned. Git, file, URL, workspace, link, and `patch:` sources are listed as skipped and are never fetched. npm aliases resolve to the target package name, including scoped names.

An unknown lockfile version, a malformed lockfile, or a lockfile over the size or line cap is listed as skipped with a clear reason. Direct dependencies still come from the matching manifest when the lockfile cannot be read.

## Safety

- At most 25 packages per run (`--max-packages` changes the cap). Extra packages are skipped and named in the summary.
- Lockfiles larger than 8,000,000 bytes or 250,000 lines are skipped instead of parsed.
- Each archive still uses the extractor caps (entry count, file size, total uncompressed size).
- Packages are scanned one at a time.
- A registry failure for one package is recorded as failed. Findings from the other packages stay in the report.
- `--offline` refuses the command. This mode needs the official registries.

The table, JSON, and SARIF reports include scanned, skipped, and failed counts. `--lang en` and `--lang zh-TW` work as on other supply commands. Exit `1` means a finding at or above `--fail-on` (default `high`). Exit `2` means a usage error, or a registry failure when no finding reached the gate.

## Look-alike package names

Package scans compare each known npm or PyPI name with a bundled list of popular packages. The check is offline: it does not query a registry, download counts, or a reputation service. The same check runs for `ultraprobe supply --deps`, `ultraprobe supply npm:<name>` / `pypi:<name>`, MCP `scan_package` and `scan_deps`, and the hooks install-command scan, whenever the package name being added is known.

UltraProbe flags a name that is **not** itself on the popular list when it is within a small Damerau-Levenshtein distance of a popular name (1, or 2 when the longer name has at least 10 characters), or when it matches a common confusion:

- `-` / `_` / `.` swaps, and PyPI PEP 503 normalization (`Python_DateUtil` is the same project as `python-dateutil`)
- `@types/x` versus `types-x`
- omitted or duplicated characters
- look-alike characters such as `rn` / `m`, `0` / `o`, and `1` / `l`

A name that is already on the popular list is never flagged, even when another popular name is nearby (`react` and `preact` both stay clean). The default severity is **medium**. The finding is **high** when the same package scan already reported another risk signal, such as an install lifecycle script, `setup.py`, or a high or critical content finding. Download counts and package age are not fetched for this check.

Allowlist a finding with the existing `--baseline` file. There is no separate typosquat config. `--update-baseline` records the fingerprint the same way as other supply findings.

The bundled lists are the top 4,000 npm names by downloads from the [ecosyste.ms Packages API](https://packages.ecosyste.ms/docs) (`GET /api/v1/registries/npmjs.org/package_names?sort=downloads&order=desc`) and the top 4,000 PyPI names from [Top PyPI Packages](https://hugovk.dev/top-pypi-packages/). A small curated extra list is merged after those snapshots and recorded in the JSON `curatedExtra` field. Rebuild them with `node scripts/generate-popular-packages.mjs`.

## GitHub Action

The composite action accepts `scan-deps`. The default is `false`. When it is `true` on a `pull_request` event, the action fetches the PR base and runs `ultraprobe supply --deps --base <pr base sha> -o json` once, then renders the table and SARIF from that JSON. If only `GITHUB_BASE_REF` is set, it fetches that branch and compares against `origin/<base_ref>` (or `FETCH_HEAD`). A fetch-depth 1 checkout is deepened when possible so merge-base can run; otherwise the scan compares against the fetched base commit. Other events skip that step.

The job summary lists scanned, skipped, and failed counts and a capped table of high or critical findings. See [docs/github-action.md](./github-action.md).

## 繁體中文

`ultraprobe supply --deps` 只掃描這次變更新增或改版的 npm / PyPI 套件。預設拿工作區對 `HEAD`；加上 `--base` 則對 merge base。會讀 `pnpm-lock.yaml`、`yarn.lock`、`uv.lock`、`poetry.lock` 的確切版本，鎖定檔優先於範圍。git、file、URL、workspace、link、patch 依賴只回報略過，不會下載。未知版本或過大的鎖定檔也會略過並寫明原因。`--offline` 會拒絕執行。寫程式代理也可呼叫 MCP 工具 `scan_deps`；路徑必須落在伺服器根目錄內，`ultraprobe mcp --offline` 會關閉這個工具。說明見上文。

套件掃描會拿內建的熱門套件清單，離線比對已知的 npm / PyPI 名稱是否近似某個熱門套件。這項檢查不會連網。只要知道要新增的套件名稱，`ultraprobe supply --deps`、`npm:` / `pypi:` 掃描、MCP `scan_package` / `scan_deps`，以及 hook 的安裝指令檢查都會做這項比對。名稱本身已在熱門清單裡就不會被標（例如 `react` 與 `preact`）。預設嚴重程度是 medium；若同一次掃描已看到安裝腳本，或其他 high / critical 風險，就會升為 high。誤報可用既有的 `--baseline` 列入基準，不必另開設定檔。PyPI 名稱會依 PEP 503 正規化（`Python_DateUtil` 與 `python-dateutil` 視為同一專案，不會被標）。
