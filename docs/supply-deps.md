# Scan packages a change adds or bumps

`ultraprobe supply --deps` reads dependency manifests in the working tree, compares them with git, and scans only the npm or PyPI packages that were added or whose version changed. It reuses the published-package scanner: official registry JSON, HTTPS download from the registry CDN, integrity check, safe extract, and the offline supply rules. Nothing is installed or executed.

```bash
ultraprobe supply --deps
ultraprobe supply --deps --base origin/main --lang en
ultraprobe supply --deps --max-packages 10 -o json
```

## What it reads

- `package.json`, `package-lock.json`, `npm-shrinkwrap.json`
- `requirements*.txt`, `pyproject.toml`
- `pnpm-lock.yaml` and `yarn.lock` are listed as skipped and are not parsed. Direct dependencies still come from `package.json`.

A lockfile pin wins over a `package.json` range. Without `--base`, the working tree is compared with `HEAD`. With `--base <git-ref>`, the comparison uses the merge base of `HEAD` and that ref. A `--base` value that starts with `-` is a usage error. If the checkout is too shallow for `git merge-base`, UltraProbe compares against the fetched base commit instead.

Git, file, URL, and workspace dependencies are listed as skipped and are never fetched.

## Safety

- At most 25 packages per run (`--max-packages` changes the cap). Extra packages are skipped and named in the summary.
- Each archive still uses the extractor caps (entry count, file size, total uncompressed size).
- Packages are scanned one at a time.
- A registry failure for one package is recorded as failed. Findings from the other packages stay in the report.
- `--offline` refuses the command. This mode needs the official registries.

The table, JSON, and SARIF reports include scanned, skipped, and failed counts. `--lang en` and `--lang zh-TW` work as on other supply commands. Exit `1` means a finding at or above `--fail-on` (default `high`). Exit `2` means a usage error, or a registry failure when no finding reached the gate.

## GitHub Action

The composite action accepts `scan-deps`. The default is `false`. When it is `true` on a `pull_request` event, the action fetches the PR base and runs `ultraprobe supply --deps --base <pr base sha>`. If only `GITHUB_BASE_REF` is set, it fetches that branch and compares against `origin/<base_ref>` (or `FETCH_HEAD`). A fetch-depth 1 checkout is deepened when possible so merge-base can run; otherwise the scan compares against the fetched base commit. Other events skip that step.

## 繁體中文

`ultraprobe supply --deps` 只掃描這次變更新增或改版的 npm / PyPI 套件。預設拿工作區對 `HEAD`；加上 `--base` 則對 merge base。鎖定檔的確切版本優先於範圍。git、file、URL、workspace 依賴只回報略過，不會下載。`--offline` 會拒絕執行。說明見上文。
