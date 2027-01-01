# Supply scan JSON and SARIF

`ultraprobe supply <path> -o json` writes one JSON object. `-o sarif` writes SARIF 2.1.0. A path scan is offline. `ultraprobe supply npm:<name>[@version]` and `ultraprobe supply pypi:<name>[==version]` download that published package from the official registry, verify the registry integrity hash, extract it into a temporary directory, and run the same rules. They never install or execute the package. `ultraprobe supply --deps` scans only the packages a git change adds or bumps; see [docs/supply-deps.md](./supply-deps.md). `ultraprobe supply --workflows` scans GitHub Actions `uses:` pins; see [docs/workflows-scan.md](./workflows-scan.md). `ultraprobe supply --precommit` scans pre-commit configs; see [docs/precommit-scan.md](./precommit-scan.md). `ultraprobe supply --all` runs every applicable repo scanner in one pass; see [docs/supply-all.md](./supply-all.md). Optional `--explain` may add commentary after the scan is final. It never changes a verdict, a severity, or the finding count.

## JSON

| Field | Meaning |
|-------|---------|
| `version` | UltraProbe version that produced the report |
| `timestamp` | ISO-8601 time of the scan |
| `input.path` | Path or package spec given on the command line |
| `package` | Present for `npm:` / `pypi:` scans: ecosystem, name, resolved version, filename, and integrity (`algorithm`, `expected`, `actual`, `ok`) |
| `deps` | Present for `--deps` scans: base ref, scanned / skipped / failed packages, and the per-run cap |
| `workflows` | Present for `--workflows` scans: workflow file count, and the base ref when `--base` was used |
| `precommit` | Present for `--precommit` scans: pre-commit file count, and the base ref when `--base` was used |
| `scanners` | Present for `--all` scans: each scanner id, `ran` or `skipped`, skip reason, and file / finding counts |
| `items` | Discovered skills, MCP files, packages, or directories |
| `findings` | Normalized findings from UltraProbe and any `--external` scanner |
| `sources` | Whether each scanner ran, was skipped, or errored |
| `verdicts` | Per-item verdict (`dangerous`, `suspicious`, `clean`, `skipped`, `error`) and whether sources agreed |
| `summary` | Item count, finding count, dangerous item count, highest severity. When a baseline was applied, `summary.baselined` is the matched count and `summary.findings` counts findings that are not baselined |
| `baseline` | Present when `--baseline` ran: `path` and `matched` |
| `findings[].baselined` | `true` when a baseline entry matched that finding |
| `explanations` | Present only when `--explain` ran. See below |

Each finding has `ruleId`, `severity`, `source`, bilingual `title` and `description`, `evidence` (`file`, `line`, `snippet`), `itemId`, and optional `atrIds`. When `--explain` succeeds, `findings[].explanation` holds the report-language commentary for that finding.

### `explanations`

```json
{
  "status": "attached",
  "lang": "zh-TW",
  "items": [
    {
      "itemId": "skill:./my-skill",
      "ruleId": "supply-download-exec",
      "file": "SKILL.md",
      "line": 12,
      "text": {
        "en": "The skill downloads a script and runs it.",
        "zhTW": "此技能會下載腳本並執行。"
      }
    }
  ]
}
```

- `status` is `attached` when usable commentary was merged, or `skipped` when the provider failed, timed out, or returned nothing usable.
- `lang` is the report language (`en` or `zh-TW`).
- `note` is set when `status` is `skipped`. It records a status such as `HTTP 401`, `timeout`, or `network error`, in the report language. The scan outcome is otherwise unchanged.
- `items[].text` stores English and Traditional Chinese. Table output prints the report language.

`--explain` is off by default. When it is off, the JSON object has no `explanations` field.

## SARIF

The SARIF log uses `ultraprobe-supply` as the tool name. Each finding is a result whose `level` follows severity: `critical` and `high` are `error`, `medium` is `warning`, `low` and `note` are `note`. Findings matched by `--baseline` are omitted from SARIF results. See [baseline.md](./baseline.md).

When an explanation is present, the result carries:

- `properties.explanation` — English text when bilingual commentary is available, otherwise the stored explanation
- `properties.explanationZhTW` — Traditional Chinese text, when it differs

The run may also carry `properties.explanations`, the same object as JSON `explanations`, including a skip note. A package scan also carries `properties.package` with the resolved name, version, and integrity result.

## Package scan

`ultraprobe supply npm:left-pad` resolves `latest` from `https://registry.npmjs.org/left-pad`, downloads the tarball from `registry.npmjs.org`, and checks `dist.integrity` (sha512). `ultraprobe supply pypi:requests` reads `https://pypi.org/pypi/requests/json`, prefers a `.tar.gz` sdist, then a `.zip` sdist, then a wheel, downloads from `files.pythonhosted.org`, and checks the sha256 digest.

Only `registry.npmjs.org`, `pypi.org`, and `files.pythonhosted.org` are allowed, over HTTPS. The archive extractor rejects absolute paths, `..`, symlinks, hard links, devices, and oversized trees. Lifecycle scripts in `package.json` (`preinstall`, `install`, `postinstall`, `prepare`) are reported as `supply-package-lifecycle` (medium). A `setup.py` file is reported as `supply-package-setup-py` (low). Existing rules still flag a hook that runs `curl | bash` as high. The scan also compares the package name with a bundled popular-package list and reports `supply-package-typosquat` when the name looks like a popular package and is not itself on that list. That name check is offline. See [docs/supply-deps.md](./supply-deps.md).

The temporary extract directory is removed after the scan.

## 繁體中文

`ultraprobe supply npm:<名稱>` 與 `pypi:<名稱>` 會向官方 registry 下載已發佈套件，核對完整性雜湊，安全解壓後用同一套離線規則掃描。不會安裝或執行套件。JSON 的 `package` 欄位記錄名稱、解析後的版本與完整性結果。掃描也會用內建清單離線比對套件名稱是否近似熱門套件，規則 id 是 `supply-package-typosquat`。

A skipped or attached explanation does not change SARIF `level`. A dangerous finding stays `error`.
