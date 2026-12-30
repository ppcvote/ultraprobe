# UltraProbe risk score

`ultraprobe score` turns one or more UltraProbe JSON reports into a single **0–100 risk score** (higher = safer) and a letter grade **A–F**. The same inputs always produce the same score, ledger, and grade. The command is offline, uses no model, and has no runtime dependency beyond Node.js.

This document is the method. It is **not a guarantee**, **not an actuarial rating**, and **not a substitute for a human review**.

## Who it is for

- **Developers** use the ledger to see which finding or factor moved the score, then re-scan after a fix.
- **Insurance underwriters** use the underwriting summary: key exposures, controls in place, and recommended controls. The number is a structured reading of the supplied evidence, not a probability of loss.

## Inputs

```bash
ultraprobe scan -f system-prompt.txt -o json > scan.json
ultraprobe supply ./my-skill -o json > supply.json

ultraprobe score scan.json supply.json --exposure exposure.json
ultraprobe score scan.json -o json --timestamp 2026-12-30T00:00:00.000Z
```

Recognised JSON shapes (consumed generically, so later supply fields are ignored unless they match):

| Shape | How it is recognised | What is scored |
|-------|----------------------|----------------|
| Scan report | `defense.checks` or a defense result with `checks` | Each undefended check; PII types if present |
| Supply report | `findings` plus `items`, `verdicts`, `summary`, or `input` | Each finding; MCP item count |
| Findings list | `{ "findings": [ ... ] }` or an array of finding objects | Each finding |
| Exposure file | object with `shell`, `network`, `credentials`, `mcpServers`, `unpinnedDependencies`, `guard`, `ciScanning` | Factors only |

URL / AVS results inside a scan report are noted and **not** used. A high visibility score is not a security control.

Unknown JSON is skipped with a note. If nothing recognisable remains, the command exits 2.

## Formula

Start at **100**. Apply every ledger line. Clamp the result to 0–100. Round only where this document says so.

### 1. Findings

Each distinct finding deducts a base amount by severity:

| Severity | Base deduction |
|----------|----------------|
| critical | 12 |
| high | 6 |
| medium | 3 |
| low | 1 |

A scan check marked `lowConfidence` deducts half the base, minimum 1.

Findings are identified by source, rule id, item, results-file path, file, and line. The same identity from the same source is counted once. Pathless `-p` / `--stdin` scan reports stay distinct because the results-file path is part of the id.

Known defense-vector ids use catalog severity from `VECTOR_META`, not the severity field in the report JSON.

### 2. Independent sources agreeing

Findings are grouped by agreement key:

- supply `itemId` when present
- otherwise file + line + rule id
- scan checks group by check id
- PII groups by type

If **two** distinct `source` values appear in a group, add `round(base × 0.25)` using the catalog/base severity of the highest-severity finding in the group (low-confidence half-weight is not applied to this extra). If **three or more** sources agree, add `round(base × 0.50)`. One source never gets this extra weight. Duplicate copies of the same input file (same SHA-256) do not double inferred MCP counts.

### 3. Finding cap

Finding and agreement deductions together cannot exceed **80**. If they would, a cap line refunds the excess so exposure factors still move the score.

### 4. Exposure factors

Declared values (CLI flags or `--exposure`) win. Otherwise the scorer infers what it can from the reports. Anything still unknown stays `unknown`.

| Factor | Deduction when true / present | Notes |
|--------|-------------------------------|--------|
| Shell or code execution | 8 | `--shell` / `--no-shell` |
| Network access | 6 | `--network` / `--no-network` |
| Credential access | 10 | `--credentials` / `--no-credentials` |
| MCP servers | 2 each, cap 10 | `--mcp-servers N`; inferred from supply items of kind `mcp` |
| Unpinned dependencies | 6 | `--unpinned` / `--no-unpinned` |
| Shell, network, or credentials undeclared | 5 once | Ledger label: `unknown exposure, declare to remove`. Applied when any of the three is still `unknown`. Declare the factors to drop this line. |

Exposure comes only from **declared** factors (CLI flags or an exposure file) or **detected capabilities** (supply / generic findings that show shell, network, credential, MCP, or unpinned behaviour, MCP items in a supply report, or an API key found by PII scan). A missing prompt-defense check does **not** imply shell, network, or credential access. Inference never treats a control as present.

### 5. Controls

| Control | Effect |
|---------|--------|
| Guard / runtime protection present (`--guard`) | **+4** |
| Guard absent or not attested | **−6** |
| CI scanning present (`--ci-scanning`) | **+3** |
| CI scanning absent or not attested | **−4** |

Credits can push the raw total above 100; the clamp line brings it back to 100.

### 6. Grades

Same bands as the rest of UltraProbe:

| Grade | Score |
|-------|--------|
| A | 90–100 |
| B | 75–89 |
| C | 60–74 |
| D | 45–59 |
| E | 30–44 |
| F | 0–29 |

Default `--threshold` is 60: exit 0 at or above, 1 below, 2 on usage or read errors.

## Traceability

The JSON report (`schema: ultraprobe.score.v1`) contains:

- `ledger`: every deduction and credit, with `kind` (`finding`, `agreement`, `exposure`, `control`, `cap`, `clamp`), signed `points`, and a bilingual `reason`
- `findings`: the normalised findings that were scored
- `exposure` and `exposureOrigin` (`declared`, `inferred`, or `unknown`)
- `inputs`: path, SHA-256 of the file bytes, and recognised kind
- `underwriting`: key exposures, controls in place, recommended controls
- `disclaimer`

The sum of `ledger[].points` plus 100 equals `score` after the clamp line.

Human output prints English and Traditional Chinese, including an **Underwriting summary** / **核保摘要** section. `--lang en` or `--lang zh-TW` prints one language. `-o json` prints the machine report.

## Exposure file

```json
{
  "shell": false,
  "network": true,
  "credentials": false,
  "mcpServers": 2,
  "unpinnedDependencies": true,
  "guard": true,
  "ciScanning": true
}
```

Each boolean may also be `"unknown"`. CLI flags override the file.

## Limits

- The score only sees the JSON you pass in. It does not re-scan prompts, skills, or MCP servers.
- Pattern-based scans can miss a defense or flag a benign line. The score inherits those misses and false positives.
- Agreement weight needs independent `source` names. Two copies of the same scan are one source.
- Undeclared exposure is treated cautiously, not as safe. The −5 line is labelled `unknown exposure, declare to remove`.
- Runtime behaviour, model choice, and incident history are out of scope.
- Changing `score-1.0.0` constants changes scores. Pin the UltraProbe version in CI.
- **Not a guarantee. Not actuarial. Not a certification by itself.** The optional badge records what was scored; it does not prove the deployment is safe. See [verified-badge.md](./verified-badge.md).

## 中文摘要

`ultraprobe score` 讀取掃描或供應鏈 JSON，以固定公式算出 0–100 分（越高越安全）與 A–F 等級。每一分扣減或加回都寫在明細裡，對應某項發現或曝險因子。輸出含英文與繁體中文報告，以及核保摘要（主要曝險、既有控制、建議控制）。此分數不是保證，也不是精算結果。
