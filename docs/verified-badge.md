# UltraProbe Verified badge (specification)

This document specifies an **UltraProbe Verified** program for skill and MCP authors, and the files `ultraprobe badge` writes today. It is a **spec only**. Running the CLI does not enrol a project in a registry, and a badge is not a warranty.

## What the CLI generates

```bash
ultraprobe badge scan.json supply.json --exposure exposure.json --out-dir .
```

Writes, offline, with no network:

| File | Contents |
|------|----------|
| `ultraprobe-badge.svg` | Shields-style SVG: label `ultraprobe`, message `{grade} {YYYY-MM-DD}` |
| `ultraprobe-attestation.json` | Hash of scanned inputs, tool version, rules version, score, grade, timestamp |

`--stdout` prints the SVG only. `--timestamp` and `--date` make the badge reproducible in CI.

The SVG is self-contained: no external stylesheet, font file, or image URL.

### Attestation fields

```json
{
  "schema": "ultraprobe.attestation.v1",
  "tool": "ultraprobe",
  "toolVersion": "2.3.0",
  "rulesVersion": "score-1.0.0",
  "score": 82,
  "grade": "B",
  "timestamp": "2026-12-30T00:00:00.000Z",
  "date": "2026-12-30",
  "inputs": [{ "path": "scan.json", "sha256": "..." }],
  "inputsHash": "...",
  "scoreReportHash": "...",
  "disclaimer": { "en": "...", "zhTW": "..." }
}
```

- `inputs[].sha256` is the SHA-256 of each results (and exposure) file as read.
- `inputsHash` is the SHA-256 of those hex digests, sorted, joined by newlines.
- `scoreReportHash` is the SHA-256 of the canonical score JSON for the same run.
- Anyone can re-run `ultraprobe score` and `ultraprobe badge` on the same files and versions and compare hashes.

The badge date is the UTC date of the timestamp unless `--date` is set.

## Program criteria (spec) — draft v0

These pass thresholds are **draft v0**. They may change before any listing program launches.

A skill or MCP listing MAY display **UltraProbe Verified** only when all of the following hold.

### What must pass

1. **Prompt / tool-description scan.** Every shipped system prompt and every MCP tool description is scanned with `ultraprobe scan`. Each scan score is at least **60**, and no `critical` defense vector is missing (`data-leakage`, `indirect-injection`, `transaction-guardrails`, `code-execution-guard`, `agent-identity-scope`).
2. **Supply scan.** The skill folder, MCP server tree, or package folder is scanned with `ultraprobe supply`. The supply gate `--fail-on high` exits 0: no high or critical supply finding.
3. **Risk score.** `ultraprobe score` on those JSON reports, with an exposure file that attests shell, network, credentials, MCP count, pin status, guard, and CI scanning, yields grade **B or better** (score ≥ 75).
4. **Pins.** Direct skill, MCP, and package versions that the listing tells users to install are pinned. `"unpinnedDependencies": false` is attested only when that is true.
5. **Attestation published.** The listing links the SVG and the attestation JSON produced from the same inputs.

Optional external scanners may be included in the supply JSON. They can only add findings or agreement weight; they cannot raise the score by clearing an UltraProbe finding.

### Re-verification on change

Re-run the scans, the score, and the badge when any of these change:

- prompt text or tool descriptions
- skill, MCP, or package files
- pinned versions or lockfiles
- declared exposure or controls
- UltraProbe tool version or `rulesVersion`

The previous attestation is stale when `inputsHash`, `toolVersion`, or `rulesVersion` no longer matches the published files. A stale badge MUST be removed or replaced.

### Revocation

A verification is revoked, and the author MUST take the badge down, when:

- a re-scan fails any “must pass” rule above
- the published attestation hash does not match the published inputs
- a critical or high supply finding is confirmed after listing
- the author cannot reproduce the attestation from the published inputs
- the listing claims certification, insurance, or a safety guarantee based on the badge

Revocation is a listing rule. This repository does not operate a revocation server.

## What the badge is not

- Not a guarantee that a model will follow the prompt.
- Not an actuarial or insurance rating.
- Not proof that undeclared exposure is absent.
- Not a substitute for runtime guards, MCP review, or dynamic red-teaming.

## 中文摘要

`ultraprobe badge` 在本機產生自含 SVG 徽章（等級與日期）以及 JSON 證明檔（輸入雜湊、工具版本、規則版本、分數、時間戳）。「UltraProbe Verified」門檻目前為 **draft v0** 規格：須通過提示詞掃描、供應鏈閘門與風險分數門檻；輸入或版本變更須重驗；不符或無法重現即撤銷。徽章不是安全保證。
