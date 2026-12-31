# Baseline existing findings

Teams can adopt UltraProbe in CI without fixing every existing finding first. A baseline file records the findings you already know about. Later scans still report those findings, count them as **baselined**, and leave them out of the `--fail-on` exit code.

This is separate from `ultraprobe monitor --baseline`, which stores a snapshot so a later monitor run can diff added and resolved items. Monitor does not suppress CI findings.

A clean scan after a baseline is still not proof that a prompt, skill, or MCP server is safe.

## Write and reuse a baseline

```bash
ultraprobe supply ./my-skill --update-baseline
ultraprobe supply ./my-skill --fail-on high
ultraprobe supply --rules --baseline .ultraprobe-baseline.json
ultraprobe supply --workflows --baseline .ultraprobe-baseline.json
ultraprobe supply --precommit --baseline .ultraprobe-baseline.json
ultraprobe supply --mcp-config --offline --baseline .ultraprobe-baseline.json
ultraprobe supply --deps --baseline .ultraprobe-baseline.json
ultraprobe scan -f prompts/system.txt --baseline .ultraprobe-baseline.json
```

`--update-baseline` writes the current findings to `--baseline <file>`, or to `.ultraprobe-baseline.json` when `--baseline` is omitted. A later `supply` or `scan` reads `--baseline <file>` when you pass it. When you omit `--baseline` and `.ultraprobe-baseline.json` is present in the current directory, that file is used.

`--deps`, `--rules`, `--workflows`, `--precommit`, and `--mcp-config` use the same flags.

## Fingerprints

Each finding is matched by a stable fingerprint:

- rule id
- relative path, with `\` normalized to `/`
- SHA-256 of the evidence snippet after Unicode NFC and whitespace collapse

Line numbers are not part of the fingerprint, so inserting a blank line above a finding does not break the match.

A baseline entry never suppresses a finding in a different file or under a different rule, even if a fingerprint string was copied.

## What the reports do

- Table and JSON keep the finding and mark it `baselined`. JSON `summary.baselined` is the count.
- `--fail-on` ignores baselined findings.
- SARIF omits baselined findings. That keeps GitHub code scanning from opening alerts for accepted existing items. Unbaselined findings stay in SARIF as before.

## Safety

- A **critical** finding is baselined only when that entry has a non-empty `reason`. Otherwise UltraProbe warns on stderr and the finding still fails the gate.
- `--update-baseline` writes fingerprints, rule ids, paths, and key names only. It does not write snippets, secret values, or PII values.
- After `--update-baseline`, add a `reason` to every critical entry before you expect CI to pass.

Example entry:

```json
{
  "kind": "ultraprobe-baseline",
  "version": 1,
  "findings": [
    {
      "fingerprint": "supply-download-exec|SKILL.md|<sha256>",
      "ruleId": "supply-download-exec",
      "path": "SKILL.md",
      "reason": "Accepted until the install script is rewritten."
    }
  ]
}
```

`reason` is required for critical findings and optional otherwise.

## GitHub Action

The composite action accepts `baseline` (path, default empty). When the input is set, the action passes `--baseline` to the prompt scan and to `supply --deps`, `--rules`, and `--mcp-config`. When the input is empty, the CLI still loads `.ultraprobe-baseline.json` if that file is in the workspace.

On `pull_request`, and on any event where the pull request base SHA is set, the action does **not** read the baseline from the pull request head. A pull request could otherwise add fingerprints for the findings it introduces. The action loads the baseline from the base commit with `git show`, writes that copy to a temporary file, and passes the temporary file as `--baseline`. The path must be a plain relative path inside the workspace: it must not start with `-`, and it must not contain `..`. If the file does not exist on the base commit, the scan runs with no baseline. The head copy is never used on those events.

If the pull request changes the baseline file, the job summary and the sticky comment say that the baseline file changed and that the base-branch copy was used, and they list how many entries the pull request added.

On `push` and other events without a pull request base SHA, the action keeps the workspace file.

## MCP tools

`scan_prompt`, `scan_supply`, `scan_rules`, `scan_workflows`, `scan_precommit`, `audit_mcp_config`, `scan_package`, and `scan_deps` accept an optional `baseline` path inside the allowed root. They only read the file. They never write or update it. `update_baseline` is refused.

## 繁體中文

既有專案可以先把目前的發現寫進基準檔，再把 UltraProbe 接進 CI，不必先修完每一筆。之後的掃描仍會列出這些發現，標成「已列入基準」，且不列入 `--fail-on` 結束碼。

這和 `ultraprobe monitor --baseline` 不同。Monitor 的基準是快照，用來比對新增與已排除的項目，不會讓 CI 略過發現。

```bash
ultraprobe supply ./my-skill --update-baseline
ultraprobe supply ./my-skill --fail-on high --lang zh-TW
```

`--update-baseline` 會寫入 `--baseline` 指定的檔，或目前目錄的 `.ultraprobe-baseline.json`。之後掃描若沒傳 `--baseline`，而該預設檔存在，就會讀它。`--deps`、`--rules`、`--workflows`、`--precommit`、`--mcp-config` 與 `scan` 使用同一組旗標。

指紋由規則 id、改成正斜線的相對路徑，以及證據片段的雜湊組成，不含行號。同一指紋不能壓過另一個檔案或另一條規則。

表格與 JSON 仍保留該筆發現並標示已列入基準。SARIF 會省略已列入基準的結果，避免 code scanning 為已接受的舊項目開新警示。

嚴重（critical）發現必須在該筆加上非空的 `reason` 才能列入基準；否則會警告，而且閘門仍失敗。基準檔只寫指紋、規則 id、路徑與鍵名，不寫密鑰值或個資原文。

GitHub Action 的 `baseline` 輸入預設為空；有填時會傳給掃描。在 `pull_request` 上，Action 只讀 base commit 的基準檔，不讀 PR 分支上的版本，避免 PR 自己把新發現寫進基準。若這個 PR 改了基準檔，job summary 會註明已改用目標分支版本，並列出新增了幾筆。`push` 等沒有 PR base SHA 的事件仍讀工作區檔案。MCP 工具只能讀基準檔，不能寫入。
