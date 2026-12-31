# GitHub Action job summary and pull request comments

The composite action in `action.yml` always writes a Markdown summary to the job summary (`GITHUB_STEP_SUMMARY`). A reviewer can read the score and the high or critical dependency findings without opening the job log or the code scanning tab.

The Markdown is produced by `ultraprobe report action --from <payload.json> --format markdown`. Package names, rule titles, and other scan fields are treated as untrusted: control characters are stripped, lengths are capped, secret-looking values are redacted, and Markdown plus HTML are escaped.

## Inputs

| Input | Default | Meaning |
|-------|---------|---------|
| `summary-lang` | `en` | Job summary language: `en` or `zh-TW`. Finding titles use the existing translations. |
| `pr-comment` | `false` | On `pull_request`, create or update one sticky comment with the same summary. |

Other inputs are listed in the README Action table.

## Permissions

The job summary needs no extra permission.

`pr-comment: 'true'` needs:

```yaml
permissions:
  contents: read
  pull-requests: write
```

Keep `security-events: write` as well when `upload-sarif` stays `true`.

The action reads `GITHUB_TOKEN` only when `pr-comment` is `true`. Scanner processes run with that variable unset. Commenting calls the GitHub REST API with Node `fetch`. `gh` is not required.

## Fork pull requests

On a `pull_request` from a fork, GitHub gives the workflow a read-only token. The action then skips the sticky comment, writes a notice, and leaves the scan exit code unchanged. If the API returns HTTP 403 or 401, it also skips commenting and does not fail the job.

## Do not use pull_request_target for comments

The action comments only when `GITHUB_EVENT_NAME` is `pull_request`. It refuses `pull_request_target`.

`pull_request_target` runs in the context of the base repository and can receive a write token while the workflow checks out the pull request head. A comment step on that event would mix untrusted fork content with a privileged token. Use `pull_request` instead. Fork pull requests simply skip the comment.

The sticky comment is found by the hidden marker `<!-- ultraprobe-action-summary -->`. Later runs update that comment instead of adding another.

## Example summary

```markdown
## UltraProbe

### Prompt scan

- **Score:** 42 / 100
- **Grade:** D
- **Result:** FAIL (threshold 60)
- **Coverage:** 8/28
- **PII items:** 0
- **Missing defenses:** `role-escape`, `instruction-override`

### Dependency scan

- **Scanned:** 1
- **Skipped:** 1
- **Failed:** 0

| Package | Rule | Severity | Title |
| --- | --- | --- | --- |
| npm:evil@1.0.0 | supply-download-exec | critical | Downloads a script and runs it |

This summary is a scan signal, not a certification. Full results are in the SARIF report.
```

## 繁體中文

Action 每次都會把 Markdown 摘要寫進 job summary。`summary-lang` 可設 `zh-TW`。`pr-comment` 預設關閉；在 `pull_request` 上要留言時，workflow 需要 `pull-requests: write`。來自 fork 的 PR 若 token 唯讀或 API 回 403，會略過留言且不讓工作失敗。不要為了留言改用 `pull_request_target`。
