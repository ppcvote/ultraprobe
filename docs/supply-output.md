# Supply scan JSON and SARIF

`ultraprobe supply <path> -o json` writes one JSON object. `-o sarif` writes SARIF 2.1.0. The default scan is offline. Optional `--explain` may add commentary after the scan is final. It never changes a verdict, a severity, or the finding count.

## JSON

| Field | Meaning |
|-------|---------|
| `version` | UltraProbe version that produced the report |
| `timestamp` | ISO-8601 time of the scan |
| `input.path` | Path given on the command line |
| `items` | Discovered skills, MCP files, packages, or directories |
| `findings` | Normalized findings from UltraProbe and any `--external` scanner |
| `sources` | Whether each scanner ran, was skipped, or errored |
| `verdicts` | Per-item verdict (`dangerous`, `suspicious`, `clean`, `skipped`, `error`) and whether sources agreed |
| `summary` | Item count, finding count, dangerous item count, highest severity |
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

The SARIF log uses `ultraprobe-supply` as the tool name. Each finding is a result whose `level` follows severity: `critical` and `high` are `error`, `medium` is `warning`, `low` and `note` are `note`.

When an explanation is present, the result carries:

- `properties.explanation` — English text when bilingual commentary is available, otherwise the stored explanation
- `properties.explanationZhTW` — Traditional Chinese text, when it differs

The run may also carry `properties.explanations`, the same object as JSON `explanations`, including a skip note.

A skipped or attached explanation does not change SARIF `level`. A dangerous finding stays `error`.
