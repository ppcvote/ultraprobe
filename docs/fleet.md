# Monthly checks for multiple clients

Use a private working directory outside the projects. Run `ultraprobe fleet init` once, then edit `fleet.json`. To keep a different config, pass `--config path` on every command. Use one working directory per fleet.

```json
{
  "clients": [
    { "id": "fern-01", "name": "Moonfern Stationery", "root": "./sites/fern", "lang": "en", "exclude": ["fixtures"] },
    { "id": "pine-02", "name": "星松紙舖", "root": "./sites/pine", "lang": "zh-TW", "exclude": [] }
  ]
}
```

Use stable, unique IDs and separate local folders. Paths in `root` are relative to the config. Exclusions are project-relative files or directories using monitor matching. On Windows use `/` or double each backslash in JSON. CLI file arguments are relative to your current directory.

```sh
ultraprobe fleet run --month 2026-12
ultraprobe fleet review --month 2026-12 --export review-dec.json
```

Keep the review file private. Edit only `decision` and `reason` for each item. For example, set `"decision": "false-positive"` and `"reason": "The example is quoted in a training note."`. Use `confirmed` (屬實), `pending` (待確認) or `false-positive` (誤報). Either language works. Leave both fields blank to defer. Pending items stay in the queue. Scan notes with severity `note` do not enter the queue.

```sh
ultraprobe fleet review --month 2026-12 --import review-dec.json
ultraprobe fleet report --month 2026-12 --brand-name "Moonink Studio" --brand-color "#176555"
ultraprobe fleet status --month 2026-12
ultraprobe fleet status --month 2026-12 --format json --out status-dec.json
ultraprobe fleet status --month 2026-12 --lang zh --format html --out status-dec.html
```

- Share only the checked [owner report](monthly-owner.md) at `.ultraprobe/fleet/<id>/2026-12.html` with that client. The adjacent JSON history, review queue and status page are private. Optional `--brand-logo logo.png` embeds a local PNG, JPEG or WebP up to 1 MiB. Review changes invalidate that client's draft. Run `report` again.
- Checks use the offline monitor. A failed client gives `run` or `report` exit code 1. Other clients continue. Fix the failed folder and repeat `run` to resume. Use `--force` to rescan even completed clients. Export again to a new file after rescanning. Run one command at a time. The month selects the reporting period. The actual scan time stays in history.
- Repeat with `2027-01` and new export filenames. The queue groups identical hits by client, rule, file and source line, even when line numbers shift. It carries decisions from the preceding month only when the source still matches and severity has not increased. File-wide checks compare the whole file. CRLF and LF match. The displayed context is clipped and redacted, so check the source before deciding. Hidden and oversized sources without a digest require fresh review.
- High+ counts high and critical findings after excluding false positives. New high+ counts entries absent from the previous month's high+ set. Change is the net difference. Missing comparisons appear as `?` or JSON `null`.
