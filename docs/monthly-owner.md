# Monthly reports for business owners

Keep a separate history directory for each project. Save a scan at least once per month.

```sh
ultraprobe monitor run --history .ultraprobe/history --out .ultraprobe/current.json
ultraprobe report monthly --audience owner --lang zh --format md --out review.md
ultraprobe report monthly --audience owner --lang en --format html --out review.html
```

For a branded copy, add a name, a local image, or both.

```sh
ultraprobe report monthly --audience owner --period 2026-11 --format html --brand-name "Tideleaf Paper" --brand-logo logo.png --out november.html
```

The owner report uses Traditional Chinese and Markdown by default. Use `--history <directory>` to read another monitor history. Logos are embedded as data URLs. Use PNG, JPEG or WebP up to 1 MiB. HTML works offline and starts the technical appendix on a new page when printed. Some Markdown readers hide embedded images.

Without `--period YYYY-MM`, the owner report uses the latest month in the history. It compares the final scan of that month with the final scan of the preceding calendar month. Missing months stay unknown. Check that both scans cover the same scope before sharing.

The comparison considers critical findings first, then high findings, then the total excluding notes. The first count that changed determines the direction. The brief groups related items and shows up to three actions in severity order. Time estimates cover the first review of one example. The appendix includes every current finding, including notes, and items no longer detected. A changed path or line can change a finding’s identity.

Review the findings and file paths before sharing. This automated draft needs human review. It provides no certification or guarantee of complete detection.

Omit `--audience owner` and branding flags for the standard report, including JSON output.

For an optional Connectivity health section, [save an outage check](outage.md) and pass `--outage outage.json` with `--audience owner`. Use a check from the same project and UTC month. The report stays offline and omits the section without this option.
