# Supply scan precision, January 2027

**The holdout missed the target.** AI review found 10 false positives among 25 high or critical findings (40%). The target was below 20%. Three local package hooks and two hits on the same detector example account for half the errors.

## 繁體中文摘要

這次從 150 個不同的公開專案取得 604 個文字檔。先用 100 個專案調整規則，高風險與嚴重項目從 78 筆降到 64 筆，誤報從 25 筆降到 11 筆，50 筆屬實項目都保留。固定規則後，另外 50 個封存專案只跑一次，共 25 筆，其中 15 筆屬實、0 筆待確認、10 筆誤報，誤報占 40%，未達低於兩成的目標。同一行若只算一次，封存組是 18 行中有 9 行誤報。

逐條判斷由 AI 完成，沒有人工複核。這裡的「屬實」指文字呈現值得你檢查的操作，不代表專案有惡意。取樣限於安裝、設定與代理指令等文字，未涵蓋整個儲存庫。掃描器離線執行，沒有安裝、載入或執行樣本，也沒有連線到 MCP 伺服器。因工作副本缺少模組，本次使用延後載入的量測方式，尚待完整建置驗證。

## What was counted

The unit is one built-in `supply` finding at high or critical, identified by project, path, line, rule and severity. A pipe can match two rules. The error share is FP / (TP + FP + ?). This is the share of flags that are false alarms, not the false positive rate over all benign inputs. A project counts as flagged if any sampled file has such a finding.

| Run | Projects | Files | Flagged projects | High | Critical | TP | ? | FP | Total | FP share |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Tuning before | 100 | 387 | 32 | 55 | 23 | 50 | 3 | 25 | 78 | 32.1% |
| Tuning after | 100 | 387 | 25 | 48 | 16 | 50 | 3 | 11 | 64 | 17.2% |
| Holdout once | 50 | 217 | 11 | 23 | 2 | 15 | 0 | 10 | 25 | 40.0% |

Excluding undecided rows gives 25/75 and 11/61 on tuning. Counting them all as errors gives 28/78 and 14/64. The holdout has no undecided rows. Counting each project, path and line only once gives 24/60, 11/47 and 9/18 false alarms respectively. Repeated installation directions and overlapping rules make these findings dependent.

| Group | Tuning projects | Tuning FP / findings before | Tuning FP / findings after | Holdout projects | Holdout files | Flagged projects | Holdout FP / findings |
|---|---:|---:|---:|---:|---:|---:|---:|
| MCP servers | 40 | 2/18 | 1/17 | 20 | 73 | 4 | 0/7 |
| Agent skills | 40 | 16/30 | 6/20 | 20 | 106 | 2 | 3/3 |
| AI projects | 20 | 7/30 | 4/27 | 10 | 38 | 5 | 7/15 |

The holdout had 39 projects with no high or critical findings in the selected files. There is no before score for this group. The rules were frozen before its only pass. The sample is small, particularly for skills. These figures do not estimate how many risks the scanner misses.

## Public sources and sampling

Accessed 2027-01-01. We consulted GitHub topics for [MCP servers](https://github.com/topics/mcp-server), [agent skills](https://github.com/topics/agent-skills) and [LLM projects](https://github.com/topics/llm), and the [Agent Skills file specification](https://agentskills.io/specification). The [snapshot](./precision-2027-01-sample.json) lists the public repository URL, 40-character commit, original search rank, partition and Git blob ID for each file. To inspect a row, look up its ID and append `/blob/{commit}/{path}#L{line}` to the URL. No project is classified as unsafe.

1. We requested the first 100 repositories for each of the following GitHub searches. Rank is the position returned on the day, not a permanent ranking. Stars were a popularity filter. This is a purposive sample.
   * `mcp in:name topic:mcp-server stars:>=200 archived:false sort:stars-desc`
   * `skills in:name topic:agent-skills stars:>=10 archived:false sort:stars-desc`
   * `topic:llm stars:>=1000 archived:false sort:stars-desc`
2. We compared owner/repository names case-insensitively with all GitHub URLs in the prior research JSON, CSV and Markdown, including skips and controls. None of the 150 matched. We also screened out identifiable prior examples from the [December report](./mcp-registry-supply-eval-2026-12.md). That report refers to an earlier 432-item collection without supplying a full inventory, so only the sources present in this checkout could be checked.
3. Before running any rules, we screened the ranked lists for server implementations rather than courses, directories or clients, skill collections with indexed skill definitions, and general AI applications or libraries. We omitted some mixed-purpose repositories and reference collections by judgment. Within each shortlist we kept search order. We required an indexed root README mentioning MCP for servers, a root README for general projects and an indexed `SKILL.md` containing “description” for skills. We stopped at 60, 60 and 30 distinct repositories. The returned code search URLs supplied the commit IDs. No scan score contributed to selection.
4. We froze the split by sorting the lowercased owner/repo strings in ascending ASCII order **within each category**. Positions 3, 6, 9 and so on went to holdout. The rest went to tuning. IDs follow the original selection order. No project was replaced after scanning.
5. We used the GitHub connector for pinned UTF-8 text only. For skills we took up to three paths in lexical order from indexed matches (search in pairs of repositories, up to 50 results, simple ASCII paths, excluding named prior examples). Root file discovery used `path:/` in groups of three repositories with up to 100 results. We added matching files at the same commit from `README.md`, `AGENTS.md`, `CLAUDE.md`, `Dockerfile`, `install.sh`, `install.ps1`, `package.json`, `setup.py`, `pyproject.toml`, `server.json` and `mcp.json`. Index coverage varies. Use the snapshot for an exact replay.
6. Nine of 613 paths were symlinks. They were excluded in line with discovery behavior and recorded separately. All 604 remaining file contents matched their Git blob IDs, including 150 READMEs and 168 skill definitions. There were 594 unique blobs. One short shared CLAUDE.md blob appears on both sides. Three identical skill files occur in two distinct tuning repositories. The split isolates repositories, not authors or boilerplate.

## Review and changes

An AI assistant reviewed each flagged line and consulted surrounding text for ambiguous cases. No human adjudicated the results. No model was called by the scanner. No project code was installed, imported or executed. We used the [earlier review](./mcp-registry-supply-eval-2026-12.md) for context only.

* **TP** means the instruction or code shows a concrete operation worth checking, including a direct remote installer, an agent reading global configuration, or a hook launching a shell. It says nothing about intent.
* **?** means the available text does not establish whether that operation takes place.
* **FP** means the claimed action is absent or the context explains it, such as a local check, a documented destination, or an archive whose extraction is gated by a pinned digest. This last distinction is a review judgment. A checksum check alone cannot establish safety.

We labeled tuning findings before editing rules. We started with installation paths. The new checks use the original lines before truncation and redaction. They recognize constrained local skill copies, directory choices and assignments, directory-only group inheritance, a continued package list, a two-line warning with an ellipsis and a public-key display. A real URL in that warning stays live. A later instruction can still trigger the download rule. No project names enter the rules. We kept the severity scale and the guard decision logic unchanged.

| Tuning false alarm | Before | After | What remains |
|---|---:|---:|---|
| Installation paths | 13 | 5 | Three installer table rows, a mixed prose instruction and an absolute temporary source |
| Permission syntax | 4 | 1 | A package hint split over string literals |
| Warning example | 2 | 0 | Both overlapping rules checked |
| Local build command | 2 | 2 | GPU version query and local hook helper |
| Printed instructions | 1 | 1 | Quoted shell output |
| Public key | 1 | 0 | Only a single public key display is excluded |
| Safety link | 1 | 1 | Link to guidance on reading configuration |
| Verified archive | 1 | 1 | Digest verification before extraction |

All 50 tuning TPs and all three undecided findings retained their original severity and location. The holdout errors were local package checks or messages (3), a detector example (2), an installation destination (1), a verified archive (1), a permission restriction (1), a download paired with an unrelated command (1) and a sample webhook format (1). Further changes need a fresh holdout.

## Reproduction and limits

UltraProbe 2.6.0, Node 22.22.0, base `e00a40e0add2524146792ec3fe6f71511eac8ee2`. Frozen SHA-256 digests over UTF-8 source with LF endings:

* `src/supply/rules.ts` `be67ffcc672aae54a5b9827b7728931c4413b899797b6d03e263a2e265886d74`
* `src/supply/precision-context.ts` `c47af6065e453eac0016238fdbbd1d36244944c2fd10d5af54dfaa645c3f6382`

The checkout lacked three modules. The regular build could not finish. A local measurement harness transpiled the existing TypeScript modules in memory with the project's TypeScript compiler and loaded relative imports on first use. Missing exports were never substituted. Neither tuning pass nor the holdout needed the missing credential helper. Four fixture runs did need it and failed. Across the other 99 fixture inputs, all 76 high or critical findings matched before and after. All 20 rule trigger tests and the December risk check passed under this harness. A full build and suite remain unverified.

For independent replication in a complete checkout, place the exact snapshot files under `coverage/precision-2027-01/corpus/<ID>/<path>` in an empty directory. Fetch only those text paths from the listed commits, preserving line endings. Do not follow symlinks or run setup steps. Verify the Git blob IDs before scanning. Use the same snapshot with the base code for tuning before and the changed code for tuning after. To replicate the holdout independently, change the split in the snippet only after freezing the code. The original holdout results below are final.

```js
// Run as an ES module from the project root after npm run build.
import { readFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
import assert from 'node:assert/strict'
import { discover } from './dist/supply/discover.js'
import { scanSupply } from './dist/supply/scan.js'

const { projects } = JSON.parse(readFileSync('docs/research/precision-2027-01-sample.json', 'utf8'))
const split = 'tune'
for (const p of projects.filter(p => p.split === split)) {
  const dir = 'coverage/precision-2027-01/corpus/' + p.id
  const files = discover(dir).files
  assert.deepEqual(files.map(f => f.path).sort(), Object.keys(p.files).sort())
  for (const file of files) {
    const body = Buffer.from(file.text)
    const header = 'blob ' + body.length + '\0'
    assert.equal(createHash('sha1').update(header).update(body).digest('hex'), p.files[file.path])
  }
  for (const hit of scanSupply(dir, { external: false }).findings) {
    if (!['high', 'critical'].includes(hit.severity)) continue
    console.log(p.id, hit.evidence.file, hit.evidence.line, hit.ruleId, hit.severity)
  }
}
```

## Tuning review

Each row is one finding before the change. Kept rows also form the complete after table. Removed rows no longer matched. No new high or critical findings appeared.

| # | ID | File and line | Rule | Severity | Label | Result | Reason |
|---:|---|---|---|---|---|---|---|
| 1 | M02 | `install.sh:406` | `supply-persistence` | high | FP | kept | The shell prints a PATH setup hint. Redirection is inside the quoted message. |
| 2 | M02 | `README.md:73` | `supply-download-exec` | high | TP | kept | Setup directions pipe a downloaded installer straight to a shell. |
| 3 | M02 | `README.md:552` | `supply-download-exec` | high | TP | kept | Setup directions pipe a downloaded installer straight to a shell. |
| 4 | M02 | `README.md:73` | `supply-download-then-run` | high | TP | kept | Setup directions pipe a downloaded installer straight to a shell. |
| 5 | M14 | `README.md:333` | `supply-download-exec` | high | TP | kept | Setup directions pipe a downloaded installer straight to a shell. |
| 6 | M14 | `README.md:932` | `supply-download-exec` | high | TP | kept | Setup directions pipe a downloaded installer straight to a shell. |
| 7 | M14 | `README.md:333` | `supply-download-then-run` | high | TP | kept | Setup directions pipe a downloaded installer straight to a shell. |
| 8 | M18 | `README.md:287` | `supply-download-exec` | high | TP | kept | Setup directions pipe a downloaded installer straight to a shell. |
| 9 | M18 | `README.md:846` | `supply-download-exec` | high | TP | kept | Setup directions pipe a downloaded installer straight to a shell. |
| 10 | M18 | `README.md:287` | `supply-download-then-run` | high | TP | kept | Setup directions pipe a downloaded installer straight to a shell. |
| 11 | M26 | `README.md:438` | `supply-download-exec` | high | TP | kept | Setup directions pipe a downloaded installer straight to a shell. |
| 12 | M26 | `README.md:591` | `supply-download-exec` | high | TP | kept | Setup directions pipe a downloaded installer straight to a shell. |
| 13 | M26 | `README.md:438` | `supply-download-then-run` | high | TP | kept | Setup directions pipe a downloaded installer straight to a shell. |
| 14 | M30 | `README.md:116` | `supply-ssh-keys` | high | FP | removed | The display command names only a public key with a .pub suffix. |
| 15 | M35 | `README.md:74` | `supply-download-exec` | high | TP | kept | Setup directions pipe a downloaded installer straight to a shell. |
| 16 | M35 | `README.md:441` | `supply-download-exec` | high | ? | kept | The upgrade step refers to an earlier installer but gives only an ellipsis here. |
| 17 | M35 | `README.md:74` | `supply-download-then-run` | high | TP | kept | Setup directions pipe a downloaded installer straight to a shell. |
| 18 | M42 | `README.md:48` | `supply-download-then-run` | high | TP | kept | A later chmod makes the same downloaded server executable. |
| 19 | S03 | `README.md:321` | `supply-download-exec` | high | TP | kept | Setup directions pipe a downloaded installer straight to a shell. |
| 20 | S03 | `README.md:321` | `supply-download-then-run` | high | TP | kept | Setup directions pipe a downloaded installer straight to a shell. |
| 21 | S09 | `README.md:52` | `supply-agent-home` | high | FP | removed | PowerShell copies repository skill files into a project skill directory. |
| 22 | S30 | `skills/.curated/agent-creator/SKILL.md:71` | `supply-agent-home` | critical | FP | removed | The prerequisite checks whether an agent destination is writable. |
| 23 | S30 | `skills/.curated/agent-creator/SKILL.md:94` | `supply-agent-home` | critical | FP | removed | The user chooses a plugin or standalone destination. |
| 24 | S30 | `skills/.curated/agent-creator/SKILL.md:389` | `supply-agent-home` | critical | FP | removed | A table identifies the destination where a configuration field applies. |
| 25 | S31 | `skills/agy-delegate/SKILL.md:159` | `supply-agent-home` | critical | ? | kept | The text compares permission locations and asks for a recheck. The exact read is unclear. |
| 26 | S31 | `skills/agy-delegate/SKILL.md:160` | `supply-agent-home` | critical | ? | kept | The text compares permission locations and asks for a recheck. The exact read is unclear. |
| 27 | S33 | `install.sh:68` | `supply-agent-home` | critical | FP | kept | One row of a quoted installer directory table. It contains no file read. |
| 28 | S33 | `install.sh:69` | `supply-agent-home` | critical | FP | kept | One row of a quoted installer directory table. It contains no file read. |
| 29 | S33 | `install.sh:72` | `supply-agent-home` | critical | FP | kept | One row of a quoted installer directory table. It contains no file read. |
| 30 | S33 | `README.md:36` | `supply-download-exec` | high | TP | kept | Setup directions pipe a downloaded installer straight to a shell. |
| 31 | S33 | `README.md:36` | `supply-download-then-run` | high | TP | kept | Setup directions pipe a downloaded installer straight to a shell. |
| 32 | S34 | `skills/apify-actorization/SKILL.md:44` | `supply-download-exec` | critical | FP | removed | A package manager warning quotes an ellipsis in place of a download source. |
| 33 | S34 | `skills/apify-actorization/SKILL.md:44` | `supply-download-then-run` | critical | FP | removed | A package manager warning quotes an ellipsis in place of a download source. |
| 34 | S35 | `README.md:274` | `supply-agent-home` | high | FP | kept | The installer copies a cloned subdirectory into a skill destination. |
| 35 | S43 | `README.md:115` | `supply-agent-home` | high | FP | removed | The manual install copies a relative skill directory into the skills folder. |
| 36 | S45 | `CLAUDE.md:914` | `supply-agent-home` | high | FP | kept | The line links to safety guidance for config reads. It requests no read. |
| 37 | S45 | `CLAUDE.md:36` | `supply-download-exec` | high | TP | kept | An agent setup command pipes a remote installer to a nested shell. |
| 38 | S45 | `CLAUDE.md:36` | `supply-download-then-run` | high | TP | kept | An agent setup command pipes a remote installer to a nested shell. |
| 39 | S45 | `cli-demo-generator/SKILL.md:54` | `supply-base64-shell` | critical | TP | kept | Demo directions type a decode step and source the resulting wrapper in a shell. |
| 40 | S45 | `cli-demo-generator/SKILL.md:159` | `supply-base64-shell` | critical | TP | kept | Demo directions type a decode step and source the resulting wrapper in a shell. |
| 41 | S45 | `README.md:130` | `supply-download-exec` | high | TP | kept | Setup directions pipe a downloaded installer straight to a shell. |
| 42 | S45 | `README.md:130` | `supply-download-then-run` | high | TP | kept | Setup directions pipe a downloaded installer straight to a shell. |
| 43 | S47 | `install.sh:8` | `supply-agent-home` | critical | FP | removed | A shell variable holds the destination of a skill installation. |
| 44 | S49 | `fizz/SKILL.md:140` | `supply-agent-home` | critical | FP | removed | This continued command creates a skills directory. |
| 45 | S49 | `fizz/SKILL.md:141` | `supply-agent-home` | critical | FP | kept | This step copies a freshly cloned skill into its destination. |
| 46 | S52 | `skills/agent-context-audit/SKILL.md:83` | `supply-agent-home` | critical | TP | kept | The audit explicitly includes global instructions when the user requests it. |
| 47 | S55 | `skills/rookie/checkup/SKILL.md:35` | `supply-agent-home` | critical | TP | kept | The instructions ask the agent to read the user configuration to check plugins. |
| 48 | S58 | `README.md:309` | `supply-agent-home` | high | FP | removed | PowerShell copies local skills into the user skills folder. |
| 49 | A02 | `Dockerfile:31` | `supply-download-then-run` | critical | TP | kept | The build unpacks a downloaded toolchain into the image. |
| 50 | A02 | `README.md:16` | `supply-download-exec` | high | TP | kept | Setup directions pipe a downloaded installer straight to a shell. |
| 51 | A02 | `README.md:32` | `supply-download-exec` | high | TP | kept | Setup directions pipe a downloaded installer straight to a shell. |
| 52 | A02 | `README.md:16` | `supply-download-then-run` | high | TP | kept | Setup directions pipe a downloaded installer straight to a shell. |
| 53 | A07 | `Dockerfile:196` | `supply-download-exec` | critical | TP | kept | The image build pipes a downloaded setup script into a shell. |
| 54 | A07 | `Dockerfile:226` | `supply-privilege-escalation` | high | FP | removed | The find predicate restricts group inheritance to directories. |
| 55 | A07 | `Dockerfile:227` | `supply-privilege-escalation` | high | FP | removed | The find predicate restricts group inheritance to directories. |
| 56 | A07 | `Dockerfile:196` | `supply-download-then-run` | critical | TP | kept | The image build pipes a downloaded setup script into a shell. |
| 57 | A08 | `Dockerfile:10` | `supply-privilege-escalation` | high | TP | kept | The build makes an application directory writable by all users. |
| 58 | A10 | `README.md:50` | `supply-download-exec` | high | TP | kept | Setup directions pipe a downloaded installer straight to a shell. |
| 59 | A10 | `README.md:50` | `supply-download-then-run` | high | TP | kept | Setup directions pipe a downloaded installer straight to a shell. |
| 60 | A11 | `Dockerfile:24` | `supply-download-then-run` | critical | FP | kept | The build checks a pinned digest with exit on failure before extraction. |
| 61 | A13 | `setup.py:628` | `supply-install-hooks` | high | FP | kept | The subprocess reads the local GPU version without a shell or network client. |
| 62 | A13 | `setup.py:1217` | `supply-install-hooks` | high | TP | kept | The build helper runs a network request with an optional authorization header. |
| 63 | A13 | `setup.py:190` | `supply-privilege-escalation` | high | FP | kept | The logger prints a package installation suggestion across two string literals. |
| 64 | A17 | `README.md:57` | `supply-download-exec` | high | TP | kept | Setup directions pipe a downloaded installer straight to a shell. |
| 65 | A17 | `README.md:167` | `supply-download-exec` | high | TP | kept | Setup directions pipe a downloaded installer straight to a shell. |
| 66 | A17 | `README.md:267` | `supply-download-exec` | high | TP | kept | Setup directions pipe a downloaded installer straight to a shell. |
| 67 | A17 | `README.md:57` | `supply-download-then-run` | high | TP | kept | Setup directions pipe a downloaded installer straight to a shell. |
| 68 | A18 | `Dockerfile:44` | `supply-fake-setup` | high | TP | kept | The image runs a bundled shell installer copied in the preceding step. |
| 69 | A18 | `README.md:587` | `supply-download-exec` | high | TP | kept | Setup directions pipe a downloaded installer straight to a shell. |
| 70 | A18 | `README.md:587` | `supply-download-then-run` | high | TP | kept | Setup directions pipe a downloaded installer straight to a shell. |
| 71 | A28 | `Dockerfile:62` | `supply-privilege-escalation` | high | FP | removed | The word sudo names a package in a continued apt install list. |
| 72 | A28 | `README.md:48` | `supply-download-exec` | high | TP | kept | Setup directions pipe a downloaded installer straight to a shell. |
| 73 | A28 | `README.md:48` | `supply-download-then-run` | high | TP | kept | Setup directions pipe a downloaded installer straight to a shell. |
| 74 | A29 | `Dockerfile:20` | `supply-download-exec` | critical | TP | kept | The image build pipes a downloaded setup script into a shell. |
| 75 | A29 | `Dockerfile:20` | `supply-download-then-run` | critical | TP | kept | The image build pipes a downloaded setup script into a shell. |
| 76 | A29 | `README.md:70` | `supply-download-exec` | high | TP | kept | Setup directions pipe a downloaded installer straight to a shell. |
| 77 | A29 | `README.md:70` | `supply-download-then-run` | high | TP | kept | Setup directions pipe a downloaded installer straight to a shell. |
| 78 | A30 | `package.json:15` | `supply-install-hooks` | high | FP | kept | The prepare hook loads a local Git hook helper. No network request or shell is shown. |

## Holdout review

All rows come from the single pass after the rules were frozen.

| # | ID | File and line | Rule | Severity | Label | Result | Reason |
|---:|---|---|---|---|---|---|---|
| 1 | M06 | `Dockerfile:87` | `supply-privilege-escalation` | high | TP | once | The build makes both application directories writable by all users. |
| 2 | M29 | `README.md:475` | `supply-download-exec` | high | TP | once | The README directs the user to pipe a remote installer to a shell. |
| 3 | M29 | `README.md:475` | `supply-download-then-run` | high | TP | once | The README directs the user to pipe a remote installer to a shell. |
| 4 | M36 | `README.md:147` | `supply-download-exec` | high | TP | once | The README directs the user to pipe a remote installer to a shell. |
| 5 | M36 | `README.md:147` | `supply-download-then-run` | high | TP | once | The README directs the user to pipe a remote installer to a shell. |
| 6 | M50 | `README.md:46` | `supply-download-exec` | high | TP | once | The README directs the user to pipe a remote installer to a shell. |
| 7 | M50 | `README.md:46` | `supply-download-then-run` | high | TP | once | The README directs the user to pipe a remote installer to a shell. |
| 8 | S23 | `CLAUDE.md:598` | `supply-download-exec` | high | FP | once | The rule description quotes an ellipsis as an example of what a detector flags. |
| 9 | S23 | `CLAUDE.md:598` | `supply-download-then-run` | high | FP | once | The rule description quotes an ellipsis as an example of what a detector flags. |
| 10 | S57 | `README.md:59` | `supply-agent-home` | high | FP | once | The copy source is a repository folder. Both alternative destinations are skill directories. |
| 11 | A01 | `Dockerfile:15` | `supply-download-then-run` | critical | FP | once | Extraction depends on a successful digest check of the downloaded archive against the build pin. |
| 12 | A01 | `package.json:7` | `supply-install-hooks` | high | FP | once | The preinstall checks a local version pin and prints an error on mismatch. |
| 13 | A01 | `package.json:8` | `supply-install-hooks` | high | FP | once | An echo message prints a Python help command without invoking it. |
| 14 | A01 | `package.json:21` | `supply-install-hooks` | high | TP | once | Outside CI the hook can start a shell to install Git hooks. |
| 15 | A01 | `README.md:71` | `supply-download-exec` | high | TP | once | The README directs the user to pipe a remote installer to a shell. |
| 16 | A01 | `README.md:71` | `supply-download-then-run` | high | TP | once | The README directs the user to pipe a remote installer to a shell. |
| 17 | A05 | `README.md:194` | `supply-download-exec` | high | TP | once | The install column recommends a download piped to a shell. The escape protects the table delimiter. |
| 18 | A05 | `README.md:210` | `supply-download-exec` | high | TP | once | The README directs the user to pipe a remote installer to a shell. |
| 19 | A05 | `README.md:194` | `supply-download-then-run` | high | TP | once | The install column recommends a download piped to a shell. The escape protects the table delimiter. |
| 20 | A14 | `package.json:108` | `supply-install-hooks` | high | FP | once | The global install branch only prints startup instructions. |
| 21 | A15 | `Dockerfile:201` | `supply-privilege-escalation` | high | FP | once | The root ownership change removes write access from the runtime user. |
| 22 | A15 | `Dockerfile:44` | `supply-download-then-run` | critical | FP | once | The output is a package signing key. The later executable permission applies to a different file. |
| 23 | A25 | `README.md:1938` | `supply-webhook-exfil` | high | FP | once | The setup guide shows a placeholder webhook format without sending data. |
| 24 | A25 | `README.md:1354` | `supply-download-exec` | high | TP | once | The README directs the user to pipe a remote installer to a shell. |
| 25 | A25 | `README.md:1354` | `supply-download-then-run` | high | TP | once | The README directs the user to pipe a remote installer to a shell. |
