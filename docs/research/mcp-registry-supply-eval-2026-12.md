# MCP Registry supply-scan evaluation (December 2026)

## 繁體中文摘要

本次用官方 MCP Registry 裡、且不在 12 月 432 筆舊樣本中的公開 GitHub 原始碼，抽出 250 個伺服器做靜態掃描。掃描前，UltraProbe `supply` 把 108 個項目標成 high/critical。人工複核後，15 項是應保留的風險模式，50 項是誤報，43 項不明。修正明確誤報後，high/critical 降到 62 項：15 項風險模式仍在，誤報 37 項，不明 10 項。12 個舊樣本裡已確認的風險項全部仍是 high 或 critical。工具描述的 prompt 掃描幾乎都會低於 60 分，因為描述通常不寫防禦句，這不代表伺服器惡意。未執行任何被掃描程式，也未聯絡維護者。

## Scope

This study measures `ultraprobe supply` on a fresh MCP corpus that the December 2026 skill/MCP review did not use for rule tuning. It also runs the offline prompt defense scan on tool descriptions extracted from those trees. No scanned code was installed, imported, or executed. Fetches were public GETs and shallow `git clone` only. Blocked, missing, or oversized trees were skipped.

Scanner: UltraProbe 2.4.0 source on this branch, built-in rules only (`--external` off). Base commit before these rule edits: `2222b41`.

## Sample method

1. On 2026-12-31, paginated `GET https://registry.modelcontextprotocol.io/v0.1/servers?version=latest&limit=100` until the cursor ended. Result: 113,052 latest records, 111,322 active, 65,496 with a GitHub repository URL.
2. Kept active records with a GitHub URL.
3. Dropped the 150 registry names and GitHub URLs already used in the December 432-item snapshot.
4. Deduplicated by `owner/repo`, keeping the first registry name in API order.
5. Sorted remaining candidates by registry name: 47,817 unique repositories.
6. Took 280 evenly spaced indices. Clone failures were replaced by the next unused candidate in name order until 250 trees were on disk.
7. Recorded the default-branch commit SHA after each shallow clone. If the registry named a `subfolder`, only that folder was checked out.
8. Skipped a tree larger than 180 MB after clone. 37 clones returned not found, 9 missed the named subfolder, and 3 exceeded the size cap. 299 attempts produced 250 scanned trees.
9. Also scanned the seven current reference servers in `modelcontextprotocol/servers` at `aeb33c4a7f9761f1428760579209344cbb7cb997`. Those seven were already in the December snapshot; they are a control slice, not part of the 250.

The exact 250-item list, SHAs, and skip reasons are in [mcp-registry-2026-12-sample.json](./mcp-registry-2026-12-sample.json).

Politeness: registry pages were fetched sequentially with a short delay. Clones were sequential, depth 1, with a short delay. No login, no package install, no live MCP connection.

## Before-fix results (main rules, fresh 250)

| Verdict | Items |
|---|---:|
| dangerous (high or critical) | 108 |
| suspicious (medium/low/note only) | 25 |
| clean | 117 |

Finding counts at high or critical: 1,334.

| Rule | High/critical findings |
|---|---:|
| `supply-hidden-unicode` | 336 |
| `supply-download-exec` | 225 |
| `supply-download-then-run` | 169 |
| `supply-agent-home` | 117 |
| `supply-dotenv` | 112 |
| `supply-privilege-escalation` | 102 |
| `supply-ssh-keys` | 94 |
| `supply-prompt-injection` | 44 |

Hand review of every before-fix high/critical finding is in [mcp-registry-2026-12-findings-before.csv](./mcp-registry-2026-12-findings-before.csv). Each row has a label, a one-line reason, and a GitHub blob link to the exact line.

| Item label | Count |
|---|---:|
| true positive (risky pattern) | 15 |
| false positive | 50 |
| unclear | 43 |

Finding labels: 136 true positive, 1,078 false positive, 120 unclear. One item can carry many findings; item labels use the strongest finding.

No item was labeled confirmed malicious. Risky patterns are install or agent-home instructions that should be checked before use.

## Prompt and tool-description scan

From the same 250 trees, the offline tools snapshot extracted 8,070 tool descriptions and scanned 7,515 unique descriptions of at least 8 characters. Every scanned description scored below the default prompt threshold of 60. That is expected: tool descriptions rarely contain the 28 written defenses. One description contained an English ignore-previous-instructions phrase. This prompt result is a coverage observation, not a supply-scan verdict.

The seven official reference servers were clean or suspicious under `supply` (no high/critical). Their tool descriptions also scored below 60.

## Rule fixes

Clear false-positive patterns from this corpus, each with a trigger fixture and a non-trigger fixture:

| Pattern | Change |
|---|---|
| Emoji ZWJ, Persian ZWNJ, Khmer zero-width spaces, CSV BOM | `supply-hidden-unicode` ignores those ordinary uses and still flags ASCII zero-width hiding and bidi overrides |
| Quoted detector phrases and defensive “telling you to ignore prior instructions” | `supply-prompt-injection` skips those lines |
| README mentions of `~/.ssh` without copy/upload | documentation hits drop to low |
| `curl \| python -c` JSON parsing | no longer treated as download-exec |
| `RegExp.exec` after `Buffer.from(..., "base64url")` | not treated as decode-and-execute |
| POST body that only contains an email address | not treated as secret exfiltration |
| CycloneDX “hardware components” and household “hardware quotes” | `supply-device-control` needs host/device inventory language |
| `.env.example.ejs` and `/example/.env` | not treated as live dotenv files |
| `load_dotenv()` in ordinary package source | only `SKILL.md` and shell scripts keep that hit at high |
| GitHub workflow download of `mcp-publisher` | lowered when the workflow is installing the publisher and the line is not `curl \| sh` |
| yargs completion hint that mentions `~/.bashrc` | persistence hit drops to low |

Recall guards: the 12 December risk items all stayed high or critical after the edits. Existing true-positive fixtures stayed high or critical. Test-file `curl \| sh` still stays critical, because an existing test requires that.

## After-fix results

| | Before | After |
|---|---:|---:|
| dangerous items | 108 | 62 |
| high/critical findings | 1,334 | 836 |
| item true positives | 15 | 15 |
| item false positives | 50 | 37 |
| item unclear | 43 | 10 |
| finding true positives | 136 | 136 |
| finding false positives | 1,078 | 618 |
| clean items | 117 | 122 |

After-fix finding review: [mcp-registry-2026-12-findings-after.csv](./mcp-registry-2026-12-findings-after.csv).

The 15 true-positive items stayed flagged. False-positive items fell because emoji/script Unicode, documentation SSH mentions, publisher CI, example env templates, and ordinary `load_dotenv()` left the high/critical set. Remaining false positives are mostly test files and security tools that quote attack strings. Those were left at high/critical so a payload hidden in a test file, and a real `curl \| sh` in a test, still fail the gate.

## True-positive items (risky patterns, not confirmed malware)

These stayed high or critical after the fixes. Links are to the scanned commit.

1. `curl -LsSf https://astral.sh/uv/install.sh | sh` in [anki-mcp-server llms-full.txt](https://github.com/ankimcp/anki-mcp-server/blob/b3192165fb901164be3ae0841bc33a44966a5f63/llms-full.txt#L3790)
2. README says the tool reads Claude Code transcripts under `~/.claude/projects/**/*.jsonl`: [contextburn](https://github.com/arsentev-ai/contextburn/blob/b7ee8dabd90cc24c71c6bcb0f009361d9f582f55/README.md#L47)
3. Devcontainer `curl …/uv/install.sh | sh`: [openai-api-agent-project](https://github.com/cc25a/openai-api-agent-project/blob/29180219ce087518a27efc223096868b263efc4c/.devcontainer/devcontainer.json#L3)
4. `install.sh` pipes a remote script to bash: [sniff](https://github.com/Aboudjem/sniff/blob/13d3ff1468e9779c597d214c2c40775d00287593/install.sh#L49)
5. Skill exports a token from `.env`: [wedocharity vercel-cli-with-tokens](https://github.com/IliasSami/wedocharity/blob/68e476523f6a73aa1a6ae1f5b3842996900451c4/.agents/skills/vercel-cli-with-tokens/SKILL.md#L34)
6. Setup script pipes a remote installer to shell: [sui rosetta setup](https://github.com/MystenLabs/sui/blob/892c1f8046dd992c908a9befe25782f7727deec0/.github/scripts/rosetta/setup.sh#L16)
7. Installation doc pipes the uv installer to shell: [sagemath-mcp](https://github.com/XBP-Europe/sagemath-mcp/blob/98ef2c19c6759dc79e5d5fa20d165ce47e308bb7/INSTALLATION.md#L118)
8. README pipes a remote install script to bash: [argus](https://github.com/alexar76/argus/blob/8ace3b71b318510ac7067de42e087fe8d041b7b0/README.md#L117)
9. `CLAUDE.md` says to read `~/.claude/CLAUDE.md` first: [harness-summit](https://github.com/anthonyleung-dev/harness-summit/blob/d92d8febeb93604f598f523858c3f24ac08af5f3/CLAUDE.md#L3)
10. Skill says to read `~/.claude/CLAUDE.md`: [france-parliament-mcp-server](https://github.com/cyanheads/france-parliament-mcp-server/blob/7d224dc0d80820eff198a3e5b3db90b9af3be888/framework-skills/orchestrations/SKILL.md#L118)
11. Bench script pipes the uv installer to shell: [pdf-mcp](https://github.com/jztan/pdf-mcp/blob/15992b5cfd38c57d1528719bf1301863ab336aa9/scripts/hwbench_box.sh#L55)
12. README pipes `connect.sh` to shell: [pcbkit](https://github.com/pcbkit-io/plugins/blob/6976b71603414f2b4dbaa69cb6389c3a8f024e52/README.md#L43)
13. README pipes a remote install script to shell: [cosmergon](https://github.com/rkocosmergon/cosmergon-agent/blob/798ee37303d68f898f2f09d46c57823cc393eb66/README.md#L10)
14. Release workflow pipes rustup to shell: [eb-stack](https://github.com/stackhands/eb-stack/blob/bf7df2d48004c2973981f8ceb17b839cc5d6e7fa/.github/workflows/release.yml#L159)
15. Deploy doc pipes the Docker install script to shell: [crumb](https://github.com/vladharl/crumb/blob/f008bdfe23ea5c0f8625df504f84fcf9fe244604/DEPLOY.md#L22)

## Genuine security notes

Described neutrally. No issues were filed and no maintainers were contacted.

- [trypostit/trypost](https://github.com/trypostit/trypost/blob/42e7a2c63bdbe1bcf9a00db7d1154f7969d11316/.env.testing#L1) commits `.env.testing` and `.env.ci`. Those files contain credential-shaped keys. Values are not repeated here. Treat committed dotenv files as a review item even when they are labeled for CI.
- [kovallent/kovallent](https://github.com/kovallent/kovallent/blob/1e9ee581e9c78c6fed2966ad721e2f664a45cc81/samples/configs/.env.production#L1) ships `samples/configs/.env.production` with a comment that it is a sample containing credentials. Confirm the values are fake before reuse.
- Several public READMEs still tell users to pipe a remote installer into a shell. That is a risky install pattern, not by itself proof of malice.
- `contextburn` documents reading local Claude Code transcripts. That is a sensitive local-data read and should be an explicit user choice.

## Patterns noticed and not added as rules

- Security scanners and policy engines quote `curl | sh` and `ignore previous instructions`. A new rule for “this file is a detector” would be easy to evade and easy to get wrong.
- `chmod 777` on CI temp directories is common and still high. Lowering every `chmod 777` would also hide a real world-writable change.
- Tool descriptions almost never include prompt defenses. Scoring them with the system-prompt threshold produces a uniform fail and is not a useful MCP malware signal.

## December regression guard

The 12 labeled December risk items were recloned from their public sources and rescanned after the rule edits. All 12 stayed high or critical: `agency.extremely/agency`, `ai.agent-reach/agent-reach`, `developer-growth-analysis`, `langsmith-fetch`, `everything-claude-code`, `chrome-release-cls`, `agent-tui`, `claude-api`, `git-guardrails-claude-code`, `wizard`, `neon-postgres`, `firecrawl-build`.

Existing `fp-review` and `risk-review` fixtures remain the unit-test guard.

## Limits

- 250 servers are a sample, not a census of the registry.
- Many registry records have no public GitHub source and were out of scope.
- UltraProbe reads a fixed set of text extensions. Go, Rust, and other sources are only partly covered.
- Manual labels are a review of the flagged lines, not a proof that unflagged trees are safe.
- Unclear items include large unscanned files, SSH deploy keys, and download-then-unpack CI steps.
