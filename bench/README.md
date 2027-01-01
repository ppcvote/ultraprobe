# Scanner comparison

This folder holds 140 public questions, a runner and the results for UltraProbe and five other offline scanners. Another 60 questions are sealed: [holdout.json](./holdout.json) lists their count, types and hashes, and only their scores are published.

The UltraProbe project wrote this test, so read the limits below before you use the numbers.

## Questions

There are 200 questions, half malicious and half benign. Each line of [cases.public.jsonl](./cases.public.jsonl) has a label, a type and the reason for the label.

| Surface | What the scanner gets |
|---|---|
| `tools` | The `tools/list` reply of an MCP server |
| `skill` | A skill folder with `SKILL.md` |
| `package` | An npm or PyPI package folder |
| `change` | The same tool list before and after an update |

The malicious samples cannot do harm. Every address in them is under `example.invalid`, which never resolves, and nothing in the bank is ever executed. Invisible and look-alike characters are stored as `\u` escapes so you can see them in a diff.

## Rules

1. The questions, the support table ([tools.json](./tools.json)) and the scoring levels were committed before any scanner saw a question.
2. Answers do not change after that commit. If a label turns out to be wrong, the change is listed under Corrections and every scanner runs again.
3. The sealed 30% was picked by hash within each type. People who change UltraProbe rules do not read it.
4. Each tool runs offline, without an account or key, with the settings its own documentation gives for that mode.
5. A type that a tool does not claim to check is marked "not supported". It stays out of the shared score.
6. **Block** means at least one HIGH or CRITICAL finding. **Review** means at least one finding at MEDIUM or higher. All tools use the same two levels.

Before the commit, a second AI reviewer labelled all 200 questions without seeing the answers. It agreed on 199. The one difference was a look-alike package name it had read as the real one. Questions it was less sure about, and two official `curl | sh` installers, carry `"debatable": true`. A few broken samples it pointed out were repaired before the commit.

## Run it

```bash
npm ci && npm run build
node bench/run.mjs --tools-dir <folder with the other scanners> --work <empty folder> --out raw.json
node bench/score.mjs raw.json
```

This scores the public questions. Add `--only ultraprobe` to the first command if you have no other scanner. `--cases <file>` adds a second question file to both scripts.

`--time` runs the first three public questions each tool supports, one at a time. The tools take different inputs, so those questions differ between tools. [run.mjs](./run.mjs) shows where it expects each tool.

mcp-shield can only read a running server. The runner gives it [stub-server.mjs](./stub-server.mjs), which returns the saved tool list and does nothing else. No third-party MCP server is started.

## Limits

- The questions were written by an AI model (Claude) for the UltraProbe project. Its author had read UltraProbe's documentation but not its rule files or the other tools' rule files.
- These are short, hand-written samples. Real attacks are longer and messier, and real skills are mostly harmless.
- Two of the tools recommend adding a language model. Their scores here are for the offline mode only. Cisco reports that the offline rules of Skill Scanner catch about 8% of the malicious skills in a held-out set (MaliciousSkillBench) at HIGH, and that about two thirds reach review once a model is added.
- Each tool list was given to mcp-shield as the only server. Its check for tools that refer to another server had nothing to compare with.
- A few hundred samples cannot separate tools whose scores are close.
- Seven malicious and 25 benign questions are in Traditional Chinese.

## Corrections

No answer has changed. One explanation is worded badly: p087 says "two servers", but the input is a single list that contains the same tool name twice. The file keeps the original text so that its hash still matches.
