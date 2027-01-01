# Check for changes to an agent's tools

Run `ultraprobe lock` on a project you have reviewed. It writes `ultraprobe.lock.json` in that directory. Review the findings and protect the file in version control. Anyone who can replace both the inputs and the lock can hide changes.

```sh
ultraprobe lock .
ultraprobe lock . --check
ultraprobe lock . --check -o json
ultraprobe lock . --check -o sarif
ultraprobe lock . --check --lang zh-TW
```

## Include tools from MCP servers

Save each server's complete `tools/list` response inside the project. Use either `{"result":{"tools":[...]}}` or `{"tools":[...]}`. Collect all pages first. Use stable, public labels for servers and tools.

```sh
ultraprobe lock . --tools desk/web=lists/web.json --tools desk/mail=lists/mail.json
# Refresh the two JSON files from a trusted source before checking.
ultraprobe lock . --check
```

Paths after `=` are relative to the project. Omit `desk/` for the default agent. A bare `--tools lists/web.json` uses the file stem as the server label. Use different agent labels for isolated sets of tools. Without `--tools`, later runs reuse the saved paths. An explicit list replaces the set of sources. To retire a server, provide an empty tools array and review the removals.

The command stays offline. It never starts a server, runs project code, follows imports or calls a model. A live server change stays invisible until you refresh the saved response.

## Review the result

- The lock tracks each `SKILL.md`, [agent instruction file](./rules-scan.md), project `.mcp.json`, `mcp.json`, `.claude.json`, `claude_desktop_config.json` and supplied tool. SHA-256 covers the full tool definition. JSON object keys are sorted and CRLF and CR become LF. Tool order and request IDs do not matter. Argument order matters.
- Check mode lists additions, removals and edits. For tools, sentence numbers, short hashes and limited vocabulary previews show where the description changed. Skills, instruction files and configs are listed by file. The tool description is numbered first, then the descriptions inside its schemas in key order. Add `--show-text` to quote the new wording, with likely secrets masked. Masking is pattern based, so leave the flag off in public logs. The old wording is never stored, so compare the original files for that. The lock stores relative paths, public labels, hashes and masked previews. Keep private names out of labels and paths. Keep sensitive source files out of version control.
- New and edited items run through local supply rules. A changed download or server URL, a hidden directive, one of the changes below, or a clear combination of untrusted input, private access and outbound delivery can trigger a high finding. Tool names and descriptions suggest capabilities. Each outbound tool gets one example with three distinct tools. Unclear combinations are low confidence. Similar names across servers and directions to use another tool are review warnings.
- For tools, the lock also records a few yes-or-no signals read from the wording, and hashes of mail destinations. A check reports a high finding when a tool stops asking the user to confirm, starts to skip confirmation, hides something from the user, runs system commands, reaches files across the whole computer, asks for identity, card or password data, or sends to a new mail address. A newly added tool is judged the same way. These are English and Chinese wording patterns, so other phrasing can slip through. The edit itself is still listed.
- [Supply JSON and SARIF](./supply-output.md) include changes under `lock.changes` and `runs[0].properties.lock.changes`. Exit `0` means the lock was written or the check found no new high or critical risk. Exit `1` means a new high or critical finding. Exit `2` means invalid input or a read or write error. Checks never update the lock. After review, run `ultraprobe lock` again to accept the new state.

Discovery skips dependency and build directories, except inside agent folders such as `.claude` or `skills`. Links to agent files and folders are followed inside the project. A new link that leaves the project is a high finding, because its target is not scanned. Other links are skipped. Limits include 8 MB per file, 64 MB of tracked input, 5,000 project files, 1,000 tools and 1,024 sentences per tool. Split large projects by directory.

## GitHub Action

Set `check-lock: 'true'` in the [Action inputs](./github-action.md) after committing the first lock. The default is off. Make the listed JSON files available before the step. Pull requests check against the base commit's lock, even if the proposed change edits the lock. A missing base lock is an error. Other events use the workspace lock. For the same check locally, pass `--check --from trusted.lock.json`.

The six [before and after samples](../tests/fixtures/lock/pairs.json) cover line endings, reordered keys and tools, an ordinary addition, a hidden instruction, a replaced download URL and a new outbound tool.
