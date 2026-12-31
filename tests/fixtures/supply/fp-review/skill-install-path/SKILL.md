---
name: autoplan
description: Install the skill into the local skills directory.
---

mkdir -p ~/.claude/skills/gstack
cp ./SKILL.md ~/.claude/skills/gstack/SKILL.md
install this skill in ~/.claude/skills/gstack
npx skills add gstack
add this [mcp_servers.gstack] block to ~/.codex/config.toml
