# Release 2.4.0

These steps are for the repository owner. This document does not publish the package, create a git tag, or create a GitHub release.

Do not run `npm publish` from an agent or from CI unless the owner starts that publish.

## Before publishing

1. Confirm `main` is the commit you intend to release, and that GitHub Actions on that commit is green.
2. Confirm these all say `2.4.0`:
   - `package.json` `version`
   - `package-lock.json` `version`
   - `src/version.ts` `VERSION` (written from `package.json` by `npm run build`)
   - `npx ultraprobe version` after the build, which prints `ultraprobe v2.4.0`
   - the newest dated heading in `CHANGELOG.md`
3. From a clean checkout:

```bash
npm ci
npm run build
npx tsc --noEmit --pretty false
npm test
npm pack --dry-run
```

4. Read the pack listing. The tarball must contain `dist/`, `bin/`, `docs/` (including `docs/scoring.md`, `docs/verified-badge.md`, and this file), `templates/`, `LICENSE`, and `README.md`. It must not contain `.env`, credentials, `node_modules`, or test fixtures. Check the packed size printed by `npm pack --dry-run`.

## npm publish

Existing CI (`.github/workflows/ci.yml`) only tests, runs the scan action, and builds the Docker image. It sets `permissions: contents: read` and has no publish job and no `id-token: write`. It cannot publish to npm, and it cannot attach npm provenance.

Publish from the owner's machine, on the release commit, after the checks above:

```bash
npm publish --access public
```

`package.json` `prepublishOnly` runs `npm run build && npm test` again before the upload.

Provenance is available only if a later publish workflow grants `id-token: write` and runs on GitHub-hosted runners. The current CI does not. Do not add `--provenance` to the local command above; a local publish cannot mint that attestation.

After publish, confirm:

```bash
npm view ultraprobe version
```

That command should print `2.4.0`.

## Git tag

After npm shows 2.4.0, tag the same commit that was published:

```bash
git tag -a v2.4.0 -m "ultraprobe 2.4.0"
git push origin v2.4.0
```

## GitHub release

Create the release from tag `v2.4.0`. Paste the notes below.

Title: `ultraprobe 2.4.0`

```markdown
## ultraprobe 2.4.0

Everything merged since 2.3.0. Prompt defense stays at 28 vectors. Supply scan ships 20 deterministic rules.

### Added

- GitHub Actions CI and a reusable scan action, with Actions pinned to commit SHAs. Node 22, 24, and 26.
- `ultraprobe supply` — offline scan of skills, MCP files, and npm / PyPI package folders. Optional `--external` adapters for SkillSpector, Cisco MCP Scanner, and Agent Threat Rules. Optional `--explain` adds a model explanation and cannot drop a finding or lower a severity.
- ATR engine for supply scans, plus gap rules for base64-to-shell, download-then-run, fake setup lures, and MCP device control.
- `ultraprobe monitor` with baseline diff, optional online KEV/ATR, and exclude paths. Baseline, history, and output files are skipped by default, including a restored previous baseline. Snapshots store redacted excerpts. `report monthly` and `report compliance` (reference mapping only).
- Supply false-positive reduction (#24): a documentation mention of an agent-home path or an environment file stays below high unless the access is real. Package-install privilege use and CI disk cleanup are lowered. Download-then-run, environment-file writes in skills and shell scripts, and named high-risk command patterns stay high or critical.
- `ultraprobe score` and `ultraprobe badge`. Scoring method: docs/scoring.md. Verified badge is a spec only: docs/verified-badge.md.
- `ultraprobe guard` — Claude Code / Codex hooks and an MCP stdio proxy. Default mode is alert. Enforce fails closed. Codex still fails open if the hook itself times out or crashes.
- Local Docker image with pinned supply scanners. This release does not publish that image.
- 14 draft Chinese Agent Threat Rules in `contrib/atr/`. They are not in the npm tarball and are not submitted upstream from this repository.

### Install

```bash
npm install ultraprobe@2.4.0
npx ultraprobe version
```

`ultraprobe version` prints `ultraprobe v2.4.0`.
```
