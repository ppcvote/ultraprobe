#!/usr/bin/env bash
# Run ultraprobe scan from the checked-out action and write SARIF.
# Inputs arrive as environment variables so workflow values are not interpolated into the shell.
set -euo pipefail

file="${INPUT_FILE:-}"
prompt="${INPUT_PROMPT:-}"
url="${INPUT_URL:-}"
threshold="${INPUT_THRESHOLD:-60}"
sarif_file="${INPUT_SARIF_FILE:-ultraprobe.sarif}"
scan_deps="${INPUT_SCAN_DEPS:-false}"
check_lock="${INPUT_CHECK_LOCK:-false}"
scan_rules="${INPUT_SCAN_RULES:-false}"
scan_mcp_config="${INPUT_SCAN_MCP_CONFIG:-false}"
scan_workflows="${INPUT_SCAN_WORKFLOWS:-false}"
scan_dockerfiles="${INPUT_SCAN_DOCKERFILES:-false}"
scan_precommit="${INPUT_SCAN_PRECOMMIT:-false}"
scan_pkgconfig="${INPUT_SCAN_PKGCONFIG:-false}"
summary_lang="${INPUT_SUMMARY_LANG:-en}"
pr_comment="${INPUT_PR_COMMENT:-false}"
baseline="${INPUT_BASELINE:-}"
cli=(node "${ACTION_PATH}/bin/ultraprobe.mjs")
workspace="${GITHUB_WORKSPACE:-$PWD}"

# Keep the token for the comment step only. Scanners never inherit it.
comment_token="${GITHUB_TOKEN:-}"
unset GITHUB_TOKEN GH_TOKEN

scan_cli() {
  env -u GITHUB_TOKEN -u GH_TOKEN "${cli[@]}" "$@"
}

baseline_args=()
baseline_changed=0
baseline_added=0
baseline_from_base=0

safe_baseline_path() {
  local path="$1"
  path="${path//\\//}"
  if [[ -z "$path" || "$path" == -* || "$path" == /* || "$path" == [A-Za-z]:* ]]; then
    return 1
  fi
  local IFS='/'
  local part
  for part in $path; do
    if [[ -z "$part" || "$part" == "." || "$part" == ".." ]]; then
      return 1
    fi
  done
  printf '%s' "$path"
}

ensure_base_commit() {
  local sha="$1"
  if [[ -z "$sha" || "$sha" == -* ]]; then
    return 1
  fi
  if git -C "$workspace" cat-file -e "${sha}^{commit}" >/dev/null 2>&1; then
    return 0
  fi
  git -C "$workspace" fetch --no-tags origin --end-of-options "$sha" >/dev/null 2>&1 || return 1
  git -C "$workspace" cat-file -e "${sha}^{commit}" >/dev/null 2>&1
}

write_outputs() {
  echo "sarif-file=${sarif_file}" >> "$GITHUB_OUTPUT"
  echo "exit-code=$1" >> "$GITHUB_OUTPUT"
}

worse() {
  local current="$1"
  local next="$2"
  if [[ "$next" -eq 2 || "$current" -eq 2 ]]; then
    echo 2
  elif [[ "$next" -eq 1 || "$current" -eq 1 ]]; then
    echo 1
  else
    echo 0
  fi
}

if [[ "$summary_lang" != "en" && "$summary_lang" != "zh-TW" ]]; then
  echo "UltraProbe Action: summary-lang must be en or zh-TW; using en." >&2
  summary_lang="en"
fi

workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT

# On pull_request, never trust the head copy of the baseline. Load the base
# commit instead, and pass that temp file so the CLI cannot auto-load the head.
if [[ -n "${PR_BASE_SHA:-}" ]]; then
  baseline_from_base=1
  baseline_rel="${baseline:-.ultraprobe-baseline.json}"
  if ! baseline_rel="$(safe_baseline_path "$baseline_rel")"; then
    echo "UltraProbe Action: baseline path must be a relative path inside the workspace." >&2
    write_outputs 2
    exit 0
  fi
  if [[ "${PR_BASE_SHA}" == -* ]]; then
    echo "UltraProbe Action: pull request base SHA is invalid." >&2
    write_outputs 2
    exit 0
  fi
  if ! ensure_base_commit "$PR_BASE_SHA"; then
    echo "UltraProbe Action: cannot read the pull request base commit for the baseline." >&2
    write_outputs 2
    exit 0
  fi
  baseline_temp_dir="${RUNNER_TEMP:-$workdir}"
  mkdir -p "$baseline_temp_dir"
  baseline_temp="${baseline_temp_dir}/ultraprobe-base-baseline.json"
  if git -C "$workspace" show --end-of-options "${PR_BASE_SHA}:${baseline_rel}" > "$baseline_temp" 2>/dev/null; then
    :
  else
    printf '%s\n' '{"kind":"ultraprobe-baseline","version":1,"findings":[]}' > "$baseline_temp"
  fi
  baseline="$baseline_temp"
  BASE_BASELINE="$baseline_temp" HEAD_BASELINE="${workspace}/${baseline_rel}" \
    env -u GITHUB_TOKEN -u GH_TOKEN node --input-type=module -e '
      import { existsSync, readFileSync } from "node:fs"
      const readEntries = (path) => {
        if (!path || !existsSync(path)) return null
        try {
          const raw = JSON.parse(readFileSync(path, "utf8"))
          return Array.isArray(raw?.findings) ? raw.findings : []
        } catch {
          return []
        }
      }
      const keyOf = (entry) => `${entry?.ruleId ?? ""}\0${entry?.path ?? ""}\0${entry?.fingerprint ?? ""}`
      const base = readEntries(process.env.BASE_BASELINE) ?? []
      const headPath = process.env.HEAD_BASELINE
      const head = existsSync(headPath) ? (readEntries(headPath) ?? []) : null
      if (head === null) {
        process.stdout.write(base.length > 0 ? "1 0" : "0 0")
        process.exit(0)
      }
      const baseKeys = new Set(base.map(keyOf))
      const added = head.filter(entry => !baseKeys.has(keyOf(entry))).length
      const changed = added > 0 || head.length !== base.length || JSON.stringify(head) !== JSON.stringify(base)
      process.stdout.write(`${changed ? 1 : 0} ${added}`)
    ' > "${workdir}/baseline-diff.txt" || true
  if [[ -s "${workdir}/baseline-diff.txt" ]]; then
    read -r baseline_changed baseline_added < "${workdir}/baseline-diff.txt" || true
  fi
fi

if [[ -n "$baseline" ]]; then
  baseline_args=(--baseline "$baseline")
fi
prompt_json="${workdir}/prompt.json"
deps_json="${workdir}/deps.json"
rules_json="${workdir}/rules.json"
mcp_json="${workdir}/mcp.json"
workflows_json="${workdir}/workflows.json"
dockerfiles_json="${workdir}/dockerfiles.json"
precommit_json="${workdir}/precommit.json"
pkgconfig_json="${workdir}/pkgconfig.json"
payload_json="${workdir}/payload.json"
summary_md="${workdir}/summary.md"

prompt_ran=0
prompt_error=0
deps_ran=0
deps_error=0
deps_skipped=""
rules_ran=0
rules_error=0
mcp_ran=0
mcp_error=0
workflows_ran=0
workflows_error=0
dockerfiles_ran=0
dockerfiles_error=0
precommit_ran=0
precommit_error=0
pkgconfig_ran=0
pkgconfig_error=0

compare_ref=""
compare_ref_resolved=0

fetch_base() {
  local spec="$1"
  if [[ -z "$spec" || "$spec" == -* ]]; then
    return 1
  fi
  git fetch --no-tags origin --end-of-options "$spec" >/dev/null 2>&1 || return 1
  if [[ "$(git rev-parse --is-shallow-repository 2>/dev/null || echo false)" == "true" ]]; then
    git fetch --unshallow --no-tags origin >/dev/null 2>&1 \
      || git fetch --deepen=1000 --no-tags origin >/dev/null 2>&1 \
      || true
  fi
}

# Same pull_request compare ref as scan-deps: PR base SHA, else GITHUB_BASE_REF.
resolve_compare_ref() {
  if [[ "$compare_ref_resolved" -eq 1 ]]; then
    return 0
  fi
  compare_ref_resolved=1
  local base_sha="${PR_BASE_SHA:-}"
  local base_ref="${GITHUB_BASE_REF:-}"
  if [[ -n "$base_sha" && "$base_sha" != -* ]]; then
    fetch_base "$base_sha" || true
    compare_ref="$base_sha"
  elif [[ -n "$base_ref" && "$base_ref" != -* ]]; then
    fetch_base "$base_ref" || true
    if git rev-parse --verify --end-of-options "origin/${base_ref}" >/dev/null 2>&1; then
      compare_ref="origin/${base_ref}"
    else
      compare_ref="FETCH_HEAD"
    fi
  fi
}

run_prompt_scan=0
if [[ -n "$file" || -n "$prompt" || -n "$url" ]]; then
  run_prompt_scan=1
fi

exit_code=0
missing_input=0
if [[ "$run_prompt_scan" -eq 0 && "$check_lock" != "true" && "$scan_deps" != "true" && "$scan_rules" != "true" && "$scan_mcp_config" != "true" && "$scan_workflows" != "true" && "$scan_dockerfiles" != "true" && "$scan_precommit" != "true" && "$scan_pkgconfig" != "true" ]]; then
  echo "UltraProbe Action: provide file, prompt, or url, or enable check-lock, scan-deps, scan-rules, scan-mcp-config, scan-workflows, scan-dockerfiles, scan-precommit, or scan-pkgconfig." >&2
  missing_input=1
  exit_code=2
fi

# Render saved supply or MCP JSON once to table and SARIF. The scan itself already ran to JSON.
# Sets RENDER_EXIT. Table output stays on stdout for the job log.
RENDER_EXIT=2
render_saved_supply() {
  local json_file="$1"
  local sarif_path="$2"
  local json_status="$3"
  local render_exit=2
  local render_status=2
  local table_status=2
  local sarif_status=2

  set +e
  scan_cli report supply --from "$json_file" --lang en --fail-on high -o json >/dev/null
  render_status=$?
  set -e
  if [[ -s "$json_file" && ( "$render_status" -eq 0 || "$render_status" -eq 1 || "$render_status" -eq 2 ) ]]; then
    set +e
    scan_cli report supply --from "$json_file" --lang en --fail-on high -o table
    table_status=$?
    scan_cli report supply --from "$json_file" --lang en --fail-on high -o sarif > "$sarif_path"
    sarif_status=$?
    set -e
    if [[ "$json_status" -eq 0 || "$json_status" -eq 1 || "$json_status" -eq 2 ]]; then
      if [[ "$table_status" -eq "$json_status" && "$sarif_status" -eq "$json_status" ]]; then
        render_exit="$json_status"
      elif [[ "$json_status" -eq 1 || "$table_status" -eq 1 || "$sarif_status" -eq 1 ]]; then
        render_exit=1
      fi
    fi
  fi
  RENDER_EXIT="$render_exit"
}

if [[ "$missing_input" -eq 0 && "$run_prompt_scan" -eq 1 ]]; then
  prompt_ran=1
  args=(scan -t "$threshold")
  if [[ -n "$baseline" ]]; then
    args+=(--baseline "$baseline")
  elif [[ "$baseline_from_base" -eq 1 ]]; then
    args+=(--baseline "$baseline")
  fi
  if [[ -n "$file" ]]; then
    args+=(-f "$file")
  fi
  if [[ -n "$prompt" ]]; then
    args+=(-p "$prompt")
  fi
  if [[ -n "$url" ]]; then
    args+=(-u "$url")
  fi

  set +e
  scan_cli "${args[@]}" -o json > "$prompt_json"
  json_status=$?
  set -e

  scan_exit=2
  set +e
  scan_cli report scan --from "$prompt_json" --threshold "$threshold" -o json >/dev/null
  render_status=$?
  set -e
  if [[ -s "$prompt_json" && ( "$render_status" -eq 0 || "$render_status" -eq 1 ) ]]; then
    set +e
    scan_cli report scan --from "$prompt_json" --threshold "$threshold" -o table
    table_status=$?
    scan_cli report scan --from "$prompt_json" --threshold "$threshold" -o sarif > "$sarif_file"
    sarif_status=$?
    set -e
    if [[ "$json_status" -eq 0 || "$json_status" -eq 1 ]]; then
      if [[ "$table_status" -eq "$json_status" && "$sarif_status" -eq "$json_status" ]]; then
        scan_exit="$json_status"
      fi
    fi
  fi
  if [[ "$scan_exit" -eq 2 ]]; then
    prompt_error=1
  fi
  exit_code=$(worse "$exit_code" "$scan_exit")
fi

if [[ "$missing_input" -eq 0 && "$scan_deps" == "true" ]]; then
  if [[ "${GITHUB_EVENT_NAME:-}" != "pull_request" ]]; then
    echo "UltraProbe Action: scan-deps runs on pull_request only; skipped."
    deps_skipped="scan-deps runs on pull_request only"
  else
    resolve_compare_ref
    if [[ -z "$compare_ref" ]]; then
      echo "UltraProbe Action: scan-deps needs the pull request base SHA or GITHUB_BASE_REF." >&2
      deps_error=1
      deps_ran=1
      exit_code=$(worse "$exit_code" 2)
    else
      deps_ran=1
      deps_sarif="${sarif_file%.sarif}-deps.sarif"
      set +e
      scan_cli supply --deps --base "$compare_ref" --lang en "${baseline_args[@]}" -o json > "$deps_json"
      deps_json_status=$?
      set -e
      deps_exit=2
      set +e
      scan_cli report supply --from "$deps_json" --lang en -o json >/dev/null
      deps_render_status=$?
      set -e
      if [[ -s "$deps_json" && ( "$deps_render_status" -eq 0 || "$deps_render_status" -eq 1 || "$deps_render_status" -eq 2 ) ]]; then
        set +e
        scan_cli report supply --from "$deps_json" --lang en -o table
        deps_table=$?
        scan_cli report supply --from "$deps_json" --lang en -o sarif > "$deps_sarif"
        deps_sarif_status=$?
        set -e
        if [[ "$deps_json_status" -eq 0 || "$deps_json_status" -eq 1 || "$deps_json_status" -eq 2 ]]; then
          if [[ "$deps_table" -eq "$deps_json_status" && "$deps_sarif_status" -eq "$deps_json_status" ]]; then
            deps_exit="$deps_json_status"
          elif [[ "$deps_json_status" -eq 1 || "$deps_table" -eq 1 || "$deps_sarif_status" -eq 1 ]]; then
            deps_exit=1
          fi
        fi
      fi
      if [[ "$deps_exit" -eq 2 ]]; then
        deps_error=1
      fi
      echo "Dependency SARIF: ${deps_sarif}"
      exit_code=$(worse "$exit_code" "$deps_exit")
    fi
  fi
fi

if [[ "$missing_input" -eq 0 && "$scan_rules" == "true" ]]; then
  rules_ran=1
  rules_sarif="${sarif_file%.sarif}-rules.sarif"
  set +e
  scan_cli supply --rules "$workspace" --lang en --fail-on high "${baseline_args[@]}" -o json > "$rules_json"
  rules_json_status=$?
  set -e
  render_saved_supply "$rules_json" "$rules_sarif" "$rules_json_status"
  rules_exit="$RENDER_EXIT"
  if [[ "$rules_exit" -eq 2 ]]; then
    rules_error=1
  fi
  echo "Rules SARIF: ${rules_sarif}"
  exit_code=$(worse "$exit_code" "$rules_exit")
fi

if [[ "$missing_input" -eq 0 && "$scan_mcp_config" == "true" ]]; then
  mcp_ran=1
  mcp_sarif="${sarif_file%.sarif}-mcp-config.sarif"
  isolated_home="${workdir}/mcp-home"
  mkdir -p "$isolated_home" "${isolated_home}/.config" "${isolated_home}/AppData/Roaming"
  mcp_home="$isolated_home"
  mcp_appdata="${isolated_home}/AppData/Roaming"
  mcp_xdg="${isolated_home}/.config"
  workspace_native="$workspace"
  # Node on Windows ignores Git Bash paths in USERPROFILE/HOME, so convert them.
  if command -v cygpath >/dev/null 2>&1; then
    mcp_home="$(cygpath -w "$isolated_home")"
    mcp_appdata="$(cygpath -w "${isolated_home}/AppData/Roaming")"
    mcp_xdg="$(cygpath -w "${isolated_home}/.config")"
    workspace_native="$(cygpath -w "$workspace")"
  fi
  # Discover only repo-local configs. Override every home-related variable the
  # CLI uses so the runner home directory is never read.
  set +e
  (
    cd "$workspace"
    env -u GITHUB_TOKEN -u GH_TOKEN \
      HOME="$mcp_home" \
      USERPROFILE="$mcp_home" \
      HOMEDRIVE="" \
      HOMEPATH="" \
      APPDATA="$mcp_appdata" \
      XDG_CONFIG_HOME="$mcp_xdg" \
      CLAUDE_CONFIG_DIR="$mcp_home" \
      "${cli[@]}" supply --mcp-config "$workspace_native" --offline --lang en --fail-on high "${baseline_args[@]}" -o json
  ) > "$mcp_json"
  mcp_json_status=$?
  set -e

  mcp_exit=2
  if [[ -s "$mcp_json" ]]; then
    set +e
    WORKSPACE="$workspace_native" MCP_JSON="$mcp_json" env -u GITHUB_TOKEN -u GH_TOKEN node --input-type=module -e '
      import { readFileSync, realpathSync } from "node:fs"
      import { isAbsolute, relative, resolve } from "node:path"
      const realOrResolved = (path) => {
        try { return realpathSync(path) } catch { return resolve(path) }
      }
      const inside = (root, target) => {
        const rel = relative(root, target)
        if (rel === "") return true
        if (isAbsolute(rel)) return false
        const norm = rel.replace(/\\/g, "/")
        return norm !== ".." && !norm.startsWith("../")
      }
      const workspace = realOrResolved(process.env.WORKSPACE)
      const report = JSON.parse(readFileSync(process.env.MCP_JSON, "utf8"))
      const outside = []
      for (const config of report.configs ?? []) {
        if (!config || typeof config.path !== "string") continue
        const target = realOrResolved(config.path)
        if (!inside(workspace, target)) outside.push(target)
      }
      if (outside.length) {
        console.error("UltraProbe Action: scan-mcp-config refused a config outside the workspace.")
        process.exit(2)
      }
    '
    mcp_scope_status=$?
    set -e
    if [[ "$mcp_scope_status" -eq 0 ]]; then
      render_saved_supply "$mcp_json" "$mcp_sarif" "$mcp_json_status"
      mcp_exit="$RENDER_EXIT"
    fi
  fi
  if [[ "$mcp_exit" -eq 2 ]]; then
    mcp_error=1
  fi
  echo "MCP config SARIF: ${mcp_sarif}"
  exit_code=$(worse "$exit_code" "$mcp_exit")
fi

if [[ "$missing_input" -eq 0 && "$scan_workflows" == "true" ]]; then
  workflows_ran=1
  workflows_sarif="${sarif_file%.sarif}-workflows.sarif"
  workflows_args=(supply --workflows "$workspace" --lang en --fail-on high)
  workflows_ready=1
  if [[ "${GITHUB_EVENT_NAME:-}" == "pull_request" ]]; then
    resolve_compare_ref
    if [[ -z "$compare_ref" ]]; then
      echo "UltraProbe Action: scan-workflows needs the pull request base SHA or GITHUB_BASE_REF." >&2
      workflows_error=1
      workflows_ready=0
      exit_code=$(worse "$exit_code" 2)
    else
      workflows_args+=(--base "$compare_ref")
    fi
  fi
  if [[ "$workflows_ready" -eq 1 ]]; then
    workflows_args+=("${baseline_args[@]}")
    set +e
    scan_cli "${workflows_args[@]}" -o json > "$workflows_json"
    workflows_json_status=$?
    set -e
    render_saved_supply "$workflows_json" "$workflows_sarif" "$workflows_json_status"
    workflows_exit="$RENDER_EXIT"
    if [[ "$workflows_exit" -eq 2 ]]; then
      workflows_error=1
    fi
    echo "Workflows SARIF: ${workflows_sarif}"
    exit_code=$(worse "$exit_code" "$workflows_exit")
  fi
fi

if [[ "$missing_input" -eq 0 && "$scan_dockerfiles" == "true" ]]; then
  dockerfiles_ran=1
  dockerfiles_sarif="${sarif_file%.sarif}-dockerfiles.sarif"
  dockerfiles_args=(supply --dockerfiles "$workspace" --lang en --fail-on high)
  dockerfiles_ready=1
  if [[ "${GITHUB_EVENT_NAME:-}" == "pull_request" ]]; then
    resolve_compare_ref
    if [[ -z "$compare_ref" ]]; then
      echo "UltraProbe Action: scan-dockerfiles needs the pull request base SHA or GITHUB_BASE_REF." >&2
      dockerfiles_error=1
      dockerfiles_ready=0
      exit_code=$(worse "$exit_code" 2)
    else
      dockerfiles_args+=(--base "$compare_ref")
    fi
  fi
  if [[ "$dockerfiles_ready" -eq 1 ]]; then
    dockerfiles_args+=("${baseline_args[@]}")
    set +e
    scan_cli "${dockerfiles_args[@]}" -o json > "$dockerfiles_json"
    dockerfiles_json_status=$?
    set -e
    render_saved_supply "$dockerfiles_json" "$dockerfiles_sarif" "$dockerfiles_json_status"
    dockerfiles_exit="$RENDER_EXIT"
    if [[ "$dockerfiles_exit" -eq 2 ]]; then
      dockerfiles_error=1
    fi
    echo "Dockerfiles SARIF: ${dockerfiles_sarif}"
    exit_code=$(worse "$exit_code" "$dockerfiles_exit")
  fi
fi

if [[ "$missing_input" -eq 0 && "$scan_precommit" == "true" ]]; then
  precommit_ran=1
  precommit_sarif="${sarif_file%.sarif}-precommit.sarif"
  precommit_args=(supply --precommit "$workspace" --lang en --fail-on high)
  precommit_ready=1
  if [[ "${GITHUB_EVENT_NAME:-}" == "pull_request" ]]; then
    resolve_compare_ref
    if [[ -z "$compare_ref" ]]; then
      echo "UltraProbe Action: scan-precommit needs the pull request base SHA or GITHUB_BASE_REF." >&2
      precommit_error=1
      precommit_ready=0
      exit_code=$(worse "$exit_code" 2)
    else
      precommit_args+=(--base "$compare_ref")
    fi
  fi
  if [[ "$precommit_ready" -eq 1 ]]; then
    precommit_args+=("${baseline_args[@]}")
    set +e
    scan_cli "${precommit_args[@]}" -o json > "$precommit_json"
    precommit_json_status=$?
    set -e
    render_saved_supply "$precommit_json" "$precommit_sarif" "$precommit_json_status"
    precommit_exit="$RENDER_EXIT"
    if [[ "$precommit_exit" -eq 2 ]]; then
      precommit_error=1
    fi
    echo "Pre-commit SARIF: ${precommit_sarif}"
    exit_code=$(worse "$exit_code" "$precommit_exit")
  fi
fi

if [[ "$missing_input" -eq 0 && "$scan_pkgconfig" == "true" ]]; then
  pkgconfig_ran=1
  pkgconfig_sarif="${sarif_file%.sarif}-pkgconfig.sarif"
  pkgconfig_args=(supply --pkgconfig "$workspace" --lang en --fail-on high)
  pkgconfig_ready=1
  if [[ "${GITHUB_EVENT_NAME:-}" == "pull_request" ]]; then
    resolve_compare_ref
    if [[ -z "$compare_ref" ]]; then
      echo "UltraProbe Action: scan-pkgconfig needs the pull request base SHA or GITHUB_BASE_REF." >&2
      pkgconfig_error=1
      pkgconfig_ready=0
      exit_code=$(worse "$exit_code" 2)
    else
      pkgconfig_args+=(--base "$compare_ref")
    fi
  fi
  if [[ "$pkgconfig_ready" -eq 1 ]]; then
    pkgconfig_args+=("${baseline_args[@]}")
    set +e
    scan_cli "${pkgconfig_args[@]}" -o json > "$pkgconfig_json"
    pkgconfig_json_status=$?
    set -e
    render_saved_supply "$pkgconfig_json" "$pkgconfig_sarif" "$pkgconfig_json_status"
    pkgconfig_exit="$RENDER_EXIT"
    if [[ "$pkgconfig_exit" -eq 2 ]]; then
      pkgconfig_error=1
    fi
    echo "Package-manager config SARIF: ${pkgconfig_sarif}"
    exit_code=$(worse "$exit_code" "$pkgconfig_exit")
  fi
fi

lock_sarif=""
if [[ "$check_lock" == "true" ]]; then
  lock_args=(lock --check "$workspace" --lang "$summary_lang" -o json)
  lock_exit=2
  lock_ready=1
  if [[ -n "${PR_BASE_SHA:-}" || "${GITHUB_EVENT_NAME:-}" == "pull_request" ]]; then
    if [[ -z "${PR_BASE_SHA:-}" ]] || ! git -C "$workspace" show --end-of-options "${PR_BASE_SHA}:ultraprobe.lock.json" > "$workdir/base.lock.json" 2>/dev/null; then
      echo "UltraProbe Action: cannot read ultraprobe.lock.json from the pull request base." >&2
      lock_ready=0
    else
      lock_args+=(--from "$workdir/base.lock.json")
    fi
  fi
  if [[ "$lock_ready" -eq 1 ]]; then
    lock_sarif="${sarif_file%.sarif}-lock.sarif"
    lock_status=0
    scan_cli "${lock_args[@]}" > "$workdir/lock.json" || lock_status=$?
    if [[ "$lock_status" -le 1 ]]; then
      render_saved_supply "$workdir/lock.json" "$lock_sarif" "$lock_status"
      lock_exit="$RENDER_EXIT"
    fi
  fi
  exit_code=$(worse "$exit_code" "$lock_exit")
fi

# Include lock results even when a prompt supplied the first SARIF run.
if [[ "$run_prompt_scan" -eq 0 || -n "$lock_sarif" ]]; then
  SARIF_OUT="$sarif_file" \
  PROMPT_RAN="$run_prompt_scan" \
  LOCK_SARIF="$lock_sarif" \
  DEPS_SARIF="${sarif_file%.sarif}-deps.sarif" \
  RULES_SARIF="${sarif_file%.sarif}-rules.sarif" \
  MCP_SARIF="${sarif_file%.sarif}-mcp-config.sarif" \
  WORKFLOWS_SARIF="${sarif_file%.sarif}-workflows.sarif" \
  DOCKERFILES_SARIF="${sarif_file%.sarif}-dockerfiles.sarif" \
  PRECOMMIT_SARIF="${sarif_file%.sarif}-precommit.sarif" \
  PKGCONFIG_SARIF="${sarif_file%.sarif}-pkgconfig.sarif" \
  env -u GITHUB_TOKEN -u GH_TOKEN node --input-type=module -e '
    import { existsSync, readFileSync, writeFileSync } from "node:fs"
    const parts = (process.env.PROMPT_RAN === "1" ? [process.env.SARIF_OUT, process.env.LOCK_SARIF] :
      [process.env.LOCK_SARIF, process.env.DEPS_SARIF, process.env.RULES_SARIF, process.env.MCP_SARIF, process.env.WORKFLOWS_SARIF, process.env.DOCKERFILES_SARIF, process.env.PRECOMMIT_SARIF, process.env.PKGCONFIG_SARIF])
      .filter(path => path && existsSync(path))
    if (parts.length === 0) process.exit(0)
    if (parts.length === 1) {
      writeFileSync(process.env.SARIF_OUT, readFileSync(parts[0]))
      process.exit(0)
    }
    const runs = []
    let schema
    let version = "2.1.0"
    for (const path of parts) {
      const sarif = JSON.parse(readFileSync(path, "utf8"))
      schema = sarif.$schema ?? schema
      version = sarif.version ?? version
      if (Array.isArray(sarif.runs)) runs.push(...sarif.runs)
    }
    writeFileSync(process.env.SARIF_OUT, JSON.stringify({ $schema: schema, version, runs }, null, 2) + "\n")
  ' || true
fi

# Assemble the renderer payload from files. Scan JSON never enters the shell as code.
PAYLOAD_JSON="$payload_json" \
PROMPT_JSON="$prompt_json" \
DEPS_JSON="$deps_json" \
RULES_JSON="$rules_json" \
MCP_JSON="$mcp_json" \
WORKFLOWS_JSON="$workflows_json" \
DOCKERFILES_JSON="$dockerfiles_json" \
PRECOMMIT_JSON="$precommit_json" \
PKGCONFIG_JSON="$pkgconfig_json" \
INPUT_THRESHOLD="$threshold" \
SCAN_EXIT="$exit_code" \
PROMPT_RAN="$prompt_ran" \
PROMPT_ERROR="$prompt_error" \
DEPS_RAN="$deps_ran" \
DEPS_ERROR="$deps_error" \
DEPS_SKIPPED="$deps_skipped" \
RULES_RAN="$rules_ran" \
RULES_ERROR="$rules_error" \
MCP_RAN="$mcp_ran" \
MCP_ERROR="$mcp_error" \
WORKFLOWS_RAN="$workflows_ran" \
WORKFLOWS_ERROR="$workflows_error" \
DOCKERFILES_RAN="$dockerfiles_ran" \
DOCKERFILES_ERROR="$dockerfiles_error" \
PRECOMMIT_RAN="$precommit_ran" \
PRECOMMIT_ERROR="$precommit_error" \
PKGCONFIG_RAN="$pkgconfig_ran" \
PKGCONFIG_ERROR="$pkgconfig_error" \
BASELINE_FROM_BASE="$baseline_from_base" \
BASELINE_CHANGED="$baseline_changed" \
BASELINE_ADDED="$baseline_added" \
env -u GITHUB_TOKEN -u GH_TOKEN node --input-type=module -e '
  import { existsSync, readFileSync, writeFileSync } from "node:fs"
  const readJson = (path) => {
    if (!path || !existsSync(path)) return null
    try { return JSON.parse(readFileSync(path, "utf8")) } catch { return null }
  }
  const payload = {
    threshold: Number(process.env.INPUT_THRESHOLD || 60),
    exitCode: Number(process.env.SCAN_EXIT || 0),
    promptRan: process.env.PROMPT_RAN === "1",
    promptError: process.env.PROMPT_ERROR === "1",
    prompt: readJson(process.env.PROMPT_JSON),
    depsRan: process.env.DEPS_RAN === "1",
    depsError: process.env.DEPS_ERROR === "1",
    depsSkipped: process.env.DEPS_SKIPPED || null,
    deps: readJson(process.env.DEPS_JSON),
    rulesRan: process.env.RULES_RAN === "1",
    rulesError: process.env.RULES_ERROR === "1",
    rules: readJson(process.env.RULES_JSON),
    mcpRan: process.env.MCP_RAN === "1",
    mcpError: process.env.MCP_ERROR === "1",
    mcp: readJson(process.env.MCP_JSON),
    workflowsRan: process.env.WORKFLOWS_RAN === "1",
    workflowsError: process.env.WORKFLOWS_ERROR === "1",
    workflows: readJson(process.env.WORKFLOWS_JSON),
    dockerfilesRan: process.env.DOCKERFILES_RAN === "1",
    dockerfilesError: process.env.DOCKERFILES_ERROR === "1",
    dockerfiles: readJson(process.env.DOCKERFILES_JSON),
    precommitRan: process.env.PRECOMMIT_RAN === "1",
    precommitError: process.env.PRECOMMIT_ERROR === "1",
    precommit: readJson(process.env.PRECOMMIT_JSON),
    pkgconfigRan: process.env.PKGCONFIG_RAN === "1",
    pkgconfigError: process.env.PKGCONFIG_ERROR === "1",
    pkgconfig: readJson(process.env.PKGCONFIG_JSON),
    baselineFromBase: process.env.BASELINE_FROM_BASE === "1",
    baselineChanged: process.env.BASELINE_CHANGED === "1",
    baselineAdded: Number(process.env.BASELINE_ADDED || 0),
  }
  writeFileSync(process.env.PAYLOAD_JSON, JSON.stringify(payload))
'

scan_cli report action --from "$payload_json" --lang "$summary_lang" --format markdown --out "$summary_md"
if [[ "$check_lock" == "true" ]]; then
  if [[ "$summary_lang" == "zh-TW" ]]; then
    printf '\n鎖定檔檢查結束碼為 %s。請在工作記錄查看變更。\n' "$lock_exit" >> "$summary_md"
  else
    printf '\nLock check exited with code %s. See the job log for changes.\n' "$lock_exit" >> "$summary_md"
  fi
fi

if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  cat "$summary_md" >> "$GITHUB_STEP_SUMMARY"
fi
if [[ -n "${RUNNER_TEMP:-}" ]]; then
  cp "$summary_md" "${RUNNER_TEMP}/ultraprobe-action-summary.md"
fi

if [[ "$pr_comment" == "true" ]]; then
  # Comment failures must not change the scan exit code.
  set +e
  if [[ -n "$comment_token" ]]; then
    GITHUB_TOKEN="$comment_token" INPUT_PR_COMMENT="$pr_comment" "${cli[@]}" report action-comment --body "$summary_md"
  else
    INPUT_PR_COMMENT="$pr_comment" env -u GITHUB_TOKEN "${cli[@]}" report action-comment --body "$summary_md"
  fi
  set -e
fi

unset comment_token
write_outputs "$exit_code"
