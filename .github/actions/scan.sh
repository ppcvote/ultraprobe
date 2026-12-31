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
cli=(node "${ACTION_PATH}/bin/ultraprobe.mjs")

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

run_prompt_scan=0
if [[ -n "$file" || -n "$prompt" || -n "$url" ]]; then
  run_prompt_scan=1
fi

if [[ "$run_prompt_scan" -eq 0 && "$scan_deps" != "true" ]]; then
  echo "UltraProbe Action: provide file, prompt, or url." >&2
  write_outputs 2
  exit 0
fi

exit_code=0

if [[ "$run_prompt_scan" -eq 1 ]]; then
  args=(scan -t "$threshold")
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
  "${cli[@]}" "${args[@]}" -o table
  table_status=$?
  "${cli[@]}" "${args[@]}" -o sarif > "$sarif_file"
  sarif_status=$?
  set -e

  scan_exit=2
  if [[ "$table_status" -eq 0 && "$sarif_status" -eq 0 ]]; then
    scan_exit=0
  elif [[ "$table_status" -eq 1 && "$sarif_status" -eq 1 ]]; then
    scan_exit=1
  fi
  exit_code=$(worse "$exit_code" "$scan_exit")
fi

if [[ "$scan_deps" == "true" ]]; then
  if [[ "${GITHUB_EVENT_NAME:-}" != "pull_request" ]]; then
    echo "UltraProbe Action: scan-deps runs on pull_request only; skipped."
  else
    base_sha="${PR_BASE_SHA:-}"
    base_ref="${GITHUB_BASE_REF:-}"
    compare_ref=""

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
    if [[ -z "$compare_ref" ]]; then
      echo "UltraProbe Action: scan-deps needs the pull request base SHA or GITHUB_BASE_REF." >&2
      exit_code=$(worse "$exit_code" 2)
    else
      deps_sarif="${sarif_file%.sarif}-deps.sarif"
      set +e
      "${cli[@]}" supply --deps --base "$compare_ref" --lang en -o table
      deps_table=$?
      "${cli[@]}" supply --deps --base "$compare_ref" --lang en -o sarif > "$deps_sarif"
      deps_sarif_status=$?
      set -e
      deps_exit=2
      if [[ "$deps_table" -eq 0 && "$deps_sarif_status" -eq 0 ]]; then
        deps_exit=0
      elif [[ "$deps_table" -eq 1 || "$deps_sarif_status" -eq 1 ]]; then
        deps_exit=1
      fi
      echo "Dependency SARIF: ${deps_sarif}"
      if [[ "$run_prompt_scan" -eq 0 ]]; then
        cp "$deps_sarif" "$sarif_file"
      fi
      exit_code=$(worse "$exit_code" "$deps_exit")
    fi
  fi
fi

write_outputs "$exit_code"
