#!/usr/bin/env bash
# Run ultraprobe scan from the checked-out action and write SARIF.
# Inputs arrive as environment variables so workflow values are not interpolated into the shell.
set -euo pipefail

file="${INPUT_FILE:-}"
prompt="${INPUT_PROMPT:-}"
url="${INPUT_URL:-}"
threshold="${INPUT_THRESHOLD:-60}"
sarif_file="${INPUT_SARIF_FILE:-ultraprobe.sarif}"
cli=(node "${ACTION_PATH}/bin/ultraprobe.mjs")

write_outputs() {
  echo "sarif-file=${sarif_file}" >> "$GITHUB_OUTPUT"
  echo "exit-code=$1" >> "$GITHUB_OUTPUT"
}

if [[ -z "$file" && -z "$prompt" && -z "$url" ]]; then
  echo "UltraProbe Action: provide file, prompt, or url." >&2
  write_outputs 2
  exit 0
fi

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

exit_code=2
if [[ "$table_status" -eq 0 && "$sarif_status" -eq 0 ]]; then
  exit_code=0
elif [[ "$table_status" -eq 1 && "$sarif_status" -eq 1 ]]; then
  exit_code=1
fi

write_outputs "$exit_code"
