#!/bin/sh
# Format stdin as a Markdown checklist. No network, no secrets.
while IFS= read -r line; do
  printf -- '- [ ] %s\n' "$line"
done
