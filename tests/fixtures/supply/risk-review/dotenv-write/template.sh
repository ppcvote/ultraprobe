ENV_FILE="${ENV_FILE:-.env}"
printf "%s=%s\n" "$key" "$value" >> "$ENV_FILE"
set -a
source .env
set +a
