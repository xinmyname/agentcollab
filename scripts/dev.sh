#!/usr/bin/env bash
# Runs the relay locally at http://localhost:7071 against the Azurite storage emulator.
# Uses a separate CLI profile, so it never touches your real admin key.
set -euo pipefail
cd "$(dirname "$0")/.."

export AGENTCOLLAB_HOME="$PWD/.azurite/profile"
hash=$(go run ./cli/agentcollab init --url http://localhost:7071 | sed -n 's/.*"admin_key_sha256":[[:space:]]*"\([^"]*\)".*/\1/p')

rm -rf relay/dist
mkdir -p relay/dist/relay relay/dist/root relay/dist/purge
go build -o relay/dist/handler ./relay
cp relay/host.json relay/dist/host.json
cp relay/functions/relay/function.json relay/dist/relay/function.json
cp relay/functions/root/function.json relay/dist/root/function.json
cp relay/functions/purge/function.json relay/dist/purge/function.json

if command -v azurite >/dev/null 2>&1; then
  azurite --silent --disableTelemetry --skipApiVersionCheck --location .azurite &
elif command -v npx >/dev/null 2>&1; then
  npx --yes azurite --silent --disableTelemetry --skipApiVersionCheck --location .azurite &
else
  echo "Error: azurite (or npx) is required to run the local storage emulator." >&2
  exit 1
fi
azurite=$!
trap 'kill -9 $azurite 2>/dev/null || true' EXIT

echo "In another terminal: export AGENTCOLLAB_HOME=$AGENTCOLLAB_HOME"
cd relay/dist
ADMIN_KEY_SHA256=$hash STORAGE_CONNECTION_STRING="UseDevelopmentStorage=true" AzureWebJobsStorage="UseDevelopmentStorage=true" \
  FUNCTIONS_WORKER_RUNTIME=custom FUNCTIONS_CORE_TOOLS_TELEMETRY_OPTOUT=1 func start --port 7071
