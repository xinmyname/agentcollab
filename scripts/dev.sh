#!/usr/bin/env bash
# Runs the relay locally at http://localhost:7071 against the Azurite storage emulator.
# Uses a separate CLI profile, so it never touches your real admin key.
set -euo pipefail
cd "$(dirname "$0")/.."

export AGENTCOLLAB_HOME="$PWD/.azurite/profile"
hash=$(node cli/agentcollab.ts init --url http://localhost:7071 | node -p 'JSON.parse(require("fs").readFileSync(0)).admin_key_sha256')
npm --prefix relay run --silent build
relay/node_modules/.bin/azurite --silent --disableTelemetry --skipApiVersionCheck --location .azurite &
azurite=$!
trap 'kill -9 $azurite 2>/dev/null || true' EXIT

echo "In another terminal: export AGENTCOLLAB_HOME=$AGENTCOLLAB_HOME"
cd relay/dist
ADMIN_KEY_SHA256=$hash STORAGE_CONNECTION_STRING="UseDevelopmentStorage=true" AzureWebJobsStorage="UseDevelopmentStorage=true" \
  FUNCTIONS_WORKER_RUNTIME=node FUNCTIONS_CORE_TOOLS_TELEMETRY_OPTOUT=1 func start --port 7071
