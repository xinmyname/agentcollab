#!/usr/bin/env bash
# Runs the relay locally at http://localhost:7071 against the Azurite storage emulator. Set PORT to use
# another port. The emulator takes the three after it.
# Uses a separate CLI profile, so it never touches your real admin key.
set -euo pipefail
cd "$(dirname "$0")/.."
port=${PORT:-7071}

cargo build --quiet --workspace
export AGENTCOLLAB_HOME="$PWD/.azurite/profile"
hash=$(target/debug/agentcollab init --url "http://localhost:$port" | sed -n 's/.*"admin_key_sha256": "\(.*\)".*/\1/p')
app=target/functions
rm -rf "$app"
cp -R relay/functions "$app"
cp target/debug/agentcollab-relay "$app/"
scripts/azurite.sh $((port + 1)) .azurite &
azurite=$!
trap 'kill -9 $azurite 2>/dev/null || true' EXIT
storage=$(scripts/azurite.sh $((port + 1)))

echo "In another terminal: export AGENTCOLLAB_HOME=$AGENTCOLLAB_HOME"
cd "$app"
ADMIN_KEY_SHA256=$hash STORAGE_CONNECTION_STRING=$storage AzureWebJobsStorage=$storage ASPNETCORE_FORWARDEDHEADERS_ENABLED=true \
  FUNCTIONS_REQUEST_BODY_SIZE_LIMIT=6291456 FUNCTIONS_WORKER_RUNTIME=custom FUNCTIONS_CORE_TOOLS_TELEMETRY_OPTOUT=1 func start --port "$port"
