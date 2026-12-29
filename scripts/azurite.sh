#!/usr/bin/env bash
# Runs the Azurite storage emulator on three ports from PORT up, keeping its data in FOLDER:
#   scripts/azurite.sh PORT FOLDER
# With only a port, prints the connection string for an emulator on that port instead.
# Needs Node, which nothing else here does. Installs Azurite into .azurite/ the first time.
set -euo pipefail
cd "$(dirname "$0")/.."
port=$1
if [[ $# == 1 ]]; then
  # The emulator's public, fixed account.
  account=devstoreaccount1
  key="Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="
  host=http://127.0.0.1
  echo "DefaultEndpointsProtocol=http;AccountName=$account;AccountKey=$key;BlobEndpoint=$host:$port/$account;QueueEndpoint=$host:$((port + 1))/$account;TableEndpoint=$host:$((port + 2))/$account"
  exit
fi
version=3.38.0
bin=.azurite/npm-$version/node_modules/.bin/azurite
[[ -x $bin ]] || npm install --silent --no-fund --no-audit --prefix ".azurite/npm-$version" "azurite@$version" >&2
exec "$bin" --silent --disableTelemetry --skipApiVersionCheck --location "$2" \
  --blobPort "$port" --queuePort $((port + 1)) --tablePort $((port + 2)) >/dev/null
