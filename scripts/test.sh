#!/usr/bin/env bash
# Runs the tests against a storage emulator of their own. Arguments go to `cargo test`.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
azurite=
trap '[[ -z $azurite ]] || { kill -9 $azurite; wait $azurite; } 2>/dev/null || true; rm -rf "$work"' EXIT

# Away from the default ports, and different each time, so that it can run next to scripts/dev.sh or itself.
port=$((20000 + RANDOM % 10000))
scripts/azurite.sh $port "$work" &
azurite=$!
until curl -s -o /dev/null "http://127.0.0.1:$port/" && curl -s -o /dev/null "http://127.0.0.1:$((port + 2))/"; do
  kill -0 $azurite 2>/dev/null || { echo "The storage emulator did not start" >&2; exit 1; }
  sleep 0.1
done

export TEST_STORAGE_CONNECTION_STRING=$(scripts/azurite.sh $port)
cargo test --workspace "$@"
