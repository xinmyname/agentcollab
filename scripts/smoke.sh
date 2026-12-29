#!/usr/bin/env bash
# End-to-end check against the relay the CLI is configured for, local or deployed. The developer side
# uses the CLI. The guest side uses only curl, following the invitation as a real guest would.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
go build -o "$work/agentcollab" ./cli/agentcollab
cli() { "$work/agentcollab" "$@"; }
field() { sed -n "s/.*\"$1\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p"; }
check() { if [[ "$2" == *"$3"* ]]; then echo "ok    $1"; else echo "FAIL  $1: expected '$3' in: $2"; exit 1; fi; }
status() { curl -sS -o /dev/null -w '%{http_code}' "$@"; }

invite=$(cli create "Smoke test")
session=$(sed -n 's/^Session: //p' <<<"$invite")
trap 'cli delete "$session" >/dev/null || true; rm -rf "$work"' EXIT
code=$(sed -n 's/^Join code (single use): //p' <<<"$invite")
instructions=$(sed -n 's/^Instructions: //p' <<<"$invite")
url=${instructions%/instructions}

check "instructions carry the relay address" "$(curl -sS "$instructions")" "$url/join"
check "bare address serves the instructions" "$(curl -sS "$url/")" "$url/join"
check "purge is not public" "$(status -X POST "$url/purge")" 404
joined=$(curl -sS -X POST "$url/join" --data-raw "$code")
token=$(field token <<<"$joined")
auth="Authorization: Bearer $token"
api="$url/sessions/$session"
check "code works only once" "$(status -X POST "$url/join" --data-raw "$code")" 403
check "no token, no access" "$(status "$api/messages")" 401

cli recv "$session" >/dev/null
cli recv "$session" --wait 20 >"$work/recv.json" &
waiter=$!
sleep 1
printf 'It hangs. password=hunter2 \xf0\x9f\x99\x82' >"$work/message.txt"
curl -sS -X POST "$api/messages" -H "$auth" --data-binary @"$work/message.txt" >/dev/null
wait $waiter
received=$(cat "$work/recv.json")
check "developer receives the message while waiting" "$received" "It hangs."
check "secrets are masked" "$received" "password=[REDACTED] 🙂"

cli send "$session" "Any console errors?" >/dev/null
check "guest receives the reply" "$(curl -sS "$api/messages?after=2&wait=25" -H "$auth")" "Any console errors?"

head -c 3000000 /dev/urandom >"$work/shot.png"
file=$(curl -sS -X POST "$api/attachments?name=shot.png" -H "$auth" --data-binary @"$work/shot.png" | field attachmentId)
cli download "$session" "$file" --out "$work/copy.png" >/dev/null
cmp "$work/shot.png" "$work/copy.png" && echo "ok    3 MB attachment arrives intact"
head -c 5300000 /dev/zero >"$work/big"
check "oversized attachment is refused" "$(status -X POST "$api/attachments?name=big" -H "$auth" --data-binary @"$work/big")" 413

check "large anonymous upload is refused" "$(status -X POST "$url/join" --data-binary @"$work/shot.png")" 413
check "large chunked upload is refused" "$(status -X POST "$url/join" -H 'Transfer-Encoding: chunked' --data-binary @"$work/shot.png")" 413
check "session closes" "$(cli close "$session")" '"closed"'
check "guest access ends" "$(status "$api/messages" -H "$auth")" 410
check "transcript survives" "$(cli transcript "$session")" "> Any console errors?"
echo "All checks passed."
