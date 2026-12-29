#!/usr/bin/env bash
# Builds the relay for Azure and deploys it to the function app that Terraform created.
set -euo pipefail
cd "$(dirname "$0")/.."

target=x86_64-unknown-linux-musl # Static, so it does not depend on what the Functions image contains.
command -v cargo-zigbuild zig >/dev/null || { echo "Install zig, then run: cargo install --locked cargo-zigbuild" >&2; exit 1; }
group=$(terraform -chdir=infra output -raw resource_group_name)
app=$(terraform -chdir=infra output -raw function_app_name)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

scripts/test.sh --quiet
rustup target add $target
cargo zigbuild --quiet --release --locked --target $target --package agentcollab-relay
cp -R relay/functions "$work/app"
cp target/$target/release/agentcollab-relay "$work/app/"
# zip records that the program is executable, which Azure needs.
(cd "$work/app" && zip -qr "$work/app.zip" .)
az functionapp deployment source config-zip --resource-group "$group" --name "$app" --src "$work/app.zip" --output none
echo "Deployed to $(terraform -chdir=infra output -raw relay_url)"
