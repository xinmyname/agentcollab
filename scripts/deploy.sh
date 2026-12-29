#!/usr/bin/env bash
# Builds the relay and deploys it to the function app that Terraform created.
set -euo pipefail
cd "$(dirname "$0")/.."

group=$(terraform -chdir=infra output -raw resource_group_name)
app=$(terraform -chdir=infra output -raw function_app_name)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

go vet ./...
go test ./...

rm -rf relay/dist
mkdir -p relay/dist/relay relay/dist/root relay/dist/purge
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o relay/dist/handler ./relay
chmod +x relay/dist/handler
cp relay/host.json relay/dist/host.json
cp relay/functions/relay/function.json relay/dist/relay/function.json
cp relay/functions/root/function.json relay/dist/root/function.json
cp relay/functions/purge/function.json relay/dist/purge/function.json

(cd relay/dist && zip -qr "$work/app.zip" .)
az functionapp deployment source config-zip --resource-group "$group" --name "$app" --src "$work/app.zip" --output none
echo "Deployed to $(terraform -chdir=infra output -raw relay_url)"
