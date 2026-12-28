#!/usr/bin/env bash
# Builds the relay and deploys it to the function app that Terraform created.
set -euo pipefail
cd "$(dirname "$0")/.."

group=$(terraform -chdir=infra output -raw resource_group_name)
app=$(terraform -chdir=infra output -raw function_app_name)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

npm --prefix relay ci --silent
npm --prefix relay run --silent typecheck
npm --prefix relay test
npm --prefix relay run --silent build
(cd relay/dist && zip -qr "$work/app.zip" .)
az functionapp deployment source config-zip --resource-group "$group" --name "$app" --src "$work/app.zip" --output none
echo "Deployed to $(terraform -chdir=infra output -raw relay_url)"
