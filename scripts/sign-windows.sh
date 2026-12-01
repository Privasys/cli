#!/bin/sh
# Copyright (c) Privasys. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0.
#
# goreleaser build hook: Authenticode-signs a Windows binary with Azure
# Artifact Signing, through jsign (runs on Linux). Called for every build
# target as: sign-windows.sh <os> <path>.
#
# Other targets are left alone. When the release job has no signing set up
# (JSIGN_JAR unset), the binary ships unsigned, as before. Once signing is set
# up, any failure stops the release: a binary is never published unsigned by
# accident. Artifact Signing timestamps every signature, so it stays valid
# after the 3-day signing certificate expires.
set -eu

os="$1"
path="$2"

[ "$os" = "windows" ] || exit 0

if [ -z "${JSIGN_JAR:-}" ]; then
  echo "sign-windows: signing not set up, $path ships unsigned"
  exit 0
fi

for v in AZURE_SIGNING_ENDPOINT AZURE_SIGNING_ACCOUNT AZURE_SIGNING_PROFILE; do
  eval "val=\${$v:-}"
  if [ -z "$val" ]; then
    echo "sign-windows: $v is not set" >&2
    exit 1
  fi
done

# A fresh token per binary (the sign-in from azure/login is cached by az).
token=$(az account get-access-token --resource https://codesigning.azure.net --query accessToken --output tsv)
if [ -z "$token" ]; then
  echo "sign-windows: no Azure access token" >&2
  exit 1
fi

java -jar "$JSIGN_JAR" \
  --storetype TRUSTEDSIGNING \
  --keystore "$AZURE_SIGNING_ENDPOINT" \
  --storepass "$token" \
  --alias "$AZURE_SIGNING_ACCOUNT/$AZURE_SIGNING_PROFILE" \
  --replace \
  "$path"

echo "sign-windows: signed $path"
