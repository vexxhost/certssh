#!/bin/sh
# Prepares Azure Artifact Signing for sign.sh in a GitHub Actions job, after
# azure/login: gets a code signing token (masked in the log) and jsign (its
# checksum checked), and passes AZURE_SIGNING_TOKEN and JSIGN_JAR to the
# job's later steps.
set -eu
version=7.6
sha256=6cf58aa080e7ff82656f320cff8d4a3bff30408df8766806dcba3740dd839fa5
token=$(az account get-access-token --resource https://codesigning.azure.net --query accessToken -o tsv)
echo "::add-mask::$token"
jar="$RUNNER_TEMP/jsign-$version.jar"
curl -fsSLo "$jar" "https://github.com/ebourg/jsign/releases/download/$version/jsign-$version.jar"
echo "$sha256  $jar" | sha256sum -c - >/dev/null
{
	echo "AZURE_SIGNING_TOKEN=$token"
	echo "JSIGN_JAR=$jar"
} >>"$GITHUB_ENV"
