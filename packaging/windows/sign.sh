#!/bin/sh
# Signs Windows executables and installers with Azure Artifact Signing when
# the release workflow provides credentials, and does nothing otherwise, so
# local and fork builds still work. The token is read from the environment so
# it never appears in a process list.
set -eu
[ -n "${AZURE_SIGNING_TOKEN:-}" ] || exit 0
files=""
for f in "$@"; do
	case "$f" in *.exe | *.msi) files="$files $f" ;; esac
done
[ -n "$files" ] || exit 0
# shellcheck disable=SC2086 # paths from goreleaser and the release job have no spaces
exec java -jar "$JSIGN_JAR" \
	--storetype TRUSTEDSIGNING \
	--keystore "$AZURE_SIGNING_ENDPOINT" \
	--storepass env:AZURE_SIGNING_TOKEN \
	--alias "$AZURE_SIGNING_ACCOUNT/$AZURE_SIGNING_PROFILE" \
	--tsmode RFC3161 --tsaurl http://timestamp.acs.microsoft.com \
	--name certssh --url https://github.com/vexxhost/certssh \
	$files
