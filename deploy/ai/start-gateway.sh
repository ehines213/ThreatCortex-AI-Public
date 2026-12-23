#!/bin/sh
set -eu
umask 077
key=$(cat /run/secrets/ai_api_key)
case "$key" in
    ''|*[!0-9a-f]*) exit 1 ;;
esac
[ "${#key}" -eq 64 ] || exit 1
# Exact, case-sensitive comparison. The include lives only on the private tmpfs.
printf 'if ($http_authorization != "Bearer %s") { return 401; }\n' "$key" > /tmp/require-key.conf
unset key
exec nginx -e /dev/null -g 'daemon off;'
