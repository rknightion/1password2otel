#!/bin/zsh -f
set -euo pipefail
umask 077
unset OP_SERVICE_ACCOUNT_TOKEN OP_CONNECT_HOST OP_CONNECT_TOKEN
export PATH="$PATH:/opt/homebrew/bin:/usr/local/bin"
cd "${0:A:h}"

# Record only the result and completion time, even on an invalid configuration.
result=failure
if timeout 180 ./export-personal.zsh --settings settings.json; then
    result=success
fi
tmp=$(mktemp .last-export.XXXXXXXX)
trap 'rm -f "$tmp"' EXIT
print -r -- "$(date -u +%Y-%m-%dT%H:%M:%SZ) $result" > "$tmp"
mv -f "$tmp" last-export
print -r -- "Personal catalog export: $result"
[[ $result == success ]]
