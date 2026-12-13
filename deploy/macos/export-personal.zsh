#!/bin/zsh -f
set -euo pipefail
[[ $# == 2 && -n $1 && -n $2 && $1 != VAULT_ID && $2 != SSH_ALIAS ]] || {
    print -u2 'Supply a Personal vault ID and a configured SSH alias.'
    exit 2
}

# Finish the signed-in export before opening SSH. Keep raw overviews off disk.
catalog=$(op item list --vault "$1" --format json | jq -esc '
    if length != 1 or (.[0] | type) != "array" then error("expected one array") else . end
    | .[0] | map(
        if (.id | type == "string" and length > 0)
            and (.title | type == "string")
            and (.category | type == "string")
            and (.tags == null or (.tags | type == "array" and all(.[]; type == "string")))
        then {id, title, category, tags: (.tags // [])}
        else error("invalid item overview") end
    )
')
size=$(print -rn -- "$catalog" | wc -c)
(( size > 0 && size <= 16777216 )) || exit 1

# A dropped connection can look like EOF to the receiver. Check the byte
# count before replacing the file in the poller's mounted directory.
print -rn -- "$catalog" | ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes -- "$2" "
    set -eu
    umask 077
    cd ~/1password2otel/catalog
    tmp=\$(mktemp .personal.XXXXXXXX)
    trap 'rm -f \"\$tmp\"' EXIT
    cat > \"\$tmp\"
    test \"\$(wc -c < \"\$tmp\")\" -eq $size
    mv -f \"\$tmp\" personal.json
"
