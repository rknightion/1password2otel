#!/bin/zsh -f
set -euo pipefail
account_flags=()
destination='~/1password2otel/catalog'
remote_group=''
if [[ $# == 2 && $1 == --settings ]]; then
    # Read one snapshot. Quote the destination for the remote POSIX shell.
    values=$(jq -ers '
        def selector: type == "string" and test("[^[:space:]]") and (test("[[:cntrl:]]") | not);
        if length == 1 and (.[0] |
            (.account | selector) and (.vault_id | selector) and (.ssh_alias | selector)
            and (.remote_dir | selector and startswith("/"))
            and (.remote_group | type == "number" and . == floor and . >= 0 and . < 4294967295))
        then .[0] | .account, .vault_id, .ssh_alias, (.remote_dir | @sh), .remote_group
        else error("invalid export settings") end
    ' "$2")
    fields=("${(@f)values}")
    account_flags=(--account "$fields[1]")
    destination=$fields[4]
    remote_group=$fields[5]
    set -- "$fields[2]" "$fields[3]"
fi
[[ $# == 2 && -n $1 && -n $2 && $1 != VAULT_ID && $2 != SSH_ALIAS ]] || {
    print -u2 'Supply a Personal vault ID and a configured SSH alias.'
    exit 2
}

# Finish the signed-in export before opening SSH. Keep raw overviews off disk.
catalog=$(op item list --vault "$1" --format json "${account_flags[@]}" | jq -esc '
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
    cd $destination
    tmp=\$(mktemp .personal.XXXXXXXX)
    trap 'rm -f \"\$tmp\"' EXIT
    cat > \"\$tmp\"
    test \"\$(wc -c < \"\$tmp\")\" -eq $size
    if test -n '$remote_group'; then
        chgrp '$remote_group' \"\$tmp\"
        chmod 0440 \"\$tmp\"
    fi
    mv -f \"\$tmp\" personal.json
"
