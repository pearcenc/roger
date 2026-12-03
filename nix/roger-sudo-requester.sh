#!/bin/bash
# Runs entirely under the dedicated requester UID.
set -euo pipefail
umask 077
cd "$2"
case "$1" in
    key)
        directory=$(mktemp -d .identity.XXXXXX)
        trap 'rm -rf "$directory"' EXIT
        ssh-keygen -q -t ed25519 -N '' -C '' -f "$directory/identity" </dev/null
        head -c 8193 "$directory/identity"
        ;;
    profile)
        if [[ -e config.json || -L config.json ]]; then
            [[ -f config.json && ! -L config.json && -O config.json &&
               $(stat -f %Lp config.json) == 600 ]]
        fi
        temporary=$(mktemp .profile.XXXXXX)
        trap 'rm -f "$temporary"' EXIT
        cat > "$temporary"
        mv -fh "$temporary" config.json
        ;;
    *) exit 1 ;;
esac
