#!/bin/bash
set -euo pipefail
bundle="$1"
shift
cd "$(dirname "$0")/.."
if command -v sha256sum >/dev/null; then
  digest="$(sha256sum < "$bundle/roger-pam")"
else
  digest="$(shasum -a 256 < "$bundle/roger-pam")"
fi
digest="${digest%% *}"
"$@" -std=c17 -Wall -Wextra -Werror -bundle \
  "-DROGER_PAM_HELPER_SHA256=\"$digest\"" \
  -Wl,-exported_symbol,_pam_sm_authenticate -Wl,-exported_symbol,_pam_sm_setcred \
  -o "$bundle/pam_roger.so" pam/pam_roger.c pam/bundle.c pam/wait.c "${ROGER_PAM_LINK:--lpam}"
/usr/bin/install -m 0755 internal/pamroger/roger-callback-shell.sh "$bundle/roger-callback-shell"
