#!/bin/sh
set -eu
ssh-keygen -A
install -m 644 /test/ca.pub /etc/ssh/roger/ca.pub
printf '%s\n' 'test-host:agent' > /etc/ssh/roger/principals/agent
if [ "${ROGER_INTEROP_SUDO:-}" = 1 ]; then
    printf '%s\n' 'test-host:sudo-auth:agent' > /etc/ssh/roger/principals/agent
    # sshd expands SSH_USER_AUTH at login.
    # shellcheck disable=SC2016
    printf '\n%s\n' 'Match User agent' '    ExposeAuthInfo yes' '    DisableForwarding yes' \
        '    PermitTTY no' '    PermitUserRC no' '    ForceCommand /bin/cat "$SSH_USER_AUTH"' >> /etc/ssh/sshd_config
fi
# A real, initially irrelevant KRL, never an empty RevokedKeys file.
ssh-keygen -q -t ed25519 -N '' -f /run/revoked
ssh-keygen -q -k -f /etc/ssh/roger/revoked.krl /run/revoked.pub
rm /run/revoked /run/revoked.pub
ssh-keygen -Q -l -f /etc/ssh/roger/revoked.krl >/dev/null
/usr/sbin/sshd -t
exec /usr/sbin/sshd -D -e
