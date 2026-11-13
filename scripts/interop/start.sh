#!/bin/sh
set -eu
ssh-keygen -A
install -m 644 /test/ca.pub /etc/ssh/roger/ca.pub
printf '%s\n' 'example:test-host:agent' > /etc/ssh/roger/principals/agent
# A real, initially irrelevant KRL, never an empty RevokedKeys file.
ssh-keygen -q -t ed25519 -N '' -f /run/revoked
ssh-keygen -q -k -f /etc/ssh/roger/revoked.krl /run/revoked.pub
rm /run/revoked /run/revoked.pub
ssh-keygen -Q -l -f /etc/ssh/roger/revoked.krl >/dev/null
/usr/sbin/sshd -t
exec /usr/sbin/sshd -D -e
