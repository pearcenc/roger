# Enable SSH approvals for one host

**You need** a [paired phone](iphone.md), an [enrolled requester](requester.md) with the OpenSSH client, and an SSH server reachable from that requester. The steps below use Linux OpenSSH. Keep a working console or independent administrator session open throughout setup.

Choose the Roger host ID and a real OS login account. This example uses `storage-01` and `agent-ops`. Replace the example DNS name and source address with values for your network.

## On the SSH server

1. In Roger **Settings → Certificate authority**, tap **Share CA public key**. Bring the public key file to the host over your existing trusted path. Run `ssh-keygen -lf FILE` there and compare the fingerprint with the one on the phone. Continue only if they match.
2. On first setup, create the directories with `sudo install -d -o root -g root -m 0755 /etc/ssh/roger/principals`. Create the following root-owned files. Keep their directories and files protected from writes by login users. Preserve any existing trust and revocations when updating a host.

   | File | Contents |
   | --- | --- |
   | `/etc/ssh/roger/privileged-ca.pub` | The verified phone CA public key |
   | `/etc/ssh/roger/principals/agent-ops` | A single line containing `storage-01:agent-ops` |
   | `/etc/ssh/roger/revoked.krl` | A key revocation list. Create it on first install with `sudo ssh-keygen -k -f /etc/ssh/roger/revoked.krl`. Verify it with `ssh-keygen -Q -l -f /etc/ssh/roger/revoked.krl`. |

3. Configure `sshd` to use these files. Put the directives in the global section of `/etc/ssh/sshd_config`, or in a drop-in included by that section.

   ```text
   TrustedUserCAKeys /etc/ssh/roger/privileged-ca.pub
   AuthorizedPrincipalsFile /etc/ssh/roger/principals/%u
   RevokedKeys /etc/ssh/roger/revoked.krl
   ```

4. Run `sudo sshd -t`, then inspect the effective settings with `sudo sshd -T -C user=agent-ops,host=storage-01,addr=192.0.2.8` using your own values. Reload the service only after both checks pass. Keep the recovery session open.
5. Copy the server’s **host public key** (for example `/etc/ssh/ssh_host_ed25519_key.pub`) to the requester over the trusted path as `verified-host-key.pub`. This key identifies the destination. The phone CA in step 1 identifies the signer of login certificates.

## On the requester

Add the verified target once. Set `--source` to the requester’s IPv4 address as the server sees it, in CIDR form. Roger stores the verified host key in this profile’s own known-hosts file under the Roger host ID. Two host IDs need two pins, even on one machine.

```sh
roger hosts add storage-01 --address storage.example --account agent-ops \
  --source 192.0.2.8/32 --host-key "$(cat verified-host-key.pub)"
roger ssh storage-01 --reason "Verify first login" -- id -un
```

Approve the request on the phone. Expect `agent-ops` on the requester. Verify the host rejects the wrong host principal, account and source before relying on it. Certificates default to a 20-minute login window. An established session may last longer. [Rotation, revocation and recovery](../design/ssh.md#6-rotation-revocation-and-recovery)

## Use native OpenSSH

For tools such as `scp`, initialize an alias once, then refresh its credential when needed.

```sh
roger ssh-config init agent-ops@storage-01
roger ssh-config refresh agent-ops@storage-01 --reason "Verify native SSH"
```

Wait for `ready`. Run `ssh -F CONFIG_FILE ALIAS id -un` using the returned `configFile` and `alias`. Native OpenSSH can use the published credential until expiry, subject to host revocation. To use plain `ssh ALIAS`, the optional `roger ssh-config install` step requires a client supporting `Tag` and `Match tagged`. [Managed alias reference](../reference/commands.md#using-a-managed-openssh-alias)
