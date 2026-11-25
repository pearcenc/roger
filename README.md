# Roger 0.1

Roger lets one operator approve short-lived SSH access and 1Password secret
release from an iPhone. The phone holds the SSH CA and vault credentials; a
self-hosted broker queues requests and relays results. The requester CLI uses
certificates for SSH or gives approved secret fields to a command it runs.

Roger's development version is **0.1.0**. The iPhone app and both Go binaries
share [`internal/version/VERSION`](internal/version/VERSION). The HTTP/wire
protocol uses version 1 independently of the software release version.

Roger is a personal-use project through at least 1.0. The first planned live
workflow is SSH access. Until 1.0, releases may break compatibility
with older components, commands, configuration and stored data. For incompatible
data changes, [reset the affected component](#reset-upgrade-and-remove) and set it
up again.

## Components and requirements

| Component | Runs on | Requirements |
| --- | --- | --- |
| Roger app | Physical iPhone | iOS 18+, biometrics, developer provisioning |
| `roger-broker` | macOS or Linux | Private state/config, operator-supplied HTTPS endpoint |
| `roger` | Requester machine, macOS or Linux | An enrolled identity, HTTPS access to the broker, OpenSSH for SSH requests |

Go builds use the toolchain pinned in `go.mod` and need no cgo. App development
requires macOS, Xcode selected by `xcode-select`, Swift 6.3+ and a paid Apple
Developer account. Python 3 and `ssh-keygen` support fixture/signing checks;
Docker and Tailscale are used by the optional interoperability harnesses.

## Clone and build

```sh
git clone https://github.com/joshpearce/roger.git
cd roger
mkdir -p build
CGO_ENABLED=0 go build -o build/roger ./cmd/roger
CGO_ENABLED=0 go build -o build/roger-broker ./cmd/roger-broker
build/roger --version
build/roger-broker --version
```

To build for another machine, set the target platform. CI builds
`darwin/arm64`, `linux/amd64` and `linux/arm64`:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o build/linux-amd64/roger-broker ./cmd/roger-broker
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o build/linux-amd64/roger ./cmd/roger
```

Install each binary on the `PATH`, owned by root or by the account that runs it
and not writable by group or other, for example
`sudo install -m 0755 build/roger-broker /usr/local/bin/`. The broker refuses to
start from an executable that fails this check.

Build the unsigned Swift targets with `swift build`. To build/install the phone
app, enable Developer Mode on the iPhone, pair it with your Mac, then run:

```sh
./signing/setup.sh
./build.sh --install
```

Setup writes ignored `signing/local.config` using your own Apple identifiers and
profile. Set its `POLICY_FILE` to a private policy with your SSH/vault inventory;
the checked-in policy is empty. Each host needs a unique ID and `kind`; each vault
entry also needs its provider `vaultId`. Requester identities and grants are
approved on the phone at run time. The full policy shape is in
[the protocol specification](docs/spec/01-protocol.md#104-phone-policy).

Keep bundle/team/keychain identifiers stable across upgrades. The
[build and signing guide](signing/README.md) covers provisioning, APNs entitlements,
policy bundling and identity-change protection. `BUILD_NUMBER` overrides the
app's build number; the release version comes from the shared version file.

## Agent skill sources

Roger includes standalone personal-skill sources for
[Codex](integrations/codex/roger/SKILL.md) and
[Claude Code](integrations/claude/roger/SKILL.md). Copy them into the personal
skill locations supported by each tool; do not merge them into `AGENTS.md` or
`CLAUDE.md`:

```text
integrations/codex/roger/SKILL.md  -> ~/.agents/skills/roger/SKILL.md
integrations/claude/roger/SKILL.md -> ~/.claude/skills/roger/SKILL.md
```

The two files intentionally use only portable Agent Skills frontmatter and keep
deployment inventory out of the instructions. Configuration management may copy
them into place, but the Roger repository remains their source of truth.

## Deploy the broker

Run the broker under a dedicated account that no agent uses. It listens on
loopback only; HTTPS is supplied in front of it. At startup it refuses to run
unless the configuration file, the APNs key file (when enabled) and the state
directory are owned by the broker's own account, are a regular file or directory
rather than a symlink, and grant no group or other access (BRK-005). On Linux,
for example:

```sh
sudo useradd --system --user-group --home-dir /var/lib/roger --shell /usr/sbin/nologin roger
sudo install -d -m 0755 /etc/roger
sudo install -d -m 0700 -o roger -g roger /var/lib/roger
sudo install -m 0600 -o roger -g roger broker.json /etc/roger/broker.json
```

Example `/etc/roger/broker.json`:

```json
{
  "brokerId": "broker-01",
  "advertisedOrigin": "https://broker.example",
  "listen": "127.0.0.1:8443",
  "stateDir": "/var/lib/roger",
  "hosts": [
    {"id": "storage-01", "name": "Storage", "kind": "ssh",
     "address": "storage.example", "port": 22}
  ],
  "limits": {"pendingPerRequester": 5, "pendingTotal": 100, "createPerMinute": 6},
  "apns": {"enabled": false},
  "discovery": {"enabled": false},
  "log": {"level": "info"}
}
```

Replace the origins, hosts and paths. `advertisedOrigin` must exactly match the
HTTPS origin entered on the phone and used by requesters, including any port.
Validate and start the broker as that account, because the ownership checks
compare files with the account running the command:

```sh
sudo -u roger roger-broker config validate --config /etc/roger/broker.json
sudo -u roger roger-broker serve --config /etc/roger/broker.json
```

The administration commands below (`pair` and `phone`) read the same state
directory and must also run as that account.

For a tailnet deployment, Tailscale Serve can terminate HTTPS in front of the
loopback listener:

```sh
tailscale serve --bg --https=443 http://127.0.0.1:8443
```

Use the actual Serve origin in the config. Keep the endpoint on the controlled
tailnet. Configuration changes take effect after restart. SQLite holds
registrations, requests and optional catalogs.

### Run the broker as a service

The broker writes audit and operational events as JSON Lines on stdout and plain
diagnostics on stderr. On `SIGTERM` it finishes in-flight requests and closes the
database; pending requests survive a restart. A minimal systemd unit,
`/etc/systemd/system/roger-broker.service`:

```ini
[Unit]
Description=Roger broker
After=network.target

[Service]
User=roger
Group=roger
ExecStart=/usr/local/bin/roger-broker serve --config /etc/roger/broker.json
Restart=on-failure
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now roger-broker
journalctl -u roger-broker
```

On macOS, a LaunchDaemon can run the same command: set `UserName` to the broker
account, `ProgramArguments` to the `serve` command, `KeepAlive` to true, and
`StandardOutPath` and `StandardErrorPath` to files your log collection reads.
Neither the unit nor a plist is exercised by CI; check them against your system.
[Audit logging](docs/spec/06-audit-logging.md) describes what the events record.

### Optional push notifications

Without push, the phone finds pending requests whenever Roger is opened, on
refresh, and every five seconds while the main screen is visible. To wake the
phone with APNs:

1. In the Apple Developer account, under **Certificates, Identifiers & Profiles →
   Keys**, create a key with Apple Push Notifications service enabled. Download
   its `.p8` file and note its key ID.
2. Build the app with `APNS_ENVIRONMENT` set in `signing/local.config`.
   `development` uses the APNs sandbox and matches a development profile;
   `build.sh` refuses a mismatch.
3. Copy the key to the broker host as a file owned by the broker account with
   mode `0600`, for example `/etc/roger/private/apns.p8`.
4. Set the `apns` block and restart the broker. `keyFile` must be an absolute path:

   ```json
   "apns": {"enabled": true, "teamId": "ABCDE12345", "keyId": "KEY1234567",
            "keyFile": "/etc/roger/private/apns.p8"}
   ```

The phone reports its device token, APNs environment and topic when it pairs;
the broker config does not choose them. For a phone that is already paired,
enable notifications in Roger Settings. "Notifications ready" means setup
finished, not that a push was delivered. The broker reads the key once at
startup and never logs it; it grants no signing or approval authority.

### Pair the phone

On a fresh database, enter the broker URL in Roger Settings and register the
phone. Hosts without `caFingerprint` route to this durable first-phone default.
Additional/replacement phones require an explicit pairing window:

```sh
sudo -u roger roger-broker pair --config /etc/roger/broker.json
sudo -u roger roger-broker phone list --config /etc/roger/broker.json
```

## Prepare SSH hosts

Pairing installs no SSH host trust; each host is changed explicitly. Before any
host depends on Roger, set up and test an administrative path that does not need
the phone, such as a separately protected SSH key or console access (SSH-013).
Roger 0.1 validates Linux hosts; on other systems check the equivalent paths.

1. Get the phone's CA public key. Share it from Roger Settings, or use the file
   the broker saved at registration, `<stateDir>/phone-ca/<fingerprint>.pub`;
   `roger-broker phone list` prints its path. Run `ssh-keygen -lf FILE` on the
   exact file you will install and compare the fingerprint with the phone by eye.
2. On the host, create root-owned files that no login user can write:

   | File | Contents |
   | --- | --- |
   | `/etc/ssh/roger/privileged-ca.pub` | The phone CA public key |
   | `/etc/ssh/roger/principals/<account>` | One line per allowed principal, `<host-id>:<account>`, for example `storage-01:agent-ops` |
   | `/etc/ssh/roger/revoked.krl` | A KRL created with `ssh-keygen -k`; an empty text file is not valid |

   ```sh
   sudo ssh-keygen -k -f /etc/ssh/roger/revoked.krl
   sudo ssh-keygen -Q -l -f /etc/ssh/roger/revoked.krl
   ```

3. Only after those files exist, add to `sshd_config`:

   ```text
   TrustedUserCAKeys /etc/ssh/roger/privileged-ca.pub
   AuthorizedPrincipalsFile /etc/ssh/roger/principals/%u
   RevokedKeys /etc/ssh/roger/revoked.krl
   ```

4. Run `sshd -t`, then inspect the effective settings with
   `sshd -T -C user=agent-ops,host=storage-01,addr=100.64.0.10`. Reload `sshd`
   through the service manager, and test a new Roger login while a working
   recovery session stays open. Then check that the wrong host, wrong account and
   wrong source address all fail.

Each host accepts only principals qualified with its own host ID, so one
approval cannot reach another host. Revocation, CA rotation and recovery are in
[SSH host policy](docs/spec/04-ssh-policy-and-hosts.md#6-rotation-revocation-and-recovery).

## Enroll and use a requester

```sh
roger register --broker https://broker.example --name "My agent"
```

Approve the proposed requester identity and selected hosts/vaults on the phone.
The CLI stores its identity/config under `~/.config/roger/`; use `--config FILE`
when managing separate identities.

Before the first SSH request, record each host's key. `roger` checks host keys
only against its own `~/.config/roger/known_hosts` (or the `knownHostsFile` in
its config); it never reads `~/.ssh/known_hosts`, never writes the file, and
refuses to run if the file is missing or writable by group or other. Each line
is `<host-id> <key-type> <base64>`, keyed by Roger host ID rather than address.
Take the key from the host itself, not from the network, for example by running
this on the host and carrying the output to the requester by a trusted path:

```sh
awk '{print "storage-01", $1, $2}' /etc/ssh/ssh_host_ed25519_key.pub
```

Append the line, then `chmod 600 ~/.config/roger/known_hosts`. Two host IDs
served by one machine each need their own line.

```sh
roger hosts
roger hosts --json
roger acquire storage-01 --account agent-ops --source 100.64.0.10/32 --reason "Maintenance"
roger access --id REQUEST_ID
roger ssh storage-01 --account agent-ops --source 100.64.0.10/32 --reason "Maintenance"
```

`roger acquire` submits without waiting and prints a JSON request record. A later
`roger access --id REQUEST_ID` prints `pending`, `ready`, `denied`, or `expired`
JSON; without `--id` it checks every cached scope. `roger ssh` reuses a ready
certificate only when the requester identity, broker, host, account, and exact
canonical source list match, otherwise it makes a fresh request and waits.
`roger acquire`, `roger ssh`, and `roger cert` accept `--duration` for the approved login window, for example
`--duration 2h`. It defaults to `20m` and accepts whole seconds from `5m` through
`6h`. The separate `--timeout` controls how long the request can await approval.
The cached certificate allows repeated new logins until its original expiry. Existing
sessions and access installed by that account can outlast the certificate.

Use `roger help`, `roger ssh --help` or `roger-broker help` to discover commands
without configuration. Flags can precede or follow positional arguments;
`--config FILE` can appear anywhere before a child-command separator. Long flags
use two dashes. Supply SSH remote commands after `--`, for example
`roger ssh storage-01 --source 192.0.2.1/32 -- id -un`.

Both binaries provide static shell completion. Install the script for your shell
and repeat with `roger-broker` if needed:

```sh
roger completion bash > ~/.local/share/bash-completion/completions/roger
roger completion zsh > ~/.zfunc/_roger
roger completion fish > ~/.config/fish/completions/roger.fish
```

Create the destination directory first. Bash needs bash-completion loaded; add
`~/.zfunc` to zsh's `fpath` before `compinit`. Completion offers commands and
flags without reading configuration or contacting the broker.

## Configure optional 1Password release

Add a `kind: "vault"` entry to the broker inventory, and a matching phone-policy
entry with the actual 1Password vault ID, then rebuild the app. If the desktop
1Password CLI is available, `op vault get "VAULT NAME" --format json` can identify
that vault. In phone Settings enroll a read-only service-account token by system
paste or QR; it never belongs in broker config or phone policy. Grant the
requester access to that vault through phone enrollment.

```sh
roger secrets list --vault infra --reason "Find a deployment item"
roger secrets exec ITEM-ID --vault infra --name "Exact item name" \
  --env SERVICE_TOKEN=credential -- COMMAND ARGUMENTS
```

`exec` requires explicit env/file bindings and `-- COMMAND`. Values go to that
command; bound values of at least eight bytes are redacted from its stdout/stderr.
Short or transformed values may pass through. This is output hygiene, not a
boundary against the requester or other processes of the same OS user.

Optional metadata discovery is disabled by default. Enable `discovery.enabled`
and restart, then explicitly **Publish item metadata** in phone Settings. It
uses fresh biometrics and lets the broker retain IDs, names and categories for
currently authorized requesters:

```sh
roger secrets discover --vault infra
```

This reads the last published snapshot; changes need explicit republication.
`secrets list` remains a private approval-and-seal request, and secret values
always require their own approval. [Secret-release contracts](docs/spec/05-secret-release.md)
describe custody, projection and release limits.

## Configure AWS Roles Anywhere

Roger creates no AWS resources. Set these up first with your normal AWS tools;
their identifiers become the flags of `roger aws propose-profile`. The anchor,
profile and role must be in the `--sso-account` account, and the anchor and
profile in the `--region` region; the CLI and phone reject ARNs from elsewhere.

- **IAM Identity Center bootstrap access** (`--sso-url`, `--sso-region`,
  `--sso-account`, `--sso-role`): a permission set assigned to the operator in the
  account that holds the trust anchor. The phone uses it only while enrolling or
  recovering. Allow it only `rolesanywhere:GetTrustAnchor`, `UpdateTrustAnchor`,
  `EnableTrustAnchor` and `DisableTrustAnchor` on that one anchor, with no IAM,
  profile-changing, `CreateTrustAnchor` or `sts:AssumeRole` permission. Signing in
  can expose every other role assigned to that person, so sign in only on the
  trusted phone. Enrollment also asks for the Identity Center issuer URL,
  `https://identitycenter.amazonaws.com/ssoins-` followed by 16 hexadecimal
  digits; Roger does not derive it from the portal URL.
- **A Roles Anywhere trust anchor for each phone** (`--trust-anchor-arn`). It must
  already exist. Enrollment disables it, replaces its certificate bundle with the
  phone's own CA, enables it and reads it back; any earlier certificate is
  overwritten, not kept alongside.
- **A target role** (`--role-arn`) trusted only by `rolesanywhere.amazonaws.com`,
  with conditions on the anchor ARN (`aws:SourceArn`), the account
  (`aws:SourceAccount`) and the certificate subject OU (`--certificate-ou`). Its
  permissions are everything an approved requester can do.
- **A Roles Anywhere profile** (`--profile-arn`) that permits only that role and
  allows 900-second sessions. Roger always requests 900 seconds (`--duration 15m`).

`--expected-scope` is descriptive text for the phone review; only the role and
profile limit what AWS allows. The broker never receives AWS credentials. The
sign-in browser shows an HTTP warning for the loopback callback, and hardware-key
MFA has not been observed. Enrollment and one release have been verified against
a live test setup; wrong-identity denials and the other remaining live checks are
open in [#0012](issues/0012-feature-med-paused-aws-roles-anywhere.md) and
[#0019](issues/0019-story-med-paused-aws-enrollment-and-anchor-reconciliation.md).
The [proposed contracts](docs/spec/proposed/aws-roles-anywhere.md) have the full
intended requirements.

Open **Settings → AWS setup and status** to see the accepted profile, active
requester grants and local generation status for the configured broker. Follow
the next step to review a profile, grant a requester access, stage local keys
and review exact trust anchor replacement. Roger marks enrollment verified
after checking the remote CA and authenticating with the staged identity.

`roger aws propose-profile` accepts `--out FILE` for signed public file export
and phone paste, or `--submit` for authenticated broker delivery. See the
[AWS profile and release contracts](docs/spec/07-aws-intent.md) for flags and
requester usage. The sign-in compatibility check and retained generation records
are under **Advanced AWS recovery**. The [device procedure](docs/testing/device.md#guided-aws-setup)
tracks live enrollment and release validation.

## Reset, upgrade and remove

For an incompatible pre-1.0 change, install the app and both Go binaries from
the same release and reset affected state explicitly:

- **iPhone.** Use **Settings → Device retirement → Erase all local Roger data**
  while the existing app can still open its stores. After installing, pair the
  phone again and reestablish SSH host trust, requester grants and vault
  enrollment as applicable. The reset deletes Roger's local keys, including
  its SSH CA, and leaves external services and host trust in place.
- **Requester CLI.** Delete the selected Roger profile's config, identity and
  runtime files, then re-register and rebuild its Roger known-hosts file from
  trusted host keys. The default profile is under `~/.config/roger/`. With
  `--config FILE`, verify the identity and known-hosts paths and remove only
  files dedicated to the profile being reset.
- **Broker.** Stop it, discard the incompatible data in its dedicated state
  directory, and start with an empty, owner-only state directory. Update and
  validate the broker configuration for the new release, then pair and enroll
  again. Preserve external signing inputs and provider keys.

**Upgrading from fixed five-minute SSH certificates.** The new app and broker
require a signed duration. Older SSH requests cannot be approved by the new
components, and phone history containing those requests uses the old format.
Before upgrading, verify independent admin access to each SSH host. Use the
reset steps above and set up all three components afresh. Request new
certificates after setup and replace the former CA trust on each host.

**Upgrade with compatible state.** Build the new broker binary and run
`config validate` with it as the broker account. Stop the broker, copy the
whole state directory to a
protected backup (the database with its `-wal` and `-shm` files, and
`phone-ca/`), install the binary and start it. Keep any backup with the release
that can read it. Install the app with the same signing identifiers to keep its
keys and replace the requester binary to keep the existing profile.

**Back up the state directory** while the broker is stopped. It holds no private
keys or secret values in the clear, but it does hold phone and requester public
keys, enrollments, routing, request metadata, denial notes, push tokens, sealed
ciphertext until each request's deadline, and any published catalogs, so keep
the backup owner-only. Restoring an older copy also undoes later changes: check
`roger-broker phone list` and repeat any phone revocation made after the backup.

**Revoke a phone** with `roger-broker phone revoke PHONE --config FILE`. Its
pending requests expire immediately, but certificates it already issued stay
valid until their original expiry. To invalidate them, use the host KRL. Hosts routed
to a revoked default phone stay unavailable until routing is changed
explicitly. Revocation does not remove the CA from any host: remove it from
`TrustedUserCAKeys` and add it to the KRL.

**Remove a requester.** Roger 0.1 has no command or Settings action that removes
an approved SSH or vault requester. Every request still needs a fresh approval
on the phone, so deny it. To cut access off entirely, remove the host's
principal or CA trust, or revoke the phone. AWS requester grants can be revoked
in the phone's AWS settings; that changes local permission only and does not
disable the anchor or end AWS sessions. On the requester machine, deleting
`~/.config/roger/` discards that identity.

**Retire the phone** with **Settings → Device retirement → Erase all local Roger
data**. It does not touch the broker, hosts, AWS or 1Password; the
[cleanup notes](docs/testing/development-cleanup.md) cover each external system.
Revoke a 1Password service-account token in 1Password itself.

## Development references

- [AGENTS.md](AGENTS.md): development process and change discipline.
- [Testing](docs/testing/README.md): CI checks and reusable harnesses.
- [Architecture](docs/architecture.md) and [specification](docs/spec/00-overview.md): current behavior and contracts.
- [Issues](issues/README.md): deferred work, validation gaps and known defects.

The current [threat model](docs/threat-model-2026-11-15.md) combines the completed
architectural assessment with a bounded static implementation review. Current
limitations include best-effort cleanup of hidden runtime secret copies and delayed
phone ciphertext purging during iOS suspension; the specs describe those boundaries.
