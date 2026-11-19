# Roger 0.1

Roger lets one operator approve short-lived SSH access and 1Password secret
release from an iPhone. The phone holds the SSH CA and vault credentials; a
self-hosted broker queues requests and relays results. The requester CLI uses
certificates for SSH or gives approved secret fields to a command it runs.

The source version is **0.1.0**, defined in
[`internal/version/VERSION`](internal/version/VERSION). The HTTP/wire protocol
uses version 1 independently of the software release version.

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

## Deploy the broker

Run the broker as a dedicated account with an owner-only state directory and
configuration file (mode `0600`). It listens on loopback; TLS termination is
supplied separately. Example `/etc/roger/broker.json`:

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
Create the state directory with mode `0700`, owned by the service account.
Validate and start under that account:

```sh
roger-broker config validate --config /etc/roger/broker.json
roger-broker serve --config /etc/roger/broker.json
```

For a tailnet deployment, Tailscale Serve can terminate HTTPS in front of the
loopback listener:

```sh
tailscale serve --bg --https=443 http://127.0.0.1:8443
```

Use the actual Serve origin in the config. Keep the endpoint on the controlled
tailnet. Configure your service manager to restart the broker and collect its
JSON Lines stdout; plain diagnostics use stderr. Configuration changes take
effect after restart. SQLite holds registrations, requests and optional catalogs.

On a fresh database, enter the broker URL in Roger Settings and register the
phone. Hosts without `caFingerprint` route to this durable first-phone default.
Additional/replacement phones require an explicit pairing window:

```sh
roger-broker pair --config /etc/roger/broker.json
roger-broker phone list --config /etc/roger/broker.json
```

Pairing installs no SSH host trust. Compare the exported CA fingerprint with the
phone, deploy its public key as `TrustedUserCAKeys`, and configure per-account
principals as `<host-id>:<account>` (for example `storage-01:agent-ops`). Enroll
and verify each server's independent SSH host key in the requester's known-hosts
file. Keep a protected recovery identity or console available independently of
Roger. See [SSH host setup](docs/spec/04-ssh-policy-and-hosts.md#5-enrollment).

## Enroll and use a requester

```sh
roger register --broker https://broker.example --name "My agent"
roger hosts
roger ssh storage-01 --account agent-ops --source 100.64.0.10/32 --reason "Maintenance"
```

Approve the proposed requester identity and selected hosts/vaults on the phone.
The CLI stores its identity/config under `~/.config/roger/`; use `--config FILE`
when managing separate identities. Each SSH request still requires review and
fresh biometric approval. Certificates allow new logins for five minutes; expiry
does not terminate an existing session or revoke access installed by that account.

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

## Development references

- [AGENTS.md](AGENTS.md): development process and change discipline.
- [Testing](docs/testing/README.md): CI checks and reusable harnesses.
- [Architecture](docs/architecture.md) and [specification](docs/spec/00-overview.md): current behavior and contracts.
- [Issues](issues/README.md): deferred work, validation gaps and known defects.

The current [threat model](docs/threat-model-2026-11-15.md) combines the completed
architectural assessment with a bounded static implementation review. Current
limitations include best-effort cleanup of hidden runtime secret copies and delayed
phone ciphertext purging during iOS suspension; the specs describe those boundaries.
