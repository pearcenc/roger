# M2 online approvals

The supported workflow is `roger` → HTTPS broker on the tailnet → Roger review →
biometric certificate signature → automatic result upload → `roger` SSH login.
Approval requests are not imported from Files or AirDrop, and certificates are
not returned through a share sheet. The operator rejected that workflow during
M2; [the scope change](m2-scope.md) records the decision. CA public-key export is
still available separately for explicit host enrollment.

## Components

`roger-broker` listens only on loopback. Tailscale Serve terminates HTTPS and
forwards to it; no Funnel or public listener is needed. Every API request carries
a canonical Ed25519 requester or P-256 phone transport signature. Request intent
is independently verified on the phone with its locally trusted requester key. No bearer
credential is built into the app and no test helper replaces that verification.

The broker holds only public enrollment keys, typed requests, and public
certificates or denials. Its SQLite database uses WAL, foreign keys, a single
immediate-transaction writer and a separate read pool. Requests are immutable;
results use a compare-and-set transition. Idempotent replay returns the stored
state, including after a certificate's validity has ended. No accepted decision
is acknowledged before its transaction commits.

The phone creates the enclave CA only on an explicit action. It derives the
principal as `<host-id>:<account>` and enforces local account/source guardrails,
encodes and decodes the fixed certificate prefix before authorization, then
uses a fresh authentication context for that key's ACL and signature. It verifies
and stores the signed artifact before upload. A failed upload retains that exact
artifact for retry; no retry invokes another signature. Recovery reads local
history independently of the broker pending list, so a committed decision with a
lost acknowledgment is reconciled by idempotent replay, including after restart.
A signed artifact whose storage write failed is shown as not durable and is never
uploaded before a successful storage retry. Confirmed denials and
notes are likewise durable and final. The app does not claim that an acknowledged
certificate has been used for SSH.

Roger polls while active. A single pending request opens directly as a review;
several appear as a queue. Files, manual certificate export, APNs and secret
release are not part of this approval path. M2 used a typed HTTPS origin and a
locally opened registration window. Current M3 code automatically pairs the first
phone on a fresh database and supports durable default routing; APNs and the
remaining hardening/fault catalog are still M3 work. Pairing QR UX was removed.

## Build and run

Use the private synthetic scenario under ignored `e2e/`. The `hosts` array in `broker.json` is the
host inventory; requester identities use phone-approved enrollment in SQLite.
`policy.json` is the independent phone policy. See the protocol's schemas. Use the container's observed
source address, not the Mac's localhost address, for its source guardrail.

```sh
go build -o build/roger ./cmd/roger
go build -o build/roger-broker ./cmd/roger-broker
build/roger-broker serve --config e2e/broker.json
# In another terminal; choose unused ports and preserve existing Serve routes:
tailscale serve --bg --https=8445 http://127.0.0.1:8767
# For additional/replacement phones or an upgraded database only:
build/roger-broker pair --config e2e/broker.json
```

A minimal broker config, with absolute local paths and private permissions:

```json
{
  "brokerId": "m2-test",
  "advertisedOrigin": "https://your-mac.your-tailnet.ts.net:8445",
  "listen": "127.0.0.1:8767",
  "stateDir": "/absolute/private/path/e2e/broker-state",
  "hosts": [
    {"id": "e2e-sshd", "name": "E2E", "kind": "ssh", "address": "127.0.0.1",
     "port": 2222}
  ],
  "limits": {"pendingPerRequester": 5, "pendingTotal": 100, "createPerMinute": 20},
  "apns": {"enabled": false},
  "log": {"level": "info"}
}
```

Set `brokerUrl` in the requester's private `roger.json` to the exact advertised
origin. Config and identity files must be `0600`, and identity/runtime/state
directories `0700`. The host-key file must exist and not be writable by group or
other. Pin each destination's host key under its Roger host ID, obtained directly
from the host; `roger` never learns a key from the network or reads
`~/.ssh/known_hosts`.

Build with the operator's signing configuration and synthetic phone policy:

```sh
POLICY_FILE=e2e/policy.json APNS_ENVIRONMENT='' BUILD_NUMBER=3 ./build.sh --install
```

In Roger Settings, create the CA if needed, enter the exact HTTPS origin, and tap
Register this phone. A fresh database accepts its first phone automatically;
additional phones need the local pairing command. Run `roger-broker phone list --config e2e/broker.json` to inspect the default and exported CA path. Compare its CA
fingerprint with Settings and explicitly install the public CA and host-qualified
principals on the disposable host. Omitted host fingerprints use the durable
first-phone default. Upgraded databases have no inferred default: retain their
explicit host fingerprints. Restart the broker after a config change; it does
not reload configuration.

Enroll the requester with `build/roger --config e2e/roger.json register --broker HTTPS_ORIGIN --id e2e-agent --name "E2E agent"`, and approve its hosts on the phone. No requester config file is needed.

With Roger open:

```sh
build/roger --config e2e/roger.json hosts
build/roger --config e2e/roger.json ssh e2e-sshd --account agent-ops \
  --reason 'M2 phone approval' -- id
```

Only the review and biometric interaction occur on the phone. The certificate
returns automatically and the command's output appears on the requester. Denying
returns exit 2 and a sanitized denial note; expiry returns 3; certificate checks
return 4; broker/network failures return 5. Once SSH starts, its exit status is
returned. The temporary key directory is removed on exit and handled
interruption. Cleanup is best-effort hygiene, not secure erasure or single use.

## Validation and remaining gate

Mac tests cover strict JSON, signed audiences and HTTP targets, immutable
requests, phone routing, result signature/leaf/CA checks, durable restart,
idempotency, concurrent decision conflicts, denial-note retention without logging,
expiry, HTTPS redirects, source validation and temporary-key cleanup. The actual
SwiftUI/networking/enclave code is release-cross-compiled for iOS.

The revised physical-phone M2 gate passed on November 14 using build 9. See the
[physical-device exit evidence](m2-device-evidence-2026-11-14.md) for actual
requests, OS observations, successful SSH results and the limits of that evidence.
It covers foreground discovery, repeated Face ID prompts, cancellation,
denial/expiry/guardrail paths, offline artifact delivery, host/account/source
scope, forwarding, and persistence through restart and app updates. The
operator's biometric-refusal observation and later recovery are recorded exactly;
no simulated biometric result or phone UI automation substitutes for that report.

The existing M1 real-OpenSSH harness remains the full software scope matrix. The
historical file-exchange run also demonstrated phone-signed wrong-account,
wrong-source, forwarding and expiry rejection; it is evidence, not a supported
workflow.

## Dynamic requester registration

The CLI is now named `roger`; old `mint` commands are not installed as aliases.
Run `roger register --broker https://HOST:PORT --name "My agent"`. A first run
creates `~/.config/roger/roger.json` and the sibling private `identity`. Optional
`--id` chooses a stable requester ID; otherwise one is generated. `--ca SHA256:...`
selects a paired phone when more than one exists. `--config FILE` isolates a
separate requester identity. The phone must already be paired with the broker.

In Roger, select the new requester, review its name and fingerprint, select its
allowed hosts and tap **Register requester**. This persists public-key trust on
the phone before sending the decision to the broker; it does not ask for or
grant an SSH certificate. Denial grants nothing. Repeating `roger register`
resumes the same identity and pending decision. An enrollment upload with a lost
acknowledgment is retried automatically, including after app restart.

The phone's bundled inventory still defines which hosts can be selected. New
requesters receive host-level permission to ask, while each account/source choice
remains subject to the phone's separate biometric login review. Bootstrap
requesters and their existing guardrails remain supported. There are no new
bearer credentials or invitation tokens. Tests use a controlled tailnet.
