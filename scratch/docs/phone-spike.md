# Phone signing PoC

This is a manual cryptography experiment, not the full offline request protocol.
The app imports an Ed25519 `.pub` file, lets the operator enter a test principal
and IPv4 source CIDRs, and signs a five-minute shell certificate with a persistent
Secure Enclave P-256 CA. Key access requires the current enrolled biometrics;
each signature gets a new LAContext. The app verifies the signature before saving
and sharing the certificate. No private key is exported. CryptoKit parses the
Security framework's DER signature and provides r||s for SSH encoding.

The APNs reference is `../approvaldemo` (its README records the successful
November 11 physical-device round trip). Rogers uses that project's SwiftPM
cross-compile/bundle/sign approach. The optional push issuance path below adds a small network helper.
Apple's [Secure Enclave documentation](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave)
describes the key generation and access-control APIs used here.

## Build and install

Xcode's command-line tools, a paired developer-mode iPhone with Face ID set up,
a development signing identity, and a profile covering the app and phone are required.

```sh
cp build.env.example build.env
# Set signing identifiers and profile path in build.env (ignored by Git).
./build.sh --install
```

`./build.sh --unsigned` builds a bundle without signing credentials.
`./build.sh --build` signs and verifies without installing. No Apple account
changes are made; an existing wildcard development profile can cover this app.

## Automated Docker phone test

The current setup runs two disposable containers on a Docker internal network:
an OpenSSH server and an SSH requester. Neither publishes a host port. The requester
keeps the leaf private key; only its public key is copied to the phone. Test files,
keys, container logs and evidence live under gitignored `e2e/docker/`.

Mac-side setup (already performed for the current run):

```sh
./scripts/e2e.sh prepare
./build.sh --install
./scripts/e2e.sh push
./scripts/e2e.sh watch --seconds 900
```

`prepare` builds the image, starts both containers, discovers the requester's source
IP, pins the SSH host key using Docker, generates a fresh test request, and proves
the entire SSH path with a throwaway software CA before involving the phone.
`push` copies the public request into the installed app using the paired device.
`watch` collects the signed response and installs its CA **only in the disposable
container**, then runs the authentication checks. This test enrollment does not
install trust on the Mac or any real host.

Your phone steps:

1. Unlock the iPhone and open **Rogers PoC**.
2. Tap **Create test CA** if no CA exists, then **Load prepared Docker test**.
3. Review the populated values, tap **Approve with Face ID**, and authenticate.
   Keep the phone unlocked until the Mac has collected the result.

There is no export step. A current run ID binds the automatically collected result
to this prepared request. Cancelling Face ID should produce no new result; tap
Approve again when ready. The Mac saves `phone-evidence.json` on success, alongside
`certificate-inspection.txt` and `sshd.log`. Expected checks: successful login,
repeat login, rejection without a certificate, rejection with an unrelated private
key, and rejection with a tampered signature. A certificate is reusable during its
five-minute lifetime. These automated checks do not prove biometric prompt behavior;
observe the phone for that part.

To repeat collection or stop the disposable containers:

```sh
./scripts/e2e.sh collect
./scripts/e2e.sh down
```

`prepare` replaces only containers and the network carrying the Rogers E2E label.
It changes the run ID, so load the prepared test again on the phone after preparing
a new run. If the signed certificate has expired, approve a fresh certificate.

## Limits and evidence

On November 12, 2026, the iOS target compiled, was signed and verified using an
existing wildcard development profile, and installed on the paired iPhone 16e
as `com.jjp.rogers.spike`. Automatic launch was refused because the phone was
locked; opening the app and biometric authorization require the user. Unit tests cover basic wire encoding,
signature coverage/tampering, and public-key input rejection. The Docker software-CA run passed actual SSH authentication and all five checks
on November 12, 2026; `e2e/docker/software-evidence.json` records the results.
The user then completed phone approval. At 17:45 UTC on November 12, 2026, the
collected physical-phone certificate passed all five Docker authentication checks:
login and repeated login succeeded; missing certificate, wrong private key, and
tampered signature were rejected. Evidence is in `e2e/docker/phone-evidence.json`,
with certificate inspection and server logs alongside it. Phone CA fingerprint:
`SHA256:l/zlEWmCyZjrBz10XbIKI+k3SKjRNfZylSuag7BisVY`.

The collector initially compared UUID text case-sensitively; Foundation encodes
UUIDs in uppercase. Comparison now parses UUID values, and collection succeeded
without another phone approval. Expiry rejection and biometric cancellation have
not been verified in this run.

There is no requester identity verification, bundled policy, broker, push, or
full request/history state machine. Source CIDRs are IPv4 only. Saved certificate
files are available through Files/Finder sharing; CA key replacement is deliberately
not implemented. Biometric changes or lockout may make signing unavailable; the
system error is displayed and the app never silently replaces its CA.

## Push → Face ID → certificate → SSH

Rogers now has its own push-enabled App ID and development profile. This preserves
its existing CA key; ApprovalDemo is no longer involved in certificate approvals.
The private HTTPS helper queues a request, sends a generic APNs alert, accepts the
phone's signed certificate, and runs the Docker authentication checks automatically.
No paired-device file copying is used on this path.

On the phone, open **Rogers PoC** with Tailscale connected and tap **Enable
notifications** once. Allow alerts and lock the phone. The armed request is sent
20 seconds after APNs registration reaches the helper. Tap the **Rogers** alert,
review the request, and tap **Approve with Face ID**. The certificate is saved
before upload. Delivery retries reuse that stored certificate. Deny issues no
certificate. Expired requests cannot be approved. The leaf private key stays in
the Docker requester; the CA private key stays in the phone's Secure Enclave.

Mac setup and repeat commands:

```sh
# Docker containers must already be prepared; do not recreate the network after
# generating the bundled push configuration (it pins the requester's source IP).
./scripts/push.sh configure --base-url https://YOUR_TAILSCALE_HOST:8444
CLANG_MODULE_CACHE_PATH="$PWD/build/clang-cache" swiftc scripts/apns-sign.swift -o build/push/apns-sign
# Set ROGERS_PROFILE to an explicit push-enabled development profile and set
# ROGERS_APNS_ENVIRONMENT, ROGERS_APNS_KEY_ID and ROGERS_APNS_KEY_FILE in build.env.
./build.sh --install
tailscale serve --bg --https=8444 http://127.0.0.1:8766
./scripts/push.sh serve
# In another terminal:
./scripts/push.sh request --delay 20
./scripts/push.sh status
```

The helper binds only to loopback on port 8766. Tailscale Serve supplies HTTPS
on a separate tailnet-only port 8444; the ApprovalDemo endpoint remains on 8443.
The APNs provider key is read only by the local signing process and never copied
into the app or repository. The app contains a private PoC bearer token and fixed
Docker test policy: leaf public key, principal and source CIDR. The helper enrolls
the CA from the earlier verified phone test and rejects a different CA. Results
are bound to a current UUID, deadlines are enforced, and repeated identical
uploads are accepted without another signature. Conflicting decisions are rejected.

Evidence is saved to `e2e/push/<request-id>-evidence.json` and
`e2e/docker/push-phone-evidence.json`. Four Python tests cover HTTP authentication,
body limits, registration, expiry, CA enrollment, UUID casing, denial and conflicting
or repeated results. Swift tests and iOS compilation pass. The physical push issuance run passed at 17:54:56 UTC on November 12, 2026:
APNs accepted request `2fe8ed5c-b69c-4c62-ab36-87e211a62ce5`, Rogers returned a
certificate signed by the previously enrolled phone CA, and all five Docker SSH
checks passed. Evidence: `e2e/push/2fe8ed5c-b69c-4c62-ab36-87e211a62ce5-evidence.json`.
The CA fingerprint stayed the same across the push-enabled app update.

This is a PoC helper, not the specified Go broker. It uses a private build-time
bearer credential instead of signed requester intents and phone transport
signatures. Build-time Docker test settings restrict what it can ask the phone
to sign. There is one pending request, no full queue/history UI, no APNs delivery
guarantee, and no production enrollment or rotation flow. Only the disposable
container trusts the certificate. Do not distribute this personal app build.

Stop the helper with Ctrl-C. Disable only its proxy with
`tailscale serve --https=8444 off`; stop test containers with `scripts/e2e.sh down`.

## Request-focused interface

The installed app now opens directly to pending access decisions. With no pending
requests it shows a quiet “All clear” state and no history. One pending request
fills the content area with its review. Multiple requests show a list; one tap
opens a review, and completing or denying it returns to the remaining queue.
If one remains it opens directly; if none remain the empty state returns.
Approval and denial show brief inline feedback. The approval controls stay visible
while the request details scroll. Settings holds notification setup, the CA public
key and fingerprint, and a collapsed Developer tools section for manual tests.

The helper supports batches for exercising the list:

```sh
./scripts/push.sh request --count 3 --delay 20
```

Each request has its own decision and evidence. Five Python regression tests pass,
including completing multiple queued requests independently. Empty, single-review,
and three-request layouts were visually checked in the iPhone simulator. The
updated device build is signed, installed, and launched on the paired phone.

## Simulated 1Password request

`./scripts/push.sh request --kind simulated-secret --delay 10` sends a clearly
labeled **Release 1Password secret** review for **Demo API credential** in
**Rogers Demo**. Approval uses Face ID and records a simulation-only decision.
It never signs an SSH certificate, contacts 1Password, or releases a secret.
The helper refuses certificate results for simulated requests; its sixth
regression test covers this boundary. SSH requests continue to issue certificates.

## Roger branding

The app display name is **Roger**. `Resources/Logo.svg` is the supplied
`check-cycle.svg`; native macOS Quick Look and CoreGraphics produce the committed
`AppIcon.png` and `AppLogo.png`. Regenerate them with `scripts/render-logo.sh`.
The build compiles the icon asset catalog and merges its metadata into Info.plist.
The bundle identifier and keychain identifiers remain stable across the rename.

Notification icon follow-up: the device resolved the green Roger logo while the
user reported an older logo in notifications. The build now supplies explicit
20pt notification assets at 2x/3x, plus Settings, Spotlight and Home Screen sizes,
under the new `RogerIcon` asset name. It removes obsolete loose AppIcon PNGs and
reinstalls the bundle. A fresh simulated push checks the notification appearance;
the observed banner still needs user confirmation.

Notification diagnosis: actual device screenshots confirmed that fresh banners
still showed the generic grid placeholder after explicit notification assets and
an asset-name change. The device app-icon lookup returns the correct green logo.
Direct PNG references were added using CFBundleIconFiles, but a second captured
banner still showed the placeholder. This is not yet resolved; an iPhone restart
to reload system icon services is the next diagnostic step, pending user approval.
Screenshots are under gitignored `build/notification-*.png`.

The user approved a full iPhone restart, and devicectl acknowledged the reboot.
The paired developer connection remained unavailable afterward, pending first
unlock/reconnection. A fresh simulated APNs request was sent for the post-restart
check. The banner appearance is still unverified; do not mark the icon issue fixed.

## Live Settings

Settings displays the actual bundled broker URL with copy/select support, current
HTTP connectivity and last successful contact, system notification permission,
this session's successful push registration, and the signed build's APNs
environment. The access-policy section reads the real principal and source CIDR
from the bundled configuration. CA fingerprint/public-key export and app
version/build are shown separately. No bearer token or APNs device token is shown.
Connection status updates only from actual HTTP results; untested and failed
connections are not labeled connected. `--show-settings` opens this screen at launch.

## Optional user and source restrictions

The phone no longer pins every request to the requester defaults `principal` and
`sourceAddress` in PushConnection.json. Those are helper defaults. The review
prominently shows the requested SSH user and every requested source CIDR.
Requester public-key pinning remains mandatory. Each request names one account;
its source-address field can contain multiple comma-separated IPv4 CIDRs.

Optional build-time `allowedAccounts` and `allowedSourceCIDRs` arrays restrict
what the phone may approve. Missing/null means unrestricted manual approval;
an empty array denies all. For example:

```json
{
  "allowedAccounts": ["deploy", "admin"],
  "allowedSourceCIDRs": ["10.0.0.0/8", "192.168.1.0/24"]
}
```

CIDR restrictions permit contained subnets as well as individual addresses, and
every requested CIDR must be within an allowed range. Invalid CIDRs are rejected.
Only IPv4 is implemented in this spike. Changing the build-time configuration
requires rebuilding the app; Settings displays the active optional restrictions.
Reconfiguring the helper preserves existing allowlists.

`push.sh request --account deploy --source-cidrs 10.0.0.1/32,192.168.1.0/24`
sets explicit requested values. The test helper derives principal `deploy@test`.
A certificate contains principals, not a Unix username: host-side principal and
account configuration still controls which accounts accept it. The Docker host
currently has only `spike` enabled, so requests for other users will not log in
until that host is configured for them. The verification client now uses the
requested account rather than always logging in as spike. Older test requests
without an account retain the legacy spike default.

This user-directed spike behavior differs from the original specification's
mandatory phone-policy mapping for principal and source addresses. Optional
constraints, multiple users/CIDRs, CIDR containment, and rejection of malformed or
out-of-policy requests are covered by RequestedAccessTests.

## Denial notes returned to the requester

Deny now opens a dialog with an optional multiline reason. Cancel leaves the
request pending. Confirming sends the denial without biometric authorization;
sending failures keep the note in the dialog for retry. Notes are limited to
4096 UTF-8 bytes. Blank notes are omitted, and nonblank text (including Unicode
and line breaks) is preserved. Denial never issues a certificate or secret.

The authenticated `GET /responses/<request-id>` endpoint returns a pending,
approved, denied, or expired status. A denial includes the supplied `reason`.
The local agent CLI prints the same response as JSON:

```sh
./scripts/push.sh response --request-id REQUEST_UUID
./scripts/push.sh wait --request-id REQUEST_UUID --timeout 300
```

Exit codes: 0 approved, 2 denied, 3 pending/expired or wait timeout. `request` prints
its preallocated request ID immediately, so the agent can wait for that exact
request. Existing per-request denial files retain the reason. HTTP round-trip,
optional/Unicode/multiline notes, input bounds, retries and conflicting decisions
are covered by the helper's eight tests. Do not put denial text into APNs payloads
or operational logs; it is returned only through the authenticated response/file.
