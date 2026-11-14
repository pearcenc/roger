# M3 APNs software checkpoint — 2026-11-14

Result: **PASS for software validation; real APNs/device exit remains open.**

Later update, 2026-11-14: the [physical walkthrough](m3-device-evidence-2026-11-14.md)
records real delivery and recovery observations. The operator accepted that
walkthrough and made the remaining M3 device checks optional/nonblocking. This
software checkpoint retains its original scope; software hardening remains open.
Implementation follows pairing commit `d83694e` on branch `m3`. All APNs tests
use generated P-256 keys and local fake providers; no Apple credential, physical
phone installation, production broker configuration or private scenario was
changed. This checkpoint also implements local configuration validation.

## Behavior

- `apns.enabled` now enables a real HTTP/2 provider. Startup reads the private
  PKCS#8 P-256 `.p8` file once. Team/key IDs and absolute key paths are validated;
  file ownership/permissions and key parsing fail closed without exposing key
  contents. No dependency was added.
- ES256 provider JWTs are cached for 30 minutes. Production traffic goes only to
  Apple's fixed sandbox/production endpoints; redirects are refused. Headers
  include alert type, topic, request deadline and a shared collapse identifier.
  The payload contains only Roger, generic alert text and the opaque request ID.
- Schema v4 adds durable per-phone tokens, replacement generations, validity and
  a five-second collapse deadline. Authenticated phones can replace their token;
  requester keys and revoked phones cannot do so. Hex tokens are variable-length
  with a 512-byte bound and canonical lowercase storage. Topics are bounded
  ASCII bundle identifiers; environment is `sandbox` or `production`.
- Push work is scheduled only after a new request commits. A bounded queue and
  one lifecycle-owned worker send hints outside request handlers. Each job has
  at most three total attempts with 1/2-second backoff, bounded outbound calls
  and a request-expiry deadline. Shutdown cancels and joins the worker. Jobs
  recheck revocation, request state and token generation before every attempt.
  `BadDeviceToken`/`Unregistered` invalidate only the attempted token generation.
  Operational results are allowlisted categories; no token, JWT, key, upstream
  body, reason or denial note is logged. Provider acceptance is called accepted,
  never displayed or delivered.
- `GET /v1/phones/me` reports `pushConfigured`; token uploads use
  `PUT /v1/phones/me/push-token`. Token storage works with sending disabled too.
  A push failure never decides or removes an approval; foreground polling works
  without APNs. Pushes are best-effort hints, not a durable second work queue.
- The app now has a notification delegate, pairing-time permission/token setup,
  authenticated token uploads, replacement/retry handling and separate observed
  setup rows. The signed build carries its configured APNs environment, mapped
  from `development` to `sandbox`. Denial, absent entitlements/configuration or
  token failure leaves the phone registered. A notification tap ignores payload
  data and opens/fetches the authenticated queue; no notification decision actions
  or background approval path exist. Real OS callbacks and UI remain device gates.
- `roger-broker config validate --config FILE` validates config, hosts and the
  enabled APNs key without opening/migrating SQLite, creating state, listening
  or contacting Apple. Diagnostics go to stderr; stdout stays empty.

## Validation

| Check | Result |
| --- | --- |
| `scripts/ci-go.sh` | PASS: formatting, module verification/tidiness, vet, staticcheck, vulnerability scan, race/shuffle suite, fault-tag suite/builds and cgo-free command builds for Darwin arm64/Linux amd64/arm64. |
| Local HTTP/2 APNs tests | PASS: exact generic payload/headers; correct environment destinations; independently verified ES256 JWT signature/claims; reuse at 29 minutes and refresh at 30; acceptance, invalid tokens, throttling, server failure, malformed/oversized bodies, transport errors and redirect refusal. Malformed registrations/keys and diagnostic redaction are covered. |
| Broker simulations | PASS: authenticated token replacement/persistence; disabled/configured reporting; scheduling after commit with no extra push on idempotent replay; failed-insert rollback; collapse across database restart; three-attempt limit and backoff with virtual time; expiry, revocation, decision and token replacement stopping retries; old-generation invalidation preserving the replacement; cancellation/join and pending-work preservation. Generated private-key startup and read-only config validation are covered. |
| `scripts/ci-swift.sh` | PASS: 33 RogerCore tests plus one OnePasswordCore test, unsigned actual iPhone release build, 15 signing/build-workflow tests and 36 public fixtures. `PushSetup` tests require every readiness fact independently and verify unavailable states. Build-workflow tests verify environment metadata in the app bundle. |
| `python3 scripts/m2-interop.py` | PASS: real Swift software phone through authenticated Tailscale HTTPS, durable requester enrollment, default routing, actual CLI and disposable Docker sshd login, plus lost-acknowledgment recovery and leaf-key cleanup. Sending is disabled in this harness; it is a foreground regression check, not APNs delivery evidence. |

APNs HTTP/2 tests bind only a local TLS server. Retry tests use `testing/synctest`
for backoff; the worker cancellation test joins the worker before reading state.
The network interoperability harness removes its own temporary Serve route,
container and network.

## Deployment and remaining gates

Update the app before moving an existing broker to this checkpoint: the previous
app's strict `/v1/phones/me` decoder rejects the newly specified
`pushConfigured` field. No app was installed as part of this software run.

For a push-enabled build, use the existing signing workflow with the appropriate
`APNS_ENVIRONMENT` and matching provisioning profile. Configure the broker:

```json
"apns": {
  "enabled": true,
  "teamId": "YOURTEAMID",
  "keyId": "YOURKEY123",
  "keyFile": "/absolute/private/path/AuthKey.p8"
}
```

Both public Apple IDs must be the operator's actual 10-character values. Keep the
key owner-only, run `config validate`, then restart the broker. The key must
support the chosen environment and app topic. Broker/app registration and host
trust remain separate from notification readiness.

E2E-201 and E2E-301–307 still need a real APNs key, push-enabled app installation
and physical observations: permission denial, actual locked/unlocked delivery,
latency, Focus, stale token recovery, offline/force-quit behavior, generic text,
Roger icons and tap-to-fetch with separate biometric approval. Remaining M3
GOT/INT/FLT and E2E stage 2 gates also remain; this document does not close M3.

Implementation references: [Apple notification requests](https://developer.apple.com/documentation/usernotifications/sending-notification-requests-to-apns),
[provider authentication](https://developer.apple.com/documentation/usernotifications/establishing-a-token-based-connection-to-apns),
and [variable-length device tokens](https://developer.apple.com/documentation/uikit/uiapplicationdelegate/application(_:didregisterforremotenotificationswithdevicetoken:)).
