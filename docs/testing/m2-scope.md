# M2 scope change — 2026-11-13

The operator rejected AirDrop/Files as an approval workflow during M2 device
validation. M2 now delivers the actual network approval experience: `roger`
submits a signed request to a loopback broker behind Tailscale Serve; the phone
polls, reviews, and signs after biometric authorization; its durable decision
returns automatically; `roger` checks the returned certificate and runs SSH.
There is no supported offline request, file import, or certificate-return flow.
CA public-key export remains a separate host-enrollment operation.

This pulls the authenticated certificate queue and foreground polling into M2.
The original scope left pairing QR UX in M3 and APNs later. The November 14
[M3 scope revision](../spec/00-overview.md#milestones) supersedes that plan:
typed URL entry, automatic first-phone registration and default routing, and
APNs setup/delivery now belong to M3; pairing QR UX is removed. Secret release
remains later. M2 must not substitute an unsigned demo
helper, embedded bearer token, request-supplied principal, or simulated signing.
The requester intent, local policy, fixed-shape certificate and enclave custody
requirements continue to apply. Broker state and acknowledged decisions must be
durable, requests and results authenticated, host trust manually enrolled, and
all traffic on the phone-to-broker path protected by ordinary HTTPS validation.

The earlier manual-exchange evidence is historical evidence for the codec,
enclave signature, real SSH login and negative scope checks. It does not define
the supported UI or establish the revised M2 exit.

The revised M2 exit requires the online path above on the physical phone, denied
and expired requests, local guardrail rejection, cancellation without issuance,
new biometric authorization for each approval, artifact retry without another
signature, and CA/history persistence across relaunch and app update. A network
transport does not waive the unresolved biometric/UI observation from the first
manual run. Requests must never sign merely because they arrive.

On November 14 the operator also requested a compact branded header, larger
review labels, regular-weight login user text, and removal of principal/key
fingerprints from login review. The CLI is renamed to `roger`. Globally unique
host IDs replace configurable principal prefixes: principals are exactly
`<host-id>:<account>`. Old namespace-bearing host principal entries must be
updated accordingly. Historical evidence retains the certificate names actually
issued at the time.

M2 also adds dynamic requester enrollment on the controlled tailnet. The requester
self-registers its public key and name; an explicit phone action selects allowed
hosts and creates durable local trust before the grant is sent to the broker.
Unknown keys cannot create actionable login requests before that decision. This
moves requester onboarding forward without adding invitations or tokens. Every
SSH approval still uses fresh biometric authorization. Host inventory, optional
bootstrap identities/guardrails, and server trust remain operator configured.

The revised M2 gate was completed in the [November 14 physical walkthrough](m2-device-evidence-2026-11-14.md).
The implementation checkpoint is `67af06c` and the tested app is build 9.
