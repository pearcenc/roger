# Roger threat model: current assessment

| | |
| --- | --- |
| Date | 2026-11-15 |
| Status | Current, bounded architectural assessment with a complementary static implementation review. It is not a penetration test, deployment audit, runtime test or physical-device observation. |
| Repository revision | `0e9bf79` (`Establish Roger 0.1 with metadata discovery and project cleanup`); the worktree was clean when this report was generated |
| Document scope | [README](../README.md), [architecture](architecture.md), and [specification 00–06](https://github.com/joshpearce/roger/blob/0e9bf79/docs/spec/00-overview.md), checked against selected Swift app, Go broker and Go requester paths |
| Source of record | `tm` project `a02a160a-d4a8-41ec-b867-b4048b8fae2e`, project revision 830, model revision 1067, architectural assessment 3, hunt 8, source snapshot 1/generation 1 |
| Diagram | [Current `tm` data-flow diagram](threat-model-2026-11-15-dfd.png), exported from model revision 1067 |
| Supersedes | The preliminary 2026-11-13 specification-only report. Its report-specific T-numbers are not reused here; current threats are identified by their stable `tm` IDs. |

## 1. Executive summary

Roger keeps its highest-value authority on the phone: the SSH CA, the token-wrapping
key and the 1Password credential. Requesters sign the complete intent they submit,
the phone independently verifies that intent and constructs the fixed SSH
certificate or secret projection itself, and secret results remain ciphertext at
the broker. These controls materially limit a compromised broker, network peer or
requester. They do not make the broker irrelevant, constrain code already running
inside the phone app, terminate an approved SSH session, or control a secret after
the requester receives it.

The current architectural assessment contains 22 residual threats:

| Rating | Count | Main themes |
| --- | ---: | --- |
| High | 1 | Approved SSH access can persist beyond the certificate window |
| Medium | 13 | Initial trust and enrollment mistakes, human approval, build/runtime compromise, host-policy errors, unauthenticated result/denial provenance, secret enrollment and downstream handling, and published metadata disclosure |
| Low | 8 | Destination confusion, clocks, recovery, audit and metadata retention, dependency compromise, catalog replay, and delayed ciphertext deletion |

The bounded source hunt complements that design assessment. It reviewed all three
declared source scopes and recorded 26 checked playbook checks plus one blocked
server-side authorization check. Verification left six unique confirmed findings,
three false positives, no suspected findings and no verified fixes. The confirmed
set is three medium-severity and three low-severity code findings. Code severity is
independent of the architectural low/medium/high rating; in particular, catalog
mutation replay is a low architectural threat but a medium code vulnerability
because the implementation path is established.

The most consequential residual fact is still threat 175: five-minute certificate
validity limits new authentication, not the lifetime or effects of an SSH session
that already authenticated. Where a hard session deadline or prevention of
persistence is required, it must be enforced on the target independently of Roger.

## 2. Scope, method and coverage

The `tm` model contains seven trust boundaries, 37 nodes, 38 data items, 47
directional flows and seven threat actors. The model covers phone pairing and
requester enrollment, SSH request/sign/use, secret list/release, optional metadata
publication, audit delivery, build and host-trust deployment, provider access and
recovery dependencies.

Architectural assessment 3 captured the project-wide model and has current
decisions for all 22 threats: none is stale, unresolved or unassessed. No actor-path
or data-objective checks were selected for this refresh, so the 22 decisions are a
bounded threat register, not proof that every possible path or objective was
enumerated. The later assessment 4 is the immutable scope captured by hunt 8; it
contains no architectural threat decisions and is not the basis for the rating
counts above.

Hunt 8 performed threat-agnostic static review over three explicit source sets:

- Eight Swift files covering provider HTTP/SDK reads, app approval and broker
  calls, token custody, secret projection and the ciphertext-only retry ledger.
- Seven Go broker files covering authentication, catalog mutation, enrollment,
  request/result state, HTTP routing and SQLite storage.
- Nine Go requester files covering network calls, registration, private-file
  reads, secret opening, environment/file delivery, redaction and child cleanup.

The hunt also imported one OSV-Scanner 2.7.0 result. Verification established that
GO-2026-5932 concerns the unimported `x/crypto/openpgp` package family; Roger imports
`x/crypto/ssh`, so that scanner lead is a false positive for this snapshot.

The hunt is current for its captured files, but it is not whole-repository review.
It did not run tests or binaries, exercise concurrency or faults, inspect ignored
or private artifacts, contact services, use credentials, inspect a deployment or
observe an iPhone. Its three discovery scopes were not registered for repeated
independent discovery, and neither the model nor hunt has a recorded independent
review round.

## 3. System and trust boundaries

![Roger data-flow diagram exported from the current tm model](threat-model-2026-11-15-dfd.png)

The principal trust consequences are:

| Boundary or component | Authority and exposure |
| --- | --- |
| Phone app and Secure Enclave | Holds the CA, transport and token keys, wrapped token, local requester trust, approval history and cached provider sessions. A compromised runtime can misuse live session authority and approval presentation even though enclave private keys remain nonexportable. |
| Broker and reverse proxy | Hold routing, enrollments, request metadata, denial notes, sealed results until expiry, optional published catalogs, APNs material and audit output. They cannot sign an SSH certificate or open a genuine sealed result, but a compromised broker can fabricate denial text and a fresh synthetic sealed result because requester-side sender authentication is absent. |
| Requester machine | Holds its long-lived identity key and per-request SSH or recipient keys. After approval it can keep an SSH session or secret indefinitely, and same-user processes can observe released values. |
| SSH target and trust deployment | `sshd` is the actual authentication boundary. Host-qualified principals, the installed CA and local account permissions determine the real effect of an approval. |
| 1Password and phone provider runtime | The service account, SDK core, interpreter and cached sessions have vault authority. Host allowlisting and module pinning reduce mistakes and supply-chain drift but cannot make compromised trusted code honest. |
| Build/signing path | Code admitted to the app and other code sharing the configured keychain authority can subvert the operator-facing approval boundary. |
| APNs, audit consumer and backups | APNs carries only a wake-up hint. Audit and backups hold metadata outside the authorization path and require separate access, retention and delivery controls. |

## 4. Security assumptions

The assessment records 16 assumptions. An expected assumption is a design or
deployment dependency, not verified enforcement.

| Status | Assumption and consequence |
| --- | --- |
| Unknown | The operator independently compares the phone-displayed CA fingerprint with every key installed on a target. Without that comparison, initial routing or substituted CA material can capture trust. |
| Unknown | Token enrollment leaves no lasting workstation, clipboard-manager, synced-pasteboard or screen copy. The app can clear only the phone clipboard. |
| Contradicted | Independent provider activity reporting is available as audit evidence. For this assessment the operator says the deployment lacks it; actual plan capabilities remain unverified, so provider audit must not be relied upon. |
| Expected | The broker is reachable only from the operator tailnet or local host and runs under a dedicated service account separate from requesters. Actual ACLs and endpoint exposure are unverified. |
| Expected | Each target admits only its own host-qualified principals, and each requester has the correct unique target key under the Roger host ID. The phone cannot verify deployed SSH trust. |
| Expected | The app build, signing identity, pinned 1Password core, Wasm interpreter and any code sharing keychain authority are trusted. |
| Expected | A denial note can guide an agent but grants nothing; it remains unsigned and its provenance rests on the broker. |
| Expected | Phone/server time checks and target time are sufficiently correct. A compromised broker is not an independent clock. |
| Expected | An independent administrative recovery path exists and has been drilled. |
| Expected | Every service account is read-only, scoped to one vault, phone-only and expiring, and is deleted at 1Password after phone loss, replacement or biometric change. Roger cannot enforce these provider properties. |
| Expected | Provider host restrictions, client isolation and generation invalidation constrain the normal path; trusted provider/runtime code is still assumed honest. |
| Expected | `roger secrets exec` limits normal delivery to one child and redacts exact bound values of at least eight bytes. It does not constrain the child, same-user processes, descendants, transformed output or memory recovery. |
| Expected | The broker does not forge denials or substitute sealed results. The requester cannot detect either under protocol v1. |

## 5. Architectural threat register

### High

#### tm 175 — Approved access persists beyond the credential window

An approved requester can keep an SSH session alive, run background work or install
another access path after the certificate expires. Fixed validity, source-address
restriction, host/account principals, disabled multiplexing and requester cleanup
limit new or accidental use, not a malicious authorized session. Use
least-privileged accounts and target-side session or persistence controls wherever
the five-minute login window must also be a hard access deadline.

### Medium

#### tm 168 — Substituted phone or CA captures initial trust

An attacker who wins first registration, or a compromised broker that substitutes
CA export material, can capture routing or host trust if the operator skips the
independent phone-screen fingerprint comparison. Permanent bootstrap closure and
bounded additional-phone windows reduce exposure; actual comparison practice and
endpoint reachability remain unknown.

#### tm 169 — Forged denial guidance steers an automated requester

A compromised broker can return attacker-written denial guidance with apparent
operator provenance. Bounded text and control-character neutralization prevent
direct execution, but an agent may still change course using its existing tools.
Consumers must treat the note as untrusted; end-to-end decision authentication
would require an enrolled phone verification key.

#### tm 173 — Compromised build or signing authority subverts approval

Malicious trusted code can show one operation and use a permitted key operation or
cached provider session for another. Stable identifiers, keychain checks, pinned
dependencies and fresh biometric key operations address accidental drift and
normal unattended use, not a compromised build/runtime. Protect the build Mac,
Apple account, dependency refresh and every app sharing the keychain authority.

#### tm 174 — Manipulated requester obtains an overly broad approval

An enrolled but compromised requester can use persuasive reasons, broad source
ranges, privileged accounts or repeated prompts to obtain more authority than the
operator intended. Signed immutable intent, complete review fields, separate
biometrics, rate bounds and optional guardrails help. Narrow account/source policy,
least-privileged accounts and small vault scopes remain the practical controls.

#### tm 176 — Ambiguous item identity defeats informed release

Duplicate or visually confusable names can cause the operator to approve the wrong
item even though the phone later verifies the selected item's name exactly. Stable
IDs in intent/history stop substitution after approval but do not make names
unambiguous to a human. Use distinctive names and separate items or vaults by
release scope.

#### tm 177 — Unlocked-phone holder abuses nonbiometric authority

An unlocked-phone holder may read request/history metadata, deny work, write notes
or approve a requester enrollment and its asking/catalog grants. SSH signing and
vault reads still require fresh biometric key authorization. Deployments that
cannot accept this metadata, denial or enrollment authority should add a stronger
app-open/enrollment gate and maintain prompt phone/provider revocation.

#### tm 179 — Misconfigured host trust broadens the approved destination

A CA key or principals file installed on the wrong host/account can make a valid
certificate authenticate somewhere other than the reviewed destination. Unique
host IDs and phone-derived host/account principals help only when root-owned target
configuration is correct. Validate deployed mappings independently, especially
after cloning, recovery and rotation.

#### tm 227 — Relay fabricates a secret result that the requester accepts

HPKE base mode binds ciphertext to the request context and recipient key but does
not authenticate the sender. A compromised broker can create a fresh valid
ciphertext with the expected item identity and attacker-selected values, which the
requester may pass to a child. Genuine vault values remain confidential. If this
integrity risk is unacceptable, protocol evolution must authenticate the phone's
result end to end; a broker-recorded digest is not independent proof.

#### tm 228 — Compromised phone reuses cached vault authority

Code already executing in the phone app can use a cached provider client/session
without another biometric operation or wait for a legitimate cold sign-in to
capture broader authority. Per-read authorization, nonexportable keys and
per-entry/generation isolation protect the normal app path, not a compromised live
process. Provider scope, expiry/revocation and any shorter session policy bound the
consequence.

#### tm 229 — Credential enrollment leaves reusable copies outside the phone

Clipboard history, synced pasteboards, terminal/QR capture or a saved token can
leave a credential that works independently of Roger. Use a controlled local
transfer, remove workstation copies, keep the service account outside the vault it
can read and revoke it at the provider after suspected exposure.

#### tm 230 — Released secrets escape through authorized execution

The chosen child, its descendants or another same-user process can copy or print a
released value; short or transformed values evade exact-output redaction and may
enter model transcripts or provider logs. Private binding files and best-effort
cleanup reduce accidental disclosure. Use short-lived least-privileged source
credentials and commands with controlled logging; do not treat requester delivery
as secure erasure or complete model-context exclusion.

#### tm 256 — Published vault inventory persists, broadens disclosure and becomes stale

After explicit biometric publication, the broker and backups retain item IDs,
names and categories, and every requester currently granted the vault can query
the snapshot without another approval. Disabling discovery hides rather than
erases it, and provider changes do not refresh it. Publish only when vault-wide
metadata disclosure is acceptable, remove obsolete snapshots and manage backup
retention. Secret values still require a separate approval and current-name check.

#### tm 258 — Deceptive requester enrollment creates asking authority

A reachable peer can propose a plausible identity and gain durable asking and
published-catalog authority if the operator approves the wrong fingerprint or
grants. Unique keys/IDs and explicit grants prevent silent broker authorization,
but the proposal itself needs out-of-band authentication. Later SSH or value access
still requires its own biometric approval.

### Low

#### tm 170 — Relay-selected destination disrupts or confuses SSH access

Strict host-key lookup under the approved Roger host ID blocks an independently
keyed impostor, but a broker can deny access and duplicated host keys can make two
logical destinations indistinguishable. Provision keys from the targets and do not
share host keys across security domains.

#### tm 178 — Incorrect time undermines validity

Phone/server skew checks and target certificate checks bound ordinary error, but a
compromised broker can corroborate a wrong phone clock and an independently wrong
target clock can admit or refuse access at the wrong time. Maintain and monitor
trusted time on all three systems.

#### tm 180 — Loss of phone or dependencies blocks recovery

Phone loss, biometric changes, missing keys, token expiry/revocation or an obsolete
provider dependency can stop approval. Keep and drill recovery outside Roger,
revoke lost-phone provider credentials and distinguish service availability from
successful credential revocation.

#### tm 181 — Incomplete or forged audit evidence conceals activity

State commits and stdout delivery are not atomic, downstream logging is external,
and a compromised broker can omit or fabricate its own events. Phone history and
target logs provide separate evidence, but missing events never prove no access or
read occurred. Provider audit is unavailable for this assessment.

#### tm 182 — Retained broker metadata leaks through privileged copies

Broker state, proxy traffic and backups can disclose requests, item names/IDs,
accounts, denial notes and published catalogs even after active deletion. Values
remain sealed. Treat these locations as sensitive and define retention and deletion
for secondary copies.

#### tm 231 — Trusted dependency compromise misuses provider authority

A compromised SDK core or interpreter can lie about provider results, return extra
data or misuse its allowed network/runtime access. Digest/version pinning, verified
refreshes, restricted imports and output/time bounds limit accidental change and
some effects, not malicious trusted code.

#### tm 257 — Replayable catalog mutation rolls metadata backward

A captured valid catalog PUT or DELETE can be replayed during the 90-second signed
request window, restoring or removing metadata after a newer mutation. TLS and
current-phone routing limit who can replay but do not order valid mutations. Bind
catalog changes to a generation, previous digest or one-use mutation identity.
Issue [#0011](https://github.com/joshpearce/roger/blob/47ae036/issues/0011-bug-med-new-catalog-mutation-replay.md) tracks the
confirmed implementation defect.

#### tm 259 — Suspension delays deletion of phone-retained ciphertext

If iOS suspends the app before acknowledgment or expiry cleanup, phone-retained
sealed bytes can remain until the next active/startup pass. Broker expiry is
independent and the retained object is ciphertext under complete file protection.
Document the deadline as a retention target, not guaranteed erasure; issue
[#0006](../issues/0006-story-low-new-suspended-ciphertext-expiry.md) tracks the
physical-device observation.

## 6. Confirmed implementation findings

These are the six unique confirmed findings in hunt 8. Vulnerability 14 is a
duplicate lead for the same sender-authentication weakness as canonical
vulnerability 7 and is not counted twice.

| tm vulnerability | Severity | Finding | Current disposition |
| ---: | --- | --- | --- |
| 12 | Medium | The unauthenticated, self-signed requester-registration route can fill the broker-wide pending-enrollment queue. A remote caller needs no prior enrollment; distinct valid IDs/keys can deny new legitimate enrollment until cleanup. Existing approved requesters and values are unaffected. | Confirmed by static guard/effect trace; deployed reachability and operator response determine duration. |
| 6 | Medium | A valid signed catalog PUT or DELETE can be replayed inside the authentication window to roll back or remove a newer snapshot, with a fresh broker publication time on replayed PUT. | Confirmed; tracked by issue #0011 and architectural threat 257. |
| 7 | Medium | A compromised broker can use public request material to seal synthetic values that the requester accepts because HPKE base mode provides no sender authentication. | Confirmed accepted v1 limitation; matches threat 227. It does not expose genuine vault values. |
| 15 | Low | A broker-controlled host display name reaches `roger hosts` terminal output without control-character neutralization. | Confirmed display-integrity weakness; no shell execution or application authority is established. |
| 16 | Low | Private-file checks use `Lstat` and later reopen the path without descriptor/inode verification, permitting a local directory-entry swap where an attacker can modify the parent. | Confirmed TOCTOU; later parsing and unusual local permissions constrain impact. |
| 17 | Low | Secret decoding and environment construction create immutable Go string copies that reference-dropping and byte-slice wiping cannot erase. | Confirmed residual-memory limitation; practical recovery needs an already capable local memory observer. Issue [#0005](../issues/0005-story-med-new-secret-memory-erasure.md) retains broader validation/remediation work. |

Verification rejected three leads:

- Phone revocation and pending-request expiry share the serialized writer, so the
  alleged stale-authority result race cannot cross the revocation transaction.
- Enrollment IDs pass the strict safe identifier grammar before URL construction,
  so the alleged authenticated URL alteration is unreachable.
- The imported Go advisory's affected `openpgp` package family is absent from
  Roger's import graph.

## 7. Accepted limitations and required follow-up

The current contracts intentionally accept that:

- certificate expiry does not end a live SSH session or undo persistence;
- a sealed result and denial note have no end-to-end phone authentication;
- a compromised phone process can use cached provider authority;
- the token and released values necessarily exist in plaintext at their endpoints;
- requester output redaction is best-effort hygiene, not a boundary against the
  requester or same-user processes;
- audit emission and collection are not exactly once or tamper-proof; and
- iOS suspension can delay ciphertext cleanup.

Highest-value next actions are to enforce target-side limits wherever shell
persistence is unacceptable; authenticate fingerprints and requester proposals
out of band; fix pending-enrollment queue exhaustion and catalog mutation ordering;
decide whether v2 needs phone-authenticated decisions/results; and complete the
device, provider, recovery, memory and suspension validation retained in
[`issues/`](../issues/README.md).

Specific current unknowns that can change deployment conclusions are endpoint and
ACL exposure, actual fingerprint comparison, deployed principals and host keys,
target clocks, recovery drills, provider scope/expiry/revocation and audit
capabilities, clipboard/history cleanup, backup retention, real vault-name
sensitivity, iOS suspension behavior and runtime memory policy.

## 8. Reading the source of record

The read-only viewer shows the full entity, flow, threat, decision and evidence
records. Useful CLI reads are:

```sh
tm project browser
tm project status --assessment-id 3 --hunt-id 8
tm assessment report 3 --limit 100
tm hunt report 8 --limit 100
tm vulnerability list --limit 100
tm threat get <id>
```

Assessment counters, hunt counters and the absence of suspected findings describe
only the recorded scopes. They do not establish that Roger is secure, that a
deployment matches the specification or that an independent reviewer approved the
model.
