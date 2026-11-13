# Rogers threat model: preliminary report

| | |
| --- | --- |
| Date | 2026-11-13 |
| Status | **Preliminary.** A design review of the specification only. No implementation exists, and nothing here has been tested against running code. |
| Scope | [README](../README.md), [spec 00–06](spec/00-overview.md), [architecture](architecture.md) |
| Not in scope | `docs/testing/*`, `docs/go-best-practices.md`, `SPEC-CHANGES.tmp.txt`, the deleted `scratch/` spike |
| Source of record | `tm` project `a02a160a-d4a8-41ec-b867-b4048b8fae2e` (project revision 254, model revision 573), database `.tm/project.sqlite` |
| Diagram | [`threat-model-2026-11-13-dfd.png`](threat-model-2026-11-13-dfd.png), exported from the same model revision |

## 1. Summary

The specification is careful. It already rules out the classic failures: a CA key on the server, the phone signing opaque bytes, a broker that can alter what the operator sees, bearer tokens, and unbounded certificate lifetimes. Most of the risk that remains comes from three places:

- **The human checks the design rests on**: fingerprint comparison at pairing and enrollment, and judgement at approval time.
- **The vault gate host**, which can read the vault without the phone.
- **Data that crosses the broker without a phone signature**: the destination address and the denial note.

| Rating | Count | Threats |
| --- | --- | --- |
| High | 1 | T8 Approved shell establishes access that outlives the certificate |
| Medium | 6 | T1 Pairing and enrollment binding, T2 Forged denial notes, T3 Destination redirection, T4 Vault gate co-location, T6 Build path and CA key, T7 Social engineering of approvals |
| Low | 8 | T5, T9–T15 |

The T numbers are labels used in this report only. Each threat's tm record ID is listed in section 6.

Highest-value next steps, cheapest first:

1. Before installing the broker-provided CA key on any host, run `ssh-keygen -lf` on it and compare the result with the fingerprint in Roger's Settings (T1). Once this is a habit, T1 drops to low.
2. Adopt the accepted `HostKeyAlias` suggestion in MNT-006 (T3).
3. Authenticate denial decisions end to end, or stop labeling the note as approver text, and present it to the LLM as untrusted data (T2).
4. Make a dedicated machine, such as the planned Raspberry Pi, the documented baseline for the vault gate (T4).
5. Decide the app-signing posture before M1 rather than at M6 (T6).
6. Ship guardrails in the example policy, and add host hardening guidance for accounts that Rogers can reach (T7, T8).

## 2. How this report is derived from `tm` data

The analysis was built with `tm`, an evidence-linked threat-modeling tool, and every statement in this report traces to a record in the project database. The process:

1. **Evidence ingestion.** Each in-scope document was stored verbatim as a `source` document: README, spec 00–06 and the architecture, nine documents in total. Every model element links to the documents it came from.
2. **Model construction.** The documents were turned into a data flow model: 9 trust boundaries, 34 nodes (processes, external entities and data stores), 29 data items and 44 directional flows. Each data item records a confidentiality, integrity and availability impact level with a concrete consequence, and 14 of them are flagged as priority. The model also holds 14 glossary terms, 7 threat actors and 12 security assumptions. Unknowns were recorded as `unknown` rather than guessed; this is why many local file and IPC flows show "authentication unknown" and appear as red "unencrypted" lines in the diagram. Encryption is not meaningful for most of those local flows.
3. **Derived structure.** `tm model structure` computed the trust zones, the 24 flows that cross a boundary, and every location where each data item is executed, stored or transmitted. Every threat's starting point, boundary crossing and data location was checked against this derived structure when it was recorded.
4. **Threat scenarios.** Fifteen threats were written, each linked to its affected entities, its actor, the assumptions it rests on, and any related observations. Weakness classes (CWE) are attached where one fits; they are labels only and do not define scope.
5. **Assessment.** An assessment (ID 1) captured the whole model as its scope. Thirty checks were selected from tm's suggestions, chosen to cover the paths and assets that matter:
   - 12 actor paths, each an actor crossing a specific boundary;
   - 18 data objectives, each an item and impact pair such as "CA private key, integrity".

   Every check and every threat has an explicit decision: 15 threat decisions and 2 not-applicable exclusions. Each decision cites its document evidence. After the operator's answers changed three assumptions, the three decisions that depended on them went stale, and they were reconsidered and re-recorded.
6. **Ratings.** Ratings follow tm's architectural rule, not intuition:
   - Likelihood and exposure set a base: high likelihood is high if exposed and medium if internal; medium likelihood is medium if exposed and low if internal; low likelihood is low.
   - Sensitive data raises the rating one step, and an observed mitigation that directly addresses the threat lowers it one step.
   - The result is clamped once, to the range low–high.
   - Two threats deviate from the rule, with the reason recorded in tm (T1 and T2, see section 6).

   "Exposed" means reachable from the internet or from an external entity. Here the broker is reachable only from the tailnet or the local host (operator answer), so most threats count as internal; the requester agent is an external entity, so threats it drives count as exposed.
7. **Operator input.** Questions were recorded as observations. The operator's replies are stored verbatim as `response` documents, attached as answers marked with the researcher as their source, and applied to the model (section 8).

What tm records and this report does **not** claim:

- The model has not had a formal review round. Assumptions are "expected" because the specification says so, not because a deployment was checked.
- No notes are attached to the 151 data locations the checks cover.
- Fifteen threats from thirty selected checks is a bounded review, not an exhaustive search.
- No code, configuration or running system was examined.

To inspect or reproduce:

```sh
tm project browser            # live, read-only viewer of the model, threats and decisions
tm assessment progress 1      # coverage counts, open questions, assumptions
tm assessment report 1        # decisions with rationales and evidence
tm threat get <id>            # full threat record (IDs in section 6)
tm project export --output dfd.png --scale 1
```

## 3. System model

![Rogers data flow diagram exported from tm](threat-model-2026-11-13-dfd.png)

*How to read the diagram:*
- Dashed red boxes are trust boundaries; their privilege levels were assigned by the analyst.
- Ellipses are processes, document shapes and cylinders are data stores, and yellow boxes are external entities.
- Pills beside a node are the data items it owns, colored by classification.
- Arrowheads show which way the data items travel.

Trust boundaries:

| Boundary | Level | Contents |
| --- | --- | --- |
| operator-overlay-network | corporate | Everything below; the operator's tailnet |
| iphone-device, containing secure-enclave | restricted | Roger app, history store, bundled policy; enclave CA and transport keys |
| broker-host-service-account | restricted | TLS proxy (Tailscale Serve), `rogers-broker`, admin CLI, state DB, config files, saved CA key files, APNs key, backups |
| requester-machine-agent-account | corporate | Requester agent, `mint`, `ssh` client, identity key, leaf key directory, `known_hosts` |
| target-host | restricted | `sshd` and its trust files |
| vault-host, containing vault-gate-account | restricted | Vault `sshd`, forced-command client; gate daemon, `op` CLI, token file |
| operator-workstation | corporate | `build.sh` pipeline, host trust deployment |

Apple Push Notification service, 1Password, the system logger, the operator and the offline exchange files sit outside every boundary.

Threat actors:

| Actor | Category | Starting position |
| --- | --- | --- |
| compromised-requester-agent | compromised legitimate user | Requester agent holding its enrolled identity key |
| compromised-broker-host | compromised component | Broker process, its state and config |
| overlay-network-peer | external adversary | A tailnet device with no enrolled key |
| vault-host-co-tenant | malicious insider | A shell on the vault host machine |
| phone-holder | external adversary | The unlocked phone, without the operator's biometrics |
| build-path-compromise | supply chain | The operator's workstation, build inputs or Apple signing identity |
| mistaken-operator | privileged but mistaken operator | The operator |

## 4. Security assumptions

| Assumption | Status | Basis |
| --- | --- | --- |
| Operator compares the phone's fingerprint with the registration and with every installed key | **unknown** | Operator will install the broker-provided key; whether the comparison happens is unconfirmed |
| Broker reachable only from the tailnet or the local host | expected | Operator statement; Tailscale ACLs not verified |
| Denial notes treated as untrusted text by every consumer (PRO-048) | **contradicted** | An LLM consumes them, and D30 intends the note to change agent behavior |
| Broker runs under its own service account (BRK-005) | expected | Spec |
| Vault gate never shares a machine with root-capable agents (SEC-002) | expected | Spec; placement undetermined (dedicated Pi intended) |
| Hosts admit only their own host-qualified principals (SSH-008) | expected | Spec; the phone cannot verify it |
| Host keys are provisioned in `known_hosts` before first use (MNT-006) | expected | Spec; entries are keyed by address, not host ID |
| The installed app and its build path are trusted | expected | Spec; signing posture still open |
| Only the release account can open the release socket (SEC-015) | expected | Spec; the gate does not check who connects |
| A release-account session runs only the forced command | expected | Spec; `/etc/ssh/sshrc` and `AcceptEnv` are not addressed |
| The phone clock is accurate | expected | Online sessions are checked against server time; the offline path is not |
| An independent recovery path exists and has been drilled (SSH-013) | expected | Spec |

## 5. Not-applicable decisions

Two selected checks were excluded with a rationale:

- **Compromised broker → phone (phone-broker-api).** The broker cannot alter or invent what the phone reviews. The phone verifies every intent against requester keys in its own policy (PRO-024, IOS-010, IOS-014), and certificates are built on the phone from fixed shapes. Withholding, delay and lying about server time remain, but they are accepted availability limits.
- **Phone holder → enclave CA key.** The CA key requires the currently enrolled biometrics, with no passcode fallback and a fresh authorization for every signature (IOS-007, IOS-008).

## 6. Threats and suggested mitigations

"Existing controls" are the controls the specification already requires. "Suggested mitigations" are this review's recommendations. None of them is in the specification yet, except where marked "accepted".

### T8 High: Approved shell establishes access that outlives the certificate

tm threat 175. Actor: compromised-requester-agent. Rating inputs: likelihood medium, exposed, sensitive, no mitigation.

After one approved 300-second shell, the agent can establish access that needs no further approval. It can write `~/.ssh/authorized_keys` or install a cron job or systemd unit; with sudo, it can edit the SSH trust itself. Certificate expiry ends nothing (SSH-006). This is a limitation the spec explicitly accepts: Rogers bounds when a login can start, not what the login does.

- **Existing controls:** none by design; documentation of the limitation; recovery path and KRL.
- **Suggested mitigations:**
  - In the host enrollment guide, set `AuthorizedKeysFile none`, or root-owned key files, for accounts Rogers can reach.
  - Give agent accounts no sudo.
  - Monitor SSH trust files for changes.
  - Consider a host-side session time limit for agent accounts.
  - Name persistence explicitly in the shell review's help text.

### T1 Medium (provisional): Phone registration and CA enrollment bound only by manual fingerprint comparison

tm threat 168, CWE-322. Actor: overlay-network-peer, or a compromised broker. Rating inputs: likelihood low, internal, sensitive, observed mitigation unknown. The rule gives no rating when an input is unknown, so this is a deviation: medium until the comparison is confirmed, then low.

Registration is signed only by the key in its own body, and the pairing QR carries no secret (D8). Whoever registers first in the setup window becomes "the phone". That can be a tailnet device, a local process on the broker host, or the broker itself if compromised. The operator will install the **broker-provided** CA key on hosts. If that key belongs to an attacker and the comparison is skipped, the attacker's CA becomes trusted on those hosts, and the operator is bypassed entirely.

- **Existing controls:** one registration per window; conflicts on reused keys; the manifest grant is a separate operator edit; `pair` output tells the operator to compare fingerprints; SSH-009 and SSH-010.
- **Suggested mitigations:**
  - **Now:** before every host install, compare `ssh-keygen -lf <file>` with the fingerprint in Roger's Settings. Treat the phone screen as the only reference.
  - Put a one-time pairing secret in the QR, and require the registration to prove possession of it (an HMAC or signature over it).
  - Have the phone show a code that `pair` must see echoed back before it reports success.
  - Show the fingerprint as a short word list on both sides so comparison is realistic.
  - Keep agents off the broker host.

### T2 Medium (deviation): Broker-forged denial notes presented to agents as operator text

tm threat 169, CWE-345. Actor: compromised-broker-host. Rating inputs: likelihood low, internal, not sensitive, no mitigation. The rule gives low; raised to medium because an LLM consumes the note.

Decisions travel from the phone to the broker to the requester with no phone signature, yet `mint` labels the note "text from the approver" (MNT-013). A compromised broker or TLS proxy can return a denial carrying instructions, which the operator confirmed an LLM agent will read. The spec contradicts itself here: PRO-048 says the note is never acted on as an instruction, while D30 says it exists so the agent "can change course".

- **Existing controls:** untrusted-text rules (PRO-048); control-character neutralization in `mint`; notes kept out of pushes and logs.
- **Suggested mitigations:**
  - Have the phone sign decisions with a new domain tag (for example `rogers.decision.v1`) over request ID, decision, code and note, and have `mint` verify the signature against a phone key enrolled in `mint.json`.
  - Otherwise, relabel the note as unauthenticated text relayed by the broker.
  - In either case, the agent should present the note to its LLM inside a clearly delimited untrusted-data block.
  - Resolve the contradiction between PRO-048 and D30 in the spec.

### T3 Medium: Broker-supplied destination not bound to the approved host ID

tm threat 170, CWE-923. Actor: compromised-broker-host. Rating inputs: likelihood low, internal, sensitive, no mitigation.

`ssh` checks a host key under the address the broker supplied. A compromised broker can therefore send `mint` to another machine whose key is already in `known_hosts`. That impostor then receives the session's input, and returns fabricated output or fabricated secret values. The broker can also choose `mint`'s default `--account` and which vault host it uses. This is a limitation the spec accepts (spec 04 section 3).

- **Existing controls:** unknown or mismatched host keys fail; host-qualified principals; `source-address`; the impostor cannot obtain the real vault item.
- **Suggested mitigations:**
  - **Accepted by the operator (tm todo 185):** in MNT-006, `mint` passes `-o HostKeyAlias=<hostId>` and `-o UserKnownHostsFile=<a Rogers-only known_hosts file>`, so each host key is bound to its Rogers host ID. Enrollment docs then record each host's key under its host ID, the spec adds tests for redirection to an already-known host on both the shell and vault paths, and offline mode (MNT-008) uses the same alias.
  - Require an explicit `--account` instead of defaulting from broker discovery.

### T4 Medium: Vault gate co-located with root-capable agents bypasses phone approval

tm threat 171, CWE-653. Actor: vault-host-co-tenant. Rating inputs: likelihood medium, internal, sensitive, no technical control.

The architecture's baseline puts the gate on the same machine as a requester or the broker. An agent with root there can read the 1Password token or talk to the release socket directly, and so read every item with no approval. On a shared machine, `source-address 127.0.0.1/32` is satisfied by every local process. SEC-002 forbids this placement, but the phone cannot see which host IDs share a machine. The operator's intended placement is a dedicated Raspberry Pi on the tailnet, but it is undetermined.

- **Existing controls:** account separation (SEC-002, SEC-015); token file readable only by the gate account; a service account scoped to one vault.
- **Suggested mitigations:**
  - Make a dedicated machine (a Pi or VM) the documented baseline, and treat co-location as an exception with a checklist.
  - On a Pi: protect the token at rest, since an SD card can simply be removed. Keep the Pi patched, allow admin access only through the recovery path, and keep the 1Password service account limited to read access on one single-purpose vault.
  - Optionally add a `machineId` to phone policy, so the phone can warn about shell approvals on a machine that hosts a gate.

### T6 Medium: Build path or same-team app can drive the enclave CA key; policy digest is self-reported

tm threat 173, CWE-494. Actor: build-path-compromise. Rating inputs: likelihood low, internal, sensitive, no mitigation.

Secure Enclave keys are bound to a keychain access group, not to one app binary. A modified Roger, or another app built under the same Apple team with the same access group, can show a normal-looking review and have the CA key sign something else. Rebuilds keep the keys (IOS-032). The policy-digest comparison in architecture 7.8 relies on the app reporting its own digest, so it catches accidental drift, not a malicious build. The operator will sign with a personal Apple developer team, so the realistic paths are compromise of the operator's Mac or Apple ID, or reuse of the access group by another of the operator's own apps.

- **Existing controls:** biometric authorization for every signature; build.sh verifies code signing and entitlements; the digest display.
- **Suggested mitigations:**
  - Decide the signing posture before M1.
  - Use a dedicated keychain access group used by no other app.
  - Protect the Apple ID with two-factor authentication.
  - Record the app's code-signing hash in history.
  - State in the docs that the digest check detects accidental drift only.
  - If the account is a free Apple ID rather than the paid Developer Program, check whether builds expire after a short period and whether push notifications are available before planning M4. Neither is verified here.

### T7 Medium: Compromised agent obtains approval through operator fatigue or persuasive requests

tm threat 174. Actor: compromised-requester-agent. Rating inputs: likelihood medium, exposed, sensitive, mitigation observed.

A prompt-injected agent asks for root with `0.0.0.0/0` and a plausible reason, times the request to coincide with expected work, or repeats it until a tired operator approves. Guardrails are optional (D27, D28), so without them the operator's judgement is the only control.

- **Existing controls:** every request needs its own review and biometric authorization; account and CIDRs shown prominently; `0.0.0.0/0` labeled as any source; duplicate flagging; rate limits.
- **Suggested mitigations:**
  - Ship example policies with `allowedAccounts` and `allowedSourceCIDRs` set for automated agents.
  - Flag privileged accounts in policy and highlight them on the review.
  - Add a per-requester cool-down after a denial.
  - Show the requester's recent request count on the review.

### T5 Low: Vault gate authorizes whatever reaches its socket, not the certificate

tm threat 172, CWE-285. Actor: mistaken-operator. Rating inputs: likelihood low, internal, sensitive, mitigation observed.

Any process that can open the release socket gets any item. That includes a member of the socket group added by mistake, code run as the release account, or a login through a second CA trusted for that account. The gate never sees the certificate, and its log carries no serial or key ID.

- **Existing controls:** socket mode 0660 with a dedicated group; a restricted release account (SEC-012); the release account should trust only the phone CA (SEC-013).
- **Suggested mitigations:**
  - Check the caller's UID on each socket connection (`SO_PEERCRED` / `getpeereid`), and serve only the release account.
  - Enable `ExposeAuthInfo` on the vault `sshd` and forward `SSH_USER_AUTH`, so the gate can verify the certificate's force-command and key ID and log the serial.
  - Require that `/etc/ssh/sshrc` is absent and `AcceptEnv` is empty for the release account.

### T9 Low: Operator approves an item by a non-unique or confusable name

tm threat 176, CWE-1007. Actor: compromised-requester-agent.

Item names are not unique, and the gate checks the name but not that the item it read has the requested ID. With two items named "Deploy token", the operator cannot tell which one they approved.

- **Suggested mitigations:**
  - Have the gate refuse a release when the approved name is not unique in the vault.
  - Have the gate check that the item it read has the requested ID.
  - Show the item category on the review, carried in the signed intent.
  - Recommend unique item names.

### T10 Low: Unlocked phone allows queue reading, denials and notes without biometrics

tm threat 177. Actor: phone-holder.

The transport key needs no biometric, and a denial deliberately needs none. A holder of the unlocked phone can read request metadata and deny requests with notes, and the LLM will read those notes.

- **Suggested mitigations:**
  - Require device-owner authentication (passcode allowed) to open the app, or to confirm a denial that carries a note.
  - Document `rogers-broker phone revoke` as the response to a lost phone.

### T11 Low: Offline approvals trust only the phone clock

tm threat 178. Actor: mistaken-operator.

With no server time offline, a wrong phone clock can produce a certificate whose validity is detached from the moment of approval.

- **Suggested mitigations:**
  - Show the absolute validity window on offline reviews.
  - Warn when the phone's automatic time setting is off.
  - Require `createdAt` to be within 90 seconds of the phone clock in both directions.

### T12 Low: Host principals files admit principals beyond the approved destination

tm threat 179. Actor: mistaken-operator.

Copying a principals file between hosts, or listing a principal under the wrong account, widens what a certificate can reach. The phone cannot see deployed files. This is a limitation the spec accepts.

- **Suggested mitigations:**
  - Provide a host check that lists every principals file and flags principals whose prefix is not the host's own.
  - Generate principals files from the same source as phone policy.

### T13 Low: Phone loss or biometric re-enrollment strands access

tm threat 180. Actor: mistaken-operator. Availability only.

- **Suggested mitigations:**
  - Keep the recovery drill (E2E-503) a hard gate before any host depends on the phone CA.
  - Consider a second, pre-enrolled phone CA for important hosts.

### T14 Low: Audit evidence is best-effort and self-attested by the broker

tm threat 181, CWE-778. Actor: compromised-broker-host.

- **Suggested mitigations:**
  - Log the certificate key ID and serial in vault gate events (via `ExposeAuthInfo`).
  - Require `LogLevel VERBOSE` on the vault `sshd`.
  - Ship logs off the host.

### T15 Low: Broker state, backups and proxy expose request metadata

tm threat 182. Actor: compromised-broker-host.

The state DB and its backups hold exact request bodies, including reasons and item names, and denial notes, protected only by OS permissions.

- **Suggested mitigations:**
  - Prune decided requests and notes after a retention period.
  - Document what the backups contain.

## 7. Suggested specification changes

| Change | Requirements affected | Threat |
| --- | --- | --- |
| `HostKeyAlias=<hostId>` and a Rogers-only `known_hosts` (**accepted**, tm todo 185) | MNT-006, MNT-008, enrollment docs, tests | T3 |
| Phone-signed decisions, or relabeled notes; reconcile PRO-048 with D30 | PRO-005, PRO-048, MNT-013, D30 | T2 |
| Pairing secret in the QR; demote the broker-saved CA file to a convenience | D8, PRO-026, PRO-036, BRK-011, spec 04 section 5 | T1 |
| Dedicated machine as the vault gate baseline; optional machine ID in policy | SEC-002, architecture 5, spec 05 section 3, PRO-040 | T4 |
| Gate checks the socket peer's UID and the exposed certificate; logs key ID and serial | SEC-014, SEC-015, SEC-019 | T5, T14 |
| Signing posture decided before M1 | Open validation items, IOS-002 | T6 |
| Gate requires unique names and an ID match | PRO-046, SEC-006 | T9 |
| Host hardening guidance for accounts Rogers can reach | SSH-006, spec 04 section 4 | T8 |

## 8. Operator answers incorporated (2026-11-13)

| Question | Answer | Effect |
| --- | --- | --- |
| Broker exposure | Reachable only from the tailnet or the local host | Threats stay internal; agents should stay off the broker host |
| Vault gate placement | Undetermined; ideally a dedicated Raspberry Pi with Tailscale | T4 unchanged until the placement is decided |
| App signing | Personal Apple developer credentials, operator only | T6 narrowed to compromise of the operator's own accounts; rating unchanged |
| Enrollment source | The broker-provided CA public key | T1 raised to provisional medium; fingerprint-comparison assumption set to unknown |
| Denial-note consumer | Sent to an LLM | T2 raised to medium; untrusted-text assumption set to contradicted |
| `HostKeyAlias` | Record as a suggestion | tm todo 185 |

## 9. Open items

- **Vault gate placement** (tm question 161): it decides whether T4 can drop.
- **IPv6 source addresses** (tm observation 166): on a tailnet, `sshd` may see IPv6 sources, which the spec cannot express yet.
- **Review scope** (tm observation 167): testing docs, Go practices, the spec-changes draft and the spike were not reviewed.
- **No formal model review round**, and no location notes.

Once the implementation exists, the next step is to check the model's claims against code and configuration, then run scoped code hunts on the medium-rated threats.
