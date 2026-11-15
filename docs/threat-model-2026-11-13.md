# Roger threat model: preliminary report

Terminology note (2026-11-14): the CLI is now named `roger`. This historical assessment retains the original `mint` terminology and scope.

| | |
| --- | --- |
| Date | 2026-11-13, revision 2, updated for the operator's second answers and the three spec changes that followed |
| Status | **Preliminary.** A design review of the specification only. No implementation exists, and nothing here has been tested against running code. |
| Scope | [README](../README.md), [spec 00–06](spec/00-overview.md), [architecture](architecture.md), as of commit `dda9521` (secret release by the phone), plus the uncommitted spec changes of section 8 (`mint secrets exec`, host keys by host ID, Face ID for token management) |
| Not in scope | `docs/testing/*`, `docs/go-best-practices.md`, `SPEC-CHANGES.tmp.txt`, and the spike code under `scratch/`. The spike code was excluded deliberately, so that only the design is assessed and no proof-of-concept code is. |
| Source of record | `tm` project `a02a160a-d4a8-41ec-b867-b4048b8fae2e`, assessment 2 (project revision 585, model revision 883), database `.tm/project.sqlite` |
| Supersedes | Revision 1 of this report (commit `af08e55`, assessment 1), which assessed the vault-gate design |
| Diagram | [`threat-model-2026-11-13-dfd.png`](threat-model-2026-11-13-dfd.png), exported from the same model revision |

## 1. Summary

The specification has moved the 1Password credential from a vault host to the phone. The phone holds the service-account token under a biometric Secure Enclave key and reads the approved item with 1Password's own SDK core, running in an interpreter. It then seals the item to a per-request key held by the requester, and the broker relays it as ciphertext. This removes the old design's biggest weakness, a vault gate that could read the vault without the phone, and with it two threats and three assumptions.

The risk has moved rather than disappeared. Most of what remains comes from four places:

- **What happens to a secret after release.** LLM agents capture command output into their model context. At the operator's request the spec now never prints a released value: `mint secrets exec` hands bound fields to one command and redacts its output. What remains is leakage by that command, or by an agent that reads the command's environment (T1, new, medium).
- **The token itself.** It is in app memory during every read, and in plaintext on the workstation, clipboard or screen during enrollment. An extracted copy reads the whole vault anywhere until the service account is deleted (T3, T4, new).
- **Data that crosses the broker without a phone signature:** the sealed result and the denial note (T5 new, T7). The destination address no longer counts, since `mint` now checks host keys by host ID (T8, now low).
- **The human checks the design rests on:** fingerprint comparison at enrollment, and judgement at approval time (T6, T10).

| Rating | Count | Threats |
| --- | --- | --- |
| High | 1 | T2 Shell persistence |
| Medium | 8 | T1 Released values reaching model context (new; high before the `exec` change), T3 Phone runtime takes the token (new), T4 Token exposed at enrollment (new), T5 Fabricated sealed result (new), T6 Pairing and enrollment binding, T7 Forged denial notes, T9 Build path, T10 Social engineering of approvals |
| Low | 9 | T8 Destination redirection (medium before the `HostKeyAlias` change), T11 1Password core supply chain (new), T12–T18 |

The T numbers are labels used in this report only, and they differ from revision 1. They are kept stable within revision 2 even where a rating changed. Each threat's tm record ID is given in its heading line in section 7.

Highest-value next steps, cheapest first:

1. Before installing the broker-provided CA key on any host, run `ssh-keygen -lf` on it and compare the result with the fingerprint in Roger's Settings (T6).
2. Enroll the token by the QR path, piped straight from 1Password to a terminal QR encoder. Never store a service-account token in a vault that it can read (T4).
3. Create the service account read-only, for one vault, with the shortest workable expiry, and rotate it. With no 1Password activity reporting, expiry is the only bound on a leaked token (T3, T4).
4. Where practical, run commands started by `mint secrets exec` as a different OS user from the agent, so the agent cannot read their environment or value files (T1).
5. Have `mint` print the digest of each sealed result it opened, so the operator can compare it with Roger's history. Then decide whether to authenticate the phone to `mint` (T5). (`exec` already prints the digest; `list` should too.)

Already done in the spec: the release redesign (`mint secrets exec`), host-key lookup by host ID, Face ID for Replace and Forget token, IPv4 only, the denial note's purpose, and the signing posture with per-developer setup (sections 8 and 9).

## 2. What changed in this revision

| Area | Revision 1 (vault gate) | Revision 2 (phone reads 1Password) |
| --- | --- | --- |
| Where the token lives | A file on the vault host, readable by the gate account | The phone only, as ECIES ciphertext under a per-vault-entry Secure Enclave key needing current biometrics (SEC-021) |
| How a release is authorized | A phone-signed certificate whose `force-command` names one item | The biometric unwrap of the token; no certificate and no CA key involvement (IOS-011) |
| How the item reaches the requester | Over the SSH channel from the gate | HPKE base-mode sealed result, relayed by the broker (PRO-050) |
| Certificate shapes | Shell, item release, item list | One shell shape; `force-command` is no longer encodable (SSH-001, PRO-009) |
| New components | — | 1Password SDK core in WasmKit inside the app; token enrollment by paste or QR; Go module supply chain for the core |

Model changes in tm:

- **Removed:** the vault-host and vault-gate-account boundaries, six vault nodes (vault `sshd`, forced-command client, gate daemon, `op` CLI, vault trust files, token file), nine flows, two data items, the vault-host co-tenant actor, three gate-only assumptions and three glossary terms.
- **Added:** the 1Password core host process, the token Keychain item, the pending sealed-result store, the bundled core module, the operator clipboard, the Go module source, and ten flows. Seven data items (token key, wrapped token, secret request, recipient private key, sealed result, 1Password sign-in exchange, core module), one actor (compromised phone runtime), six assumptions, seven glossary terms and four questions.
- **Revised:** the nine source documents were re-ingested at their current text. Existing nodes, data items, actors, assumptions and eight threats were rewritten where the design changed.

Threat dispositions since revision 1:

| Revision 1 | Disposition |
| --- | --- |
| T4 Vault gate co-located with root-capable agents (tm 171) | **Retired.** No vault gate exists. Its counterpart in the new design is T3. |
| T5 Vault gate authorizes whatever reaches its socket (tm 172) | **Retired.** No release socket exists. |
| T3 Destination redirection (tm 170) | Kept; now covers shell sessions only. Fabricated secrets moved to T5. |
| T6 Build path (tm 173) | Kept, widened to the token key, the token, the pinned core and WasmKit. |
| T7 Social engineering (tm 174) | Kept, widened to secret requests: any listed requester may ask for any item (SEC-008). |
| T9 Confusable item names (tm 176) | Kept, narrowed: the phone reads by item ID, so only the name's ambiguity remains. |
| T10 Unlocked phone (tm 177) | Kept, widened to the Replace and Forget token actions. |
| T13 Phone loss (tm 180) | Kept, widened: a lost phone still holds a wrapped token until the service account is deleted. |
| T14 Audit (tm 181) | Kept; vault-gate logging advice replaced with 1Password activity correlation. |
| T15 Broker metadata (tm 182) | Kept; the broker now also holds sealed results until each deadline. |
| Five new threats | T1, T3, T4, T5, T11 |

## 3. How this report is derived from `tm` data

The process is the same as in revision 1:

1. **Evidence ingestion.** Every in-scope document is stored verbatim as a `source` document, and every model element links to the documents it came from. For this revision the nine documents were updated in place to their text at `dda9521`, so their revision history records the change.
2. **Model construction.** The model now holds 7 trust boundaries, 34 nodes, 34 data items and 45 directional flows. Each data item records a confidentiality, integrity and availability impact with a concrete consequence. The model also holds 18 glossary terms, 7 threat actors and 16 security assumptions. Facts the sources do not state are recorded as `unknown`, not guessed.
3. **Derived structure.** `tm model structure` computes the trust zones, the 23 flows that cross a boundary, and every location where each data item is executed, stored or transmitted. Each threat's starting point, crossing and data location was checked against it.
4. **Threat scenarios.** Eighteen threats, each linked to its affected entities, actor, assumptions and related observations. CWE references are labels only.
5. **Assessment.** A new assessment (ID 2) captured the whole revised model. Assessment 1 is kept as history; its claims are stale because the design they describe was removed. Thirty-eight checks were selected:
   - 14 actor paths, each an actor crossing a specific boundary;
   - 24 data objectives, each an item and impact pair such as "service-account token, confidentiality".

   All 18 threats and all 38 checks have a current decision citing evidence. Three checks are not applicable (section 6). One of them, the confidentiality of the 1Password sign-in exchange, was settled from 1Password's published Security Design white paper, ingested as a source document (tm document 233).
6. **Ratings.** These follow tm's architectural rule:
   - Likelihood and exposure set a base: high likelihood is high if exposed and medium if internal; medium likelihood is medium if exposed and low if internal; low likelihood is low.
   - Sensitive data raises the rating one step, and an observed mitigation that directly addresses the threat lowers it one step.
   - The result is clamped once, to the range low–high.
   - Two threats deviate from the rule, with the reason recorded (T6, T7).

   "Exposed" means reachable from the internet or from an external entity. The broker is reachable only from the tailnet or the local host (operator answer), so most threats are internal. The requester agent is an external entity, so threats it drives count as exposed.
7. **Operator input.** The operator's replies are stored verbatim as `response` documents: the first round (tm 183, 184) and the answers to this revision's questions (tm 232). The first round still applies, except the vault-gate placement answer; that question (tm 161) was closed because the design no longer has a vault gate. After the second round, four decisions went stale and were reconsidered and re-recorded (section 9).

What tm records and this report does **not** claim:

- The model has had no formal review round. "Expected" assumptions rest on the specification, not on a checked deployment.
- No notes are attached to the 198 data locations the checks cover.
- Eighteen threats from thirty-eight checks is a bounded review, not an exhaustive search.
- No code, configuration or running system was examined, and the spike code was deliberately left out.

To inspect or reproduce:

```sh
tm project browser            # live, read-only viewer of the model, threats and decisions
tm assessment progress 2      # coverage counts, open questions, assumptions
tm assessment report 2        # decisions with rationales and evidence
tm threat get <id>            # full threat record (IDs in section 7)
tm project export --output dfd.png --scale 1
```

## 4. System model

![Roger data flow diagram exported from tm](threat-model-2026-11-13-dfd.png)

*How to read the diagram:*
- Dashed red boxes are trust boundaries; their privilege levels were assigned by the analyst.
- Ellipses are processes, document shapes and cylinders are data stores, and yellow boxes are external entities.
- Pills beside a node are the data items it owns, colored by classification.
- Arrowheads show which way the data items travel.

Trust boundaries:

| Boundary | Level | Contents |
| --- | --- | --- |
| operator-overlay-network | corporate | Everything below; the operator's tailnet |
| iphone-device, containing secure-enclave | restricted | Roger app, 1Password core host, bundled policy, bundled core module, token Keychain item, pending sealed results, history; enclave CA, transport and token keys |
| broker-host-service-account | restricted | TLS proxy (Tailscale Serve), `roger-broker`, admin CLI, state DB (now including sealed results until each deadline), config files, saved CA key files, APNs key, backups |
| requester-machine-agent-account | corporate | Requester agent, `mint` (with in-memory recipient keys), `ssh` client, identity key, leaf key directory, `known_hosts` |
| target-host | restricted | `sshd` and its trust files |
| operator-workstation | corporate | `build.sh` pipeline (which verifies and bundles the vendored 1Password core), host trust deployment |

Outside every boundary: the 1Password service, which the phone now reaches directly over any network during an approved read; the Go module proxy; the operator clipboard; Apple Push Notification service; the system logger; the operator; and the offline exchange files.

Threat actors:

| Actor | Category | Starting position |
| --- | --- | --- |
| compromised-requester-agent | compromised legitimate user | Requester agent holding its enrolled identity key; may ask for any item in a vault entry it is listed for |
| compromised-broker-host | compromised component | Broker process, its state and config; can seal content to any pending request's recipient key |
| overlay-network-peer | external adversary | A tailnet device with no enrolled key |
| phone-holder | external adversary | The unlocked phone, without the operator's biometrics |
| compromised-phone-runtime (**new**) | compromised component | Code in the Roger process or a compromised iOS; cannot use enclave keys without biometrics |
| build-path-compromise | supply chain | The operator's workstation, build inputs (including the pinned core and WasmKit) or Apple signing identity |
| mistaken-operator | privileged but mistaken operator | The operator, including service-account creation and token enrollment |

## 5. Security assumptions

| Assumption | Status | Basis |
| --- | --- | --- |
| Operator compares the phone's fingerprint with the registration and with every installed key | **unknown** | Operator will install the broker-provided key; whether the comparison happens is unconfirmed |
| Broker reachable only from the tailnet or the local host | expected | Operator statement; Tailscale ACLs not verified |
| An agent may act on a denial note but the note grants nothing (PRO-048, D30) | expected | Operator decision (tm 237) resolved the earlier contradiction in favour of D30; the note is still unsigned (T7) |
| Released values reach only the command `mint secrets exec` runs; no command prints them (MNT-009, MNT-015) | expected (new) | Spec, after the operator's answer (tm 232) contradicted the earlier expectation that agents would keep printed values out of model context themselves |
| 1Password's activity record is independent evidence of vault reads (SEC-019, AUD-017) | **contradicted** (new) | The operator believes the plan provides no service-account activity reporting (tm 232) |
| Token leaves no copy on the workstation, clipboard or screen after enrollment (SEC-024) | **unknown** (new) | Documentation only; the app can clear only the phone's clipboard |
| Service account is read-only, for one vault, phone-only, with an expiry (SEC-003) | expected (new) | SHOULDs; the app never contacts 1Password at enrollment and cannot check them |
| Operator deletes the service account when the phone is lost or replaced or its biometrics change (SEC-024) | expected (new) | Broker revocation, Forget token and app removal do not revoke it |
| The core reaches only 1Password hosts and has no capability beyond its declared imports (SEC-023) | expected (new) | Spec |
| The broker does not substitute sealed results | expected (new) | Nothing on the requester can detect a substitution (PRO-050, D35) |
| Broker runs under its own service account (BRK-005) | expected | Spec |
| Hosts admit only their own host-qualified principals (SSH-008) | expected | Spec; the phone cannot verify it |
| Host keys are recorded in `mint`'s known-hosts file under each host ID before first use (MNT-006) | expected | Spec; looked up by host ID through `HostKeyAlias` (D38) |
| The installed app, its build path, the pinned 1Password core and WasmKit are trusted | expected | Spec and architecture 2; signing posture still open |
| The phone clock is accurate | expected | Online sessions are checked against server time; the offline path is not |
| An independent recovery path exists and has been drilled (SSH-013) | expected | Spec |

Retired with the vault gate: the vault gate never shares a machine with root-capable agents (SEC-002, old); only the release account can open the release socket; a release-account session runs only the forced command.

## 6. Not-applicable decisions

- **Compromised broker → phone (phone-broker-api): not applicable.** The broker cannot alter or invent what the phone reviews, for either kind of request. The phone chooses the intent message from the host's kind in its own policy and verifies it against its own copy of the requester key (PRO-024, IOS-010). Certificates come from the fixed shape. Reads use only the policy's vault ID and the item ID and name that the intent covers (IOS-046, SEC-003). Withholding, delay and lying about server time remain accepted availability limits. Fabricating results toward the requester is T5, on a different crossing.
- **Phone holder → enclave keys: not applicable.** The CA key and every token key need current biometrics, a fresh authorization per operation, and no passcode fallback (IOS-007, IOS-045, SEC-021).
- **1Password sign-in exchange, confidentiality: not applicable.** 1Password's Security Design white paper (tm document 233) settles this. SRP sign-in transmits no secrets. Every authenticated request is AES-GCM encrypted under the SRP session key, independently of TLS. Items stay encrypted under vault keys in transit. A party terminating TLS, for example through a root certificate installed on the phone, sees only SRP exchanges and ciphertext. So whether the phone trusts installed roots, which the operator does not know, does not matter. The paper's one stated limitation, replay of individual messages by an active man in the middle, affects integrity rather than confidentiality, and is of little use against read-only invocations.

## 7. Threats and suggested mitigations

"Existing controls" are the controls the specification already requires. "Suggested mitigations" are this review's recommendations; none is in the specification yet, except where marked "accepted".

### T1 Medium (new): Released values can still reach the model context through the command or the requester's own processes

tm threat 230, CWE-200. Actor: compromised-requester-agent, or simply an ordinary LLM agent. Rating inputs: likelihood medium, exposed, sensitive, mitigation observed. Before the spec change this was high: likelihood high (operator-confirmed), no mitigation.

The operator confirmed that agents consume `mint` output into their model context, and required the design to work around it (tm todo 234). The spec now does:

- No `mint` command prints a released value (MNT-009); `secrets get` is gone.
- `mint secrets exec ITEM --name NAME --env VAR=FIELD --file VAR=FIELD -- COMMAND` gives bound fields only to that command, in its environment or in `0600` files, and sets none in `mint`'s own environment. It redacts bound values of 8 bytes or more from the command's output, then removes the files (MNT-015, SEC-018, D37).

What remains:

- **Leakage by the command:** it prints a value in a form redaction misses (encoded, partial, or under 8 bytes), or writes it somewhere the agent later reads.
- **Deliberate leakage by the agent:** any process of the same OS user can read the command's environment and files.
- **No expiry:** the agent, or whoever later compromises it, keeps the values until they are rotated upstream (SEC-011).

- **Existing controls:** MNT-009, MNT-015 and SEC-018 as above; `mint` keeps no copy; the review says released values stay valid until changed (IOS-023).
- **Suggested mitigations:**
  - Run the command as a different OS user from the agent where practical.
  - Prefer `--file` bindings over `--env` for tools that accept a credentials file; environments leak into crash dumps and grandchildren.
  - Tell agents in their instructions never to print or inspect bound values.
  - Release short-lived, narrowly scoped credentials.

### T2 High: Approved shell establishes access that outlives the certificate

tm threat 175. Actor: compromised-requester-agent. Rating inputs: likelihood medium, exposed, sensitive, no mitigation. Unchanged from revision 1.

After one approved 300-second shell, the agent can establish access that needs no further approval. It can write `~/.ssh/authorized_keys` or install a cron job or systemd unit; with sudo, it can edit the SSH trust itself. Certificate expiry ends nothing (SSH-006). The spec explicitly accepts this limitation: Roger bounds when a login can start, not what the login does.

- **Existing controls:** none by design; documentation of the limitation; recovery path and KRL.
- **Suggested mitigations:**
  - In the host enrollment guide, set `AuthorizedKeysFile none`, or root-owned key files, for accounts Roger can reach.
  - Give agent accounts no sudo.
  - Monitor SSH trust files for changes.
  - Consider a host-side session time limit for agent accounts.
  - Name persistence explicitly in the shell review's help text.

### T3 Medium (new): Compromised phone runtime takes the token at the next approved read

tm threat 228, CWE-316. Actor: compromised-phone-runtime. Rating inputs: likelihood low, internal, sensitive, no mitigation.

The specification names this as the new weak point (spec 05 section 2, architecture 2, D33). Code in the Roger process, or a compromised iOS, waits for any legitimate approval. The biometric unwrap puts the plaintext token in app memory for the length of the sign-in, and the code copies it or issues extra invocations. An extracted token reads every item in the vault from anywhere, without the phone, until the service account is deleted. With write access, it can also change items. The operator cannot see that it happened. Reaching this position needs an iOS compromise, a malicious build (T9) or an app vulnerability.

- **Existing controls in the original analysis:** biometric unwrap per read with no passcode fallback (SEC-021, IOS-007); token passed only to `init_client`; no session kept between reads (D36); core discarded after each read; only two invocation types (SEC-005); core confined to declared imports and 1Password hosts (SEC-023). **Superseded 2026-11-14:** the operator permits an app-lifetime interpreter and authenticated clients per vault entry/token generation. Each read still requires fresh biometric authorization against the entry's enclave key; session keys now remain in memory between approvals. See revised SEC-021 and D36; this historical analysis is not acceptance evidence for the new lifecycle.
- **Suggested mitigations:**
  - Turn the SEC-003 SHOULDs into an enrollment checklist: read-only, one vault, phone-only, short expiry, regular rotation.
  - Keep in the vault only items that agents may receive.
  - The operator believes the plan has no service-account activity reporting (tm 232), so a leaked token cannot be detected. Bound it in time instead: shortest workable expiry, and scheduled rotation with re-enrollment.
  - Hold the token as bytes rather than a Swift `String`, and overwrite it and the interpreter's memory before discarding the instance.

### T4 Medium (new): Service-account token exposed on the workstation, clipboard or screen during enrollment

tm threat 229, CWE-522. Actor: mistaken-operator. Rating inputs: likelihood medium, internal, sensitive, no mitigation.

1Password shows the token once. On the paste path it crosses the Mac's clipboard, Universal Clipboard and any clipboard manager's history. On the QR path it is rendered "straight from where it is stored", so it sits in a file, an item or shell history, and on screen. Any later reader of a copy holds the vault without the phone, which undoes D33's premise. There is also a trap: a token saved as an item in the vault it reads can be released to any listed requester through one ordinary approval, and from then on that requester has permanent, unattended vault access.

- **Existing controls:** the paste control reads only when tapped and the app clears the phone clipboard (SEC-020); an in-app scanner, with no file, share-sheet or URL entry; the token is never shown again; documentation (SEC-024).
- **Suggested mitigations:**
  - Make QR the documented default, piped from 1Password straight to a terminal encoder (for example `op read … | qrencode -t ansiutf8`), then clear the terminal.
  - If pasting, copy from 1Password's own UI, which marks the copy concealed and clears it; turn Handoff off for the duration.
  - Never store a service-account token in a vault it can read.
  - Have the phone refuse to release any item with a field value beginning `ops_`, under a new denial code.

### T5 Medium (new): Compromised broker answers a secret request with a fabricated sealed result

tm threat 227, CWE-345. Actor: compromised-broker-host. Rating inputs: likelihood low, internal, sensitive, no mitigation.

The broker sees each pending secret request's recipient key, vault entry, item ID and name. It can seal a plaintext of its own making with the same `info` string, and `mint`'s checks pass. The agent then uses attacker-chosen values: a database URL or endpoint pointing at an attacker host, or a deploy key the attacker holds. A fabricated list can steer which item the agent asks for next. The broker still cannot read the real item. The spec accepts this limitation (D35, PRO-050, spec 04 section 3). The phone's history and the broker's audit event both record the sealed result's digest, but nothing compares them.

- **Existing controls:** `info` binds request, vault entry, item ID and name; `mint` checks strict decoding and the item ID and name (MNT-014); the broker cannot open real results.
- **Operator decision:** accepted as a limitation; no pinned phone key in v1 (D35).
- **Suggested mitigations, if revisited:**
  - Authenticate the phone to `mint`: HPKE Auth mode, or a signature by a dedicated phone release key, with the public key pinned in `mint.json` when the requester is enrolled. In a homelab with a handful of agents, that is one more line of configuration per agent, and it also gives a key that T7's denial signatures could reuse.
  - At minimum, have `mint` print the SHA-256 of the sealed result it opened, so it can be compared with Roger's history.

### T6 Medium (provisional): Phone registration and CA enrollment bound only by manual fingerprint comparison

tm threat 168, CWE-322. Actor: overlay-network-peer, or a compromised broker. Rating inputs: likelihood low, internal, sensitive, observed mitigation unknown. The rule gives no rating when an input is unknown, so this is a deviation: medium until the comparison is confirmed, then low. Unchanged from revision 1.

Registration is signed only by the key in its own body, and the pairing QR carries no secret (D8). Whoever registers first in the setup window becomes "the phone": a tailnet device, a local process on the broker host, or the broker itself if compromised. The operator will install the **broker-provided** CA key on hosts. If that key belongs to an attacker and the comparison is skipped, the attacker's CA becomes trusted on those hosts and the operator is bypassed entirely.

- **Existing controls:** one registration per window; conflicts on reused keys; the manifest grant is a separate operator edit; `pair` output tells the operator to compare fingerprints; SSH-009 and SSH-010.
- **Suggested mitigations:**
  - **Now:** before every host install, compare `ssh-keygen -lf <file>` with the fingerprint in Roger's Settings. Treat the phone screen as the only reference.
  - Put a one-time pairing secret in the QR, and require the registration to prove possession of it.
  - Have the phone show a code that `pair` must see echoed back before it reports success.
  - Show the fingerprint as a short word list on both sides so comparison is realistic.
  - Keep agents off the broker host.

### T7 Medium (deviation): Broker-forged denial notes presented to agents as operator text

tm threat 169, CWE-345. Actor: compromised-broker-host. Rating inputs: likelihood low, internal, not sensitive, no mitigation. The rule gives low; raised to medium because an LLM consumes the note.

Decisions travel from the phone through the broker to the requester with no phone signature, yet `mint` labels the note "text from the approver" (MNT-013). A compromised broker or TLS proxy can return a denial carrying instructions, and the operator confirmed that an LLM agent reads it. The revision adds two more unsigned denial codes, `name_mismatch` and `item_not_found`. The operator has resolved the spec's earlier contradiction in favour of D30: the agent is meant to change course because of the note, and the note grants nothing (PRO-048). That makes the missing signature matter more, because the agent is designed to follow a note that the broker could have written.

- **Existing controls:** untrusted-text rules (PRO-048); control-character neutralization in `mint`; notes kept out of pushes and logs.
- **Suggested mitigations:**
  - Have the phone sign decisions with a new domain tag over request ID, decision, code and note, and have `mint` verify them against a pinned phone key. The same key could authenticate sealed results (T5).
  - Otherwise, relabel the note as unauthenticated text relayed by the broker.
  - Either way, the agent should present the note to its LLM inside a delimited block, as guidance bounded by its own instructions.
  - **Operator decision:** no pinned phone key in v1; the limitation is accepted (D35, spec 04 section 3).

### T8 Low: Broker-supplied destination: residual redirection between host IDs on one machine, and denial of service

tm threat 170, CWE-923. Actor: compromised-broker-host. Rating inputs: likelihood low, internal, sensitive, mitigation observed. Medium before the spec change.

The operator-accepted change is now in the spec (MNT-006, MNT-008, D38). `mint` passes `HostKeyAlias=<hostId>`, its own known-hosts file, `GlobalKnownHostsFile=none` and `StrictHostKeyChecking=yes`, so a host key is accepted only when it is recorded under the host ID the operator approved. A broker that redirects a login to any other host now causes a host-key failure before authentication. The accepted limitation has been removed from spec 04. What remains:

- The broker can supply an address that does not answer, which denies service.
- It can redirect between two host IDs served by one machine, which share a host key and reach the same machine.
- It still chooses `mint`'s default `--account` when discovery lists exactly one.

- **Existing controls:** host keys looked up by host ID; host-qualified principals; `source-address`.
- **Suggested mitigations:** require an explicit `--account` instead of defaulting from broker discovery.

### T9 Medium: Build path or same-team app can drive the enclave keys; policy and core digests are self-reported

tm threat 173, CWE-494. Actor: build-path-compromise. Rating inputs: likelihood low, internal, sensitive, no mitigation that addresses the main path.

Secure Enclave keys are bound to a keychain access group, not to one binary. A modified Roger, or another app under the same team that declares the same group, can show a normal review and have the CA key sign something else. Where secret release is configured, it can also keep the token after the next approved read. Rebuilds keep the keys and tokens (IOS-032).

The operator has now decided the signing posture (D41, IOS-050, IOS-051):
- Roger is source only; each operator builds under their own paid Apple account and installs with `devicectl`.
- All keys live in one keychain access group, `<TEAM_ID>.<BUNDLE_ID>`. `build.sh` refuses to sign with any other group, and refuses an install that would change the identifiers and orphan the keys.

That stops Roger from sharing its group by accident. It does not stop a malicious build by someone who controls the operator's Mac or Apple account. Nor does it stop another app the operator signs under the same team from declaring the group, because the team's profiles admit any group under the team prefix. The policy and core digests in Settings are reported by the app itself, so they catch drift, not a malicious build.

- **Existing controls:** biometric authorization for every signature and every unwrap; single checked access group; `build.sh` verifies code signing, entitlements and the pinned core digest.
- **Suggested mitigations:**
  - Don't sign other apps under the same team with a keychain access group naming Roger's bundle ID.
  - Protect the Apple ID with two-factor authentication, and the Mac's login keychain, which holds the development identity.
  - State in the docs that the digest checks detect accidental drift only.

### T10 Medium: Compromised agent obtains approval through operator fatigue or persuasive requests

tm threat 174. Actor: compromised-requester-agent. Rating inputs: likelihood medium, exposed, sensitive, mitigation observed.

A prompt-injected agent asks for root with `0.0.0.0/0` and a plausible reason, or lists the vault and then asks for its most valuable item with a reason that fits the current task. Or it repeats requests until a tired operator approves. Guardrails are optional and apply only to SSH hosts. For secrets, every requester listed for a vault entry may ask for any item, and the operator's approval is the only per-item control (SEC-008).

- **Existing controls:** separate review and biometric per request; account and CIDRs shown prominently; `0.0.0.0/0` labeled; duplicate flagging for both kinds; rate limits.
- **Suggested mitigations:**
  - Ship example policies with guardrails set for automated agents.
  - Flag privileged accounts in policy and highlight them on the review.
  - Add an optional per-vault-entry item allowlist for each requester.
  - Add a per-requester cool-down after a denial, and show the recent request count on the review.

### T11 Low (new): Substituted or vulnerable 1Password core or WasmKit runs with the plaintext token

tm threat 231, CWE-829. Actor: build-path-compromise (third-party supply chain). Rating inputs: likelihood low, internal, sensitive, mitigation observed.

A tampered SDK release, a wrong pin, or a WasmKit bug changes the code that receives the token. The host's import allowlist stops the core from calling other hosts. But a malicious core can put the token or other items into the fields it returns, and those fields are sealed to the requester. Each refresh of the pin, which 1Password's SDK retirement forces (SEC-024), is the moment to watch.

- **Existing controls:** pinned version and SHA-256; the vendored core and upstream license are recorded in Git, refreshes check the upstream archive through the Go checksum database, and builds verify the local digest without a download; never updated at run time (SEC-022); WasmKit pinned exactly with no JIT; no WASI, files or environment; HTTP only to 1Password hosts (SEC-023).
- **Suggested mitigations:**
  - Treat each pin refresh as a reviewed change: compare the module's import list and its digest against 1Password's published Go SDK tag.
  - Reject any released field value beginning `ops_` (shared with T4).
  - Track WasmKit advisories like any app dependency.

### T12 Low: Operator approves an item by a non-unique or confusable name

tm threat 176, CWE-1007. Actor: compromised-requester-agent.

Names are not unique within a vault. The phone now reads exactly the requested ID and refuses a name mismatch, which closes revision 1's ID gap. Only the ambiguity of the name remains: with two items named "Deploy token", the operator cannot tell which one they approved. The review shows no category.

- **Suggested mitigations:**
  - Carry the item category in the secret intent and the review, and check it at the read like the name.
  - Recommend unique item names.
  - Optionally refuse a release whose name is shared in the vault. That needs an `ItemsList` within the same approval, which SEC-010 would have to allow.

### T13 Low: Unlocked phone allows queue reading, denials and notes without biometrics

tm threat 177. Actor: phone-holder.

The transport key needs no biometric, and a denial deliberately needs none. A holder of the unlocked phone can read request metadata and deny requests with notes that the LLM will read. At the operator's decision, the spec now requires Face ID, with no passcode fallback, before **Replace token** and **Forget token** (SEC-020, IOS-049, D39). That is a UI gate, deliberately, since neither action uses a key. So the holder can no longer remove or swap a token.

- **Existing controls:** biometrics for every approval; Face ID for token management; phone revocation.
- **Suggested mitigations:**
  - Require device-owner authentication (the passcode is acceptable) to open the app, or to confirm a denial with a note.
  - Document phone revocation as the response to a lost phone.

### T14 Low: Offline approvals trust only the phone clock

tm threat 178. Actor: mistaken-operator.

With no server time offline, a wrong phone clock can produce a certificate whose validity is detached from the moment of approval. Secret release has no offline form (PRO-041).

- **Suggested mitigations:**
  - Show the absolute validity window on offline reviews.
  - Warn when the phone's automatic time setting is off.
  - Require `createdAt` to be within 90 seconds of the phone clock in both directions.

### T15 Low: Host principals files admit principals beyond the approved destination

tm threat 179. Actor: mistaken-operator.

Copying a principals file between hosts, or listing a principal under the wrong account, widens what a certificate can reach. The phone cannot see deployed files. The spec accepts this limitation.

- **Suggested mitigations:**
  - Provide a host check that lists every principals file and flags principals whose prefix is not the host's own.
  - Generate principals files from the same source as phone policy.

### T16 Low: Phone loss or biometric re-enrollment strands access

tm threat 180. Actor: mistaken-operator. Mostly availability.

Losing the phone or changing Face ID makes the CA key and every token key unusable. A lost phone also still holds a wrapped token until the operator deletes the service account. Broker revocation, Forget token and app removal do not revoke it (SEC-024). Retirement of the pinned SDK version also stops releases until the pin is refreshed.

- **Suggested mitigations:**
  - Keep the recovery drill (E2E-503) a hard gate before any host depends on the phone CA.
  - Put service-account deletion in the lost-phone runbook next to broker revocation. After a biometric change, create a new service account rather than re-entering the old token.
  - Consider a second, pre-enrolled phone CA for important hosts.

### T17 Low: Audit evidence is best-effort and self-attested by the broker

tm threat 181, CWE-778. Actor: compromised-broker-host.

For a release, the broker records only that a sealed result was stored, with its digest. The read happens on the phone. The operator believes 1Password's service-account activity reporting is not available on the plan (tm 232). Roger's history is then the only independent release record, and a read made with an extracted token appears nowhere.

- **Suggested mitigations:**
  - Ship logs off the host.
  - Rely on short token expiry for leaked tokens (T3).
  - Have `mint` print the digest of each sealed result it opened (shared with T5).

### T18 Low: Broker state, backups and proxy expose request metadata

tm threat 182. Actor: compromised-broker-host.

The state DB and its backups hold exact request bodies, with reasons and item names and IDs, plus denial notes, protected only by OS permissions. They also hold sealed results until each deadline, but those are ciphertext for keys that exist only in `mint`'s memory.

- **Suggested mitigations:**
  - Prune decided requests and notes after a retention period.
  - Document what the backups contain.

## 8. Suggested specification changes

| Change | Requirements affected | Threat |
| --- | --- | --- |
| **Applied 2026-11-13** (tm todo 234, closed): no command prints a released value; `mint secrets exec` with `--env`/`--file` bindings and output redaction; `secrets get` removed | MNT-009, new MNT-015, MNT-011, MNT-014, SEC-018, spec 05 sections 1 and 7, AUD-001, D37; GOT-029, GOT-037, new GOT-048, INT-043, STA-003, E2E-402–404 | T1 |
| Service-account scope as a required enrollment checklist, not SHOULDs | SEC-003, SEC-024 | T3, T4 |
| QR enrollment as the documented default; never store a token in a vault it can read | SEC-020, SEC-024 | T4 |
| Refuse to release a field value beginning `ops_`, with a new denial code | SEC-016, PRO-046 | T4, T11 |
| Phone-authenticated sealed results (HPKE Auth mode or a release signature) with a phone key pinned in `mint.json`; or at minimum, `mint` prints the result's digest | PRO-050, MNT-014, D35 | T5, T17 |
| Phone-signed decisions, or relabeled notes; reconcile PRO-048 with D30 | PRO-005, PRO-048, MNT-013, D30 | T7 |
| **Applied 2026-11-13** (tm todo 185, closed): host keys looked up by host ID through `HostKeyAlias` in `mint`'s own known-hosts file (`knownHostsFile` in `mint.json`) | MNT-006, MNT-008, spec 04 sections 3 and 6, spec 00 limitations, architecture 2, D38; GOT-034, IOP-014, new IOP-016, STA-003, STA-004, E2E setup and E2E-214 | T8 |
| Pairing secret in the QR; demote the broker-saved CA file to a convenience | D8, PRO-026, PRO-036, BRK-011, spec 04 section 5 | T6 |
| **Applied 2026-11-13:** signing posture decided: source only, development signing per operator, one checked keychain access group, identifiers fixed per install, per-developer `signing/setup.sh` and `signing/local.config` | IOS-002, new IOS-050, new IOS-051, D41, M0 and M6 deliverables, open validation items; STA-002, new STA-008, E2E-101 | T9 |
| Optional per-requester item allowlist for a vault entry | PRO-040, SEC-008 | T10 |
| Reviewed procedure for refreshing the core pin | SEC-022, SEC-024 | T11 |
| Item category in the secret intent and review | PRO-043, IOS-023, SEC-014 | T12 |
| **Applied 2026-11-13** (tm todo 235, closed): Face ID, with no passcode fallback, for Replace and Forget token | SEC-020, IOS-049, IOS-007, D39; SWT-050, E2E-406, E2E-407 | T13 |
| Device-owner authentication to open the app or to confirm a denial with a note | IOS-018 | T13 |
| Host hardening guidance for accounts Roger can reach | SSH-006, spec 04 section 4 | T2 |

Two recommendations from revision 1 are retired with the vault gate: the dedicated vault-gate machine, and peer-UID and `ExposeAuthInfo` checks at the gate.

## 9. Operator answers (2026-11-13)

| Question | Answer | Effect in this revision |
| --- | --- | --- |
| Broker exposure | Reachable only from the tailnet or the local host | Threats stay internal; agents should stay off the broker host |
| Vault gate placement | Undetermined; ideally a dedicated Raspberry Pi | No longer applicable; tm question 161 closed |
| App signing | Personal Apple developer credentials, operator only | T9 narrowed to compromise of the operator's own accounts; it now guards the token too |
| Enrollment source | The broker-provided CA public key | T6 remains provisional medium |
| Denial-note consumer | Sent to an LLM | T7 remains medium; also the basis for treating the requester as LLM-driven in T1 |
| `HostKeyAlias` | Record as a suggestion | Applied to the spec (section 8); T8 lowered to low |
| How agents consume `mint secrets` output (tm 225) | "we need to design around that." | Assumption contradicted; design requirement recorded and applied to the spec (`mint secrets exec`); T1 lowered from high to medium |
| Authentication for Replace and Forget token (tm 223) | "Face ID" | Applied to the spec; T13 no longer covers token removal |
| 1Password service-account activity reporting (tm 226) | "I don't think so" | Assumption contradicted; T3 and T17 now rely on token expiry, because a leaked token is undetectable |
| What 1Password's sign-in sends inside TLS; trusted roots on the phone (tm 224) | "No." | Settled from 1Password's Security Design white paper instead (tm document 233): the check is not applicable |
| IPv6 source addresses (tm 166) | "IPv4 only." | Applied as D40; `mint` connects with `AddressFamily=inet` (MNT-006) |
| Denial note: never acted on (PRO-048) or change course (D30) | "agent gets the note to change course." | PRO-048 and spec 00 reworded: the note guides and grants nothing; T7 rationale updated, rating unchanged |
| Keychain access group and signing posture | Paid account; the three parts accepted, plus a clone-and-build pattern for other developers like `~/code/casette` | D41, IOS-050, IOS-051: `signing/setup.sh` writes a git-ignored `signing/local.config`; one checked access group; identifier changes refused per device. T9 rationale updated, rating unchanged |
| The remaining open specification choices in spec 00 | "agree all defaults" | Section renamed "Agreed specification choices"; no threat changes |
| Pin a phone key in `mint` to authenticate sealed results and denials | "A" (accept) | D35 extended to denials; unsigned denials added to spec 04's accepted limitations; T5 and T7 stay medium, as accepted risks |

## 10. Open items

Assessment 2 was re-recorded against the current spec text; every decision is current.

The four pre-M1 decisions are all made, and the operator agreed every remaining specification-choice default in spec 00. No operator decision is outstanding.

Carried forward:

- **Review scope** (tm 167): testing docs, Go practices, the spec-changes draft and the spike code were not reviewed. The spike code was excluded on purpose.
- **No formal model review round**, and no location notes.

Once the implementation exists, the next step is to check the model's claims against code and configuration, then run scoped code hunts on T1, T3, T4 and T5.
