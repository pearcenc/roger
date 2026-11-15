# M5 secret approval software checkpoint — 2026-11-15

This checkpoint implements the phone/requester path and records the first
successful live phone list and item-release checks. It is not full M5 or
stage-4 acceptance. The
operator selected the item **roger-test** in **infra** for the first release.

## Implemented behavior

- `SecretRequest` strictly decodes the secret wire shape; `ApprovalRequest`
  dispatches SSH and secret requests without accepting mixed bodies.
  `SecretReview` verifies the requester signature, broker audience, local vault
  grant, request lifetime and clock skew before offering approval.
- `SecretReviewView` shows requester-supplied metadata only. It never reads the
  vault before approval. Missing/invalidated tokens disable approval and leave
  Deny available. Enrollments can now explicitly grant vault entries as well as
  SSH hosts; this remains a phone action for a particular broker origin.
- `SecretLedger` records read attempts durably before invoking the biometric
  adapter. It reads one snapshot, checks the current item ID/name, projects,
  seals, and persists ciphertext before delivery. A name mismatch or item-only
  not-found is final; other read failures remain pending for a fresh biometric
  attempt. A request that expires during a read produces no sealed result.
- Delivery retries flush and resend the stored encrypted decision. They never
  re-read the item. Startup/open-app expiry and broker acknowledgment discard
  ciphertext; history retains request metadata, fixed attempt outcomes, decision
  times and the sealed digest. Deleted history retains a replay tombstone.
- `roger secrets list` and `roger secrets exec` use new in-memory X25519 keys,
  existing authenticated request/polling, strict HPKE opening, and exact
  plaintext shape/identity checks. Lists print only the allowed metadata JSON.
- `exec` requires explicit bindings and `-- COMMAND`. It resolves IDs before
  unambiguous labels, rejects NUL environment values, creates private value
  files, and invokes the command as an argument vector. Bound values of at
  least eight bytes are redacted independently in stdout/stderr across reads.
  Short bindings produce a warning naming the binding only. Ordinary safe
  prompts are delivered immediately.
- The child owns a process group and, for interactive input, the terminal's
  foreground group. The parent restores the terminal, forwards signals, kills
  the group after ten seconds or a second signal, and drains both streams
  before cleanup. Startup/not-executable/signal/child exit statuses are kept.
  Cleanup failure is reported without including values.

## Software evidence

Logs are local ignored artifacts under `build/`.

| Check | Outcome / evidence |
| --- | --- |
| Full Swift suite | PASS: 82 tests (63 RogerCore, 19 OnePasswordCore); `secret-swift-tests.log` |
| Unsigned arm64 iPhone release build | PASS; `secret-ios-build.log` |
| Full Go shuffled race suite | PASS; `secret-go-all-tests.log` |
| Go fault-injection race suite | PASS; `secret-go-fault-tests.log` |
| Go vet / staticcheck | PASS; `secret-go-vet.log`, `secret-staticcheck.log` |
| Go vulnerability check | No reachable vulnerabilities; `secret-vuln.log` |
| Signing workflow | PASS: 15 tests; `secret-signing-tests.log` |
| Fixture reproducibility | PASS: 72 public fixtures; `secret-fixtures.log` |
| CGO-free command builds | PASS: Darwin arm64, Linux amd64/arm64; fault-enabled build and release-symbol check also pass |

New Swift assertions cover mixed/null/tampered intake, audience/clock validation,
list/item opening, final vs retryable failures, save failure before and after a
read, byte-identical retry across restart, ciphertext removal, deletion replay,
expiry during reads, and explicit vault enrollment scoped to a broker origin.
New Go assertions cover list/item/denial paths, corrupt/context-swapped results,
wrong item/name, extra/null plaintext members, ambiguous/missing fields, NUL
bindings, env/file equivalence, chunked redaction, command status/cleanup,
inherited pipe lifetimes, real terminal input/restoration, cancellation and
second-signal escalation. Broker queue/privacy/fault coverage remains separate;
no mock or software assertion is reported as a real 1Password device result.

## Phone test preparation and approval boundary

The user subsequently explicitly approved installation, the `infra` route and
registration of a dedicated test requester. Initial preparation mistakenly used
the historical broker at HTTPS port 8445. A device screenshot showed that the
phone was actually configured for HTTPS port **8446**, explaining its connection
error and missing requester. The 8445 test process was stopped and its config
restored. Its unused pending registration was not granted access.

The approved `infra` route is now active in **`e2e/m3-fresh/broker.json`**, with
that file's original bytes retained in `broker.pre-secret.json`. This broker
runs on localhost port 8768 behind the existing HTTPS 8446 route. Its database,
phone registration, signing identities, phone broker setting and token custody
were preserved. `secret-phone-test` (display name **Secret approval test**) was
submitted through normal registration using the separate requester config
`e2e/m3-fresh/secret-requester/roger.json`. The user approved it on the phone. The broker records grants for `e2e-other`,
`e2e-sshd`, and `infra` (the UI selection included all three); no grant was added
automatically. The historical requester JSON file is unused.
Logs for the corrected run are `build/secret-phone-registration-8446.*` and
`build/secret-phone-broker-8446.*`.

The new app built and signed with the existing identifiers and unchanged policy
digest `86bdbe41e9782d987ca38f02c839c6d0edef3c332142fd045b17c5f9c8232900`.
The first install attempt failed with a CoreDevice connection reset. The retry
installed successfully as `com.jjpdev.roger`. The installed executable digest is
`8afa63973dd80d183c8d3178d503bbdf4e027fe8f82fd7fa1253aa8556af7ba8`. The first list and item-release checks subsequently passed, as recorded below. Logs: `build/secret-phone-install.log`,
`build/secret-phone-install-retry.log`, `build/secret-phone-registration.*`,
`build/secret-phone-broker.jsonl`.

After installation: on the phone grant **Secret approval test** only `infra`.
First approve a list request to find the exact ID/category of `roger-test`,
consuming metadata in memory rather than saving a list. Then request that item
under the exact name and bind its test credential field to a command that
checks it without printing it. Record phone/operator and CLI outcomes
separately. Repeat for a warm-session approval and a cancelled prompt. Keep the
full stage-4 negative/fault/lifecycle walkthrough for acceptance.

A metadata-only desktop `op item list` attempt could not connect to the desktop
app in this environment. No item values were requested or printed. The phone
list can resolve the ID without depending on desktop integration.

## Remaining limitations and M5 work

- The basic live Face ID/list/item/encrypted-delivery and warm-session/
  cancellation checks below passed. Remaining required stage-4 cases are not
  claimed as accepted; the specific token lifecycle phone checks designated
  optional below are nonblocking.
- Fixed HTTP 404 mapping is item-invocation-only. Complete provider error mapping
  still needs validation against the pinned SDK's live behavior.
- Import/HTTP deadlines and finite fuel do not establish a strict wall-clock
  interrupt during pure Wasm execution; the existing 60-second deadline gap
  remains open.
- The CLI clears its owned plaintext/binding byte slices and drops key/string
  references. Go standard-library private keys and immutable string copies are
  garbage collected; guaranteed erasure of those hidden copies is not claimed.
  The strict zeroization language in MNT-014/015 is therefore not closed.
- While iOS suspends/locks the app it cannot run a deletion timer. Expired
  ciphertext is purged on the next startup/active expiry pass; absolute deletion
  at a deadline while suspended is not claimed.
- Optional published metadata discovery, final coverage mapping and the threat
  model reconciliation remain unfinished. M6 remains separate.

## Live phone run

- Operator reported the corrected broker connection worked.
- Requester `secret-phone-test` registration completed successfully.
- List request `25960d0d1655b32e20620434480b9836`: **PASS**. Operator reported
  successful approval. CLI exited 0, opened and validated the encrypted list,
  and located `roger-test` (`cpauy5bqebmqyxine5vhdda4b4`, `ApiCredentials`).
  The parent consumed metadata in memory and printed only this exact match;
  no list was saved. Broker state is `released`, with sealed digest
  `SHA256:hd1zAfKok+HFRqh/pbRyJ1E9Z46hEEJEAiwGKNJquJ0`.
- Item request `0dd54e3402c765a24a909f0ff8a4ffc7`: Face ID succeeded, but the
  phone screenshot reports `malformed`; broker remained pending and no command
  ran. Repeated appearance was a failed read, not repeated encrypted delivery.
  The decoder rejected an empty default section ID even though the SDK schema
  permits it. Support for the default section and duplicate-ID regression
  coverage were added; the successful phone retest is recorded below.
  It binds `credential` via an environment variable and a private file to a
  command that checks nonempty/equal values and prints only a fixed success
  message. It does not print the credential.

### Default-section compatibility retest

The first item request was ultimately denied (`user_denied`); CLI exited 2 and
ran no child command. An item decoder compatibility issue was corrected:
sections may have an empty default ID; their identities must still be unique,
and nonempty unresolved section references remain invalid. The added regression
preserves both default/custom fields and rejects duplicate default IDs. All
82 Swift tests pass. The signed update installed successfully with executable
SHA256 `6c8d4a96704b6cf58fb012b304b88a4f5fa8f40da5c7ff56b07d69205ba530ec`.
Install log: `build/secret-phone-section-fix-install.log`.

Fresh request `84880da219542ecf60c6ce1dfa695e8c` asks for the same `roger-test`
item with reason **Retest fixed decoder**, using the same safe env/file checks.
**PASS:** the operator reported successful encrypted delivery after Face ID.
The requester exited **0** and printed only **Secret binding verified**, plus
permitted item/name/sealed-digest diagnostics. It strictly opened/validated the
result, resolved `credential`, and confirmed that its environment binding was
nonempty and byte-equal to the private file binding. Neither value was printed.
The private runtime directory was confirmed absent after the command exited.

Broker state is `released`. Broker digest
`SHA256:UhHAtXTp9+gka3UNLW7efTsuvb4H5Y5y3fM/QecCE1Q` equals requester hex
digest `5211c0b574e9f7e8246b750d2d6ede7d3b2ebdbe07e58e72ddf33f41e7021354`.
This establishes the basic real `ItemsGet` → name/ID check → projection → phone
HPKE seal → broker delivery → requester HPKE open → env/file binding → child
cleanup path. It does not close the full negative/fault/privacy/lifecycle matrix,
prove upstream credential validity, or claim complete M5 acceptance.

## Warm-session and biometric cancellation checks — 2026-11-15

The operator requested these two checks after the latest UI-only installs. No
app reinstall, relaunch, token replacement or session invalidation occurred
between the following requests. Every command used `roger-test` in `infra`,
requester `secret-phone-test`, and the safe nonempty/equal env/private-file
credential check. No credential value was printed.

| Request | Operator observation | Requester/broker evidence | Outcome |
| --- | --- | --- | --- |
| `dca6aebedcfafc82761bbe6d6186654a` — establish session | Approved with Face ID; instructed to leave Roger open | CLI exit 0, `Secret binding verified`; broker `released`; private directory removed | PASS, baseline |
| `76c136752c44cdc07f840b7c87416ca5` — repeat release | Confirmed a fresh Face ID prompt and encrypted delivery; Roger remained open | CLI exit 0, `Secret binding verified`; broker `released`; private directory removed; distinct sealed digest | PASS, warm-session approval |
| `3972a01676f086cc7246bc1e0543db51` — cancel Face ID | Cancelled the biometric prompt; request remained visible/pending | Broker `pending`, `decided` NULL, zero artifact rows; requester still waiting with no command output; no private value directory | PASS, nothing released; left pending for normal expiry |

Baseline sealed SHA256:
`689bf8ad960db646ce4c88b2a2f80f8e998b233e98a8407fafbdf17c27a2533e`.
Repeat sealed SHA256:
`e39363dce8bccce00f483ac604771439ecbe77bc9c85d2036920d9245e071456`.
These match the broker's corresponding base64 SHA256 digests.

The app remained resident and successfully read twice, exercising the expected
cached-client path. Cache reuse is inferred from that lifecycle and the tested
coordinator implementation; live sign-in/invocation counts were not separately
instrumented. The cancellation assertion is the observed absence of a release
and continued pending state, not a claim to have queried 1Password's independent
activity logs. Full M5 acceptance still requires the remaining matrix.

## Wrong-name and missing-item checks — 2026-11-15

- `a6553605cc13170025789d8454511a93`: same real item ID with the deliberately
  wrong name `roger-test-wrong-name`. Operator initially interpreted dismissal
  as a release, but the CLI exited 2 with `name_mismatch`; broker state was
  `denied`, decision contained only that denial code, zero artifacts existed,
  and no child command/private value directory was created. Security check PASS;
  missing phone feedback was a UI defect.
- `796128ab69e26f42e754aeb76064ce27`: repeated after adding a Nothing released
  notice. CLI again exited 2 with `name_mismatch`, broker denied with zero
  artifacts. Operator saw the correct notice but reported duplicate/blipping
  presentation.
- `5a99afbe15976aba360cb90eeec2dbe6`: random valid-format nonexistent item ID
  `o2pyomd3adturfhgjmudwhojny`. CLI exited 2 with `item_not_found`; broker denied
  with zero artifacts and no command ran. Security check PASS. Operator again
  reported the notice blipping or appearing twice.

The notice is now consumed once into local presentation state, and notices,
observers and queue polling are attached to the stable NavigationStack rather
than the conditional Group contents. The corrected iPhone build installed successfully. Request
`ce3c4d817082d464161eaad557a9d3b4` again exited 2 with `name_mismatch`; the
operator confirmed one steady notice, dismissed with one tap. Notice retest PASS. This UI defect did not result in a
secret release in any negative test.

## Interrupted-delivery check — 2026-11-15

Temporarily replaced only the existing test-broker process with
`build/roger-broker-secret-fault`, built CGO-free with `-tags faultinject`, using
the same `e2e/m3-fresh/broker.json` and SQLite state. The test environment sets
`ROGER_FAULT=result-drop-after-event`: the first result is durably committed and
audited, then its HTTP response is dropped. Idempotent replay does not run the
hook. Config, phone/requester registrations and grants are unchanged.

Request `95218c342e92d24a5497632e6386cad8` asks for `roger-test` with a safe
nonempty/equal env/private-file credential check. Operator was instructed to
approve once and wait without pressing Approve again. **PASS:** the operator
confirmed that the request cleared with only one Face ID prompt. The CLI exited
0 and printed only `Retry test: secret binding verified` plus permitted
item/name/digest diagnostics. The private value directory was removed.

The broker recorded exactly one `secret.result.stored` event. Its sealed digest
`SHA256:jcLe6dVwhPJ2Q5Fus0Vp6+vXfjhR3p0wIv4OKsmGWq0` equals requester hex
`8dc2dee9d57084f27643916eb34569ebebd77e3851de9d3022fe0e2ac9865aad`.
A targeted read of the phone's encrypted decision history confirmed exactly one
attempt (`read_and_sealed`), decision `approved`, delivery `acknowledged`, the
same sealed digest, and no retained ciphertext. The temporary copied archive
was deleted immediately after emitting only this request's allowed metadata.
This demonstrates that the lost acknowledgment recovered without another read
or biometric prompt, and that acknowledgment removed the phone's ciphertext.

The temporary fault process was stopped and the normal `build/roger-broker`
restored with the same configuration/database. Restoration logs:
`build/secret-phone-broker-restored.jsonl` and `.err`.
Broker log: `build/secret-phone-ack-drop-broker.jsonl`.

These checks close the exercised positive/negative cases only: wrong-name and
missing-item denials, clear one-shot phone feedback, and lost-acknowledgment
replay. They do not claim full stage-4/M5 acceptance or the remaining lifecycle,
provider-error, privacy, discovery and deadline requirements.

## Expiry and app-restart recovery checks — 2026-11-15

### Unapproved expiry

Request `25698cef4426b4f873105dcc0b8343ff` had a 30-second signed lifetime and
was left unapproved. **PASS:** the operator confirmed it disappeared at expiry;
the requester exited 3 (`request expired`), broker state was `expired` with no
decision or artifacts, and no child command or private value directory existed.

### Restart with a saved, unacknowledged result

Request `4a28988d86dd733d8b8ca99377cc0879` used `roger-test` and the usual safe
nonempty/equal env/private-file credential check. The temporary fault broker
used `ROGER_FAULT=result-crash-after-event` and exited **86** after committing
and auditing the result, before acknowledging the phone. The operator confirmed
one Face ID approval.

Before restart, a targeted read of the phone's encrypted decision history
confirmed exactly one `read_and_sealed` attempt, decision `approved`, delivery
`pending`, retained ciphertext, and sealed SHA256
`67ce19a0e064b8cc31d1ba0e2ce63e484107e508872fa6930162156fe761b421`.
Roger was terminated and relaunched through `devicectl --terminate-existing`
while the broker was still down. The normal broker was then restored with its
unchanged config/database. Relaunch evidence:
`build/secret-phone-recovery-relaunch.json`.

**PASS:** without pressing Approve or Retry, the operator saw the request clear
with no new Face ID prompt. CLI exited 0 and printed only
`Restart recovery: secret binding verified` plus permitted metadata/digest
information. The private value directory was removed. Post-restart phone
history retained the same single read attempt and digest, changed delivery to
`acknowledged`, and contained no ciphertext. Both temporary history copies were
deleted after emitting only this request's status metadata.

Broker state was `released`, digest
`SHA256:Z84ZoOBkuMwx0boOLOY+SEEH5QiHL6aTAWIVb+dhtCE` (same digest as the hex
above). The fault process recorded one stored event and the restored broker
recorded none for the replay. This proves recovery of the existing encrypted
decision across app termination rather than another read/seal. It tests lost
acknowledgment after broker commit; it does not claim the separate case of a
broker that never accepted the initial upload.

The normal test broker is running again. Logs:
`build/secret-phone-restart-recovery-broker.*` and
`build/secret-phone-broker-after-recovery.*`. Token replacement, revocation,
policy invalidation, pure-Wasm deadlines and the remaining M5 matrix are still
separate work.

## Commit checkpoint validation

Final pre-commit Swift and Go shuffled race suites passed; logs are
`build/secret-final-swift-tests.log` and `build/secret-final-go-tests.log`.
The latest installed iPhone build also passed compilation, signing verification
and the physical expiry/restart-recovery checks above. Local broker configs,
identities, device archives and generated logs remain ignored and are excluded
from the source commit. M5 is still open for the explicitly listed gaps.

## UI and acceptance-priority checkpoint — 2026-11-15

History now combines SSH, vault-item and vault-list records in chronological
order. Collapsed rows show explicit Approved/Denied (or Pending/Expired) text;
compact two-line summaries instantiate details only when expanded. Existing
archives and deletion/replay semantics are retained. Physical-device screenshots
verified compact SSH/vault rows and visible decision status. The title bar now
opens History directly from an icon left of Settings, grouped in a white,
recessed capsule on a light grey background, aligned with the logo/wordmark.
The latest source built, signed and installed successfully; log:
`build/secret-phone-balanced-titlebar-install.log`.

The operator designated these physical-phone tests **nice to have, nonblocking**:
(1) relaunch and verify the enrolled token still works; (2) cancel Replace/Forget
and verify nothing changes; (3) token revocation and replacement recovery.
These are optional follow-ups, not passes and not M5 blockers. The
[runbook](e2e-device.md#7-stage-4-secret-release-m5) and
[milestone decision](../spec/00-overview.md#milestones) list the exact case
portions. Other acceptance cases, implementation security behavior, automated
coverage, SDK hardening, metadata discovery and M6 remain unchanged.
