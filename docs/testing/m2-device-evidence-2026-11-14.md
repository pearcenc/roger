# M2 physical-device exit — 2026-11-14

Result: **PASS for the revised online M2 scope** on branch `m2`, implementation
checkpoint `67af06c`, installed build 9. The operator controlled the physical
phone throughout; no iPhone Mirroring, UI automation, simulated biometric result,
AirDrop approval exchange or Files import was used in this walkthrough.

The authenticated tailnet queue, real enclave signing, automatic result return
and real disposable OpenSSH server were used. The dynamically registered **Mac
test agent** was used except for the guardrail check, which intentionally used
the constrained bootstrap **E2E agent**. Every issued walkthrough certificate
uses the same CA fingerprint verified before the original host enrollment:
`SHA256:uOxMNmsyvWyI2Xdf6d1miNadTOK0G41bKRvf+R3t4Qc`.

| Check | Observation and result |
| --- | --- |
| Foreground discovery and login | Request `b652df82c395feb38829228d24c996a3` appeared while Roger stayed open. The operator confirmed automatic appearance and Face ID authorization. `roger ssh` exited 0 with `uid=1000(agent-ops)`. |
| Repeated fresh authorization | Request `f194a206d9503694afa6cfe33d7ebb8e` prompted Face ID again and logged in successfully. Its nonce and serial differ from the preceding certificate. The serials are `4507910110645298493` and `15813472100090344188`. This records two successive prompts, without claiming a measured sub-five-second interval. |
| Cancel without issuance, then lock/unlock | The operator cancelled Face ID for `494a19b021887881c99d93e9172291c7`. The broker remained pending with zero artifacts, and a read-only copy of phone history contained no record for that request. After locking/unlocking the phone, the operator approved the same request with another Face ID prompt; SSH exited 0. |
| Denial dialog and exact note | The operator cancelled the denial dialog for `b048c65255c24802dcbbe7d030f65d32` and confirmed the request stayed visible, then denied with `M2 denial check`. The CLI exited 2, returning exactly that note, and no certificate exists. |
| Real request expiry | Signed request `c2497f4bf97cc3b1f9096f4dd455b069` used the supported 30-second minimum lifetime. The operator left it untouched and confirmed its disappearance. The broker reached expired with no certificate. No clocks were changed. |
| Local guardrail refusal | Request `d9310aed961facd75fd467dc93846e0f` requested `0.0.0.0/0` through the bootstrap requester restricted to the observed /32. Roger automatically returned `policy_rejected`, and the CLI exited 2 without a certificate. |
| Offline save and automatic retry | After `b3afddf90c4a28575aae5d9cf7455979` appeared, only the owned test broker was stopped. The operator approved with Face ID. The phone archive contained its signed certificate, serial `12270008498909756210`, before the broker restarted. On restoration, automatic retry delivered a byte-identical certificate and the same serial; the waiting CLI completed successfully. |
| Exact offline artifact | The pre-delivery certificate text SHA-256 is `4074c8e5b7792bb8e763a20b320675c483fa43b94b57861b7709f82781cf8458`; the broker-stored text matches exactly. Recovery did not create another certificate. |
| Host/account/source/forwarding scope | The retained offline-test certificate authenticated successfully as `agent-ops` and allowed a PTY. It was refused as `other-user`, refused from a separate container's source address, and refused remote and direct TCP forwarding. Those negative cases exited 255. |
| Wrong-host scope | The operator approved `aa33b8da5e22a51a38620895e7b1ee61`, whose principal is `e2e-other:agent-ops`. The primary server, which accepts only `e2e-sshd:agent-ops`, refused it with exit 255. |
| Certificate expiry | The earlier retained certificate was retried after its real validity deadline. The same server that had accepted it refused it with exit 255. |
| Phone restart and persisted trust/history | The operator restarted the iPhone and reopened Roger. All 11 previous phone history records survived. Request `bdd82073e6a01bc5655884fe2b38a2d9` was then approved and logged in successfully with the same dynamically enrolled requester and original trusted CA. |
| App updates | The dynamic requester was enrolled on build 4 and successfully used after builds 5–9. The original build-3 login remains in the phone's history. Current certificates still use the original CA fingerprint. |
| OS biometric refusal and later recovery | For `fb5f18a11f9732fdfaee42c93456e75b`, the operator reported that the OS stopped asking for Face ID and offered only Cancel, with no passcode approval choice. The operator subsequently approved with Face ID and SSH exited 0. This records the operator's OS-dialog observation; there was no broker snapshot between that refusal and the later approval. |
| Final UI | The operator accepted the corrected plain header, Settings grouping, labels/indentation, compact approval controls and removal of the dismissible status banner. |

Private scenario files and raw archives remain ignored under `e2e/`; the
walkthrough logs are ignored under `build/m2-walkthrough-*`. Retained disposable
leaf directories used for the scope checks were removed after validation. The
long-term requester identities, recovery key and CA trust were retained for
continued development. The broker and existing tailnet endpoint remain available.

This closes the physical checks required by the revised M2 scope. It does not
claim every broader E2E catalog case, a measured back-to-back timing benchmark,
a new physical lost-acknowledgment injection, or biometric-enrollment invalidation.
Lost-acknowledgment replay across process restart is separately proven by the
real software-phone integration and core tests; enrollment invalidation is the
explicit later destructive lifecycle drill. M3 retains the remaining broker
hardening/fault catalog and administration. APNs provider delivery is not wired
and remains M4 unless brought forward; notification permission alone is not push.
