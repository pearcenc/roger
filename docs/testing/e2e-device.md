# Device E2E scenario

This runbook exercises Roger end to end with the developer's own iPhone, a broker on the developer's Mac, and a disposable `sshd` in Docker. It proves what unit and integration tests cannot: Secure Enclave signing, biometric behavior, real OpenSSH authentication, push delivery, a real 1Password read made by the phone, and the whole path together.

The scenario has five stages that follow the [milestones](../spec/00-overview.md). Run each stage when its milestone is built. Phone policy is bundled into the app, so every policy change in this runbook means editing `e2e/policy.json` and running `./build.sh --install` again. Each case names the requirements it covers.

The person at the phone should only have to open the notification, review, and approve or deny. Everything on the Mac, from starting containers to collecting evidence, is one command per step (section 3.5).

**M3 acceptance update, 2026-11-14:** following the
[physical walkthrough](m3-device-evidence-2026-11-14.md), the operator made the
remaining stage-2/3 device checks nice-to-have and nonblocking. The procedures
below remain available for optional follow-up, including the ten-request timing
run, screenshots and additional pairing variants. Unrun cases remain unrun;
this is an acceptance-scope change, not new passing evidence. M3 software
hardening and later milestones' gates remain required.

## 1. Safety rules

- Use only the disposable `sshd` container. Do not enroll the test CA on any real host.
- Use a synthetic 1Password vault with canary values. Give each test service account read access to that vault and nothing else, with a short expiry, and delete it at teardown. Never enroll a token that can read a real vault.
- Treat a test token as a real secret all the same: it never goes into `signing/local.config`, `e2e/`, shell history, or a screenshot.
- Keep the recovery login to the container working throughout (section 3.3).
- On a developer Mac the broker and `roger` run as the same user. That is acceptable here and is not the isolation a deployment requires (BRK-005).
- E2E-114 invalidates the CA key and every enrolled 1Password token. Run it last.

## 2. What you need

| Item | Detail |
| --- | --- |
| Mac | Apple silicon, current Xcode command-line tools and iOS SDK, Swift 6, Go 1.26 or later, Docker, OpenSSH client, Tailscale |
| iPhone | iOS 18 or later, Face ID or Touch ID enrolled, Developer Mode on, Tailscale installed and signed in to the same tailnet |
| Apple developer team | A paid Apple Developer Program membership, with an Apple Development identity in the login keychain (Xcode, Settings, Accounts, Manage Certificates). Optionally the `asc` command-line tool, authenticated, so that `signing/setup.sh` provisions the bundle ID, the phone, and the profile itself. Stage 3 also needs an APNs key (`.p8`) |
| 1Password (stage 4) | An account in which you can create a vault and service accounts, the `op` CLI on the Mac to create them, and a terminal QR encoder such as `qrencode` for the QR enrollment path |
| Cable or network pairing | The phone visible in `xcrun devicectl list devices` |

Record tool versions before starting:

```sh
swift --version; go version; ssh -V; docker --version; tailscale version
xcrun devicectl list devices
```

## 3. One-time setup

All scenario files live in a git-ignored `e2e/` directory at the repository root.

### 3.1 Build inputs

With the phone connected, run:

```sh
./signing/setup.sh --prefix <your.reverse.dns>
```

It writes `signing/local.config` (git-ignored) with your team ID, bundle ID, signing identity, device, and provisioning profile (IOS-050). Then set the two scenario keys in that file:

```sh
POLICY_FILE="e2e/policy.json"
APNS_ENVIRONMENT=""                 # empty until stage 3, then "development"
```

### 3.2 Requester identity

```sh
go build -o build/roger ./cmd/roger
build/roger --config e2e/roger.json identity init
```

Record the printed public key and fingerprint. The same key is enrolled twice, independently: in the phone policy and, from stage 2, in the broker's `requesters.json`. `e2e/roger.json` holds no CA key. Section 3.4 adds the source addresses that `roger` requests.

### 3.3 Disposable sshd

```sh
mkdir -p e2e/sshd/principals
ssh-keygen -t ed25519 -N '' -f e2e/recovery_key -C e2e-recovery
ssh-keygen -k -f e2e/sshd/revoked.krl
printf 'e2e-sshd:agent-ops\n' > e2e/sshd/principals/agent-ops
docker build -t roger-test-sshd test/sshd
docker network create roger-e2e
docker run -d --name roger-sshd --network roger-e2e -p 127.0.0.1:2222:22 \
  -v "$PWD/e2e/sshd:/etc/ssh/roger:ro" \
  -v "$PWD/e2e/recovery_key.pub:/home/recovery/.ssh/authorized_keys:ro" \
  roger-test-sshd
```

The image provides the accounts `agent-ops`, `other-user`, and `recovery`, verbose authentication logging, and this configuration:

```text
TrustedUserCAKeys /etc/ssh/roger/privileged-ca.pub
AuthorizedPrincipalsFile /etc/ssh/roger/principals/%u
RevokedKeys /etc/ssh/roger/revoked.krl
```

Record the container's host key in `roger`'s known-hosts file under each host ID it serves, so that every later login verifies it (MNT-006). The key is read from inside the container, not learned from the network. Set `knownHostsFile` in `e2e/roger.json` to `e2e/known_hosts`:

```sh
key="$(docker exec roger-sshd cut -d' ' -f1,2 /etc/ssh/ssh_host_ed25519_key.pub)"
printf 'e2e-sshd %s\ne2e-other %s\n' "$key" "$key" > e2e/known_hosts && chmod 600 e2e/known_hosts
```

The CA file does not exist yet; E2E-103 creates it. Until then only the recovery login works:

```sh
ssh -p 2222 -i e2e/recovery_key -o IdentitiesOnly=yes recovery@127.0.0.1 'echo $SSH_CONNECTION'
```

The first field of the output is the source address that `sshd` observes. It is the Docker gateway, not `127.0.0.1`. Record it as `<observed-source>`. This is the point of SSH-003: the source addresses a requester asks for must name what the target sees.

### 3.4 Phone policy

Write `e2e/policy.json` in the format of [PRO-040](../spec/01-protocol.md) with:

- the requester `e2e-agent` and the public key from 3.2;
- the host `e2e-sshd`, kind `ssh`, listing `e2e-agent` with the guardrails `allowedAccounts` `["agent-ops"]` and `allowedSourceCIDRs` `["<observed-source>/32"]`;
- a second host `e2e-other`, kind `ssh`, with the same requester and guardrails, used for wrong-host tests;
- no vault entry until stage 4. The account `other-user` is outside the `allowedAccounts` guardrail.

Write the `hosts` array of `e2e/broker.json` in the manifest format with the same two hosts, kind `ssh`, address `127.0.0.1`, port `2222`, and accounts `agent-ops` and `other-user` on `e2e-sshd`. Leave `caFingerprint` as a placeholder until E2E-102. Set the broker’s `configDir` to `e2e/`, set `brokerUrl` in `e2e/roger.json` to its advertised HTTPS origin, and set `sourceAddresses` there to `<observed-source>/32` for both hosts, so that the commands below need no `--source` unless a case gives one.

### 3.5 Driver

`scripts/e2e.sh` implements `up`, `serve`, `pair`, online `request`, `collect`, and `down`; see [online M2](m2-online.md). Request runs the real `roger ssh` command, which prints the request ID immediately and waits for its decision. The driver contract is: `up` builds and starts the disposable containers and records the observed source address; `request` creates one or more requests through `roger` and prints each request ID at once; `collect` gathers per-request evidence under `e2e/evidence/<request-id>/`; `down` removes the containers. It drives the real broker and `roger`. Any case below can also be run with the plain commands it lists.

## 4. Stage 1: phone signing over the tailnet (M2)

The operator removed AirDrop/Files approval exchange on 2026-11-13. Start the
loopback broker and Tailscale Serve as described in [online approvals](m2-online.md).
Open a local pairing window, enter its HTTPS origin in Roger Settings, and
register. After comparing and enrolling the CA, name its fingerprint in the host
manifest and restart the broker. APNs stays disabled. The phone receives work by
foreground polling and returns decisions automatically. Public CA file export
is host bootstrap, not an approval-file workflow.

| ID | Steps | Pass when | Covers |
| --- | --- | --- | --- |
| E2E-101 | Run `./build.sh --install`. Then move `signing/local.config` aside, run `env -i PATH="$PATH" HOME="$HOME" ./build.sh` so that no input comes from the environment either, and restore it. Then run `./build.sh --install` with `BUNDLE_ID=<prefix>.roger2` in the environment. List the files in the built bundle, run `codesign -d --entitlements - build/Roger.app`, and open Settings. | The app installs and launches on the phone. `codesign --verify` passes and the signed entitlements match the provisioning profile and name exactly one keychain access group, `<TEAM_ID>.<BUNDLE_ID>`. The run without the config fails with a message naming each missing key and pointing to `signing/setup.sh`. The run with the changed bundle ID is refused before installing, and says that the CA, pairing, and token would be lost. The build prints the bundled policy digest. Settings lists registered requesters and their allowed hosts. The second run fails with a message naming the missing input. With no vault entry in the policy, the bundle holds no 1Password core and Settings has no 1Password section. | IOS-002, IOS-003, IOS-032, IOS-050, IOS-051, SEC-001 |
| E2E-102 | In Settings, explicitly create the CA key. Open Settings. | The key is created only when you tap the action. The CA fingerprint is shown in `SHA256:` form. There is no private-key export anywhere in the app. Put the fingerprint in the `hosts` array of `e2e/broker.json`. | IOS-004, IOS-006 |
| E2E-103 | Export the CA public key file by AirDrop to the Mac. Run `ssh-keygen -lf` on it and compare the printed fingerprint with the phone by eye. Copy it to `e2e/sshd/privileged-ca.pub`. Then follow the rollout order: `docker exec roger-sshd sshd -t`; `docker exec roger-sshd sshd -T -C user=agent-ops,host=e2e-sshd,addr=<observed-source>`; `docker kill -s HUP roger-sshd`; confirm the recovery login still works. | Fingerprints match. `sshd -t` succeeds. The effective configuration shows the three directives. The recovery login works after reload. | IOS-027, SSH-007, SSH-009, SSH-010 |
| E2E-104 | With Roger open, run `build/roger --config e2e/roger.json ssh e2e-sshd --account agent-ops --reason "E2E online" -- id`. Review and approve on the phone. Inspect the broker-stored certificate with `ssh-keygen -L` and the phone’s history. | The review arrives within five seconds without a push or file picker. After approval the certificate returns automatically; `id` prints `agent-ops`. The certificate has key ID `roger:<request-id>`, principal `e2e-sshd:agent-ops`, exactly the requested source CIDRs, only `permit-pty`, no forced command, and validity from one minute before approval to five minutes after. History records the same serial and broker acknowledgment without claiming a login. Only the configured broker is contacted. | IOS-014, IOS-015, IOS-016, IOS-029, IOS-012, MNT-004, MNT-006, PRO-024, PRO-029, SSH-017 |
| E2E-105 | Repeat the request with a reason containing a right-to-left override and a 256-byte string. Inspect the review screen before approving. | The screen shows host name and ID; prominently, the requested login user `agent-ops` and the source CIDR in full; requester label and ID; a compact login-window duration and wall-clock expiry; time remaining; and the reason under "Requester-supplied reason". The login user and the CIDR are not behind a details disclosure. The override is shown as a placeholder. The long reason is truncated and expandable. Approve is enabled without any acknowledgment step and leads straight to Face ID. | IOS-019, IOS-020, IOS-022 |
| E2E-106 | Obtain a certificate for `e2e-other` and try it against the container. Use a valid `e2e-sshd` certificate as `other-user`. Use a valid certificate from a second container on the `roger-e2e` network. Request the account `other-user` on `e2e-sshd`, which the `allowedAccounts` guardrail excludes. With a valid certificate, try `-L 9000:localhost:22`. Wait six minutes and reuse a certificate. | The wrong-host, wrong-account, wrong-source, and expired attempts all get `Permission denied`. The request for the excluded account is rejected on the phone with no prompt and no certificate. The forwarding request is refused. | SSH-008, SSH-003, SSH-001, SSH-016, IOS-011 |
| E2E-110 | Approve two online requests back to back, the second within five seconds of the first. | Face ID prompts twice. The two certificates have different serials and nonces. | IOS-007, IOS-013 |
| E2E-111 | Start an approval and cancel the Face ID prompt. Check history. Then lock the phone during a review, unlock, and approve. | Cancelling produces no certificate; history shows no signed artifact for that request; the review returns to its pre-approval state and the same request can then be approved. After unlock, approval still requires Face ID. | IOS-007, IOS-017 |
| E2E-112 | Record the CA fingerprint. Force-quit and relaunch. Restart the phone. Add a third host to policy, manifest, and requester access; restart the broker and update `e2e/policy.json` and run `./build.sh --install` again with a higher build number. Rebuild once with a different provisioning profile for the same bundle ID, and once with a changed `Resources/Logo.svg`. Look through the app for any way to load or edit a policy. | The fingerprint is unchanged each time, and a new request can be approved after each. History is intact. After the policy rebuild, Settings shows the new allowed host under its requester, and the new host can be requested. The profile and icon rebuilds change neither the fingerprint nor the policy digest. The app offers no policy import or editor, and sharing a policy file to it does nothing. | IOS-004, IOS-031, IOS-032, IOS-037, PRO-040 |
| E2E-113 | Fail Face ID until the phone reports biometric lockout, then try to approve. Unlock the phone with the passcode and try again. | During lockout the app reports lockout, offers no passcode fallback for signing, and issues nothing. After the passcode unlock, approval works. | IOS-008 |
| E2E-115 | Look at the Home Screen, the app's entry in iOS Settings, and the app switcher. | The app is named Roger, with no suffix, and shows the logo of `Resources/Logo.svg` in each place. | IOS-037 |
| E2E-116 | Using online requests as in E2E-104: (a) Rebuild with both guardrails removed from `e2e-sshd`. Request `other-user` with `--source 0.0.0.0/0`, inspect the review, and deny. Request `agent-ops` with `--source <observed-source>/32 --source 192.0.2.0/24`, approve, and log in. Open Settings. (b) Rebuild with `allowedSourceCIDRs` set to the /24 that contains `<observed-source>`. Request `agent-ops` with `--source <observed-source>/32`, then with `--source 0.0.0.0/0`. Open Settings. (c) Rebuild with `allowedAccounts` set to `[]` and request `agent-ops`. Restore the policy of 3.4. | (a) Both requests reach a review, and nothing is approved without Face ID. The first shows `other-user` and labels `0.0.0.0/0` as any source address. The second shows both CIDRs in full; `ssh-keygen -L` shows exactly those two in `source-address`, and the login succeeds. Settings says that accounts and source addresses are unrestricted and that each request needs approval. (b) The /32 request reaches a review. The `0.0.0.0/0` request is rejected on the phone with no prompt. Settings shows the guardrail. (c) The request is rejected: an empty list allows nothing. | SSH-003, SSH-016, IOS-011, IOS-019, IOS-043 |
| E2E-114 | Run last, after stage 5. Add an alternate appearance in Face ID settings. Try to approve a certificate request, then a secret request. | The app enters the "key invalidated" state, calls it invalidation, refuses approvals with that key, and offers to enroll a new key. The old fingerprint is still trusted by the container until the operator removes it. The secret request cannot be approved: Settings shows the token for `e2e-vault` as invalidated and asks for enrollment again, and nothing is read. The service account still works at 1Password until it is deleted. | IOS-008, IOS-045, SEC-021, SSH-011 |


## 5. Stage 2: broker and online issuance (M3)

### 5.1 Start the broker

Write `e2e/broker.json` with a private `stateDir` under `e2e/`, `listen`
`127.0.0.1:8443`, and the host inventory embedded in its `hosts` array. Start
with APNs disabled for the foreground-only checks; configure APNs before the
pairing notification gate. There is no requester file: enroll `e2e-agent` and
`e2e-stranger` using `roger register` and approve their host grants on the phone.
Use isolated phone policy when checking an unknown-requester guardrail. For
E2E-202 initially set explicit host CA fingerprints to a throwaway CA, then test
default routing separately. Automatic first-phone pairing and durable default
routing are implemented and software-tested; their physical-device checks remain
open. Fresh databases need no setup window. Upgraded databases retain explicit
fingerprints and require a setup window for additional phones. Historical M2
evidence retains its original multi-file setup.

```sh
go build -tags faultinject -o build/roger-broker ./cmd/roger-broker
tailscale serve --bg http://127.0.0.1:8443
tailscale serve status            # note the https://<machine>.<tailnet>.ts.net origin
build/roger-broker serve --config e2e/broker.json 2>e2e/broker.stderr | tee -a e2e/audit.jsonl
```

Set `advertisedOrigin` in `e2e/broker.json` and `brokerUrl` in `e2e/roger.json` to that origin.

The `tee` above captures service JSONL for this device test; a deployed service connects stdout to the system logger instead. Use the same capture on restarts. The file contains both audit events and structured operational logs; select audit records by `event`. The capture belongs to the test operator, not Roger.

### 5.2 Cases

| ID | Steps | Pass when | Covers |
| --- | --- | --- | --- |
| E2E-201 | Start a fresh broker without running `pair`. Type its HTTPS URL on the phone and tap Connect. Allow notifications with APNs configured; repeat on isolated fresh test state with permission denied and with broker APNs disabled. Try invalid HTTP/path/query URLs. | Initial registration completes automatically once. With push configured and token accepted, Settings reports notifications ready. Denial or missing configuration leaves pairing usable and shows notifications unavailable with foreground guidance. Invalid URLs are refused. No QR input is required. | IOS-025, IOS-026, IOS-030, BRK-011, PRO-036 |
| E2E-202 | Initially use explicit throwaway CA fingerprints. Register the first phone, compare its CA fingerprint and exported key, then omit `caFingerprint` for the hosts and restart. Retry the same registration and restart again. Revoke the default phone and attempt a different phone registration without opening `pair`. | The explicit unknown CA receives no work. Omitting the fingerprint routes requests to the original first-paired default. The exported key equals the phone CA; compare it before installing host trust. Retry and restart preserve the default. Revocation expires pending work, routing fails closed, and initial registration does not reopen. | IOS-026, BRK-012, BRK-013, PRO-026, PRO-028 |
| E2E-203 | Run `build/roger --config e2e/roger.json ssh e2e-sshd --account agent-ops --reason "E2E online" -- id` with the app open on its main screen. Approve. | The request appears within five seconds without a push, as a full review with no list to tap through. After approval the app shows brief inline feedback and returns to “All clear”; it does not say that a login happened. `id` prints `agent-ops` and `roger` exits `0`. The key directory is gone afterwards. `ps` during the run shows `ssh` with `IdentitiesOnly=yes`, `ControlMaster=no`, and `ControlPath=none`. | IOS-029, IOS-021, IOS-038, MNT-004, MNT-005, MNT-006, MNT-007, BRK-016 |
| E2E-204 | Repeat and tap Deny. Cancel the dialog. Tap Deny again and confirm with the note left empty. | Deny opens a dialog and decides nothing. After Cancel the request is still pending and can still be approved. Confirming needs no Face ID. `roger` exits `2` promptly and reports `user_denied` with no note. The container log shows no authentication. | IOS-018, IOS-041, MNT-011, MNT-013 |
| E2E-205 | (a) Create a request with `--timeout 30s`, open the review, wait 40 seconds, tap Approve. (b) Create another, open the review, turn on Airplane Mode, approve with Face ID, wait for the deadline, turn Airplane Mode off. | (a) The app refuses without a Face ID prompt and says the request expired. (b) The app shows the certificate as signed but not accepted by the broker, states that it stays valid until its expiry, and names revocation. `roger` exits `3`. The broker stored no artifact. | IOS-012, IOS-021, PRO-029 |
| E2E-206 | Restart the broker with `ROGER_FAULT=result.after-commit.drop-response:1`. Run a request and approve it. | The app's first upload fails and its retry succeeds without a second Face ID prompt. The broker holds one artifact. Phone history shows one serial. `roger` receives that certificate. | IOS-017, PRO-029 |
| E2E-207 | Point the app at `https://<tailscale-ip>` (certificate name mismatch). Then run `go run ./internal/testutil/redirector` behind a second `tailscale serve` port and point the app at it. | The app refuses both: a TLS error for the first, a refused redirect for the second. It sends no signed request body to the redirect target. | IOS-028, PRO-016 |
| E2E-208 | Run a request with `--config e2e/roger-stranger.json`, the requester the phone policy does not list. | The review shows "Unknown requester" and offers only Deny. `roger` exits `2`. | IOS-010 |
| E2E-209 | Start a request and press Ctrl-C in `roger` before deciding it. Check the phone's main screen, then approve the request. | `roger` exits and its key directory is gone. The request stays pending on the phone until it is decided or expires. Approving it succeeds and the broker stores the certificate, which nobody can use because its private key no longer exists. The container log shows no login. | MNT-007 |
| E2E-210 | Restart the broker with `ROGER_FAULT=result.after-commit.crash:1`. Run a request and approve it. When the broker exits, start it again normally. | After restart the app's retry returns success, `roger` recovers by polling the same request ID and logs in, and the captured stdout may lack `ssh.certificate.stored` if the crash occurred between commit and emission. The retry does not reconstruct missing audit events. | BRK-022, MNT-004, AUD-006 |
| E2E-211 | For the request in E2E-203, collect: the `request.created` and `ssh.certificate.stored` lines from `e2e/audit.jsonl`; the phone history entry; `docker logs roger-sshd`. Inspect the captured stdout as JSONL and the separate stderr diagnostics. List the files under `e2e/state/`. | The request ID, CA fingerprint, serial, and leaf fingerprint agree across all three. The `sshd` line shows `ID roger:<request-id> (serial <n>) CA ECDSA SHA256:<fingerprint>`. No source records the command that ran. Audit lines contain no reason or label. Structured service output consists of complete JSON lines. The broker has written no audit file or spool and has no audit replay cursor; capture and retention belong to the system logger. | AUD-017, IOS-031, AUD-001, AUD-003, AUD-006, AUD-014 |
| E2E-212 | Create two identical requests at once. Then create seven in a minute. | Both pending requests are flagged as possible duplicates and each needs its own approval. The seventh creation is rate-limited. | IOS-020, BRK-019 |
| E2E-213 | Set the largest Dynamic Type size and walk every screen with VoiceOver. Watch the device log in Console while approving a request with a distinctive reason. | All content is reachable and readable; Approve and Deny are announced distinctly. The log contains the request ID and no reason, label, signature, or token. | IOS-035, IOS-034 |
| E2E-214 | (a) Remove the `e2e-sshd` line from `e2e/known_hosts` and run the request of E2E-203; approve it, and confirm that `ssh` fails without a trust prompt. Then record a different key under `e2e-sshd` (`ssh-keygen -t ed25519 -N '' -f e2e/wrong_host`) and run it again. Restore the correct line. (b) Start a second container from the same files with its own host key, on port 2223, and record its key under a new host ID `e2e-decoy`. Change the address of `e2e-sshd` in the `hosts` array of `e2e/broker.json` to port 2223, restart the broker, and run the request of E2E-203. Restore the port. | (a) Neither run prompts. Both runs fail with a host-key error after the certificate is issued and before authentication. `roger` exits with the status of `ssh` and prints no session output. `docker logs roger-sshd` shows no accepted login for either request. After the line is restored, a new request logs in. (b) The redirected run fails with a host-key error before authentication, although the decoy's key is recorded; the decoy logs no login and no session input. | MNT-006 |
| E2E-215 | Deny a request with a note of two lines that includes non-ASCII text and an emoji. Deny another with a note pasted from a file that contains an ANSI escape sequence. Try to confirm a note longer than 4096 bytes. Restart the broker with `ROGER_FAULT=result.after-commit.drop-response:1` and deny a request with a note. Search `e2e/audit.jsonl`, the broker's stderr, and the device log for each note. | `roger` exits `2`, prints each note on standard error exactly as typed, line break included, and prints nothing on standard output. The escape sequence appears as a placeholder and does not change the terminal. The app refuses the over-long note. After the dropped response the app retries without asking again, never offers Approve for that request, and the broker holds one decision with the note. The searches find the denial code and no note text. | IOS-041, IOS-042, IOS-034, PRO-029, PRO-048, MNT-013, AUD-014 |
| E2E-216 | Open the app with nothing pending. Create one request. Create two more. Tap one, go back, tap another, and deny it. Approve one of the remaining two. Let the last one expire while its review is open. | With none: “All clear” and “No requests waiting”, and no history. With one: its full review fills the content area, with no list. With three: a list; a tap opens the review in place, with a way back. After the denial the list shows two. After the approval the last request's review is shown directly. When it expires the app leaves the review, says that the request expired, and returns to the empty state. Feedback after each decision is brief and inline, with no result screen to dismiss. Approve and Deny stay visible while details scroll. Settings is reachable throughout. | IOS-038, IOS-039, IOS-040, IOS-029 |
| E2E-217 | Open Settings. Stop the broker and run the connection check; start it and check again. Turn notification permission off in iOS Settings and return. Open Developer tools. | Settings shows the full broker URL, which can be selected and copied. The connection is shown as connected, with a last-contact time, only after a successful request; it shows a failure while the broker is down and recovers afterwards. Notification permission, APNs token state, broker acceptance of the token, and APNs environment are separate rows, and each matches reality. The guardrails match `e2e/policy.json`. The CA fingerprint, public-key export, policy digest, version, and build are present. No private key, credential, or device token appears. Developer tools is collapsed until opened, and no developer control appears on the main screen. | IOS-043, IOS-044, IOS-026 |
| E2E-218 | (a) With two requests pending, open request A and tap Approve. While the Face ID prompt is up, create a third request and wait ten seconds, then authenticate. (b) Open request B, tap Deny, type a note, create a fourth request, wait ten seconds, and confirm. | (a) The certificate's key ID names request A, and the review did not change under the prompt. (b) The denial and its note go to request B. In both cases the new requests appear in the list afterwards. | IOS-040, IOS-042 |

## 6. Stage 3: push notifications (remaining checks optional; formerly M4)

The provider, token routes and app setup flow are implemented and software-tested;
see [APNs software evidence](m3-apns-evidence-2026-11-14.md). The cases below
still require real device observations. Existing installations should update
the app before using the new broker: `/v1/phones/me` now includes
`pushConfigured`, which the previous app's strict decoder does not accept.

For the M3 pairing gate, configure this before initial phone pairing. Set `APNS_ENVIRONMENT="development"` in `signing/local.config`, rebuild and install, and enable APNs in `e2e/broker.json` with your own team ID, key ID, and `.p8` path. Allow notifications when the app asks. Validate before restarting:

```sh
build/roger-broker config validate --config e2e/broker.json
```

`apns` accepts `enabled`, `teamId`, `keyId` and `keyFile`. Use an absolute
owner-only `.p8` path (0600); the broker reads it once at startup. The key must
support the app's topic and APNs environment. The build publishes its validated
`APNS_ENVIRONMENT` in `RogerAPNSEnvironment`; the app maps `development` to the
provider's `sandbox` environment. A disabled APNs config requires no key and
keeps the foreground path usable.

| ID | Steps | Pass when | Covers |
| --- | --- | --- | --- |
| E2E-301 | With the phone locked, run ten requests one minute apart. Tap each notification and approve. Record the time from `roger` start to notification. | Each notification arrives and opens the main screen, which then fetches from the broker. Tapping never approves. Report the median and worst latency. | IOS-030, BRK-020 |
| E2E-302 | Deny notification permission in Settings and run a request. | No notification appears. Opening the app shows the request. | IOS-030, BRK-021 |
| E2E-303 | Turn on a Focus that silences Roger and run a request. | Record whether and when the notification surfaces. The request is present when the app is opened. | IOS-030 |
| E2E-304 | Corrupt the stored device token with `sqlite3 e2e/state/roger.db` and run a request. Then relaunch the app. | The broker log shows the token marked invalid after APNs rejects it. The request stays discoverable. After relaunch the app uploads a fresh token and the next push arrives. | BRK-020, BRK-021, PRO-027 |
| E2E-305 | Force-quit the app and disconnect Tailscale on the phone. Run a request and tap the notification. Reconnect Tailscale. Separately, hold the phone in Airplane Mode through a request's push and open the app afterwards. | The push arrives without the overlay. The app reports that it cannot reach the broker and approves nothing. After reconnecting, the request loads. A missed push leaves the request discoverable until it expires. | BRK-021, IOS-029 |
| E2E-306 | Read a notification on the lock screen. | It shows only "Roger" and generic text. No host, requester, account, source address, reason, or item name appears. | PRO-042, IOS-037 |
| E2E-307 | Receive one notification with the phone locked and one with it unlocked. Take a screenshot of each banner and of Notification Center. | Each shows the Roger icon, not a generic placeholder. Keep the screenshots as evidence. An icon lookup through developer tooling does not pass this case. The spike reproduced a placeholder here, so a placeholder is a build defect to fix, not a flaky observation. | IOS-037 |

## 7. Stage 4: secret release (M5)

**Implementation checkpoint:** enrollment and the Settings connection check have
operator-reported phone evidence. Secret request/review, biometric reads,
projection/sealing, durable encrypted upload/retry, and `roger secrets list/exec`
now have software coverage. The complete stage below has **not** passed on a
physical phone. See [the approval checkpoint](m5-secret-approval-2026-11-15.md).

**Operator decision — 2026-11-15:** the following token lifecycle phone checks
are **nice to have, nonblocking for M5**. Preserve their procedures as optional
follow-ups; do not report unrun checks as passes.

| Optional phone check | Case portions |
| --- | --- |
| Relaunch Roger and confirm the enrolled token still works | E2E-406(c), app-relaunch portion only |
| Cancel Replace / Forget and confirm the token is unchanged | E2E-406(d) cancellation; E2E-407(b) cancellation |
| Token revocation and replacement recovery | E2E-404(e); replacement/revoked-token variants in E2E-406(d) and E2E-408 |

The required implementation behavior, automated software checks, other stage-4
cases and M6 gates remain unchanged. See the
[milestone decision](../spec/00-overview.md#milestones).

The authenticated client now stays resident until app close (revised SEC-021).
For warm-session acceptance, approve two reads for one vault entry: both must
perform fresh biometric key authorization, and only the first signs in. Cancel
the second prompt and verify that no item/list invocation or release occurs.
After token replacement or forgetting, the old client must be unusable; after
relaunch the first approved read signs in again. Test two vault entries and
confirm they never share a client. After a biometric enrollment change, verify
that even a warm client cannot read and Settings reports an invalidated token.
The opaque biometric-state hash can also change across major iOS updates; that
fails closed and requires token enrollment again. Replacement approval is bound
to the current token generation, expires after 60 seconds and is consumed once;
if scanning takes longer, return to Settings and start Replace again.

There is no vault host in this stage. The phone reads 1Password itself.

### 7.1 Vault and service accounts

Create a vault named `Roger E2E` holding two API Credential items, `E2E canary token` and `E2E second token`. Set the `credential` field of each to a fresh value of the form `ROGER-CANARY-<random>`. Add a one-time password and a note to the first. Record the vault's ID:

```sh
op vault get "Roger E2E" --format json | jq -r .id
```

A service account's token is shown once, when the account is created. The cases below create two accounts, one for each enrollment path, straight into the clipboard or into a QR code, so that no token lands in a file or in shell history:

```sh
op service-account create "Roger E2E paste" --vault "Roger E2E:read_items" --expires-in 7d --raw | pbcopy
op service-account create "Roger E2E qr" --vault "Roger E2E:read_items" --expires-in 7d --raw | qrencode -t ansiutf8
```

Clear the clipboard with `pbcopy < /dev/null` after the first, and clear the terminal after the second. Do not run either command until the case that uses it.

### 7.2 Configuration

- Phone policy: add the entry `e2e-vault`, kind `vault`, with `vaultId` set to the recorded vault ID, listing `e2e-agent`. It has no SSH principal configuration and no guardrail. Rebuild and reinstall the app. The build verifies the vendored 1Password core and prints its SDK version and digest; check them and the new policy digest in Settings.
- the `hosts` array of `e2e/broker.json`: add `e2e-vault`, kind `vault`, with the phone's `caFingerprint` and no address, port, or accounts.
- Register a test requester through `roger register`, then explicitly grant it the vault entry on the phone. Grants live in broker SQLite and local phone trust; the historical `e2e/requesters.json` is not used. Restart the broker after adding its vault route.
- On the phone, turn on App Privacy Report (iOS Settings, Privacy & Security), so that E2E-405 can read which domains the app contacted.

Run E2E-406 first: nothing can be released until a token is enrolled. Record the item IDs printed by E2E-401 as `<item-a>` (the canary token) and `<item-b>`.

### 7.3 Cases

| ID | Steps | Pass when | Covers |
| --- | --- | --- | --- |
| E2E-406 | (a) With no token enrolled, run `build/roger --config e2e/roger.json secrets list` and open the review; deny it. (b) Run the paste command of 7.1. In Settings, under `e2e-vault`, tap the paste control. Clear the Mac clipboard. Paste into Notes on the phone. Then try to enroll the text `hello`. (c) Force-quit and relaunch, restart the phone, and reinstall a rebuild with a higher build number and one more `ssh` host in the policy. (d) Run the QR command of 7.1, tap **Replace token**, and cancel the Face ID prompt. Tap it again, authenticate, and scan the code with the app's scanner; clear the terminal. Delete the service account `Roger E2E paste` in 1Password. (e) Look through Settings, Developer tools, History, and the share sheet for the token. Search the device log for `ops_`. | (a) The review offers only Deny and says that no token is enrolled. (b) The token is accepted without a system paste prompt, the field is cleared, Settings shows a token enrolled with the time, and nothing more. Pasting into Notes yields nothing: the phone's clipboard was cleared. `hello` is refused. No request went to 1Password or to the broker. (c) The token is still enrolled after each. (d) Cancelling Face ID leaves the first token in place, with no prompt for a passcode. After authentication the scanned token replaces the first, and E2E-401 afterwards succeeds with it. (e) No screen shows the token or any part of it, nothing exports it, and the log search finds nothing. | SEC-002, SEC-020, SEC-021, IOS-043, IOS-045, IOS-046, IOS-049 |
| E2E-401 | Run `build/roger --config e2e/roger.json secrets list --reason "E2E list" > e2e/list.json`. Review on the phone and approve. Search the output for both canary values. Run `roger-broker phone list` and open Settings on the phone. Inspect `e2e/policy.json` and the `hosts` array of `e2e/broker.json`. | The review is titled **List 1Password item names**, shows the vault entry, requester, and reason, and says that every item name is read and sent encrypted and that no value is released. It shows no login user or source address. Approval needs Face ID, and the review shows progress while the phone reads. `list` prints IDs, names, and categories only. Neither canary value appears, and no item name appeared on the phone. `ps` on the Mac shows that `roger` started no `ssh`. The phone shows one CA fingerprint; its transport fingerprint in `phone list` differs from it. Neither file holds a token. | SEC-005, SEC-006, MNT-009, PRO-045, IOS-005, IOS-036 |
| E2E-402 | Run `build/roger --config e2e/roger.json secrets exec <item-a> --name "E2E canary token" --reason "E2E secret" --env TOKEN=credential --file TOKEN_FILE=credential -- sh -c 'test "$TOKEN" = "$(cat "$TOKEN_FILE")" && printf "%s\n" "$TOKEN" > e2e/out.txt && echo "leak: $TOKEN"' > e2e/exec.out 2> e2e/exec.err`. Review on the phone and approve. Time the interval from Face ID to the inline feedback. | The review is titled **Release 1Password secret** and shows the vault entry, requester, the name `E2E canary token` and the reason, with no Item ID field. It shows no field name or value, no expiry other than the request's time remaining, and says that released values stay valid until they are changed in 1Password. Approval needs Face ID. The feedback afterwards says that the item was read and gives the delivery status; it does not say that the requester received it, and no value is ever on screen. The interval is under 30 seconds, the shortest request lifetime; record it. `roger` exits `0`. `e2e/out.txt`, written by the command itself, holds the canary value. `e2e/exec.out` reads `leak: [roger:redacted]`; neither it nor `e2e/exec.err` contains the canary, and `e2e/exec.err` shows the item ID, the name, and the sealed result's digest. The value directory under `roger`'s runtime directory is gone. | IOS-021, IOS-023, IOS-024, IOS-047, SEC-009, SEC-010, SEC-014, SEC-016, MNT-009, MNT-014, PRO-046, PRO-050 |
| E2E-403 | (a) Run the `secrets exec` of E2E-402 twice in a row. (b) Restart the broker with `ROGER_FAULT=result.after-commit.drop-response:1`, run it again, and approve. (c) Run it with `--timeout 60s`, press Ctrl-C in `roger` while it is pending, and approve on the phone. Read the artifact row for that request with `sqlite3 e2e/state/roger.db` at once and again after two minutes. | (a) Two reviews and two Face ID prompts. The two history entries carry different sealed-result digests. (b) The app's first upload fails and its retry succeeds with no second Face ID prompt and no second read: history shows one read for that request, and the command runs with the value. (c) The phone reads and uploads, and the broker stores a sealed result that nobody can open, because the key that could open it is gone. After the deadline the row holds a digest and no bytes. | SEC-010, IOS-047, PRO-029, PRO-051, BRK-028, MNT-007 |
| E2E-404 | Every `secrets exec <item-a>` below carries `--name "E2E canary token" --env TOKEN=credential -- sh -c 'echo ran'`. (a) Start `secrets exec <item-a>` and deny it with a note. (b) Start `secrets exec <item-a>`, and while the review is open rename the item in 1Password; approve. (c) Rename it back. Run `secrets exec <item-b>` with the same name and binding, and approve it. (d) Run `secrets exec` with an item ID that does not exist and the same name and binding, and approve it. (e) Delete the service account `Roger E2E qr` in 1Password. Run `secrets exec <item-a>` with `--timeout 300s` and approve; approve again. Create a third service account as in 7.1, enroll it with **Replace token**, and approve once more before the deadline. | (a) No Face ID prompt; `roger` exits `2`, prints the note on standard error, prints no value, and the command does not run; the phone's history shows no read. (b) The phone shows the old name; after Face ID nothing is released; `roger` exits `2` and reports `name_mismatch`. (c) The phone shows `E2E canary token`; `roger` exits `2` with `name_mismatch`; item B's canary appears nowhere. (d) `roger` exits `2` with `item_not_found`. (e) The first approval ends on the review with a sign-in failure in plain words and nothing sent; `roger` keeps waiting. The second prompts for Face ID again and fails the same way; the app does not retry by itself. After the new token is enrolled, the third approval releases the item and the command prints `ran`. | SEC-009, SEC-014, SEC-017, PRO-046, IOS-018, IOS-041, IOS-048, MNT-013 |
| E2E-405 | Collect, for the request in E2E-402: the `request.created` and `secret.result.stored` lines from `e2e/audit.jsonl` and the phone history entry. Then search for both canary values and their first eight characters, and for `ops_`, in `e2e/state/`, `e2e/audit.jsonl`, the broker's captured stderr, Tailscale Serve logs, and the device log in Console. Open App Privacy Report for Roger. | The broker lines carry the vault entry, the item ID, and the sealed result's digest, and no name, value, or recipient key. The phone history holds the item ID, the name shown, the outcome, and the same digest, and no value. No canary match anywhere except `e2e/out.txt`, and no token match anywhere. The report lists the broker's domain and names under `1password.com`, `1password.ca`, or `1password.eu`, and nothing else. | SEC-018, SEC-019, SEC-023, AUD-003, AUD-013, AUD-017, IOS-028, IOS-031, IOS-034 |
| E2E-408 | After enrollment, open Settings → the vault → **Test connection**. Cancel the first biometric prompt, then tap again and authorize. Repeat with the warm session. Test an empty synthetic vault, a revoked token, and a token without access to the configured vault. Replace/forget the token and reopen the app. | Cancellation performs no read. Every new tap prompts for fresh biometrics; successful checks show **Connection verified** and a check time, including for an empty accessible vault. Failed checks replace previous success with a sanitized message and do not retry automatically. No item name, count or value appears, no broker publication/request is created, and no result enters history or disk. Replace/Forget clears test status; relaunch starts untested. Actual outcomes must be recorded separately; implementation/tests are not a device pass. | IOS-052, SEC-021, SEC-005 |
| E2E-407 | Run last in this stage. (a) Change one digit of the pinned core digest and run `./build.sh`. Restore it and build. Compute the SHA-256 of the core inside the built bundle. Run `git ls-files` and `git status`. (b) Tap **Forget token** and cancel the Face ID prompt; tap it again and authenticate. Start a `secrets exec` and open its review; deny it. Approve an SSH request. Enroll a new token as in E2E-406(d). (c) Reinstall a rebuild whose policy gives `e2e-vault` a different, made-up `vaultId`, and open Settings. Restore the policy, reinstall, and enroll a token once more for stage 5. | (a) The first build fails and names the digest mismatch. The bundled core's digest equals the pinned one and the one Settings shows. The repository tracks exactly the pinned public core under `third_party/onepassword/`, with its license and provenance; the build changes none of those files and fetches no SDK. (b) Cancelling Face ID leaves the token enrolled. After forgetting, Settings shows no token, the review offers only Deny, the CA fingerprint is unchanged, and the SSH request is approved as before. (c) Settings shows no token for the entry: the token enrolled for the old vault ID was deleted at launch. | SEC-020, SEC-022, IOS-002, IOS-043, IOS-045, IOS-049 |

### Optional metadata discovery (M5)

With discovery disabled, confirm that the app cannot publish and requesters
cannot query a catalog. Enable `discovery.enabled` in the broker config and
restart. In vault Settings, tap Publish item metadata, cancel Face ID and check
that nothing was read or uploaded; then authorize and publish. An enrolled
requester with a grant for that vault must retrieve the retained metadata with
no phone prompt, even with the phone offline. A requester without that vault
grant must be refused. Verify the publication time, restart persistence and that
no secret values or notes appear. Change an item in 1Password: the catalog must
stay unchanged until explicit republication. Republish and confirm replacement,
then request a real secret and verify that its ordinary approval remains
required. Disable discovery and confirm the retained catalog is inaccessible.
Covers SEC-025 through SEC-028; this is a future gate, not completed evidence.

## 8. Stage 5: rotation, revocation, recovery (M6)

| ID | Steps | Pass when | Covers |
| --- | --- | --- | --- |
| E2E-503 | Do this first. Use the separately provisioned recovery account and operator key from setup; for a real deployment, test the actual protected key (for example held in Secretive) or independent console path. Put the phone in Airplane Mode and log in through that recovery path without invoking Roger. Confirm agents cannot use the recovery credential. | Administrative access succeeds with the phone unavailable, without a second CA being required. | SSH-013 |
| E2E-501 | In the app, replace the CA key (explicit action). Pair again, compare fingerprints, set `caFingerprint` in the `hosts` array of `e2e/broker.json` to the new CA for every entry, `e2e-vault` included, and restart the broker. Append the new CA to `privileged-ca.pub` and reload. Issue and use a certificate from the new CA. Remove the old CA line, add the old CA key to the KRL, reload, and revoke the old enrollment with `phone revoke`. Start a second container from the original files and do not update it. | The new CA issues working certificates while both are trusted. After removal, a certificate from the old CA is refused by the updated container and still accepted by the container that missed the update. `phone list` shows the old enrollment revoked. The 1Password token is still enrolled after the CA key is replaced, and a `secrets exec` succeeds through the new enrollment. | SSH-011, BRK-013, IOS-045 |
| E2E-502 | Issue a certificate with `roger cert`. Take its serial from the phone history and revoke it with the KRL commands in [04 section 7](../spec/04-ssh-policy-and-hosts.md). Reload. Try the certificate. | `ssh-keygen -Q` reports the certificate revoked, and login fails although the certificate has not expired. | SSH-012 |
| E2E-504 | Generate a different P-256 key with `ssh-keygen`, name its public key file like the phone's export, and run `ssh-keygen -lf` on it. Do the same with the file the broker saved under `phone-ca/`. | The substituted file is a perfectly valid public key, but its fingerprint visibly differs from the phone's, so the operator rejects it. The broker's saved file matches the phone. Nothing but the comparison with the phone's screen tells the two apart. | SSH-009 |
| E2E-505 | Create an `ssh-keygen` host CA and try to use the phone CA public key in a `@cert-authority` `known_hosts` line for the container. | Documentation and tooling give no path that installs the phone CA as a host CA; the operator guide directs to a separate host CA. | SSH-014 |

Finish with E2E-114.

## 9. Teardown

```sh
tailscale serve reset
docker rm -f roger-sshd; docker network rm roger-e2e
rm -rf e2e/ build/
```

Tap **Forget token** in the app, then delete every `Roger E2E` service account and the test vault in 1Password. Forgetting the token and removing the app do not revoke it; deleting the service account does. Revoke the APNs key if it was created only for this run, and remove the app from the phone. Removing the app does not remove trust from any host that still lists its CA.

## 10. Run record

Copy this table into the run's evidence file and fill it in.

| Field | Value |
| --- | --- |
| Date and commit | |
| Phone model and iOS version | |
| macOS, Swift, Go, OpenSSH, Docker, Tailscale versions; pinned 1Password SDK version and core digest | |
| Stages run | |
| Cases passed | |
| Cases failed, with observed behavior | |
| Push latency: median and worst | |
| 1Password read: time from Face ID to feedback | |
| Deviations from this runbook | |

A stage passes only when every required case in it passes. Record operator-waived
cases separately as nonblocking follow-ups, never as passes. Remaining M3 stage
2/3 device cases and the specified M5 token lifecycle phone portions have the
explicit waivers above. A failure remains a finding
against the specification or implementation until fixed and retested, or explicitly
accepted by the operator.
