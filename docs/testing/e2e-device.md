# Device E2E scenario

This runbook exercises Rogers end to end with the developer's own iPhone, a broker on the developer's Mac, and a disposable `sshd` in Docker. It proves what unit and integration tests cannot: Secure Enclave signing, biometric behavior, real OpenSSH authentication, push delivery, and the whole path together.

The scenario has five stages that follow the [milestones](../spec/00-overview.md). Run each stage when its milestone is built. Phone policy is bundled into the app, so every policy change in this runbook means editing `e2e/policy.json` and running `./build.sh --install` again. Each case names the requirements it covers.

The person at the phone should only have to open the notification, review, and approve or deny. Everything on the Mac, from starting containers to collecting evidence, is one command per step (section 3.5).

## 1. Safety rules

- Use only the disposable `sshd` container. Do not enroll the test CA on any real host.
- Use a synthetic 1Password vault with canary values. Do not point the vault gate at a real vault.
- Keep the recovery login to the container working throughout (section 3.3).
- On a developer Mac the broker and `mint` run as the same user. That is acceptable here and is not the isolation a deployment requires (SEC-002). The vault gate runs in its own Docker container in this scenario, which keeps its token away from that user's processes for the test. A deployment may package it differently ([05 section 3](../spec/05-secret-release.md)).
- E2E-114 invalidates the CA key. Run it last.

## 2. What you need

| Item | Detail |
| --- | --- |
| Mac | Apple silicon, current Xcode command-line tools and iOS SDK, Swift 6, Go 1.26 or later, Docker, OpenSSH client, Tailscale |
| iPhone | iOS 18 or later, Face ID or Touch ID enrolled, Developer Mode on, Tailscale installed and signed in to the same tailnet |
| Apple developer team | A signing identity and a development provisioning profile for the chosen bundle ID. Stage 3 needs a paid membership, the Push Notifications capability in the profile, and an APNs key (`.p8`) |
| 1Password (stage 4) | A service account with read access to one test vault. The `op` CLI is installed in the vault host image |
| Cable or network pairing | The phone visible in `xcrun devicectl list devices` |

Record tool versions before starting:

```sh
swift --version; go version; ssh -V; docker --version; tailscale version
xcrun devicectl list devices
```

## 3. One-time setup

All scenario files live in a git-ignored `e2e/` directory at the repository root.

### 3.1 Build inputs

Create `build.env` (git-ignored) with your own values:

```sh
ROGERS_TEAM_ID=<apple-team-id>
ROGERS_BUNDLE_ID=<your.bundle.id>
ROGERS_SIGNING_IDENTITY="Apple Development: <name> (<id>)"
ROGERS_PROVISIONING_PROFILE=<path-to>.mobileprovision
ROGERS_POLICY_FILE=e2e/policy.json
ROGERS_APNS_ENVIRONMENT=            # empty until stage 3, then "development"
ROGERS_DEVICE_ID=<device identifier from devicectl>
```

### 3.2 Requester identity

```sh
go build -o build/mint ./cmd/mint
build/mint --config e2e/mint.json identity init
```

Record the printed public key and fingerprint. The same key is enrolled twice, independently: in the phone policy and, from stage 2, in the broker's `requesters.json`. `e2e/mint.json` holds no CA key. Section 3.4 adds the source addresses that `mint` requests.

### 3.3 Disposable sshd

```sh
mkdir -p e2e/sshd/principals
ssh-keygen -t ed25519 -N '' -f e2e/recovery_key -C e2e-recovery
ssh-keygen -k -f e2e/sshd/revoked.krl
printf 'example:e2e-sshd:agent-ops\n' > e2e/sshd/principals/agent-ops
docker build -t rogers-test-sshd test/sshd
docker network create rogers-e2e
docker run -d --name rogers-sshd --network rogers-e2e -p 127.0.0.1:2222:22 \
  -v "$PWD/e2e/sshd:/etc/ssh/rogers:ro" \
  -v "$PWD/e2e/recovery_key.pub:/home/recovery/.ssh/authorized_keys:ro" \
  rogers-test-sshd
```

The image provides the accounts `agent-ops`, `other-user`, and `recovery`, verbose authentication logging, and this configuration:

```text
TrustedUserCAKeys /etc/ssh/rogers/privileged-ca.pub
AuthorizedPrincipalsFile /etc/ssh/rogers/principals/%u
RevokedKeys /etc/ssh/rogers/revoked.krl
```

Record the container's host key, so that every later login verifies it (MNT-006). The key is read from inside the container, not learned from the network:

```sh
printf '[127.0.0.1]:2222 %s\n' "$(docker exec rogers-sshd cut -d' ' -f1,2 /etc/ssh/ssh_host_ed25519_key.pub)" >> ~/.ssh/known_hosts
```

The CA file does not exist yet; E2E-103 creates it. Until then only the recovery login works:

```sh
ssh -p 2222 -i e2e/recovery_key -o IdentitiesOnly=yes recovery@127.0.0.1 'echo $SSH_CONNECTION'
```

The first field of the output is the source address that `sshd` observes. It is the Docker gateway, not `127.0.0.1`. Record it as `<observed-source>`. This is the point of SSH-003: the source addresses a requester asks for must name what the target sees.

### 3.4 Phone policy

Write `e2e/policy.json` in the format of [PRO-040](../spec/01-protocol.md) with:

- the requester `e2e-agent` and the public key from 3.2;
- the host `e2e-sshd`, kind `ssh`, with `principalPrefix` `example:e2e-sshd`, listing `e2e-agent` with the guardrails `allowedAccounts` `["agent-ops"]` and `allowedSourceCIDRs` `["<observed-source>/32"]`;
- a second host `e2e-other`, kind `ssh`, with `principalPrefix` `example:e2e-other` and the same requester and guardrails, used for wrong-host tests;
- no vault host until stage 4. The account `other-user` is outside the `allowedAccounts` guardrail.

Write `e2e/hosts.json` in the manifest format with the same two hosts, kind `ssh`, address `127.0.0.1`, port `2222`, and accounts `agent-ops` and `other-user` on `e2e-sshd`. Leave `caFingerprint` as a placeholder until E2E-102. Point `offlineManifest` in `e2e/mint.json` at it, and set `sourceAddresses` there to `<observed-source>/32` for both hosts, so that the commands below need no `--source` unless a case gives one.

### 3.5 Driver

`scripts/e2e.sh` wraps the Mac-side commands of this runbook: `up` builds and starts the disposable containers and records the observed source address; `request` creates one or more requests through `mint` and prints each request ID at once; `wait` polls a request until it is decided or its deadline passes and prints the approval or the denial note the agent received; `collect` gathers per-request evidence under `e2e/evidence/<request-id>/`; `down` removes the containers. It drives the real broker and `mint`. Any case below can also be run with the plain commands it lists.

## 4. Stage 1: phone signing with manual exchange (M2)

No broker runs in this stage.

| ID | Steps | Pass when | Covers |
| --- | --- | --- | --- |
| E2E-101 | Run `./build.sh --install`. Then run it with `ROGERS_TEAM_ID` unset. | The app installs and launches on the phone. `codesign --verify` passes and the signed entitlements match the provisioning profile. The build prints the policy digest, and Settings shows the same digest. The second run fails with a message naming the missing input. | IOS-002, IOS-003, IOS-032 |
| E2E-102 | In Setup, create the CA key. Open Settings. | The key is created only when you tap the action. The CA fingerprint is shown in `SHA256:` form. There is no private-key export anywhere in the app. Put the fingerprint in `e2e/hosts.json`. | IOS-004, IOS-006 |
| E2E-103 | Export the CA public key file by AirDrop to the Mac. Run `ssh-keygen -lf` on it and compare the printed fingerprint with the phone by eye. Copy it to `e2e/sshd/privileged-ca.pub`. Then follow the rollout order: `docker exec rogers-sshd sshd -t`; `docker exec rogers-sshd sshd -T -C user=agent-ops,host=e2e-sshd,addr=<observed-source>`; `docker kill -s HUP rogers-sshd`; confirm the recovery login still works. Also display the CA as a QR code on the phone. | Fingerprints match. `sshd -t` succeeds. The effective configuration shows the three directives. The recovery login works after reload. The QR code decodes to the same public key. | IOS-027, SSH-007, SSH-009, SSH-010 |
| E2E-104 | `build/mint --config e2e/mint.json offline request e2e-sshd --account agent-ops --reason "E2E offline" --out e2e/req.json`. AirDrop the file to the phone and open it in Roger. Review, approve with Face ID, and share the certificate back. Run `ssh-keygen -L -f` on it. Then `build/mint --config e2e/mint.json offline complete <request-id> <cert-file> -- id`. | `ssh-keygen -L` shows a user certificate, key ID `rogers:<request-id>`, the one principal `example:e2e-sshd:agent-ops`, `source-address` with `<observed-source>/32`, `permit-pty` and no other extension, no forced command, and a window that began one minute before approval and ends five minutes after it. `id` prints `agent-ops`. The phone history shows the request as offline, with the same serial. The phone made no network request. | IOS-014, IOS-015, IOS-016, IOS-033, IOS-012, MNT-008, PRO-041, PRO-010, SSH-017 |
| E2E-105 | Repeat the request with a reason containing a right-to-left override and a 256-byte string. Inspect the review screen before approving. | The screen shows host name and ID; prominently, the requested login user `agent-ops` and the source CIDR in full; the derived principal; requester label and fingerprint; that the certificate grants an interactive login; validity and wall-clock expiry; time remaining; and the reason under "Requester-supplied reason". The login user and the CIDR are not behind a details disclosure. The override is shown as a placeholder. The long reason is truncated and expandable. Approve is enabled without any acknowledgment step and leads straight to Face ID. | IOS-019, IOS-020, IOS-022 |
| E2E-106 | Obtain a certificate for `e2e-other` and try it against the container. Use a valid `e2e-sshd` certificate as `other-user`. Use a valid certificate from a second container on the `rogers-e2e` network. Request the account `other-user` on `e2e-sshd`, which the `allowedAccounts` guardrail excludes. With a valid certificate, try `-L 9000:localhost:22`. Wait six minutes and reuse a certificate. | The wrong-host, wrong-account, wrong-source, and expired attempts all get `Permission denied`. The request for the excluded account is rejected on the phone with no prompt and no certificate. The forwarding request is refused. | SSH-008, SSH-003, SSH-001, SSH-016, IOS-011 |
| E2E-110 | Approve two offline requests back to back, the second within five seconds of the first. | Face ID prompts twice. The two certificates have different serials and nonces. | IOS-007, IOS-013 |
| E2E-111 | Start an approval and cancel the Face ID prompt. Check history. Then lock the phone during a review, unlock, and approve. | Cancelling produces no certificate; history shows no signed artifact for that request; the review returns to its pre-approval state and the same request can then be approved. After unlock, approval still requires Face ID. | IOS-007, IOS-017 |
| E2E-112 | Record the CA fingerprint. Force-quit and relaunch. Restart the phone. Add a third host to `e2e/policy.json` and run `./build.sh --install` again with a higher build number. Rebuild once with a different provisioning profile for the same bundle ID, and once with a changed `Resources/Logo.svg`. Look through the app for any way to load or edit a policy. | The fingerprint is unchanged each time, and a new request can be approved after each. History is intact. After the policy rebuild, Settings shows the new policy digest that `build.sh` printed and the new host can be requested. The profile and icon rebuilds change neither the fingerprint nor the policy digest. The app offers no policy import or editor, and sharing a policy file to it does nothing. | IOS-004, IOS-031, IOS-032, IOS-037, PRO-040 |
| E2E-113 | Fail Face ID until the phone reports biometric lockout, then try to approve. Unlock the phone with the passcode and try again. | During lockout the app reports lockout, offers no passcode fallback for signing, and issues nothing. After the passcode unlock, approval works. | IOS-008 |
| E2E-115 | Look at the Home Screen, the app's entry in iOS Settings, and the app switcher. | The app is named Roger, with no suffix, and shows the logo of `Resources/Logo.svg` in each place. | IOS-037 |
| E2E-116 | Using offline requests as in E2E-104: (a) Rebuild with both guardrails removed from `e2e-sshd`. Request `other-user` with `--source 0.0.0.0/0`, inspect the review, and deny. Request `agent-ops` with `--source <observed-source>/32 --source 192.0.2.0/24`, approve, and log in. Open Settings. (b) Rebuild with `allowedSourceCIDRs` set to the /24 that contains `<observed-source>`. Request `agent-ops` with `--source <observed-source>/32`, then with `--source 0.0.0.0/0`. Open Settings. (c) Rebuild with `allowedAccounts` set to `[]` and request `agent-ops`. Restore the policy of 3.4. | (a) Both requests reach a review, and nothing is approved without Face ID. The first shows `other-user` and labels `0.0.0.0/0` as any source address. The second shows both CIDRs in full; `ssh-keygen -L` shows exactly those two in `source-address`, and the login succeeds. Settings says that accounts and source addresses are unrestricted and that each request needs approval. (b) The /32 request reaches a review. The `0.0.0.0/0` request is rejected on the phone with no prompt. Settings shows the guardrail. (c) The request is rejected: an empty list allows nothing. | SSH-003, SSH-016, IOS-011, IOS-019, IOS-043 |
| E2E-114 | Run last, after stage 5. Add an alternate appearance in Face ID settings. Try to approve. | The app enters the "key invalidated" state, calls it invalidation, refuses approvals with that key, and offers to enroll a new key. The old fingerprint is still trusted by the container until the operator removes it. | IOS-008, SSH-011 |

## 5. Stage 2: broker and online issuance (M3)

### 5.1 Start the broker

Write `e2e/broker.json` with `stateDir` and `configDir` under `e2e/`, `listen` `127.0.0.1:8443`, and APNs disabled. Write `e2e/requesters.json` with `e2e-agent`, the public key from 3.2, and access to `e2e-sshd` with `accounts` `["agent-ops"]`. Add a second requester, `e2e-stranger`, with its own key and the same access, that the phone policy does not list. For E2E-202, start with `caFingerprint` for both hosts in `e2e/hosts.json` set to the fingerprint of a throwaway key (`ssh-keygen -t ecdsa -N '' -f e2e/throwaway && ssh-keygen -lf e2e/throwaway.pub`), not the phone's.

```sh
go build -tags faultinject -o build/rogers-broker ./cmd/rogers-broker
tailscale serve --bg http://127.0.0.1:8443
tailscale serve status            # note the https://<machine>.<tailnet>.ts.net origin
build/rogers-broker serve --config e2e/broker.json 2>e2e/broker.stderr | tee -a e2e/audit.jsonl
```

Set `advertisedOrigin` in `e2e/broker.json` and `brokerUrl` in `e2e/mint.json` to that origin.

The `tee` above captures service JSONL for this device test; a deployed service connects stdout to the system logger instead. Use the same capture on restarts. The file contains both audit events and structured operational logs; select audit records by `event`. The capture belongs to the test operator, not Rogers.

### 5.2 Cases

| ID | Steps | Pass when | Covers |
| --- | --- | --- | --- |
| E2E-201 | Run `build/rogers-broker pair --png e2e/pair.png`. Scan the terminal QR code with the app. Repeat using the PNG from Photos, and again by typing the URL. Try a QR code holding an `http://` URL and one with an extra member. | The app shows the broker origin and saves it only after confirmation. All three input methods work. Both malformed codes are rejected with a reason. | IOS-025, BRK-011, PRO-036 |
| E2E-202 | Let the app register. Read the `pair` output. With the manifest still naming the throwaway fingerprint, run the request of E2E-203 and open the app. Compare the printed fingerprint with the phone, set `caFingerprint` for both hosts to it, and restart the broker. Run `pair` again and register again from the same phone. | The broker prints the saved key path, the CA fingerprint, and the host and manifest instructions. The saved `.pub` equals the phone's CA key. The app shows that it is registered, with its CA fingerprint. Before the manifest names the phone's CA, `mint` fails with a broker error and the phone's main screen stays on “All clear”. After the edit and restart, requests reach the phone. The repeat registration returns the existing record and changes nothing. | IOS-026, BRK-012, BRK-013, PRO-026, PRO-028 |
| E2E-203 | Run `build/mint --config e2e/mint.json ssh e2e-sshd --account agent-ops --reason "E2E online" -- id` with the app open on its main screen. Approve. | The request appears within five seconds without a push, as a full review with no list to tap through. After approval the app shows brief inline feedback and returns to “All clear”; it does not say that a login happened. `id` prints `agent-ops` and `mint` exits `0`. The key directory is gone afterwards. `ps` during the run shows `ssh` with `IdentitiesOnly=yes`, `ControlMaster=no`, and `ControlPath=none`. | IOS-029, IOS-021, IOS-038, MNT-004, MNT-005, MNT-006, MNT-007, BRK-016 |
| E2E-204 | Repeat and tap Deny. Cancel the dialog. Tap Deny again and confirm with the note left empty. | Deny opens a dialog and decides nothing. After Cancel the request is still pending and can still be approved. Confirming needs no Face ID. `mint` exits `2` promptly and reports `user_denied` with no note. The container log shows no authentication. | IOS-018, IOS-041, MNT-011, MNT-013 |
| E2E-205 | (a) Create a request with `--timeout 30s`, open the review, wait 40 seconds, tap Approve. (b) Create another, open the review, turn on Airplane Mode, approve with Face ID, wait for the deadline, turn Airplane Mode off. | (a) The app refuses without a Face ID prompt and says the request expired. (b) The app shows the certificate as signed but not accepted by the broker, states that it stays valid until its expiry, and names revocation. `mint` exits `3`. The broker stored no artifact. | IOS-012, IOS-021, PRO-029 |
| E2E-206 | Restart the broker with `ROGERS_FAULT=result.after-commit.drop-response:1`. Run a request and approve it. | The app's first upload fails and its retry succeeds without a second Face ID prompt. The broker holds one artifact. Phone history shows one serial. `mint` receives that certificate. | IOS-017, PRO-029 |
| E2E-207 | Point the app at `https://<tailscale-ip>` (certificate name mismatch). Then run `go run ./internal/testutil/redirector` behind a second `tailscale serve` port and point the app at it. | The app refuses both: a TLS error for the first, a refused redirect for the second. It sends no signed request body to the redirect target. | IOS-028, PRO-016 |
| E2E-208 | Run a request with `--config e2e/mint-stranger.json`, the requester the phone policy does not list. | The review shows "Unknown requester" and offers only Deny. `mint` exits `2`. | IOS-010 |
| E2E-209 | Start a request and press Ctrl-C in `mint` before deciding it. Check the phone's main screen, then approve the request. | `mint` exits and its key directory is gone. The request stays pending on the phone until it is decided or expires. Approving it succeeds and the broker stores the certificate, which nobody can use because its private key no longer exists. The container log shows no login. | MNT-007 |
| E2E-210 | Restart the broker with `ROGERS_FAULT=result.after-commit.crash:1`. Run a request and approve it. When the broker exits, start it again normally. | After restart the app's retry returns success, `mint` recovers by polling the same request ID and logs in, and the captured stdout may lack `ssh.certificate.stored` if the crash occurred between commit and emission. The retry does not reconstruct missing audit events. | BRK-022, MNT-004, AUD-006 |
| E2E-211 | For the request in E2E-203, collect: the `request.created` and `ssh.certificate.stored` lines from `e2e/audit.jsonl`; the phone history entry; `docker logs rogers-sshd`. Inspect the captured stdout as JSONL and the separate stderr diagnostics. List the files under `e2e/state/`. | The request ID, CA fingerprint, serial, and leaf fingerprint agree across all three. The `sshd` line shows `ID rogers:<request-id> (serial <n>) CA ECDSA SHA256:<fingerprint>`. No source records the command that ran. Audit lines contain no reason or label. Structured service output consists of complete JSON lines. The broker has written no audit file or spool and has no audit replay cursor; capture and retention belong to the system logger. | AUD-017, IOS-031, AUD-001, AUD-003, AUD-006, AUD-014 |
| E2E-212 | Create two identical requests at once. Then create seven in a minute. | Both pending requests are flagged as possible duplicates and each needs its own approval. The seventh creation is rate-limited. | IOS-020, BRK-019 |
| E2E-213 | Set the largest Dynamic Type size and walk every screen with VoiceOver. Watch the device log in Console while approving a request with a distinctive reason. | All content is reachable and readable; Approve and Deny are announced distinctly. The log contains the request ID and no reason, label, signature, or token. | IOS-035, IOS-034 |
| E2E-214 | Remove the `[127.0.0.1]:2222` line from `~/.ssh/known_hosts` and run the request of E2E-203; approve it, and confirm that `ssh` fails without a trust prompt. Then record a different key for that address (`ssh-keygen -t ed25519 -N '' -f e2e/wrong_host`) and run it again. Restore the correct line. | Neither run prompts. Both runs fail with a host-key error after the certificate is issued and before authentication. `mint` exits with the status of `ssh` and prints no session output. `docker logs rogers-sshd` shows no accepted login for either request. After the line is restored, a new request logs in. | MNT-006 |
| E2E-215 | Deny a request with a note of two lines that includes non-ASCII text and an emoji. Deny another with a note pasted from a file that contains an ANSI escape sequence. Try to confirm a note longer than 4096 bytes. Restart the broker with `ROGERS_FAULT=result.after-commit.drop-response:1` and deny a request with a note. Search `e2e/audit.jsonl`, the broker's stderr, and the device log for each note. | `mint` exits `2`, prints each note on standard error exactly as typed, line break included, and prints nothing on standard output. The escape sequence appears as a placeholder and does not change the terminal. The app refuses the over-long note. After the dropped response the app retries without asking again, never offers Approve for that request, and the broker holds one decision with the note. The searches find the denial code and no note text. | IOS-041, IOS-042, IOS-034, PRO-029, PRO-048, MNT-013, AUD-014 |
| E2E-216 | Open the app with nothing pending. Create one request. Create two more. Tap one, go back, tap another, and deny it. Approve one of the remaining two. Let the last one expire while its review is open. | With none: “All clear” and “No requests waiting”, and no history. With one: its full review fills the content area, with no list. With three: a list; a tap opens the review in place, with a way back. After the denial the list shows two. After the approval the last request's review is shown directly. When it expires the app leaves the review, says that the request expired, and returns to the empty state. Feedback after each decision is brief and inline, with no result screen to dismiss. Approve and Deny stay visible while details scroll. Settings is reachable throughout. | IOS-038, IOS-039, IOS-040, IOS-029 |
| E2E-217 | Open Settings. Stop the broker and run the connection check; start it and check again. Turn notification permission off in iOS Settings and return. Open Developer tools. | Settings shows the full broker URL, which can be selected and copied. The connection is shown as connected, with a last-contact time, only after a successful request; it shows a failure while the broker is down and recovers afterwards. Notification permission, APNs token state, broker acceptance of the token, and APNs environment are separate rows, and each matches reality. The guardrails match `e2e/policy.json`. The CA fingerprint, public-key export, policy digest, version, and build are present. No private key, credential, or device token appears. Developer tools is collapsed until opened, and no developer control appears on the main screen. | IOS-043, IOS-044, IOS-026 |
| E2E-218 | (a) With two requests pending, open request A and tap Approve. While the Face ID prompt is up, create a third request and wait ten seconds, then authenticate. (b) Open request B, tap Deny, type a note, create a fourth request, wait ten seconds, and confirm. | (a) The certificate's key ID names request A, and the review did not change under the prompt. (b) The denial and its note go to request B. In both cases the new requests appear in the list afterwards. | IOS-040, IOS-042 |

## 6. Stage 3: push notifications (M4)

Set `ROGERS_APNS_ENVIRONMENT=development`, rebuild and install, and enable APNs in `e2e/broker.json` with your own team ID, key ID, and `.p8` path. Allow notifications when the app asks.

| ID | Steps | Pass when | Covers |
| --- | --- | --- | --- |
| E2E-301 | With the phone locked, run ten requests one minute apart. Tap each notification and approve. Record the time from `mint` start to notification. | Each notification arrives and opens the main screen, which then fetches from the broker. Tapping never approves. Report the median and worst latency. | IOS-030, BRK-020 |
| E2E-302 | Deny notification permission in Settings and run a request. | No notification appears. Opening the app shows the request. | IOS-030, BRK-021 |
| E2E-303 | Turn on a Focus that silences Rogers and run a request. | Record whether and when the notification surfaces. The request is present when the app is opened. | IOS-030 |
| E2E-304 | Corrupt the stored device token with `sqlite3 e2e/state/rogers.db` and run a request. Then relaunch the app. | The broker log shows the token marked invalid after APNs rejects it. The request stays discoverable. After relaunch the app uploads a fresh token and the next push arrives. | BRK-020, BRK-021, PRO-027 |
| E2E-305 | Force-quit the app and disconnect Tailscale on the phone. Run a request and tap the notification. Reconnect Tailscale. Separately, hold the phone in Airplane Mode through a request's push and open the app afterwards. | The push arrives without the overlay. The app reports that it cannot reach the broker and approves nothing. After reconnecting, the request loads. A missed push leaves the request discoverable until it expires. | BRK-021, IOS-029 |
| E2E-306 | Read a notification on the lock screen. | It shows only "Roger" and generic text. No host, requester, account, source address, reason, or item name appears. | PRO-042, IOS-037 |
| E2E-307 | Receive one notification with the phone locked and one with it unlocked. Take a screenshot of each banner and of Notification Center. | Each shows the Roger icon, not a generic placeholder. Keep the screenshots as evidence. An icon lookup through developer tooling does not pass this case. The spike reproduced a placeholder here, so a placeholder is a build defect to fix, not a flaky observation. | IOS-037 |

## 7. Stage 4: secret release (M5)

### 7.1 Vault and vault host

Create a vault named `Rogers E2E` holding two API Credential items, `E2E canary token` and `E2E second token`. Set the `credential` field of each to a fresh value of the form `ROGERS-CANARY-<random>`, and add a one-time password to the first. Give a service account read access to that vault only. Store its token in `e2e/op-token` with mode `0600`.

Write `e2e/vault.json` in the format of [05 section 4](../spec/05-secret-release.md) with the vault's ID. Then start the disposable vault host:

```sh
mkdir -p e2e/vault/principals
cp e2e/sshd/privileged-ca.pub e2e/vault/vault-ca.pub        # the phone CA only; recovery uses the separate administrative account
cp e2e/sshd/revoked.krl e2e/vault/revoked.krl
printf 'example:e2e-vault:rogers-release\n' > e2e/vault/principals/rogers-release
docker build -t rogers-test-vault test/vault
docker run -d --name rogers-vault --network rogers-e2e \
  -p 127.0.0.1:2223:22 \
  -v "$PWD/e2e/vault:/etc/ssh/rogers:ro" \
  -v "$PWD/e2e/vault.json:/etc/rogers-vault/vault.json:ro" \
  -v "$PWD/e2e/op-token:/run/secrets/op-token:ro" \
  rogers-test-vault
```

The image provides the accounts `rogers-vault` (the gate) and `rogers-release` (the release login), the real `op` CLI, `rogers-vault` at `/usr/local/bin/rogers-vault`, and the `sshd` configuration of [05 section 8](../spec/05-secret-release.md). Its entry point copies the mounted token into a `0600` file owned by the gate account and starts `rogers-vault serve`. The container publishes one port, `sshd`'s; the gate itself listens on nothing but its release socket.

Record the vault host's key as in 3.3:

```sh
printf '[127.0.0.1]:2223 %s\n' "$(docker exec rogers-vault cut -d' ' -f1,2 /etc/ssh/ssh_host_ed25519_key.pub)" >> ~/.ssh/known_hosts
```

Find the source address the vault host's `sshd` observes, as in 3.3, by reading the first authentication failure in `docker logs rogers-vault` after `ssh -p 2223 rogers-release@127.0.0.1`. Record it as `<vault-observed-source>`.

### 7.2 Configuration

- Phone policy: add the host `e2e-vault`, kind `vault`, with `principalPrefix` `example:e2e-vault` and `gateCommand` `/usr/local/bin/rogers-vault`, listing `e2e-agent` with `allowedAccounts` `["rogers-release"]` and `allowedSourceCIDRs` `["<vault-observed-source>/32"]`. Rebuild and reinstall the app, and check the new policy digest in Settings.
- `e2e/mint.json`: set `sourceAddresses` for `e2e-vault` to `<vault-observed-source>/32`.
- `e2e/hosts.json`: add `e2e-vault`, kind `vault`, with address `127.0.0.1`, port `2223`, the phone's `caFingerprint`, and the account `rogers-release`.
- `e2e/requesters.json`: give `e2e-agent` access to `e2e-vault` with `accounts` `["rogers-release"]`. Restart the broker.

Record the item IDs printed by E2E-401 as `<item-a>` (the canary token) and `<item-b>`.

### 7.3 Cases

| ID | Steps | Pass when | Covers |
| --- | --- | --- | --- |
| E2E-401 | Run `build/mint --config e2e/mint.json secrets list --reason "E2E list" > e2e/list.json`. Review on the phone and approve. Search the output for both canary values. From the Mac, scan the container's published ports and run `docker exec rogers-vault ss -ltn`. Run `rogers-broker phone list` and open Settings on the phone. Inspect `e2e/policy.json`. | The review is titled **List 1Password item names**, shows the vault host, requester, login user `rogers-release`, source CIDR, and reason, and says that every item name is revealed and no value is released. Approval needs Face ID. `list` prints IDs, names, and categories only. Neither canary value appears. The only listening TCP port in the container is `sshd`'s. The phone shows one CA fingerprint and no second signing key; its transport fingerprint in `phone list` differs from the CA fingerprint. The phone policy contains no vault address. | SEC-004, SEC-006, MNT-009, PRO-045, IOS-005, IOS-036 |
| E2E-402 | Run `build/mint --config e2e/mint.json secrets get <item-a> --name "E2E canary token" --reason "E2E secret" > e2e/out.json`. Review on the phone and approve. | The review is titled **Release 1Password secret** and shows the vault host, requester, the name `E2E canary token`, the item ID, the login user `rogers-release`, the source CIDR, and the reason. It shows no field name or value. Under **Expires**, in a smaller font, is exactly “for cert only. 1P secrets probably remain valid”. Approval needs Face ID, and the feedback afterwards does not say that a secret was released. `e2e/out.json` holds the item with the canary value in `credential` and no one-time-password field. `docker logs rogers-vault` shows the login accepted from `<vault-observed-source>` with `ID rogers:<request-id>`. | IOS-023, IOS-024, IOS-021, SEC-009, SEC-010, SEC-016, MNT-009, PRO-046, SSH-003 |
| E2E-403 | Run `build/mint --config e2e/mint.json cert e2e-vault --item <item-a> --item-name "E2E canary token" --out e2e/itemcert` and approve. With that key and certificate, log in to `rogers-release@127.0.0.1` on port 2223: (a) with no command; (b) with the command `rogers-vault release <item-b> <encoded-name-of-item-b>`; (c) with the commands `sh` and `rogers-vault list`; (d) with `-t`; (e) with `-L 9000:localhost:22`; (f) with no command, a second time. Then try the recovery key and a password against the same account. Wait for the certificate to expire and repeat (a). | (a), (b), (c), and (f) each print item A and nothing else. Item B's canary and the item list never appear. (d) gets no PTY and (e) gets no forwarding. The recovery key and the password are refused. After expiry, (a) gets `Permission denied`. The second successful login in (f) is recorded as the known limit of SEC-011. | PRO-044, SEC-010, SEC-011, SEC-012, SEC-013, SSH-004 |
| E2E-404 | (a) Start `secrets get <item-a>` and deny it with a note. (b) Start `secrets get <item-a>`, and while the review is open rename the item in 1Password; approve. (c) Rename it back. Run `secrets get <item-b> --name "E2E canary token"` and approve it. | (a) No Face ID prompt; `mint` exits `2`, prints the note on standard error, and prints no value; the vault host log shows no login. (b) The phone shows the old name; the release fails with `name-mismatch`; `mint` prints no value and exits non-zero. (c) The phone shows `E2E canary token`; the login prints nothing and reports `name-mismatch`; item B's canary appears nowhere. | SEC-009, SEC-014, SEC-017, PRO-046, IOS-018, IOS-041 |
| E2E-405 | Collect, for the request in E2E-402: the `request.created` and `ssh.certificate.stored` lines from `e2e/audit.jsonl`, the phone history entry, and `docker logs rogers-vault`. Then search for both canary values and their first eight characters in `e2e/state/`, `e2e/audit.jsonl`, the broker's captured stderr, `docker logs rogers-vault`, and Tailscale Serve logs. | The broker lines carry the item ID and no name or value. The phone history holds the item ID and the name shown. The gate log has one `vault.release.completed` line per successful release, one `vault.release.failed` line per refusal, and one `vault.list.completed` line for E2E-401, each with no name or value. The `sshd` line carries the same request ID and serial as the broker's record. No canary match anywhere except `e2e/out.json`. | SEC-018, SEC-019, AUD-013, AUD-017, IOS-031 |

## 8. Stage 5: rotation, revocation, recovery (M6)

| ID | Steps | Pass when | Covers |
| --- | --- | --- | --- |
| E2E-503 | Do this first. Use the separately provisioned recovery account and operator key from setup; for a real deployment, test the actual protected key (for example held in Secretive) or independent console path. Put the phone in Airplane Mode and log in through that recovery path without invoking Rogers. Confirm agents cannot use the recovery credential. | Administrative access succeeds with the phone unavailable, without a second CA being required. | SSH-013 |
| E2E-501 | In the app, replace the CA key (explicit action). Pair again, compare fingerprints, set `caFingerprint` in `e2e/hosts.json` to the new CA, and restart the broker. Append the new CA to `privileged-ca.pub` and reload. Issue and use a certificate from the new CA. Remove the old CA line, add the old CA key to the KRL, reload, and revoke the old enrollment with `phone revoke`. Start a second container from the original files and do not update it. | The new CA issues working certificates while both are trusted. After removal, a certificate from the old CA is refused by the updated container and still accepted by the container that missed the update. `phone list` shows the old enrollment revoked. | SSH-011, BRK-013 |
| E2E-502 | Issue a certificate with `mint cert`. Take its serial from the phone history and revoke it with the KRL commands in [04 section 7](../spec/04-ssh-policy-and-hosts.md). Reload. Try the certificate. | `ssh-keygen -Q` reports the certificate revoked, and login fails although the certificate has not expired. | SSH-012 |
| E2E-504 | Generate a different P-256 key with `ssh-keygen`, name its public key file like the phone's export, and run `ssh-keygen -lf` on it. Do the same with the file the broker saved under `phone-ca/`. | The substituted file is a perfectly valid public key, but its fingerprint visibly differs from the phone's, so the operator rejects it. The broker's saved file matches the phone. Nothing but the comparison with the phone's screen tells the two apart. | SSH-009 |
| E2E-505 | Create an `ssh-keygen` host CA and try to use the phone CA public key in a `@cert-authority` `known_hosts` line for the container. | Documentation and tooling give no path that installs the phone CA as a host CA; the operator guide directs to a separate host CA. | SSH-014 |

Finish with E2E-114.

## 9. Teardown

```sh
tailscale serve reset
docker rm -f rogers-sshd rogers-vault; docker network rm rogers-e2e
ssh-keygen -R '[127.0.0.1]:2222'; ssh-keygen -R '[127.0.0.1]:2223'
rm -rf e2e/ build/
```

Delete the test vault and service account in 1Password, revoke the APNs key if it was created only for this run, and remove the app from the phone. Removing the app does not remove trust from any host that still lists its CA.

## 10. Run record

Copy this table into the run's evidence file and fill it in.

| Field | Value |
| --- | --- |
| Date and commit | |
| Phone model and iOS version | |
| macOS, Swift, Go, OpenSSH, Docker, Tailscale versions; `op` version in the vault host image | |
| Stages run | |
| Cases passed | |
| Cases failed, with observed behavior | |
| Push latency: median and worst | |
| Deviations from this runbook | |

A stage passes only when every case in it passes. A failure is a finding against the specification or the implementation; record which, and do not relax the case.
