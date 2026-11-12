# Device E2E scenario

This runbook exercises Rogers end to end with the developer's own iPhone, a broker on the developer's Mac, and a disposable `sshd` in Docker. It proves what unit and integration tests cannot: Secure Enclave signing, biometric behavior, real OpenSSH authentication, push delivery, and the whole path together.

The scenario has five stages that follow the [milestones](../spec/00-overview.md). Run each stage when its milestone is built. Each case names the requirements it covers.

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

Record the printed public key and fingerprint. The same key is enrolled twice, independently: in the phone policy and, from stage 2, in the broker's `requesters.json`.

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

The image provides the accounts `agent-ops`, `other-user`, and `recovery`, a dispatcher at `/usr/local/bin/rogers-dispatch`, verbose authentication logging, and this configuration:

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

The first field of the output is the source address that `sshd` observes. It is the Docker gateway, not `127.0.0.1`. Record it as `<observed-source>`. This is the point of SSH-003: the source restriction must name what the target sees.

### 3.4 Phone policy

Write `e2e/policy.json` in the format of [PRO-040](../spec/01-protocol.md) with:

- the requester `e2e-agent` and the public key from 3.2;
- the profiles `maintenance-shell` (`permit-pty`, source address required, root-equivalent) and `restart-known-service` (forced command `/usr/local/bin/rogers-dispatch restart-demo`, no extensions, source address required);
- the host `e2e-sshd` with route `docker-local` mapped to `<observed-source>/32` and access entries for `agent-ops` under both profiles with principal `example:e2e-sshd:agent-ops`;
- a second host `e2e-other` with principal `example:e2e-other:agent-ops`, used for wrong-host tests;
- no item-release profile and no vault host until stage 4.

Write `e2e/hosts.json` in the manifest format with the same two hosts, address `127.0.0.1`, port `2222`. Leave `caFingerprint` as a placeholder until E2E-102. Point `offlineManifest` in `e2e/mint.json` at it.

## 4. Stage 1: phone signing with manual exchange (M2)

No broker runs in this stage.

| ID | Steps | Pass when | Covers |
| --- | --- | --- | --- |
| E2E-101 | Run `./build.sh --install`. Then run it with `ROGERS_TEAM_ID` unset. | The app installs and launches on the phone. `codesign --verify` passes and the signed entitlements match the profile. The second run fails with a message naming the missing input. | IOS-002, IOS-003 |
| E2E-102 | In Setup, create the CA key. Open Settings. | The key is created only when you tap the action. The CA fingerprint is shown in `SHA256:` form. There is no private-key export anywhere in the app. Put the fingerprint in `e2e/hosts.json` and add the CA public key to `trustedCAs` in `e2e/mint.json` after E2E-103. | IOS-004, IOS-006 |
| E2E-103 | Export the enrollment bundle by AirDrop to the Mac. Run `rogers-broker bundle verify bundle.json --out e2e/sshd/privileged-ca.pub`. Compare the printed fingerprint with the phone by eye. Then follow the rollout order: `docker exec rogers-sshd sshd -t`; `docker exec rogers-sshd sshd -T -C user=agent-ops,host=e2e-sshd,addr=<observed-source>`; `docker kill -s HUP rogers-sshd`; confirm the recovery login still works. Also display the CA as a QR code on the phone. | Fingerprints match. `sshd -t` succeeds. The effective configuration shows the three directives. The recovery login works after reload. The QR code decodes to the same public key. | IOS-027, PRO-037, SSH-007, SSH-009, SSH-010 |
| E2E-104 | `build/mint --config e2e/mint.json offline request e2e-sshd --account agent-ops --profile maintenance-shell --route docker-local --reason "E2E offline" --out e2e/req.json`. AirDrop the file to the phone and open it in Rogers. Review, approve with Face ID, and share the certificate back. Run `ssh-keygen -L -f` on it. Then `build/mint --config e2e/mint.json offline complete <request-id> <cert-file> -- id`. | `ssh-keygen -L` shows a user certificate, key ID `rogers:<request-id>`, the one principal, `source-address`, `permit-pty`, and a five-minute window that began one minute before approval. `id` prints `agent-ops`. The phone history shows the request as offline, with the same serial. The phone made no network request. | IOS-014, IOS-015, IOS-016, IOS-033, IOS-012, MNT-008, PRO-041, PRO-010 |
| E2E-105 | Repeat the request with a reason containing a right-to-left override and a 256-byte string. Inspect the review screen before approving. | The screen shows host name and ID, account, principal, requester label and fingerprint, profile, permissions, source address, validity and wall-clock expiry, time remaining, and the reason under "Requester-supplied reason". The override is shown as a placeholder. The long reason is truncated and expandable. Approve stays disabled until the root-equivalence acknowledgment is ticked. | IOS-019, IOS-020, IOS-022 |
| E2E-106 | Obtain a certificate for `e2e-other` and try it against the container. Use a valid `e2e-sshd` certificate as `other-user`. Use a valid certificate from a second container on the `rogers-e2e` network. Request route `nonexistent`. Wait six minutes and reuse a certificate. | The wrong-host, wrong-account, wrong-source, and expired attempts all get `Permission denied`. The unknown route is rejected on the phone with no prompt and no certificate. | SSH-008, SSH-003, SSH-001 |
| E2E-107 | Request the `restart-known-service` profile and run `mint ... -- rm -rf /tmp/x`. Then run with no command. | The dispatcher runs `restart-demo` both times. The supplied command is not executed. No PTY is granted. | SSH-004 |
| E2E-110 | Approve two offline requests back to back, the second within five seconds of the first. | Face ID prompts twice. The two certificates have different serials and nonces. | IOS-007, IOS-013 |
| E2E-111 | Start an approval and cancel the Face ID prompt. Check history. Then lock the phone during a review, unlock, and approve. | Cancelling produces no certificate; history shows no signed artifact for that request; the review returns to its pre-approval state. After unlock, approval still requires Face ID. | IOS-007, IOS-015 |
| E2E-112 | Record the CA fingerprint. Force-quit and relaunch. Restart the phone. Run `./build.sh --install` again with a higher build number. | The fingerprint is unchanged each time, and a new request can be approved after each. History is intact. | IOS-004, IOS-031 |
| E2E-113 | Fail Face ID until the phone reports biometric lockout, then try to approve. Unlock the phone with the passcode and try again. | During lockout the app reports lockout, offers no passcode fallback for signing, and issues nothing. After the passcode unlock, approval works. | IOS-008 |
| E2E-114 | Run last, after stage 5. Add an alternate appearance in Face ID settings. Try to approve. | The app enters the "key invalidated" state, calls it invalidation, refuses approvals with that key, and offers to enroll a new key. The old fingerprint is still trusted by the container until the operator removes it. | IOS-008, SSH-011 |

## 5. Stage 2: broker and online issuance (M3)

### 5.1 Start the broker

Write `e2e/broker.json` with `stateDir` and `configDir` under `e2e/`, `listen` `127.0.0.1:8443`, APNs disabled, and the audit directory `e2e/audit`. Write `e2e/requesters.json` with `e2e-agent`, the public key from 3.2, and discovery and request permission for `e2e-sshd`. Add a second requester, `e2e-stranger`, with its own key, that the phone policy does not list.

```sh
go build -tags faultinject -o build/rogers-broker ./cmd/rogers-broker
tailscale serve --bg http://127.0.0.1:8443
tailscale serve status            # note the https://<machine>.<tailnet>.ts.net origin
build/rogers-broker serve --config e2e/broker.json
```

Set `advertisedOrigin` in `e2e/broker.json` and `brokerUrl` in `e2e/mint.json` to that origin.

### 5.2 Cases

| ID | Steps | Pass when | Covers |
| --- | --- | --- | --- |
| E2E-201 | Run `build/rogers-broker pair --png e2e/pair.png`. Scan the terminal QR code with the app. Repeat using the PNG from Photos, and again by typing the URL. Try a QR code holding an `http://` URL and one with an extra member. | The app shows the broker origin and saves it only after confirmation. All three input methods work. Both malformed codes are rejected with a reason. | IOS-025, BRK-011, PRO-036 |
| E2E-202 | Let the app register. Read the `pair` output. Before granting, open the queue. Run the printed `phone grant` command after comparing fingerprints. Run `pair` again and register again from the same phone. | The broker prints the saved key path, the CA fingerprint, and the host and manifest instructions. The saved `.pub` equals the phone's CA key. Before the grant the app shows "Waiting for operator to grant access" and cannot list approvals. After the grant it becomes active. The repeat registration returns the existing record and changes nothing. | IOS-026, BRK-012, BRK-013, PRO-026 |
| E2E-203 | Run `build/mint --config e2e/mint.json ssh e2e-sshd --account agent-ops --profile maintenance-shell --route docker-local --reason "E2E online" -- id` with the app open on the queue. Approve. | The request appears within five seconds without a push. After approval `id` prints `agent-ops` and `mint` exits `0`. The key directory is gone afterwards. `ps` during the run shows `ssh` with `IdentitiesOnly=yes`, `ControlMaster=no`, and `ControlPath=none`. | IOS-029, MNT-004, MNT-005, MNT-006, MNT-007, BRK-016 |
| E2E-204 | Repeat and tap Deny. | No Face ID prompt. `mint` exits `2` promptly. The container log shows no authentication. | IOS-018, MNT-011 |
| E2E-205 | (a) Create a request with `--timeout 30s`, open the review, wait 40 seconds, tap Approve. (b) Create another, open the review, turn on Airplane Mode, approve with Face ID, wait for the deadline, turn Airplane Mode off. | (a) The app refuses without a Face ID prompt and says the request expired. (b) The app shows the certificate as signed but not accepted by the broker, states that it stays valid until its expiry, and names revocation. `mint` exits `3`. The broker stored no artifact. | IOS-012, IOS-021, PRO-029 |
| E2E-206 | Restart the broker with `ROGERS_FAULT=result.after-commit.drop-response:1`. Run a request and approve it. | The app's first upload fails and its retry succeeds without a second Face ID prompt. The broker holds one artifact. Phone history shows one serial. `mint` receives that certificate. | IOS-017, PRO-029 |
| E2E-207 | Point the app at `https://<tailscale-ip>` (certificate name mismatch). Then run `go run ./internal/testutil/redirector` behind a second `tailscale serve` port and point the app at it. | The app refuses both: a TLS error for the first, a refused redirect for the second. It sends no signed request body to the redirect target. | IOS-028, PRO-016 |
| E2E-208 | Run a request with `--config e2e/mint-stranger.json`, the requester the phone policy does not list. | The review shows "Unknown requester" and offers only Deny. `mint` exits `2`. | IOS-010 |
| E2E-209 | Start a request, tap Approve, and while the Face ID prompt is showing press Ctrl-C in `mint`. Complete Face ID. | `mint` sends a cancel and exits `3`. The app's upload is refused as cancelled, and the app reports a signed, undelivered certificate. | MNT-010, PRO-023, IOS-021 |
| E2E-210 | Restart the broker with `ROGERS_FAULT=result.after-commit.crash:1`. Run a request and approve it. When the broker exits, start it again normally. | After restart the app's retry returns success, `mint` recovers by polling the same request ID and logs in, and the audit file has one `ssh.certificate.stored` event for the request. | BRK-022, MNT-004 |
| E2E-211 | For the request in E2E-203, collect: the `request.created`, `ssh.certificate.stored`, and `ssh.certificate.retrieved` lines from `e2e/audit/`; the phone history entry; `docker logs rogers-sshd`. | The request ID, CA fingerprint, serial, and leaf fingerprint agree across all three. The `sshd` line shows `ID rogers:<request-id> (serial <n>) CA ECDSA SHA256:<fingerprint>`. No source records the command that ran. Audit lines contain no reason or label. | AUD-017, IOS-031, AUD-003, AUD-014 |
| E2E-212 | Create two identical requests at once. Then create seven in a minute. | Both pending requests are flagged as possible duplicates and each needs its own approval. The seventh creation is rate-limited. | IOS-020, BRK-019 |
| E2E-213 | Set the largest Dynamic Type size and walk every screen with VoiceOver. Watch the device log in Console while approving a request with a distinctive reason. | All content is reachable and readable; Approve and Deny are announced distinctly. The log contains the request ID and no reason, label, signature, or token. | IOS-035, IOS-034 |
| E2E-214 | Remove the `[127.0.0.1]:2222` line from `~/.ssh/known_hosts` and run the request of E2E-203; approve it, and answer `no` when `ssh` asks whether to trust the unknown host. Then record a different key for that address (`ssh-keygen -t ed25519 -N '' -f e2e/wrong_host`) and run it again. Restore the correct line. | In the first run the prompt comes from `ssh` and `mint` does not answer it. Both runs fail with a host-key error after the certificate is issued and before authentication. `mint` exits with the status of `ssh` and prints no session output. `docker logs rogers-sshd` shows no accepted login for either request. After the line is restored, a new request logs in. | MNT-006 |
| E2E-250 | Milestone M5. Copy `e2e/policy.json`, add a host, raise `policyVersion`, and run `rogers-broker policy digest`. Share the file to the phone and import it. Then try to import the original, lower-version file. | The phone shows the same digest and a summary naming the added host, and activates the policy only after Face ID. The lower-version import is refused. Settings shows the new version and digest. | IOS-032, PRO-040 |

## 6. Stage 3: push notifications (M4)

Set `ROGERS_APNS_ENVIRONMENT=development`, rebuild and install, and enable APNs in `e2e/broker.json` with your own team ID, key ID, and `.p8` path. Allow notifications when the app asks.

| ID | Steps | Pass when | Covers |
| --- | --- | --- | --- |
| E2E-301 | With the phone locked, run ten requests one minute apart. Tap each notification and approve. Record the time from `mint` start to notification. | Each notification arrives and opens the queue, which then fetches from the broker. Tapping never approves. Report the median and worst latency. | IOS-030, BRK-020 |
| E2E-302 | Deny notification permission in Settings and run a request. | No notification appears. Opening the app shows the request. | IOS-030, BRK-021 |
| E2E-303 | Turn on a Focus that silences Rogers and run a request. | Record whether and when the notification surfaces. The request is present when the app is opened. | IOS-030 |
| E2E-304 | Corrupt the stored device token with `sqlite3 e2e/state/rogers.db` and run a request. Then relaunch the app. | The broker log shows the token marked invalid after APNs rejects it. The request stays discoverable. After relaunch the app uploads a fresh token and the next push arrives. | BRK-020, BRK-021, PRO-027 |
| E2E-305 | Force-quit the app and disconnect Tailscale on the phone. Run a request and tap the notification. Reconnect Tailscale. Separately, hold the phone in Airplane Mode through a request's push and open the app afterwards. | The push arrives without the overlay. The app reports that it cannot reach the broker and approves nothing. After reconnecting, the request loads. A missed push leaves the request discoverable until it expires. | BRK-021, IOS-029 |
| E2E-306 | Read a notification on the lock screen. | It shows only "Rogers" and generic text. No host, requester, reason, or item name appears. | PRO-042 |

## 7. Stage 4: secret release (M6)

### 7.1 Vault and vault host

Create a vault named `Rogers E2E` holding two API Credential items, `E2E canary token` and `E2E second token`. Set the `credential` field of each to a fresh value of the form `ROGERS-CANARY-<random>`, and add a one-time password to the first. Give a service account read access to that vault only. Store its token in `e2e/op-token` with mode `0600`.

Write `e2e/vault.json` in the format of [05 section 4](../spec/05-secret-release.md) with the vault's ID and `listen` `0.0.0.0:8444`. Then start the disposable vault host:

```sh
mkdir -p e2e/vault/principals
cp e2e/sshd/privileged-ca.pub e2e/vault/vault-ca.pub        # the phone CA only, not the recovery CA
cp e2e/sshd/revoked.krl e2e/vault/revoked.krl
printf 'example:e2e-vault:rogers-release\n' > e2e/vault/principals/rogers-release
docker build -t rogers-test-vault test/vault
docker run -d --name rogers-vault --network rogers-e2e \
  -p 127.0.0.1:2223:22 -p 127.0.0.1:8444:8444 \
  -v "$PWD/e2e/vault:/etc/ssh/rogers:ro" \
  -v "$PWD/e2e/vault.json:/etc/rogers-vault/vault.json:ro" \
  -v "$PWD/e2e/op-token:/run/secrets/op-token:ro" \
  rogers-test-vault
tailscale serve --bg --https=8444 http://127.0.0.1:8444
```

The image provides the accounts `rogers-vault` (the gate) and `rogers-release` (the release login), the real `op` CLI, `rogers-vault` at `/usr/local/bin/rogers-vault`, and the `sshd` configuration of [05 section 8](../spec/05-secret-release.md). Its entry point copies the mounted token into a `0600` file owned by the gate account and starts `rogers-vault serve --allow-non-loopback`. The gate listens on all interfaces only inside the container; Docker publishes it on the Mac's loopback address.

Record the vault host's key as in 3.3:

```sh
printf '[127.0.0.1]:2223 %s\n' "$(docker exec rogers-vault cut -d' ' -f1,2 /etc/ssh/ssh_host_ed25519_key.pub)" >> ~/.ssh/known_hosts
```

Find the source address the vault host's `sshd` observes, as in 3.3, by reading the first authentication failure in `docker logs rogers-vault` after `ssh -p 2223 rogers-release@127.0.0.1`. Record it as `<vault-observed-source>`.

### 7.2 Configuration

- Phone policy: add the profile `item-release` (forced command `/usr/local/bin/rogers-vault release`, `itemParameter` true, no extensions, validity 60 seconds, source address required) and the host `e2e-vault` with route `docker-local` mapped to `<vault-observed-source>/32` and one access entry for `rogers-release` with principal `example:e2e-vault:rogers-release`. Raise the version and import the policy.
- `e2e/hosts.json`: add `e2e-vault` with address `127.0.0.1`, port `2223`, the phone's `caFingerprint`, the access entry, and `vault.metadataUrl` set to the `https://<machine>.<tailnet>.ts.net:8444` origin.
- `e2e/requesters.json`: give `e2e-agent` discovery and request permission for `e2e-vault`. Reload the broker with `SIGHUP`.

Record the item IDs printed by E2E-401 as `<item-a>` (the canary token) and `<item-b>`.

### 7.3 Cases

| ID | Steps | Pass when | Covers |
| --- | --- | --- | --- |
| E2E-401 | Run `build/mint --config e2e/mint.json secrets list`. Fetch the same list with `curl` from the metadata origin and search it for both canary values. Run `rogers-broker phone list` and open Settings on the phone. Inspect the imported phone policy file. | `list` prints IDs, names, and categories only. Neither canary value appears in the response. The phone shows one CA fingerprint and no second signing key; its transport fingerprint in `phone list` differs from the CA fingerprint. The phone policy contains no vault address. | SEC-006, SEC-007, MNT-009, PRO-045, IOS-005 |
| E2E-402 | Run `build/mint --config e2e/mint.json secrets get <item-a> --reason "E2E secret" > e2e/out.json`. Review on the phone and approve. | The review is titled **Release 1Password secret** and shows the vault host, requester, the name `E2E canary token`, the item ID, and the reason. It shows no field name or value. Under **Expires**, in a smaller font, is exactly “for cert only. 1P secrets probably remain valid”. Approval needs Face ID. `e2e/out.json` holds the item with the canary value in `credential` and no one-time-password field. `docker logs rogers-vault` shows the login accepted from `<vault-observed-source>` with `ID rogers:<request-id>`. | IOS-023, IOS-024, SEC-009, SEC-010, SEC-016, MNT-009, PRO-046, SSH-003 |
| E2E-403 | Run `build/mint --config e2e/mint.json cert e2e-vault --item <item-a> --out e2e/itemcert` and approve. With that key and certificate, log in to `rogers-release@127.0.0.1` on port 2223: (a) with no command; (b) with the command `rogers-vault release <item-b> <encoded-name-of-item-b>`; (c) with the command `sh`; (d) with `-t`; (e) with `-L 9000:localhost:22`; (f) with no command, a second time. Then try the recovery key and a password against the same account. Wait for the certificate to expire and repeat (a). | (a), (b), (c), and (f) each print item A and nothing else. Item B's canary never appears. (d) gets no PTY and (e) gets no forwarding. The recovery key and the password are refused. After expiry, (a) gets `Permission denied`. The second successful login in (f) is recorded as the known limit of SEC-011. | PRO-044, SEC-010, SEC-011, SEC-012, SEC-013, SSH-004 |
| E2E-404 | (a) Start `secrets get <item-a>` and deny it. (b) Start `secrets get <item-a>`, and while the review is open rename the item in 1Password; approve. (c) Rename it back. With a small script, submit a request for `<item-b>` that carries the name `E2E canary token`; approve it and log in. | (a) No Face ID prompt; `mint` exits `2`; the vault host log shows no login. (b) The phone shows the old name; the release fails with `name-mismatch`; `mint` prints no value and exits non-zero. (c) The phone shows `E2E canary token`; the login prints nothing and reports `name-mismatch`; item B's canary appears nowhere. | SEC-009, SEC-014, SEC-017, PRO-046, IOS-018 |
| E2E-405 | Collect, for the request in E2E-402: the `request.created` and `ssh.certificate.stored` lines from `e2e/audit/`, the phone history entry, and `docker logs rogers-vault`. Then search for both canary values and their first eight characters in `e2e/state/`, `e2e/audit/`, the broker's captured stderr, `docker logs rogers-vault`, and Tailscale Serve logs. | The broker lines carry the item ID and no name or value. The phone history holds the item ID and the name shown. The gate log has one `vault.release.completed` line per successful login and one `vault.release.failed` line per refusal, each with the item ID and no name or value. The `sshd` line carries the same request ID and serial as the broker's record. No canary match anywhere except `e2e/out.json`. | SEC-018, SEC-019, AUD-013, AUD-017, IOS-031 |

## 8. Stage 5: rotation, revocation, recovery (M7)

| ID | Steps | Pass when | Covers |
| --- | --- | --- | --- |
| E2E-503 | Do this first. Create a recovery CA with `ssh-keygen` on separate media, append its public key to `privileged-ca.pub`, reload, and sign a leaf for `example:e2e-sshd:agent-ops`. Put the phone in Airplane Mode and log in with the recovery certificate. | Login succeeds with the phone unavailable. | SSH-013 |
| E2E-501 | In the app, replace the CA key (explicit action). Pair again and grant the new enrollment. Append the new CA to `privileged-ca.pub` and reload. Issue and use a certificate from the new CA. Remove the old CA line, add the old CA key to the KRL, reload, and revoke the old enrollment with `phone revoke`. Start a second container from the original files and do not update it. | The new CA issues working certificates while both are trusted. After removal, a certificate from the old CA is refused by the updated container and still accepted by the container that missed the update. `phone list` shows the old enrollment revoked. | SSH-011, BRK-013 |
| E2E-502 | Issue a certificate with `mint cert`. Take its serial from the phone history and revoke it with the KRL commands in [04 section 7](../spec/04-ssh-policy-and-hosts.md). Reload. Try the certificate. | `ssh-keygen -Q` reports the certificate revoked, and login fails although the certificate has not expired. | SSH-012 |
| E2E-504 | Edit a copy of the enrollment bundle to hold a different public key and run `bundle verify`. Then build a self-consistent bundle from a different key and compare its fingerprint with the phone. | The tampered bundle fails verification. The substituted bundle verifies but its fingerprint visibly differs from the phone's, so the operator rejects it. | SSH-009, PRO-037 |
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
