# Roger threat model

| | |
| --- | --- |
| Date | 2026-12-08 |
| Repository revision | `222edb8` |
| Status | Architectural assessment with a static code review. It is not a penetration test, a deployment audit or a physical-device observation. |
| Applies to | Roger as any operator would deploy it. Nothing here describes a particular installation. |
| Source of record | `tm` project `8ec348fc-42fa-45fc-92a2-409d53c7133d`, project revision 366, model revision 635, assessment 2, code hunt 49. This file is generated from records tagged `[generic]`; edit the records, not this file. |
| Diagram | [Data-flow diagram](threat-model-dfd.svg) |

## 1. Summary

Roger lets an agent ask for SSH access, a sudo window, 1Password values or (experimentally) an AWS session, and gives the decision to one person holding one iPhone. The signing keys stay in the phone's Secure Enclave, the phone verifies each signed request itself, and the broker only relays. What Roger does not do is limit what an approved credential is used for, protect a value after it is released, or defend against code already running inside the phone app. Those limits, and what the operator must supply around Roger, are the substance of this document. See the [architecture](architecture.md) for the components.

| Rating | Threats |
| --- | ---: |
| High | 0 |
| Medium | 8 |
| Low | 6 |
| Held as open questions | 2 |

Implementation findings from the code review are tracked in the [issue tracker](../issues/README.md), not in this document. The two rated medium are [#0076](../issues/0076-bug-med-new-review-swap-under-operator.md) (a different request can take over the review screen) and [#0077](../issues/0077-bug-med-new-undecodable-input-blocks-phone-queue.md) (one undecodable item stops the phone's approval queue).

Ratings follow one rule. Start from likelihood and exposure: high likelihood gives high when the entry point is exposed to an external party and medium otherwise; medium likelihood gives medium when exposed and low otherwise; low likelihood gives low. Raise one step when secret data is at stake and lower one step for an observed control that addresses the weakness directly.

## 2. System and trust boundaries

![Roger data-flow diagram](threat-model-dfd.svg)

### Trust boundaries

| Boundary | Description |
| --- | --- |
| `agent-machine` | Machine where the agent runs and the Roger requester CLI is installed and enrolled. Privilege tier is a provisional inference: the agent is the party whose access Roger gates. |
| `broker-host` | Host where the operator runs the broker and its HTTPS front end. The broker listens on loopback plain HTTP under a dedicated unprivileged service account with an owner-only state directory; a TLS-terminating reverse proxy on the same host publishes the advertised origin. The installation guides recommend a private tailnet endpoint (Tailscale Serve or a tsnsrv sidecar) with the tailnet policy restricted to trusted phones and requesters before the first phone pairs, and Funnel disabled. Who can reach the origin is decided by that network policy, outside Roger. Privilege tier is a provisional inference. |
| `operator-iphone` | The operator's paired physical iPhone. Secure Enclave custody and biometrics protect key use in the genuine app; holds the SSH CA and vault tokens. |
| `ssh-target-host` | A host whose sshd is configured to trust the Roger CA with principals, source CIDRs and certificate expiry. Privilege tier is a provisional inference. |
| `sudo-root-domain` | Root-privileged Roger sudo components on the macOS agent machine: the PAM module loaded by sudo, the supervisor and the root proof helper, with their root-only socket directory and root-owned configuration and bundle. Unprivileged agent, requester-worker and callback roles sit outside it. |

### Elements

| Element | Kind | Boundary | Description |
| --- | --- | --- | --- |
| `requester-cli` | process | `agent-machine` | Roger requester CLI (Go, cmd/roger). Submits signed intent to the broker, retrieves its own results, hands certificates and leaf keys to native OpenSSH, and passes released secret values or AWS session credentials to one named command. Trusts the broker to relay the phone's response faithfully. |
| `agent` | person or external service | `agent-machine` | The agent (for example an AI coding agent) running on the agent machine that invokes the requester CLI to obtain SSH access, sudo authentication or secrets. |
| `requester-ssh-credentials` | data store | `agent-machine` | Per-alias private credential directory on the agent machine where roger ssh-config refresh publishes the leaf private key and certificate (staged generation behind a stable link), plus Roger's private known-hosts file pinning each host ID. Native OpenSSH authenticates with these files until the signed expiry. |
| `sudo-requester-worker` | process | `agent-machine` | Dedicated unprivileged requester started by the supervisor under its own UID/GID (for example _roger_request) with supplementary groups removed. Creates an in-memory Ed25519 leaf, submits the sudo-auth request to the broker with its enrolled identity, then uses the per-attempt certificate with an in-process SSH client over IPv4 loopback against a pinned host key. Reads no OpenSSH configuration and keeps no certificate cache. |
| `loopback-sshd-callback` | process | `agent-machine` | Dedicated sshd listener bound to 127.0.0.1 admitting only the callback account with certificate authentication for the single principal <hostId>:sudo-auth:<callbackAccount>, plus the fixed forced callback (roger-callback-shell then roger-pam callback) running as the callback account. Reads the public certificate from SSH_USER_AUTH and invokes the proof helper with sudo -n. |
| `requester-profile` | data store | `agent-machine` | Requester profile on the agent machine: owner-only config (broker origin, requester ID, sshTargets, known-hosts pins) and the Ed25519 identity key in a 0600 file inside a 0700 directory, plus the private runtime directory holding per-request leaf keys, signed requests and certificates until signed validity ends. The CLI selects the profile from --config, else XDG_CONFIG_HOME/roger/roger.json (or ~/.config when that variable is unset or relative), else ~/.roger/roger.json; the known-hosts file defaults to the selected profile's directory. |
| `broker` | process | `broker-host` | Roger broker (Go, cmd/roger-broker): authenticated HTTPS mailbox. Controls HTTP authentication, queue limits, active enrollment, deadlines, result ownership, push hints and durable retry. Sees request metadata; must never hold provider credentials or open sealed secrets. |
| `tls-reverse-proxy` | process | `broker-host` | TLS-terminating front end for the broker, supplied by the operator on the broker host: Tailscale Serve, a tsnsrv sidecar with its own tailnet node, or another private HTTPS reverse proxy forwarding to the broker's loopback listener. It sees all request and response bodies in plaintext (sealed results stay sealed; signed requests and metadata are readable), and its network policy decides who can reach the broker origin. |
| `broker-state` | data store | `broker-host` | Broker state directory (0700, files 0600) under a dedicated service account: SQLite database in WAL mode (paired phone transport key and CA fingerprint, requester enrollments and revocations, immutable request bodies, stored certificates, sealed results until expiry, denial codes and notes, APNs device token, audit sequence) and saved phone CA public key files. The broker refuses to start if these are group- or other-accessible. |
| `broker-config` | data store | `broker-host` | Owner-only broker configuration and, when push is enabled, the private APNs provider key file read once at startup. The APNs credential grants no signing or approval authority. |
| `iphone-app` | process | `operator-iphone` | Roger iPhone app (Swift). Polls the broker, verifies signed requester intent against its local registry of approved requester keys, shows the request for review with fresh biometrics, and performs the approved operation: signs SSH certificates with the CA, reads 1Password and HPKE-seals the result, or (experimental) obtains a 15-minute AWS role session from IAM Roles Anywhere with a phone-held certificate and seals the credentials. Built from source and development-signed by each operator. |
| `phone-secure-enclave-keys` | data store | `operator-iphone` | Secure Enclave P-256 keys in the app's sole keychain access group: the SSH CA key (WhenUnlockedThisDeviceOnly, privateKeyUsage + biometryCurrentSet), the transport key (AfterFirstUnlockThisDeviceOnly, privateKeyUsage only, signs HTTP requests) and one token key per enrolled vault token generation (biometryCurrentSet) that decrypts the wrapped 1Password service-account token. Private keys never leave the enclave; no export. |
| `phone-app-storage` | data store | `operator-iphone` | Roger's protected Application Support data on the phone: origin-scoped requester registry (approved, denied and revoked requester keys), wrapped vault tokens and vault entry records, broker settings, durable decision history (certificates, serials, denial notes, sealed-result digests) and pending signed artifacts or sealed results awaiting broker acknowledgment. Written atomically with complete file protection and excluded from backup. |
| `target-sshd` | person or external service | `ssh-target-host` | OpenSSH server on a target host. Verifies the configured Roger CA, principals, source CIDRs and certificate expiry; the client verifies its host key. |
| `host-ssh-trust-files` | data store | `ssh-target-host` | Root-owned sshd trust and policy files on the target: TrustedUserCAKeys (phone CA public key), AuthorizedPrincipalsFile per account (host-qualified principals) and RevokedKeys KRL. Managed by the operator independently of Roger. |
| `sudo-pam-supervisor` | process | `sudo-root-domain` | pam_roger.so loaded by sudo plus the short-lived root supervisor (roger-pam) it spawns by absolute path after verifying the root-owned bundle chain and embedded helper SHA-256. Checks the authentication subject and invoking user against the configured agent UID, sets a monotonic deadline, creates a root-only socket for a random request ID, pins the intent digest and public leaf, and returns success only after a matching root-peer proof and its own requester's successful SSH exit. |
| `sudo-proof-helper` | process | `sudo-root-domain` | Root proof entry point (roger-pam with empty arguments, granted NOPASSWD to the callback account). Treats the certificate and all callback-supplied data as untrusted, validates the certificate against the locally pinned phone CA, sudo principal and time window, then opens the root-only socket named by the signed request ID and presents the proof. |
| `roger-pam-host-state` | data store | `sudo-root-domain` | Root-controlled sudo integration state on the Mac: /private/etc/roger-pam/config.json (broker origin, requester ID, host ID, agent, service accounts, loopback port, pinned phone CA and listener host key), the requester-owned identity file under root-owned parents, the root-only run socket directory /private/var/db/roger-pam/run, the bounded root-only diagnostic log, and the staged root-owned executable bundle. |
| `sudo-host-policy` | data store | `sudo-root-domain` | Host policy routing the agent's sudo authentication to Roger: /etc/pam.d/roger-sudo, sudoers Defaults for the agent (pam_service, timestamp_type=tty, timestamp_timeout=5, passwd_tries=1, noninteractive_auth), the agent command allowlist, the callback account's NOPASSWD proof grant, and the loopback sshd configuration and principals file. Rendered by the nix-darwin module or staged manually. |
| `operator` | person or external service | none | The single human operator who owns the installation, reviews each request on the phone and approves with biometrics. |
| `onepassword-service` | person or external service | none | 1Password provider from which the phone reads approved items using enrolled vault tokens. |
| `apple-push-service` | person or external service | none | Apple Push Notification service. The broker, when push sending is configured, sends alert hints using the device token the phone uploaded. Notifications only open the app; they never approve or deny, and the app discovers work by polling without them. |
| `aws-iam-service` | person or external service | none | AWS services used by the experimental AWS workflow: IAM Roles Anywhere, which returns a short-lived role session to a caller presenting a certificate under the enrolled trust anchor, and IAM Identity Center, used only on the phone during enrollment or recovery to replace that trust anchor. AWS enforces the role, session policy and duration; Roger cannot see or revoke sessions already issued. |

### Data flows

Numbers match the diagram. The diagram draws requester and phone traffic through the TLS reverse proxy, which is the path it takes; the model records those flows against the broker.

| No. | Flow | Between | Protocol | Authenticated | Encrypted | Data carried |
| ---: | --- | --- | --- | --- | --- | --- |
| 1 | `agent-invokes-requester` | `requester-cli`, `agent` | local process invocation | not established | not established | `agent-command`, `released-secret-values`, `aws-session-credentials` |
| 2 | `requester-broker-mailbox` | `requester-cli`, `broker` | HTTPS | yes | yes | `signed-request`, `ssh-certificate`, `sealed-result`, `enrollment-proposal` |
| 3 | `proxy-forwards-to-broker` | `broker`, `tls-reverse-proxy` | plain HTTP on loopback | no | no | `signed-request`, `ssh-certificate`, `sealed-result`, `enrollment-proposal`, `phone-registration` |
| 4 | `phone-broker-mailbox` | `broker`, `iphone-app` | HTTPS | yes | yes | `signed-request`, `ssh-certificate`, `sealed-result`, `sudo-profile-certificate`, `enrollment-proposal`, `phone-registration` |
| 5 | `operator-approval` | `iphone-app`, `operator` | on-device UI with biometrics | yes | not established | `approval-review`, `approval-review` |
| 6 | `phone-enclave-key-use` | `iphone-app`, `phone-secure-enclave-keys` | Security framework / Secure Enclave key operations | yes | not established | `phone-ca-signing`, `transport-signature`, `aws-device-certificate` |
| 7 | `phone-local-state` | `iphone-app`, `phone-app-storage` | local file and keychain storage with complete file protection | not established | yes | `ssh-certificate`, `sealed-result`, `wrapped-vault-token`, `wrapped-vault-token`, `requester-registry`, `requester-registry`, `decision-history` |
| 8 | `phone-provider-read` | `iphone-app`, `onepassword-service` | HTTPS from the embedded 1Password SDK core's HTTP import, default TLS evaluation, host allowlist *.1password.com/.ca/.eu, no redirects | yes | yes | `provider-read` |
| 9 | `phone-aws-session` | `iphone-app`, `aws-iam-service` | HTTPS to IAM Roles Anywhere CreateSession, signed with the phone-held certificate; HTTPS to Identity Center and Roles Anywhere management during enrollment | yes | yes | `aws-session-credentials`, `aws-device-certificate` |
| 10 | `broker-push-hint` | `broker`, `apple-push-service` | APNs provider API (details not yet established from sources) | not established | not established | `push-hint` |
| 11 | `push-delivery` | `iphone-app`, `apple-push-service` | APNs | not established | not established | `push-hint` |
| 12 | `requester-ssh-login` | `requester-cli`, `target-sshd` | SSH (native OpenSSH) | yes | yes | `ssh-login-credential` |
| 13 | `sshd-reads-host-trust` | `target-sshd`, `host-ssh-trust-files` | local root-owned files | not established | not established | `ssh-certificate` |
| 14 | `agent-sudo-attempt` | `agent`, `sudo-pam-supervisor` | sudo PAM authentication (local) | yes | no | `sudo-auth-attempt`, `sudo-auth-result` |
| 15 | `supervisor-runs-worker` | `sudo-pam-supervisor`, `sudo-requester-worker` | local child process under dedicated UID | yes | no | `sudo-auth-attempt`, `sudo-pinned-intent` |
| 16 | `sudo-worker-broker-mailbox` | `broker`, `sudo-requester-worker` | HTTPS | yes | yes | `signed-request`, `sudo-profile-certificate` |
| 17 | `worker-loopback-ssh` | `sudo-requester-worker`, `loopback-sshd-callback` | SSH over IPv4 loopback, pinned host key, per-attempt certificate | yes | yes | `sudo-profile-certificate` |
| 18 | `callback-invokes-proof` | `loopback-sshd-callback`, `sudo-proof-helper` | sudo -n exec of roger-pam with empty arguments | yes | no | `sudo-profile-certificate` |
| 19 | `proof-to-supervisor` | `sudo-pam-supervisor`, `sudo-proof-helper` | root-only Unix socket named by request ID, root peer check | yes | no | `root-peer-proof` |
| 20 | `supervisor-reads-pam-config` | `sudo-pam-supervisor`, `roger-pam-host-state` | local file read | not established | no | `roger-pam-config` |
| 20 | `proof-reads-pam-config` | `sudo-proof-helper`, `roger-pam-host-state` | local file read | not established | no | `roger-pam-config` |
| 21 | `broker-durable-state` | `broker`, `broker-state` | SQLite (WAL) and local files | not established | not established | `ssh-certificate`, `sealed-result`, `broker-request-records`, `broker-request-records` |
| 21 | `broker-reads-config` | `broker`, `broker-config` | local file read at startup | not established | not established | `apns-provider-key` |
| 22 | `requester-profile-access` | `requester-cli`, `requester-profile` | local owner-only files | not established | not established | `ssh-certificate`, `requester-identity-key`, `requester-identity-key` |
| 22 | `requester-publishes-ssh-credentials` | `requester-cli`, `requester-ssh-credentials` | local owner-only files, atomic generation switch | not established | not established | `ssh-login-credential` |

## 3. Data

| Data item | Classification | Held by | Description |
| --- | --- | --- | --- |
| `sealed-result` | secret | `iphone-app` | HPKE ciphertext of a 1Password item projection (or AWS result) sealed by the phone to the requester's one-time key; the broker stores and retries ciphertext only. |
| `provider-read` | secret | `onepassword-service` | Approved 1Password read authorised by an enrolled vault token, and the plaintext item returned to the phone. |
| `ssh-login-credential` | secret | `requester-cli` | Certificate and leaf private key presented by native OpenSSH to the target sshd; follows host trust and the original signed validity. |
| `phone-ca-signing` | secret | `iphone-app` | Use of the Secure Enclave SSH CA private key to sign one certificate prefix, gated by a fresh biometric LAContext with zero reuse and no passcode fallback. |
| `wrapped-vault-token` | secret | `iphone-app` | 1Password service-account token for one vault entry and generation, stored only as ciphertext under its Secure Enclave token key and unwrapped after fresh biometrics for an approved read. |
| `released-secret-values` | secret | `requester-cli` | Plaintext 1Password item projection (ID, name, category, notes and every field value except one-time passwords) after the requester opens the sealed result. roger secrets exec binds chosen fields into the environment or private files of one command and redacts values of 8 bytes or more from its output. Values stay valid until rotated upstream. |
| `requester-identity-key` | secret | `requester-cli` | Requester's long-lived Ed25519 identity private key. Signs HTTP authentication and every request intent; once its fingerprint is approved on the phone it can ask for any SSH target or enrolled vault. Stored as a plain owner-only file readable by the agent's OS user. |
| `apns-provider-key` | secret | `broker` | Operator's APNs ES256 provider key, team ID and key ID used by the broker to send alert pushes. |
| `aws-session-credentials` | secret | `aws-iam-service` | Temporary AWS credentials (access key ID, secret access key, session token, expiry) for the one role an accepted profile names, returned to the phone by Roles Anywhere after an approved request and sealed to the requester. Valid until their own expiry (900 seconds requested) whatever happens to the request. |
| `aws-device-certificate` | secret | `iphone-app` | The phone's AWS identity for one enrolled profile: Secure Enclave P-256 CA and authentication keys (fresh biometrics for signing, no export) and the certificates built from them. The CA certificate is the Roles Anywhere trust anchor's whole bundle; the leaf signs each CreateSession request. Separate from the SSH CA, transport and vault token keys. |
| `agent-command` | internal | `agent` | Command-line request from the agent: SSH target and account, sudo authentication, or a 1Password item to release to a command. |
| `signed-request` | internal | `requester-cli` | Requester-signed intent (SSH target ID and account, sudo profile, or vault item ID and claimed name) submitted to the broker and verified by the phone. The broker sees its metadata. |
| `approval-review` | internal | `operator` | Request details shown to the operator and the operator's approve or deny decision with fresh biometrics. |
| `ssh-certificate` | internal | `iphone-app` | Short-lived SSH user certificate signed by the phone-held Roger CA; principal determined solely by the signed target ID and account. Relayed through the broker to the owning requester. |
| `sudo-auth-attempt` | internal | `agent` | A pending local sudo authentication for the agent account: PAM subject, invoking user and terminal, bounded by the supervisor's deadline. Sudoers still decides command authorization and timestamp reuse. |
| `sudo-pinned-intent` | internal | `sudo-pam-supervisor` | Request ID, full intent digest and public leaf the supervisor reconstructs and pins before allowing the broker submission. |
| `sudo-profile-certificate` | internal | `iphone-app` | Per-attempt certificate from the phone CA using the sudo profile: principal hostId:sudo-auth:callbackAccount, own key ID, fixed loopback source and expiry at the original request deadline. Cannot authenticate another attempt. |
| `root-peer-proof` | internal | `sudo-proof-helper` | Proof presented by the root proof helper over the root-only socket: fresh challenge response, request ID, intent digest and leaf matching the phone certificate for that attempt. Each socket accepts one proof. |
| `sudo-auth-result` | internal | `sudo-pam-supervisor` | PAM authentication success or error returned to sudo, opening a 5-minute tty-scoped sliding timestamp window for sudoers-allowed commands. |
| `roger-pam-config` | internal | `roger-pam-host-state` | Root-owned sudo integration settings and trust pins: broker origin, requester ID, host ID, agent account, service accounts, loopback port, timeout, pinned phone CA public key and pinned loopback listener host key. |
| `transport-signature` | internal | `iphone-app` | Phone transport-key signature on every HTTP request to the broker (PRO-017). The transport key needs no biometrics and is usable after first unlock. |
| `requester-registry` | internal | `iphone-app` | Phone-held registry of requester public keys per exact broker origin with approval, denial and permanent revocation state. An active key may ask for any SSH host and any enrolled vault. |
| `decision-history` | internal | `iphone-app` | Durable per-request record on the phone: request ID, decision, intent digest, CA fingerprint, account, source addresses, serial, signed artifact, delivery status, denial code and note, vault entry and sealed-result SHA-256. Never contains secret values or tokens. |
| `push-hint` | internal | `broker` | APNs alert hint and the phone's device token registered with the broker. Opens the app only. |
| `vault-item-list` | internal | `iphone-app` | Sealed list of every item ID, name and category in one enrolled vault, released on explicit phone approval. Item names can themselves be sensitive. A separate automatic reply returns only configured Roger vault entry IDs without approval. |
| `broker-request-records` | internal | `broker` | Broker-side records: exact request bodies and metadata (requester, host ID, account, source CIDRs, reason, item ID and claimed name), states, certificates, sealed bytes and digests, denial codes and notes, enrollment and revocation state. |
| `enrollment-proposal` | internal | `requester-cli` | Self-signed requester enrollment proposal (ID, unverified label, public key) and the phone's approve, deny or revoke decision bound to fingerprint and expiry. Any caller that reaches the broker can submit a proposal once a phone is paired. |
| `phone-registration` | internal | `iphone-app` | First valid signed registration of the phone's transport key and CA public key on an empty broker; permanently closes pairing for the installation. |

## 4. Threat actors

| Actor | Description |
| --- | --- |
| Compromised or manipulated agent | The agent Roger is meant to gate, acting adversarially: prompt-injected, misaligned, or its OS account taken over. It is a legitimate enrolled requester user. |
| Network peer of the broker origin | Any party that can send HTTPS requests to the broker's advertised origin (for example another device or user on the same private network or tailnet) but holds no enrolled key. |
| Compromised broker host | An attacker controlling the broker process, its service account, its state directory or the TLS-terminating reverse proxy. |
| Holder of the unlocked or compromised phone | Someone with the operator's phone in hand, or code running in or alongside the Roger app (malicious build, runtime compromise). |
| Hurried or mistaken operator | The legitimate operator approving by habit or misconfiguring trust. |
| Supply-chain compromise | Malicious or vulnerable third-party code or build inputs: Go modules, the vendored 1Password SDK WebAssembly core, WasmKit and other Swift packages, Nix flake inputs, the GitHub repository and its Actions workflows, or the operator's signing and build toolchain. Includes anyone able to merge to the branch that deployers follow. |

## 5. Assumptions

Roger's design relies on these. Each is something the operator must make true; Roger does not enforce them.

- The operator reads each review and compares fingerprints by eye before approving requests, requester enrollments and CA installation; approval is the only resource authorization for an enrolled requester.
- The broker's HTTPS origin is reachable only by the paired phone and the requester machines, through a network policy the operator sets outside Roger. The setup guide recommends a tailnet endpoint whose policy is restricted to trusted phones and requesters before the first phone pairs, with Funnel disabled. Roger itself accepts connections from anyone who reaches the origin.
- In the genuine app, the Secure Enclave with biometryCurrentSet access control enforces fresh biometrics for every CA signature, token-key operation and AWS signing operation, and private keys cannot be exported.
- An independent administrative recovery path exists on every Roger-dependent host that does not depend on Roger approval and is not accessible to agents (SSH-013; sudo recovery account).
- Each SSH host admits only principals qualified with its own unique host ID, under the correct account, in root-owned files not writable by login users (SSH-007, SSH-008). Roger cannot see or enforce host-side trust files.
- The agent account's sudoers policy under the Roger PAM route is a narrow allowlist, and the agent holds no other sudo authority through group grants or other rules. The module's default is disabled, allowlist is the documented mode, and unrestricted needs an explicit setting.
- Root-owned paths used by the sudo integration (bundle chain, config, PAM service, sudoers fragments, socket directory) cannot be modified by the agent or the unprivileged service accounts.
- Enrolled 1Password service accounts are read-only and limited to one vault each, as SEC-003 recommends, and AWS profiles name a role limited to the intended task.

## 6. Threat register

### Medium

#### tm 159: An enrolled requester wins an approval the operator did not intend, using requester-chosen review content or timing

**Actor:** Compromised or manipulated agent

**Scenario.** Any enrolled requester may ask for any target, vault or accepted AWS profile. A manipulated agent submits a request with a reassuring reason, a broad source range, a long duration, or a different host or item than the task needs, at a moment when the operator expects a request and approves by habit. It can also time a second request so that it replaces the one under review when that one expires or is decided.

**Impact.** Access to another host or account, a certificate usable from a wider network for up to 6 hours, or the full contents of a different 1Password item.

**Controls present.** The phone verifies the signed intent against its own requester registry and displays host, account, source scope and item name from signed fields; broad source scope is flagged; the reason is labelled as the requester's claim; external text is sanitised; item name is compared after the read; every approval needs fresh biometrics; no bulk approval.

**Recommendations.** Add per-requester policy on the phone (allowed hosts, accounts, vaults, maximum duration and source scope) so review is not the only resource control. Keep reviews short enough that differences stand out.

**Rating basis.** Rating rule: likelihood medium, exposed true, sensitive data true, observed mitigation true gives medium. Reviewed at roger 222edb8.

#### tm 160: Requester identity key or published SSH credentials are copied from the agent machine and used elsewhere

**Actor:** Compromised or manipulated agent

**Scenario.** Code running as the agent's OS user (the agent itself, a malicious dependency or a tool it runs) copies the requester identity key and any current leaf key and certificate. The certificate works from any address inside its signed source range until it expires; the identity key lets the thief submit requests in the requester's name from any machine that can reach the broker origin.

**Impact.** Unapproved logins to an already-approved target for the remaining validity; requests that appear on the phone under the trusted requester label from a machine the operator does not control.

**Controls present.** Files are owner-only; leaf certificates expire and carry source-address; every new request still needs phone approval; the phone can revoke a requester fingerprint permanently.

**Recommendations.** Request the narrowest source scope that works (a single client address, not a subnet). Prefer short durations. Keep a working revocation list process on every target so one certificate can be revoked. Consider hardware-backed requester keys.

**Rating basis.** Rating rule: likelihood medium, exposed true, sensitive data true, observed mitigation true gives medium. Reviewed at roger 222edb8. The profile is now discovered through XDG_CONFIG_HOME and ~/.roger as well as --config; the selected file must be owned by the caller with no group or other access.

**Uncertainty.** None material at the design level; what a stolen credential reaches depends on the deployment's source scope and network policy.

#### tm 161: A compromised broker or proxy forges secret and AWS results and denial notes, misreports the CA and withholds work

**Actor:** Compromised broker host

**Scenario.** An attacker controlling the broker process, its service account or the TLS-terminating proxy answers a secret or AWS request with ciphertext it sealed itself, or returns a denial with a note written to steer the agent. The requester opens the fabricated result and feeds its values to a command. The same attacker can withhold or delay requests and choose when a request disappears from the phone's queue.

**Impact.** The agent deploys or authenticates with attacker-supplied credentials or follows attacker-written instructions presented as the operator's; approvals stop; hosts, accounts, reasons and item names are disclosed. Real secrets and CA signing stay out of reach.

**Controls present.** HPKE sealing keeps genuine results confidential; the phone verifies requester intent itself; certificates are checked by sshd and, for sudo, against a locally pinned CA. Result and denial authenticity is an accepted v1 limitation, so no observed control addresses forgery.

**Recommendations.** Enrol a phone signing key on requesters and sign sealed results and denials. Until then, treat denial notes as untrusted in agent instructions, and do not let agents reach the broker host.

**Rating basis.** Rating rule: likelihood low, exposed true, sensitive data true, observed mitigation false gives medium. Reviewed at roger 222edb8; the broker code is unchanged. The AWS design keeps the same stated limitation: sealed results do not authenticate the phone to the requester.

**Uncertainty.** Likelihood depends on who can reach or administer the broker host in a given deployment.

#### tm 166: Compromise of the phone app, its dependencies or its build path exposes whole 1Password vaults and the AWS role

**Actor:** Supply-chain compromise

**Scenario.** Malicious code reaches the running app through the vendored 1Password core, the WasmKit interpreter, another Swift package, the build Mac or a runtime exploit. During or after an approved read it uses the cached authenticated client or captures the service-account token while it is in memory, or uses an approved AWS signing operation for its own session.

**Impact.** All secrets in the enrolled vaults, reusable until rotated; the token remains valid until the service account is deleted.

**Controls present.** Token wrapped by a biometric Secure Enclave key at rest; core pinned by SHA-256 and limited to HTTPS to 1Password domains with no filesystem; exact-version WasmKit pin. The design states these do not stop a compromised running app.

**Recommendations.** Keep service accounts read-only, single-vault and expiring; keep only agent-appropriate items in those vaults; keep the AWS role narrow. Review core and WasmKit updates before rebuilding, compare the core blob with the upstream module checksum, and build with the resolved package file enforced.

**Rating basis.** Rating rule: likelihood low, exposed false, sensitive data true, observed mitigation false gives medium. Reviewed at roger 222edb8. Changed: an interpreter that may be inconsistent is now discarded with its signed-in clients and re-created, instead of living until the app closes; memory is not wiped either way. From the build review (scope 53): the 1Password core pin is self-attested inside the repository and nothing compares the blob with upstream; Swift packages are pinned by revision only and the build does not force the resolved file; the signed app always carries get-task-allow.

**Uncertainty.** core.wasm and WasmKit were not read. Whether a development profile can be signed without get-task-allow was not established.

#### tm 167: Released secret values and AWS credentials persist on the agent machine and reach the model's context or logs

**Actor:** Compromised or manipulated agent

**Scenario.** After an approved release the agent's command receives field values or AWS session credentials in its environment or private files. The agent or any process of that user reads them, prints them encoded or in a short form that redaction misses, or stores them.

**Impact.** Credentials remain usable until rotated in 1Password and may be recorded in agent transcripts and model-provider logs.

**Controls present.** roger prints no value itself, binds fields only to one command and redacts bound values of 8 bytes or more from that command's output; runtime files are cleaned up immediately.

**Recommendations.** Release only short-lived, narrowly scoped credentials; rotate after agent use where practical; keep one item per set of values released together.

**Rating basis.** Rating rule: likelihood medium, exposed true, sensitive data true, observed mitigation true gives medium. Reviewed at roger 222edb8; the release code in the CLI is unchanged. AWS-018 states the same limit for AWS credentials: the requester and its OS user can retain and reuse released values until they expire.

**Uncertainty.** The redaction and cleanup code in the requester CLI was not checked.

#### tm 191: One approved sudo window gives the agent everything its sudoers policy allows

**Actor:** Compromised or manipulated agent

**Scenario.** A prompt-injected or misbehaving agent runs sudo for a plausible task. The operator sees host, invoking account and terminal on the phone and approves. Approval authenticates the account for a terminal, not a command: within the timestamp window the agent runs any command the sudoers policy permits, and if that policy is broad or contains a command that can be turned into a shell, it changes the machine so that later root access needs no approval.

**Impact.** Whatever root can do through the allowed commands; with a broad policy, full control of the machine and of the local Roger configuration, after which approvals stop being a control on that host.

**Controls present.** Each cold sudo needs a phone approval with fresh biometrics; the window is tty-scoped with a configurable timeout (0 disables reuse); the agent has no password and no fallback PAM method; the sudoers allowlist decides which commands an approved window can run.

**Recommendations.** Use allowlist mode with the fewest commands that work, avoid entries that can spawn a shell or write arbitrary files, and consider a zero timestamp timeout so each invocation needs its own approval. Add tamper detection for the Roger PAM, sudoers and config files from the recovery account. Show the requester ID on the sudo review.

**Rating basis.** Rating rule: likelihood medium, exposed true, sensitive data true, observed mitigation true gives medium. The module's default is disabled, allowlist is the documented mode with literal argument matching, and unrestricted needs an explicit setting; with unrestricted access the mitigation does not apply and the rating is high. Reviewed at roger 222edb8.

**Uncertainty.** What an allowlist is worth depends on its entries; none was reviewed here.

#### tm 192: An approved SSH certificate gives full use of the target account and can outlive its window

**Actor:** Compromised or manipulated agent

**Scenario.** The agent requests SSH to a host with a plausible reason and the operator approves. The shell holds the account's full authority until the certificate expires: it can add its own authorized key, start background jobs or change the host's trust files if the account can become root. If the account is root-equivalent, or the target also hosts the broker, the holder gains durable access that no later approval gates and every capability of a compromised broker.

**Impact.** Lasting access to the target account and whatever it can reach; on a root-equivalent target, the whole host; on the broker host, forged results and denial notes, withheld requests and request metadata.

**Controls present.** Per-request phone approval with biometrics; host-qualified principals; signed source-address limit; certificate expiry between 5 minutes and 6 hours; requester-side binding of principal and source addresses.

**Recommendations.** Give agents dedicated unprivileged accounts on targets and admit only that principal; keep privileged accounts for the operator's own requester. Do not make the broker host an agent SSH target. Prefer short durations and single-address source scopes.

**Rating basis.** Rating rule: likelihood medium, exposed true, sensitive data true, observed mitigation true gives medium. Roger's SSH design states that it does not prevent persistence or limit commands; the certificate carries principal, source addresses and expiry. Where a target account is root-equivalent or the target is the broker host, no observed mitigation addresses the outcome and the rating is high. Reviewed at roger 222edb8.

**Uncertainty.** The broker does not itself bind certificates to principal and source addresses; the requester CLI does. Host-side trust files are outside Roger's view.

#### tm 193: An approved AWS session is used beyond the task, or enrollment exposes wider AWS authority on the phone

**Actor:** Compromised or manipulated agent

**Scenario.** An enrolled requester with a grant for an accepted AWS profile asks for a session with a plausible reason and the operator approves. For fifteen minutes the agent, or anything running as its user, holds credentials for the target role and can make every change that role permits, as often as it likes; the changes outlast the session. Separately, during enrollment or recovery the phone holds an Identity Center token that can reach every role assigned to the operator, not only the bootstrap role, and a compromised app or a mistaken profile acceptance at that moment reaches further than the one trust anchor.

**Impact.** Every action the target role allows for fifteen minutes per approval, with lasting effects (for a DNS role, records that let certificates be issued); in the enrollment case, access to other roles assigned to the operator.

**Controls present.** Each release needs explicit approval and fresh biometrics for the phone-held key; the request binds the accepted profile revision, duration and recipient key; sessions are 900 seconds; the role, session policy and trust anchor are enforced by AWS, not by Roger; credentials are sealed to the requester and never stored in plaintext by the broker; profile acceptance, grants and release are separate decisions.

**Recommendations.** Keep the target role as narrow as the one task needs and repeat the limits as session policy. Treat enrollment as a privileged moment: use a bootstrap role limited to the one anchor and an Identity Center assignment with little else. Require biometrics for profile acceptance and grants. Disable the anchor from a trusted session to stop new sessions.

**Rating basis.** Rating rule: likelihood medium, exposed true, sensitive data true, observed mitigation true gives medium. The AWS workflow is experimental and its further validation is paused upstream; the design document (AWS-001, AWS-012, AWS-015, AWS-018, AWS-019) states these limits itself. Sources/AWSAuth was not re-read in this revision. Reviewed at roger 222edb8.

**Uncertainty.** Profile acceptance, grants and removal on the phone need no biometric. Whether any given deployment enrolls AWS at all is a deployment fact.

### Low

#### tm 162: A network peer of the broker origin squats, floods or slips in a requester enrollment

**Actor:** Network peer of the broker origin

**Scenario.** A process on any machine that can reach the broker origin posts self-signed enrollment proposals. It claims an expected requester ID before the genuine CLI does, re-files an expired ID with a different key, fills all pending slots, or submits a proposal the phone cannot decode so the phone's whole refresh fails. The operator, expecting an enrollment, sees the familiar ID on the phone.

**Impact.** Enrollment is delayed; in the worst case an attacker key gains the right to submit requests, each of which still needs approval.

**Controls present.** The phone shows the fingerprint for comparison with the CLI and binds approval to it; proposals expire after 600 seconds; pending proposals are bounded; the setup guide tells the operator to restrict the origin to trusted phones and requesters before pairing.

**Recommendations.** Restrict the broker origin by network policy to the phone and the requester machines before pairing, as the setup guide says. Consider a per-source limit or a pre-shared enrollment code, and isolate each fetched item on the phone so one bad proposal cannot stop the queue.

**Rating basis.** Rating rule: likelihood low, exposed true, sensitive data false, observed mitigation true gives low. Reviewed at roger 222edb8; broker unchanged.

**Uncertainty.** Who counts as a network peer is set by the operator's network policy, outside Roger.

#### tm 163: First-come pairing lets a network peer pair its own phone with an empty broker

**Actor:** Network peer of the broker origin

**Scenario.** During a fresh install or reset, before the operator's phone registers, a process on another machine that can reach the broker origin sends a valid registration to the empty broker and becomes the paired phone for the installation's lifetime.

**Impact.** The operator's phone is refused; the attacker receives all request metadata and can deny requests. No host trusts the attacker CA unless the operator installs it without comparing fingerprints.

**Controls present.** The window exists only while the broker database is empty; the operator's phone reports the refused registration; CA installation on hosts requires a by-eye fingerprint comparison; the sudo configuration pins the CA independently.

**Recommendations.** Start a fresh broker with ingress closed or ACL-limited to the phone until pairing completes.

**Rating basis.** Rating rule: likelihood low, exposed true, sensitive data false, observed mitigation true gives low. Reviewed at roger 222edb8; broker unchanged. The setup guide now tells the operator to restrict the tailnet policy before the first phone pairs.

**Uncertainty.** Depends on the operator's network policy at install time.

#### tm 168: The phone's transport key is used without biometrics to impersonate the phone to the broker

**Actor:** Holder of the unlocked or compromised phone

**Scenario.** Someone holding the unlocked phone, or code in the app process, signs broker requests with the transport key, which needs no biometric authorization after first unlock.

**Impact.** Request metadata disclosure and denial of pending requests. No certificate can be signed and no vault read.

**Controls present.** The key is non-exportable in the Secure Enclave and device-bound; CA and token keys need current biometrics; approvals need those keys.

**Recommendations.** Accept, or add a biometric or device-unlock requirement for denial uploads if spurious denials become a concern.

**Rating basis.** Rating rule: likelihood low, exposed false, sensitive data false, observed mitigation true gives low. Reviewed at roger 222edb8; unchanged.

**Uncertainty.** None material.

#### tm 169: Approval service is blocked by request flooding, a poisoned phone queue or loss of the single broker, phone or push path

**Actor:** Compromised or manipulated agent

**Scenario.** A hostile enrolled requester keeps its pending slots full and creates requests at the rate limit, or submits requests and proposals that make the phone's refresh fail or fill its local ledgers; or the broker host, its ingress or the phone is unavailable.

**Impact.** The agent cannot obtain access; the operator is nagged by prompts, which also raises the chance of a careless approval.

**Controls present.** Per-requester and total pending bounds, creation rate limit, push collapsing, permanent requester revocation from the phone, and recovery accounts that do not depend on Roger.

**Recommendations.** Monitor the broker health endpoint; keep the recovery paths tested; isolate per-item failures in the phone's refresh and prune or bound its ledgers.

**Rating basis.** Rating rule: likelihood medium, exposed true, sensitive data false, observed mitigation true gives low. Reviewed at roger 222edb8.

**Uncertainty.** None material.

#### tm 170: A vault token is exposed while being moved to the phone

**Actor:** Hurried or mistaken operator

**Scenario.** The operator pastes the service-account token through the clipboard, where Universal Clipboard or a clipboard manager records it, or shows it as a QR code visible to a camera or screen capture.

**Impact.** Read access to the vault from anywhere until the service account is deleted.

**Controls present.** A QR path that avoids the clipboard; the app clears the phone clipboard after paste; the token is wrapped immediately and never shown again.

**Recommendations.** Use the QR path, and give service accounts an expiry.

**Rating basis.** Rating rule: likelihood low, exposed false, sensitive data true, observed mitigation true gives low. Reviewed at roger 222edb8; unchanged. TokenEnrollmentView.swift is still unread.

**Uncertainty.** None material.

#### tm 194: A change merged to the followed branch, or a compromised build input, delivers a malicious broker, requester or root PAM helper to deployers

**Actor:** Supply-chain compromise

**Scenario.** Roger has no releases, tags or signatures: deployers follow the main branch as a Nix flake input and build from source. Someone able to merge to main (a compromised maintainer account or token, a pull request that passes review, or an agent with write access to the repository that gates it) or a compromised build input (nixpkgs, a Go module, a pinned GitHub Action or a curl-fetched tool in CI) changes what the next update builds. The root PAM helper, the activation script and the broker are in that path.

**Impact.** Root on every agent machine that installs the sudo integration, a broker that forges and withholds, or a requester that leaks its identity and released values.

**Controls present.** Deployers pin a revision and content hash in their own flake.lock, so a change reaches a host only on a deliberate update; the flake has one input pinned by hash; Go modules are a fixed-output vendor hash with go mod verify in CI; actions are pinned by full commit SHA with read-only tokens and no secrets; fetched tools are hash-checked before use.

**Recommendations.** Protect main with required review and required individual checks (not the summary job), and run the Nix checks on pull requests again. Review the Roger diff before each flake.lock update on a deploying host. Do not give an agent write access to the repository or configuration that gates it without a human-reviewed merge.

**Rating basis.** Rating rule: likelihood low, exposed true, sensitive data true, observed mitigation true gives low. The phone app's build path is the separate phone threat. From the build review (scope 53): no workflow publishes, tags, caches or merges anything, tokens are read-only and actions are pinned by commit SHA, so CI cannot itself alter what a deployer builds; the exposure is what reaches main. The workflow audit runs offline, pull request checks are defined by the pull request, and dependency review does not see flake.lock. Reviewed at roger 222edb8.

**Uncertainty.** Repository settings (visibility, branch rules, required checks, who can merge) were not available. The pinned action and tool hashes were not compared with upstream.

## 7. Open questions

These threats are recorded but not yet rated. The rating shown in each basis is the one first recorded; the review evidence since then is described there.

#### tm 164: The agent defeats the sudo proof chain and authenticates without a genuine approval for that attempt

**Actor:** Compromised or manipulated agent

**Scenario.** The agent, which invokes sudo and shares the machine with the worker and callback accounts, tries to make the supervisor accept a proof without a matching phone approval: replaying a certificate, using a certificate from an ordinary SSH request, reaching the proof helper or socket directly, or racing two attempts.

**Impact.** Unapproved root on the Mac.

**Controls present.** Seen in code review: UID checks in the supervisor, a pinned intent digest and public leaf per attempt, one proof per root-only socket named by a random request ID, certificate validation against a locally pinned CA and a reserved sudo principal, a root peer check on the socket, and identifier grammars that prevent principal collision.

**Recommendations.** Exercise the sudo path end to end on a host (cold approval, denial, expiry, replay of an old certificate, a certificate from an ordinary SSH request) before relying on it, as the installation guide's acceptance checks describe.

**Rating basis.** Rating rule: likelihood low, exposed true, sensitive data true, observed mitigation false gives medium (as first recorded). Code review of the proof chain at 1c04391 (hunt 5, scope 6) found no defect, and pam/, internal/pamroger and the wire code are byte-identical at 222edb8. That supports a low rating with an observed mitigation; the decision is still held as a question for the analyst.

**Uncertainty.** Static review only; the sudo path has not been exercised end to end by this audit, and macOS library validation behaviour for the PAM module is tracked upstream as open.

#### tm 165: An unprivileged account modifies the sudo executable or policy chain, or exploits its root activation script

**Actor:** Compromised or manipulated agent

**Scenario.** The agent or a service account finds a writable or raceable path among the staged bundle, config.json, PAM service, sudoers fragments or loopback sshd configuration, or influences a value the root activation script reads while it stages and publishes them.

**Impact.** Root code execution or a permanently bypassed approval gate.

**Controls present.** Seen in code review: root-owned paths with no group or other write and no ACLs, no symlink traversal, an embedded helper digest checked before the supervisor runs, staging outside the Nix store, and activation-time validation of ownership, modes, sudoers syntax, effective grants and the listener's host key. The agent's grant is withdrawn before any change and republished only after the checks pass.

**Recommendations.** Give the activation script's ownership, mode and symlink checks an executed test instead of stubs, run the Nix checks on pull requests, and tighten the Defaults safe-list. Keep an independent administrator session open during activation.

**Rating basis.** Rating rule: likelihood low, exposed true, sensitive data true, observed mitigation false gives medium (as first recorded). Code review at 1c04391 (scope 7) and of the changed activation path at 222edb8 (scope 52) found nothing that weakens the gate: the new tolerance for the nix-darwin sudoers include accepts one exact mode warning and checks a root-owned link chain; skipped writes are skipped only on exact matches; the callback shell is kept only when ordinary SSH denies both service accounts. That supports a low rating with an observed mitigation; the decision is still held as a question for the analyst.

**Uncertainty.** Static only; the script was never run. The new ownership, mode and symlink checks have no executed test because the Nix check stubs them, and the visudo diagnostic strings are inferred from documentation.

## 8. Limits of this assessment

- Static review only at this revision. Nothing was run against a live broker, phone or host.
- Not read: the vendored 1Password core (`third_party/onepassword/core.wasm`), WasmKit, `Sources/AWSAuth` and the AWS key and settings views, most test files.
- The repository's GitHub settings (branch rules, required checks, who can merge) were not available.
- A deployment adds its own facts: who can reach the broker origin, what each SSH account and sudo policy allows, which vaults and roles are enrolled. Assess those separately.
