# Roger architecture

Roger lets one operator approve short-lived SSH access, local sudo
authentication on macOS, and 1Password reads.
The requester submits signed intent. The broker authenticates senders, queues
work, and returns the paired phone's stored decision. The phone verifies
requesters and performs the approved operation. AWS Roles Anywhere remains
paused with its existing local profile, grant and key-generation checks.

```mermaid
flowchart LR
  CLI["Requester CLI"]
  B["Broker · authenticated HTTPS mailbox"]
  P["iPhone · approval, CA and vault tokens"]
  H["sshd · host trust"]
  V["1Password"]
  CLI -->|signed request| B
  P -->|poll and verify signed intent| B
  P -->|approved provider read| V
  P -->|certificate or sealed result| B
  B -->|owner retrieval| CLI
  CLI -->|certificate and leaf key| H
```

## Authority and failure boundaries

- The first valid registration permanently pairs the installation. An
  unintended caller that reaches the empty broker can win. Phone loss or
  retirement requires fresh state and independent recovery of external trust.
- The phone persists a local origin-scoped registry of approved requester keys.
  A registered requester may ask for any SSH target or enrolled vault. Each
  request still requires review and fresh biometrics. Requester-key revocation
  is permanent for the installation.
- The broker controls HTTP authentication, queue limits, active enrollment,
  deadlines, result ownership, push hints and durable retry. Every enrollment uses the
  same mailbox. The CLI trusts it
  to relay the phone's response faithfully. HPKE encrypts genuine secret and AWS
  results to the requester's one-time key. The broker sees request metadata.
- For SSH, the signed target ID and account determine the sole principal.
  OpenSSH verifies the host key and enforces the configured CA, principals,
  source CIDRs and certificate expiry. The CLI contacts the broker before
  reporting ready or using a cached result. Credentials handed off to native
  OpenSSH follow host trust and their original signed validity.
- For local sudo authentication, a native PAM module launches a short-lived
  privileged supervisor. A dedicated unprivileged requester obtains a
  sudo-profile certificate and uses it on a restricted loopback SSH service.
  The supervisor accepts a root-peer proof only when it matches the phone
  certificate for that attempt and its own requester exits successfully.
  Sudoers still controls command authorization and timestamp reuse.
  See [sudo authentication](design/sudo.md).
- The operator enrolls exact provider vault IDs and per-entry token generations
  at runtime. The phone shows the signed item ID and claimed name before
  approval, checks the verified scope before reading, and seals the supported
  item projection. A lost result response can be retried without another read.
- Secure Enclave custody and biometrics protect key use in the genuine app.
  During a read, the app handles plaintext and cached SDK session keys. See
  the secret-release design for memory, suspension and upstream revocation limits.

[Phone app](design/phone.md) · [SSH](design/ssh.md) ·
[1Password](design/secret-release.md) · [AWS](design/aws-roles-anywhere.md) ·
[Design decisions](design/decisions.md) · [Wire protocol](reference/protocol.md) ·
[Commands and configuration](reference/commands.md) · [Audit](reference/audit.md) ·
[Testing](testing/README.md)
