# Proposed AWS Roles Anywhere credential release

**Status: design draft; end-to-end feature not implemented.**
The isolated [intent and request verification libraries](../07-aws-intent.md)
implement canonical bytes, strict intake, profile validation/revisions, a pure
phone verification gate, signed CLI proposal export/paste and broker delivery, and local Settings
acceptance/grant storage with durable proposal decisions. They enable
no AWS role-credential route or live anchor operation. A provider-independent
durable enrollment/reconciliation engine now implements the public state and
synthetic failure boundary for #0019, but has no SSO/bootstrap or AWS provider
adapter. The separate SSO check below
can contact Identity Center only during an explicit phone compatibility attempt. This document records the agreed
extension for feature [#0012](../../../issues/0012-feature-med-in-progress-aws-roles-anywhere.md).
It does not change Roger 0.1's supported requests, routes or trust contracts.
`AWS` IDs below reserve proposed requirements; implementation must promote the
applicable contracts together with code and tests. Existing requirement IDs,
wire version 1 and database versions remain independent of this work.

## 1. Purpose and authority

Roger will release AWS temporary credentials after explicit phone approval.
The phone authenticates directly to IAM Roles Anywhere with a certificate whose
private key stays in its Secure Enclave. Identity Center SSO is used only to
enroll or replace the phone's trust anchor. The broker queues requests and relays
ciphertext; the requester opens the result and uses the temporary credentials.

| ID | Proposed requirement |
| --- | --- |
| AWS-001 | Routine release MUST use Roles Anywhere CreateSession, never human SSO credentials or a direct SSO-to-target AssumeRole path. A human SSO token can access other assigned roles; selecting a bootstrap role in Roger does not constrain that token's authority. The operator accepts that exposure on the trusted phone during explicit enrollment/recovery only. |
| AWS-002 | The broker and requester MUST NOT receive enrollment tokens, bootstrap AWS credentials, device private keys, or unsealed released credentials at the broker. The phone MUST verify requester intent against locally trusted identities and grants independently of broker routing. |
| AWS-003 | AWS key custody, networking and browser authentication MUST live outside RogerCore. RogerCore may contain pure request validation, policy, encoding and decision logic. The Wasm host remains in OnePasswordCore; existing SSH, transport and vault keys MUST NOT be reused for AWS. |

The initial deployment has one phone slot. Examples here use synthetic accounts,
zone IDs and domains. Actual deployment values are runtime configuration and do
not belong in the app build, fixtures or this specification.

## 2. Runtime configuration and proposals

An AWS profile contains a stable local identifier and display name, Identity
Center start URL and region, enrollment account and SSO role name, Roles Anywhere
region, trust-anchor ARN, profile ARN, target role ARN, required certificate OU,
and allowed session duration. An issuer URL, if needed by the chosen flow, must
be verified rather than inferred to equal the start URL. Expected permission
scope and requester grants are shown separately from AWS's actual enforcement.

| ID | Proposed requirement |
| --- | --- |
| AWS-004 | Configuration MUST be enrolled at runtime with explicit phone review. Clipboard paste and authenticated broker/CLI proposals MUST feed the same validation and trust decision. Neither broker configuration nor a CLI flag creates phone trust. No private key or CA certificate supplied by a requester may become device authority. |
| AWS-005 | The CLI interface MUST use flags only, with required-argument errors and no wizard. A proposal MUST identify its authenticated author and bind every proposed setting to its signature. The phone MUST present account, anchor, profile, target role, duration and requested grants before accepting them. Settings remain untrusted until accepted; replacements require explicit review. |
| AWS-006 | An accepted profile MUST have a stable revision/digest. Requests MUST bind that revision so a pending approval cannot silently change meaning after a configuration update. The phone MUST reject mismatched accounts, regions, resource types and profile revisions, arbitrary endpoint overrides, unknown fields and conflicting operation fields. A display name is not an authorization identifier. |

Implemented signed export shape (public file for explicit phone paste; broker
submission uses --submit in place of --out):

```sh
roger aws propose-profile --name acme-dns --display-name "ACME DNS" \
  --sso-url https://example.awsapps.com/start --sso-region us-east-2 \
  --sso-account 123456789012 --sso-role RogerBootstrap \
  --region us-east-2 \
  --trust-anchor-arn arn:aws:rolesanywhere:us-east-2:123456789012:trust-anchor/00000000-0000-4000-8000-000000000001 \
  --profile-arn arn:aws:rolesanywhere:us-east-2:123456789012:profile/00000000-0000-4000-8000-000000000002 \
  --role-arn arn:aws:iam::123456789012:role/RogerAcmeDns \
  --certificate-ou RogerAcmeDns --expected-scope "TXT changes for ACME challenges" \
  --duration 15m --out proposal.json
```

A proposal, AWS phone enrollment, requester grant, and credential release are
separate approvals. Accepting a profile MUST NOT implicitly release credentials.
The [current proposal contract](../07-aws-intent.md#signed-profile-proposal-export-and-intake)
defines signed export/intake. The [broker proposal contracts](../07-aws-intent.md#broker-proposal-delivery-and-durable-phone-decisions)
define routing and durable configuration decisions. Enrollment and routine
release are implemented under #0012/#0019; live validation remains open.

## 3. Enrollment and certificate custody

An explicit [phone SSO compatibility check](../08-aws-sso-check.md) implements
parts of AWS-007/012 without key enrollment or role credentials. Physical phone
loopback return, token validation and browser cancellation were observed in #0014.
The browser HTTP warning persists, and positive NFC YubiKey MFA remains unverified
under #0012. [Local key and certificate staging](../09-aws-local-keys.md) implements AWS-003/009/010
and the local portion of AWS-020. The remote enrollment adapter is implemented;
its physical-phone and live AWS observations below remain open.

| ID | Proposed requirement |
| --- | --- |
| AWS-007 | Enrollment MUST run on the phone using a runtime-registered public OIDC client, authorization code with PKCE S256, unpredictable state, exact callback validation and response binding. Request only sso:account:access. Use ASWebAuthenticationSession requesting an ephemeral session. Client registration material MUST NOT be bundled or shared across installations. Redirect acceptance and the complete authorization/token flow require real iPhone verification. |
| AWS-008 | Enrollment MUST obtain the configured bootstrap role's credentials on the phone only. That role is limited to GetTrustAnchor, UpdateTrustAnchor, EnableTrustAnchor and DisableTrustAnchor on the exact existing anchor. It MUST NOT have IAM, profile mutation, CreateTrustAnchor or AssumeRole permissions. AWS setup remains an operator prerequisite. |
| AWS-009 | The phone MUST generate distinct P-256 CA and authentication private keys inside the Secure Enclave, with fresh biometric authorization for sensitive signing and no private-key import/export. CA and authentication key references MUST be isolated by profile/enrollment generation. Public certificates and local metadata require protected storage. AWS does not attest enclave origin; this guarantee depends on the trusted phone implementation. |
| AWS-010 | The phone MUST locally construct an ECDSA-SHA256 X.509v3 CA certificate with BasicConstraints CA=true, pathLen=0, keyCertSign usage and SubjectKeyIdentifier. A leaf MUST contain the authentication public key, CA=false, digitalSignature usage, the configured Subject OU, stable nonempty CN, and AuthorityKeyIdentifier matching the CA. Certificate validity must nest within the CA validity. ECDSA signature encodings MUST follow each certificate and AWS signing format. |
| AWS-011 | Enrollment MUST disable the exact anchor before replacement, upload only the phone-generated CA public PEM as the complete CERTIFICATE_BUNDLE, enable it, and read back/verify the local certificate fingerprint. The anchor has one current certificate bundle: UpdateTrustAnchor replaces the prior Roger CA rather than adding another key or retaining an overlap set. Authentication must be verified before local enrollment becomes usable. Failures MUST refuse release and attempt to leave the anchor disabled; an inability to confirm disablement must be reported as uncertain remote state, never successful rollback. |
| AWS-012 | On completion, cancellation or failure, Roger MUST discard enrollment access/refresh tokens and bootstrap credentials, and avoid persistent credential caches. Cleanup is best effort for hidden runtime copies; it does not revoke already issued AWS credentials or prove erasure. Enrollment verification MUST NOT release test credentials to a requester. |

A 90-day leaf and multi-year CA are initial lifetime proposals, not AWS mandates.
Local leaf renewal uses the enclave CA with fresh authorization and no SSO.
Replacing the trusted CA requires enrollment again and overwrites the anchor's
single current certificate bundle; it does not append a second key. Enrollment cannot be made
transactional across local storage and AWS; crash reconciliation must compare
local generation and remote anchor before allowing release.

Google Workspace owns MFA for the intended federated deployment. Ephemeral
browsing reduces cookie reuse; it does not prove a fresh NFC YubiKey challenge.
Neither the UI nor documentation may claim device-tested hardware-key MFA until
observed. STS aws:MultiFactorAuthPresent is not evidence of that federated event.

## 4. Routine request and release

| ID | Proposed requirement |
| --- | --- |
| AWS-013 | Every request MUST bind operation, request ID, fresh nonce, requester identity, broker audience, creation/expiry times, profile ID/revision, requested duration, reason and exact ephemeral X25519 recipient key in domain-separated canonical signed intent. The phone MUST check freshness, local grant and policy before review and again before provider use. AWS requests MUST NOT be interpreted as existing vault requests merely because they contain recipientKey. |
| AWS-014 | Review MUST show the trusted profile, account/role, permission scope, requester, requested duration and the signed requester-supplied reason. The reason MUST follow [PRO-005](../01-protocol.md#1-general-conventions): 0 to 256 UTF-8 bytes, with no Unicode control characters (category Cc), U+2028 or U+2029, bound as exact bytes and sanitized only when rendered. Rendering MUST follow [IOS-022](../02-ios-app.md#5-main-screen-and-review): plain text with a bounded line count, visible placeholders for control and bidirectional override characters, and truncated content expandable in full. Every CreateSession attempt requires explicit approval and fresh biometric authorization of the device authentication key. The phone constructs and signs the AWS request itself with AWS4-X509-ECDSA-SHA256; it MUST NOT sign requester-provided AWS bytes. |
| AWS-015 | The initial capability requests 900 seconds. AWS profile policy MUST permit only the intended role and cap sessions at 900 seconds; role MaxSessionDuration may remain 3600. The phone MUST reject widening flags, verify returned role identity and expiration against its accepted policy, and refuse malformed, expired or unexpectedly long results. After CreateSession returns, the phone MUST check the request deadline again before sealing or persisting credentials. If the deadline has been reached, it MUST discard the returned credentials without sealing, persisting or uploading them and report the request as expired. The AWS session may nevertheless remain valid until its own expiration; discarding the result does not revoke it. Queue deadlines, ciphertext retention and AWS credential expiration are separate clocks. |
| AWS-016 | The sealed result MUST contain only the required access key ID, secret access key, session token, expiration and bound request/profile/role metadata. It MUST be sealed to the signed recipient key using the existing HPKE design with an AWS-specific context. Broker uploads, history, pushes, diagnostics and audit data MUST exclude plaintext credentials, OAuth codes/tokens, authorization headers and provider response bodies. |
| AWS-017 | Decisions MUST be immutable and durable. After a successful acquisition/seal, upload retries MUST use exactly the retained ciphertext and MUST NOT call CreateSession again. Delivery, including every upload retry, MUST stop at the request deadline; the phone MUST check the deadline before each attempt and delete retained ciphertext when the deadline is reached under the existing active/startup expiry rules (IOS-047, IOS-021). Provider errors, ambiguous timeouts and crashes before durable sealing MUST NOT cause automatic issuance. A new attempt requires fresh approval; an unreturned AWS session may still exist until expiration. |
| AWS-018 | Requester consumption MUST provide credentials only to an explicitly invoked command, initially through AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and AWS_SESSION_TOKEN. Roger MUST NOT print credentials itself. Existing output-redaction limitations apply; the requester and its OS user can retain/reuse released values. Expiry prevents subsequent authorized AWS requests, not reversal of changes already made. |

The existing sealed-result design does not authenticate the phone to the
requester. Reuse MUST retain that stated limitation unless a separately specified
phone-trust mechanism is introduced. Broker acceptance proves ciphertext storage,
not AWS issuance or requester receipt. Audit additions must use metadata-only
allowlists and fixed failure categories, distinguishing enrollment, issuance
attempts and ciphertext delivery without claiming unseen provider actions.

## 5. AWS enforcement for ACME

The operator configures a target role trusted only by rolesanywhere.amazonaws.com,
with the exact anchor SourceArn, account SourceAccount and required
x509Subject/OU principal tag. There is no direct SSO trust. The Roles Anywhere
profile permits only this role and repeats the DNS restrictions as session policy.

For a synthetic example.com zone, write permission is ChangeResourceRecordSets
on that zone ARN only. ForAllValues conditions require TXT, CREATE/UPSERT/DELETE,
and normalized names matching _acme-challenge.example.com or
_acme-challenge.*.example.com. The IAM wildcard spans multiple DNS labels.
Wildcard certificate validation uses the corresponding non-wildcard challenge
name. Supporting reads include ListResourceRecordSets on that zone, GetChange
on change/*, and account-wide ListHostedZones/ListHostedZonesByName for discovery.

These permissions allow repeated changes and arbitrary TXT values at permitted
names during the session. They do not prove an ACME request, enforce one use,
or bind one token value. Certificates issued using those challenges can outlive
the AWS session. Delegated validation into another zone needs separately reviewed
configuration. Caddy integration requires a pinned provider and staging validation.

## 6. Revocation and recovery

| ID | Proposed requirement |
| --- | --- |
| AWS-019 | Each phone MUST have its own anchor and enclave keys. An anchor holds one current Roger CA; replacing a slot's CA overwrites that bundle and replaces its authority, with no old/new key overlap inside the anchor. A trusted recovery session disables the anchor to stop new sessions; existing sessions may remain valid until expiration. Deleting local keys or broker grants MUST NOT be described as AWS revocation. |
| AWS-020 | Infrastructure management MUST preserve phone-owned anchor source/enabled state across later applies. It continues to own resource identity, role trust and profile constraints. Recovery, biometric-key invalidation, lost certificates and partial enrollment MUST fail closed until local/remote identity is reconciled. |

## 7. References

- [Roles Anywhere trust model](https://docs.aws.amazon.com/rolesanywhere/latest/userguide/trust-model.html)
- [CreateSession authentication](https://docs.aws.amazon.com/rolesanywhere/latest/userguide/authentication-create-session.html)
- [Request signing](https://docs.aws.amazon.com/rolesanywhere/latest/userguide/authentication-sign-process.html)
- [OIDC RegisterClient](https://docs.aws.amazon.com/singlesignon/latest/OIDCAPIReference/API_RegisterClient.html)
- [Secure Enclave keys](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave)
