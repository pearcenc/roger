# Local AWS keys and certificates

This implements AWS-003/009/010, the durable enrollment portions of AWS-011/012,
and the local fail-closed portion of AWS-020. The app connects an ephemeral
SSO/bootstrap provider and exact-anchor management adapter to the state machine,
and verifies an enrolled generation with Roles Anywhere CreateSession before it
becomes usable. Routine release uses a fresh later CreateSession under the
[credential-release contract](../reference/aws-requests.md#request-routing-release-and-cli-consumption).
Live anchor replacement and later remote authentication were observed on
the iPhone. The
[remaining design](aws-roles-anywhere.md#3-enrollment-and-certificate-custody)
retains recovery, CA replacement and physical validation requirements.

## Authority and key custody

**Settings → AWS setup and status** offers **Review local key staging**
when the selected profile has a current requester grant and needs local keys.
Review displays the profile ID, revision, OU, lifetimes and separate
local-staging boundary. Confirmation captures the local
trust sequence. `AWSGenerationLedger` in `AWSAuth` resolves that exact accepted
profile/revision and sequence before reservation, after reservation and before
saving completed certificates. Pending trust writes refuse staging. Profile
changes during signing leave an interrupted attempt or a retained generation
bound to the original revision; they never confer release authority.

`AWSKeyStore` is an iOS adapter outside RogerCore. It generates separate permanent
P-256 keys with `kSecAttrTokenIDSecureEnclave`, under the existing signed Keychain
access group and a new `.aws.v1.<generation>.<ca|authentication>` namespace.
Random generation IDs are scoped by protected metadata to exact origin, profile
and accepted revision. No API imports/exports private keys. It does not reuse or
modify SSH CA, transport, vault or callback keys, or signing identifiers.

Both keys require `WhenUnlockedThisDeviceOnly`, `privateKeyUsage` and
`biometryCurrentSet`. Every signature uses a new LAContext, zero allowable reuse,
a biometric-only availability check, hidden passcode fallback and that exact
key's access control evaluated for signing. The same context is bound to key
lookup/signing and invalidated afterwards. Staging requests three separate
signatures: CA self-signature, leaf signature by the CA, and an authentication-key
signature over `roger.aws-local-key-check.v1:<generation>` plus the profile digest.
The last proof is local and discarded. It establishes no remote authentication.
Cancellation/failure leaves an interrupted reservation for explicit discard;
there is no automatic signing retry. Public-reference checks do not exercise
biometrics or prove a key remains valid for signing after biometric changes.

Secure Enclave origin and fresh biometric behavior depend on the trusted iPhone
implementation. Neither X.509 nor AWS attests that custody. Compilation, software
keys and disk fakes are not physical-device evidence.

## Fixed certificate template

RogerCore constructs only a fixed X.509v3 DER template; it contains no Keychain,
UI, networking or provider credentials. Certificates use ECDSA-SHA256 with absent
AlgorithmIdentifier parameters, P-256 SubjectPublicKeyInfo and X9.62 DER `(r,s)`
signatures. `P256Signature` strictly checks scalar ranges/encoding and verifies
each CA signature before a certificate can be stored. Certificate validation
reconstructs the entire expected template and requires byte equality, rejecting
changes to issuer, subject, keys, generation, serials, validity or extensions.

- CA: self-issued, critical BasicConstraints `CA=true,pathLen=0`, critical key
  usage `keyCertSign`, noncritical SKI and AKI.
- Leaf: CA issuer, critical BasicConstraints `CA=false`, critical key usage
  `digitalSignature`, noncritical SKI and AKI matching the CA SKI.
- Key identifiers: SHA-256 of the uncompressed X9.63 public point. SKI is an
  identifier, not a signature algorithm or hardware attestation.
- Subject: CN `roger-ca-<generation>` for the CA, `roger-<generation>` for the leaf,
  then the accepted profile OU, encoded as UTF8String. CN is nonempty and stable
  for that generation; replacement creates a new identity. Leaf renewal
  preserves the authentication identity within the generation.
- Serials: distinct random 16-byte positive magnitudes, with the first low bit
  set to prevent a zero leading byte. The codec permits minimal nonzero positive
  magnitudes up to 20 encoded octets, including any DER sign padding.
- Local lifetime policy: notBefore is staging time minus 300 seconds; CA expiry
  is staging time plus 5 × 365 days; leaf expiry is staging time plus 90 days
  minus 300 seconds. Leaf validity is 90 days inclusive of skew and nests within
  the CA. These are Roger defaults, not AWS-mandated durations. Codec bounds are
  2020–9999, positive intervals, CA interval at most 5 × 366 days and leaf at most
  90 days. UTCTime is used through 2049, GeneralizedTime thereafter.

The template follows [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280) and the
[AWS trust-model constraints](https://docs.aws.amazon.com/rolesanywhere/latest/userguide/trust-model.html).
No test here establishes service acceptance or actual IAM authorization.
Roles Anywhere X.509 request signing is implemented in AWSAuth.

## Leaf renewal

AWS Setup shows the enrolled leaf expiry and **Review certificate renewal** when
the existing CA can issue a leaf with a later expiry. Renewal becomes the next
step during the final 14 days and remains available after leaf expiry while
the CA is valid. An expired CA requires a separate CA replacement path.

The explicit review binds the current origin, accepted profile revision and
prior leaf certificate. Roger rechecks trust and key references, uses fresh
biometrics for the CA signature, then uses fresh biometrics to verify the
candidate through a phone-only Roles Anywhere session. This flow uses no SSO,
bootstrap credentials, or anchor-management requests. It preserves the CA
certificate and both enclave keys, and gives the new leaf a fresh serial and
up to 90 days of validity bounded by the CA expiry.

Roger saves the candidate only after successful AWS authentication and
a final trust check. The review then confirms success and displays the
new expiry. Cancellation or verification failure leaves the previous
leaf intact. An uncertain save retries the identical verified update without
signing or calling AWS again. Release requires a currently valid leaf and
blocks while a generation save is pending. The protected v2 archive accepts a
separate optional leaf start time, preserving existing archive decoding and
the original CA DER. Older builds with strict v2 decoding cannot open an
archive after its first renewed leaf is saved.

Synthetic tests cover identity preservation, verification failure, stale
reviews and identical save retry. Physical iPhone renewal verified both
biometric prompts, a changed leaf with preserved CA and authentication key,
and a separately approved read-only requester release. The remaining
physical review checks are tracked in #0023.

## Durable local staging and cleanup

`aws-local-generations.json` is an independent archive v2, capped at 1 MiB and
64 generations. It stores only public settings, trust sequence, generation/key
references, certificate plan, public certificates and public enrollment progress.
It also stores an optional, fixed enrollment failure category on the generation.
It stores no OIDC material, authorization code, bootstrap credential, AWS session
credential or raw provider error. Strict v1 archives migrate in memory and the
next write emits v2. Existing v2 archives without a failure category still load.
Loads reject unknown, missing/null, duplicate or unsupported fields/states and
verify stored templates
and signatures. Atomic writes use complete file protection and backup exclusion
inside the existing protected Application Support directory. Storage failure
disables this feature independently of SSH/vault operation. At startup, an
existing archive also undergoes a read-only check of its actual complete file
protection and backup-exclusion attributes. Settings reports successful
verification; unavailable or mismatched attributes disable local key staging.

Local staging states are `creating` → `staged`, or either state → `deleting` →
removed. A durable `creating` reservation precedes every key creation. An
interrupted creation,
including a partially created key pair, never resumes signing. The operator may
stage a new generation explicitly while preserving every older generation.
A completed staged generation is still not remotely enrolled or usable.

After a separate explicit enrollment review, the provider-independent engine can
move `staged` → `enrolling` through durable phases for authorization, disable,
update, enable, readback and authentication verification. Only exact fingerprint
readback plus remote authentication can produce `enrolled`; any mutation failure,
wrong fingerprint, failed authentication or unconfirmed cleanup produces
`uncertain`. Each attempt is bound by the containing immutable origin/profile,
revision, generation and certificates plus its own random ID, start time and CA
fingerprint. Provider boundaries recheck accepted trust and local public key
references. A known authorization failure before mutation restores `staged`.

The provider protocol lives in AWSAuth, outside RogerCore. It exposes only exact
profile operations and public observations; implementations retain and discard
their own ephemeral authorization material. Failure handling attempts to disable
the exact anchor and records only its public fingerprint/enabled observation.
The anchor has one current certificate bundle: update replaces the previous CA
in full and does not append a key or retain an old/new overlap set.
Reconciliation is explicit and never rewrites the certificate bundle. It reads
the exact anchor, refuses to enable a mismatching CA, and can enable a disabled
anchor when readback matches the local CA. It reads back again after enabling
and saves the authentication verification phase before requesting a fresh
phone-only verification session. Verification failure after a match can trigger
an attempt to disable the anchor. The generation-scoped discard action refuses
`enrolling`, `uncertain` and `enrolled` records because it promises to remove only
that one generation. The independent IOS-053 factory reset may destroy every local generation and key
without an AWS operation. The reset is under **Settings → Device retirement**
and describes separate remote cleanup.

The setup screen shows the accepted profile for the selected broker, its
current requester grant count and the state of one active generation. It
offers one ordinary next step. Retained conflicts, stale revisions, interrupted
work and expired leaf certificates direct the operator to **Advanced AWS
recovery**. A uniquely identified interrupted or uncertain generation may
offer an explicit reconciliation review when its accepted trust still matches.
Records for a conflicting anchor on another broker are visible for diagnosis.
Actions on those records require the original broker connection.

A saved authorization-only phase records that the attempt had reached no anchor
operation. Advanced recovery can return that interrupted attempt to staged
without contacting AWS. A known authorization failure restores the staged generation and
saves a fixed failure category, such as a rejected bootstrap role request.
An uncertain generation saves a fixed category and warns that an anchor change
may have started. The status survives dismissal and relaunch after a successful
metadata save. Browser progress is transient. Only durable `enrolled` with an
unexpired certificate is presented as verified enrollment. Every release still
requires its own review and runtime checks.

An uncertain save retains the exact candidate and blocks mutations/reference
checks until **Retry pending local save** saves the identical bytes. Retry
never recreates keys or signs. Restart loads whichever archive was actually
persisted: a pre-write failure can retain the earlier state, while a lost response
or protection-metadata failure may have persisted the candidate. Nothing claims
cross-resource transactionality or remote rollback.

Explicit discard durably marks `deleting`, deletes only the two exact generation
key tags (missing keys are idempotent), then removes its metadata. Restart or
partial deletion requires another explicit discard. No automatic wildcard key
sweep or deletion of another generation occurs. Retained generations remain
accessible in Settings for their exact origin even after profile removal; broker
reconnection is needed to show another origin's records. Missing/replaced keys
fail the explicit reference check; they are never silently recreated. Loss or
corruption of the metadata cannot reconstruct enrollment authority or establish
remote revocation; unreferenced keys are never automatically adopted/deleted.
Future enrollment must protect remotely active generations during cleanup.

## Validation

`awsCertificate` tests consume deterministic independently generated Python
certificates, verify signatures/template equality, cover UTC/generalized time and
reject bounds, key and generation substitutions and individual byte mutations.
Go `internal/awscert` independently parses the same DER, verifies the chain and
checks keys, serials, validity, names, extension criticality and constraints.
`awsGeneration` tests use synthetic keys/storage/providers for stage/replacement,
stale trust, interrupted signing, missing keys, strict v1→v2 migration, uncertain
saves with identical retry, every remote mutation failure, wrong readback,
authentication failure, restart reconciliation and protected remote generations.
No automated check calls AWS.
The main device flow was observed under #0017; remaining fault/invalidation and
accessibility checks are in #0018, following the
[device procedure](../testing/device.md#aws-local-key-staging).

## Observed device behavior

The operator completed local staging on the physical iPhone and reported three
separate biometric authorizations. The resulting UI showed `staged` and
**Not remotely enrolled or usable**. Public metadata read back from the phone
contained the separate CA/authentication points and matching certificates.
Independent Python parsing verified both certificate signatures, CA/leaf
constraints and key usages, issuer, accepted synthetic OU, generation-bound CN,
AKI/SKI binding, public-point correspondence and nested validity.

The operator reported interrupted creation after cancelling each authorization
prompt. Force-quit/relaunch preserved interrupted and staged records without an
automatic biometric prompt; scoped interrupted cleanup preserved the staged
generation. A second successful staging retained its predecessor. Removing the
synthetic accepted profile retained access to its generations for explicit
cleanup, with the revision shown as no longer accepted.

The initial reported cleanup left three staged synthetic entries in the device
archive. This was reconciled by counting the actual retained rows and explicitly
discarding each remaining generation. Final device reads confirmed an empty
archive, including after relaunch. The existing public SSH CA matched its
pre-validation baseline byte for byte. The operator confirmed that the old
accepted profile remained present. No claim is made about independently
comparing transport/vault key references; those checks remain in #0018.

Device filesystem metadata exposed the backup-exclusion attribute. The updated
app's read-only check then verified actual complete-file-protection and backup
exclusion attributes at startup, and the operator confirmed its success message.
A bounded developer-tool read of the public archive failed while the operator
held the phone locked and succeeded after unlocking. Developer services can
also restrict locked-device access; that read failure alone does not identify
the file's protection class or prove OS cryptographic enforcement.

During the run, the operator found unnecessary **Show full text** links on fully
visible values. The shared field view now compares full and three-line rendered
heights at the displayed width; only actual truncation offers expansion. The
operator observed that short-field links disappeared and a long synthetic name
showed an ellipsis, expanded fully, then collapsed again. This last check used
an unaccepted review only; it created no keys or local trust. Changes in Dynamic
Type, orientation and VoiceOver remain unobserved under #0018.

These observations establish the app flow and public output, not hardware
attestation, a memory-erasure measurement or remote AWS acceptance. Missing-key
and biometric-invalidation fault observations remain in #0018. No AWS operation,
anchor change or biometric enrollment change was performed.


The guided setup test (#0022) reached bootstrap-role rejection on a physical
iPhone using a synthetic profile. The operator relaunched Roger and still saw
the accepted profile, staged state, saved rejection and the option to review
enrollment again. The public generation archive showed no retained enrollment
attempt. The synthetic failure occurred before anchor mutation.

A later live attempt read back the phone CA and saved an observation that the
anchor was disabled after failure cleanup. The authentication adapter had
received the original staged record instead of the durable verification phase
and rejected it locally. Both enrollment and reconciliation now pass the
saved verification state. In a later explicit reconciliation on the corrected
build the operator saw **Enrollment verified**. Public metadata readback
confirmed the enrolled/usable state and that the enabled anchor held the
exact phone CA. The successful verification session stayed on the phone.
