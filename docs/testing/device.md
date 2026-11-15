# Physical-device validation

Use a real iPhone for Secure Enclave, biometric, protected-storage, camera and
notification checks. Use a disposable Linux SSH server and synthetic vault data.
This is a reusable procedure, not a release-status checklist. Open tasks and
optional checks are recorded in `issues/`.

## Isolate and prepare

Build the requester and broker, prepare a private scenario with `scripts/e2e.sh`,
and use a dedicated HTTPS origin/Serve port. Keep policy, state, requester keys,
recovery keys and logs under ignored `e2e/` with owner-only permissions. Never
replace the configuration, database, keys or routes of an active deployment.

1. Establish independent recovery access before enrolling Roger's CA.
2. Set a fresh scenario broker config with its own absolute state directory.
   Validate it, start the broker, and expose only that listener over HTTPS.
3. Put the scenario inventory in a private phone policy and select it through
   `POLICY_FILE`. Keep the installed app's identifiers unchanged. Build/install
   using the [signing guide](../../signing/README.md).
4. Pair the phone, compare fingerprints, explicitly install the CA public key
   and host-qualified principals on the disposable server, and pin its separate
   SSH host key in the requester's known-hosts file.
5. Enroll a separate requester through `roger register`; approve its selected
   SSH hosts/vault entries locally on the phone. Use the exact observed source
   CIDR for each SSH request.

## SSH and broker lifecycle

Request a certificate with `roger ssh HOST --account ACCOUNT --source CIDR
--reason TEXT`. Verify the review matches the signed requester, host, account
and complete source list, and that approval requires a fresh biometric prompt.
Confirm a real SSH login succeeds. Inspection with `ssh-keygen -L` alone is not
an authentication test.

Exercise denial/notes, prompt cancellation, wrong requester/guardrails and expiry.
Verify the phone distinguishes signed, durable and acknowledged; broker
acknowledgment does not claim that a login occurred. Interrupt delivery and
restart the app/broker: retries must reuse the identical stored artifact without
another signature. Keep output and metadata sufficient to distinguish these
outcomes without exporting private keys.

## Notifications

With APNs configured for the app's actual team, topic and environment, exercise
foreground/background delivery, denied permission, Focus, offline recovery and
stale token handling. A provider acceptance is not proof of a displayed banner.
Check app registration state separately from notification permission, device
registration and provider acceptance. Use a dedicated scenario for fresh pairing
or default-routing restart checks.

## Secret release and custody

Create an isolated 1Password vault containing synthetic canaries, duplicate
names, an empty item and representative extra/OTP/attachment properties. Create
read-only service-account tokens with expiry for that vault. Never copy their
values into policy, config, logs, screenshots or issues. Build the vault entry's
actual provider ID into phone policy and grant only the scenario requester.

- With no token enrolled, inspect a request: approval is unavailable and Deny
  remains possible. Enrollment uses the system paste control or local QR scan;
  verify input refusal, clipboard clearing and camera-permission behavior.
- Use Test connection with fresh authorization. An empty accessible vault
  succeeds without displaying names/counts or publishing anything.
- Use `roger secrets list --vault ENTRY` to verify approval-and-seal listing of
  IDs/names/categories only. Distinct items with duplicate names stay distinct.
- Use `roger secrets exec ITEM-ID --vault ENTRY --name "Exact name"` with explicit
  env/file bindings and `-- COMMAND`. Have the command assert nonempty/equal
  values without printing them. Verify file modes and removal after exit.
- Repeat a warm read: another biometric approval is required. Cancellation must
  perform no provider read or release. Rename/delete an item between review and
  approval and verify final name-mismatch/item-not-found behavior.
- Exercise synthetic output boundaries, two-entry isolation, phone restart and
  update/reinstall persistence. Successful Forget or changed/removed vault policy
  must invalidate that entry without changing the SSH CA/transport identities.
- Interrupt delivery before acceptance and after commit/lost acknowledgment.
  Recovery must retain one read and byte-identical ciphertext. On acknowledgment
  or the next active/startup expiry pass, phone ciphertext is gone; history keeps
  metadata/digest only. Do not claim timer execution while iOS is suspended.
- Search private broker/phone/proxy state and logs for the synthetic canaries and
  token prefix without emitting their values. Observe that the phone contacts
  only the configured broker and allowed 1Password destinations during a read.
- Exercise requester redaction, command failures/signals, cleanup, unapproved
  expiry and requester abandonment; use synthetic values of known length.

The operator designated relaunch token checks, cancelled Replace/Forget, and
provider-token revocation/replacement recovery as optional; see issue #0008.
That choice does not waive fresh authorization or implementation isolation.

## Published metadata

Begin with discovery disabled: publication/requester reads are refused. Enable
`discovery.enabled` and restart the scenario broker. In vault Settings, explicitly
Publish/Refresh and review the retention disclosure. Cancellation must read and
upload nothing; successful publication must use fresh biometrics.

Run `roger secrets discover --vault ENTRY` with the phone offline. Verify the
last-published time and only ID/name/category metadata, no per-query approval and
no access for another requester without a current grant. Restart the broker and
reopen Settings: publication status persists. Change the vault: the snapshot
stays unchanged until explicit republication. A failed/oversized publication
preserves the prior snapshot; a successful full replacement removes old entries.

Disable discovery and verify retained catalogs become inaccessible. Verify route
changes/revoked uploaders cannot expose a prior catalog. Removal is an
administrative API operation, not a Settings button. Actual secret release still
requires approval and compares the current name independently of the catalog.

## Recovery and destructive drills

Run independent recovery, CA overlap/removal, KRL revocation and broker phone
revocation only against prepared scenario state. Existing certificates retain
their cryptographic lifetime; broker revocation does not revoke a provider token.
Verify retained tokens and SSH key identities follow the documented boundaries.

Perform biometric enrollment/key invalidation last, after the other device work,
and only with confirmed recovery access. Verify that invalidated token/CA keys
cannot authorize reads/signatures and require the documented new enrollment.

Record device/build, scenario, observation and limitations in the relevant issue
closure. Clean up only the temporary containers/routes you created; keep or
remove private local evidence deliberately, independently of source cleanup.
