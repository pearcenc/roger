# Physical-device validation

Use a real iPhone for Secure Enclave, biometric, protected-storage, camera and
notification checks. Use a disposable Linux SSH server and synthetic vault data.
This is a reusable procedure, not a release-status checklist. Open tasks and
optional checks are recorded in `issues/`.

## Isolate and prepare

Build the requester and broker, prepare a private scenario with `scripts/e2e.sh`,
and use a dedicated HTTPS origin/Serve port. Keep scenario state, requester keys,
recovery keys and logs under ignored `e2e/current/` with owner-only permissions. Never
replace the configuration, database, keys or routes of an active deployment.

1. Establish independent recovery access before enrolling Roger's CA.
2. Set a fresh scenario broker config with its own absolute state directory.
   Validate it, start the broker, and expose only that listener over HTTPS.
3. Keep the installed app's identifiers unchanged. Build/install
   using the [signing guide](../../signing/README.md).
4. Pair the phone on the empty broker, compare fingerprints, install the CA public key
   and host-qualified principals on the disposable server, and pin its separate
   SSH host key in the requester's known-hosts file.
5. Enroll a separate requester through `roger register` and verify its key
   fingerprint on the phone. Use the exact observed source
   CIDR for each SSH request.

## Approval review typography

Compare synthetic SSH, sudo, and 1Password requests on the same phone. Check
that the host or vault uses the same large bold style and that the remaining
decision facts share the same bold value style. At a larger Dynamic Type size,
verify that long values can be expanded and that the review remains scrollable.

## SSH and broker lifecycle

Request a certificate with `roger ssh HOST --account ACCOUNT --source CIDR
--reason TEXT --duration 20m`. Verify the review matches the signed requester,
host, account, complete source list and login window. Check that approval
requires a fresh biometric prompt. Confirm a real SSH login succeeds. Inspection with `ssh-keygen -L` alone is not
an authentication test.

Exercise denial/notes, prompt cancellation, wrong or revoked requester, malformed scope and expiry.
Verify the phone distinguishes signed, durable and acknowledged; broker
acknowledgment does not claim that a login occurred. Interrupt delivery and
restart the app/broker: retries must reuse the identical stored artifact without
another signature. Keep output and metadata sufficient to distinguish these
outcomes without exporting private keys.

Keep Roger open after requests arrive. Delay a broker queue response so it
arrives after an approval is acknowledged. Verify that the same request ID stays
out of the review, the requester receives the result, and the next refresh
shows any other pending requests. Repeat for a stored decision retried after a
lost response. Confirm that retry uses the original decision and requires no
biometric prompt.

On SSH and sudo reviews, cancel the biometric prompt and confirm that the
reason appears beside Approve. Retry and verify that the previous message
clears. Interrupt broker delivery after signing and check that the review
explains the delivery failure and offers a retry of the saved decision. If the
broker rejects delivery as expired, confirm that the notice stays visible after
the review closes. At a larger Dynamic Type size, confirm that each message
remains readable.
After a successful approval or denial, verify that History shows the broker
acknowledgment. With two distinguishable synthetic requests pending, open the
first and repeat for acknowledgment, expiry, and removal from the broker queue
between refreshes. The second review should appear immediately, with one
inline notice explaining the change and decision controls dimmed for one
second while visible. Hold a touch on Approve through the replacement and
release it after the delay. Only a new tap should start biometric approval.
Repeat for Deny and verify that a held touch cannot open its dialog. In a
controlled queue test, replace the second review again during the delay.
Verify that the notice updates in place and the newest request has its own
one-second delay. Confirm there is nothing to dismiss, and that a first
request arriving to an empty queue can be acted on immediately.

## Notifications

With APNs configured for the app's actual team, topic and environment, exercise
foreground/background delivery, denied permission, Focus, offline recovery and
stale token handling. A provider acceptance is not proof of a displayed banner.
Check app registration state separately from notification permission, device
registration and provider acceptance. Use a dedicated scenario for fresh pairing
or default-routing restart checks.

With Roger in the background, run `roger secrets vaults`. Verify that the
generic alert arrives, then tap it and check that the CLI receives the expected
entry IDs without an approval prompt.

## Secret release and custody

Create an isolated 1Password vault containing synthetic canaries, duplicate
names, an empty item and representative extra/OTP/attachment properties. Create
read-only service-account tokens with expiry for that vault. Never copy their
values into configuration, logs, screenshots or issues. Enroll the entry and its
exact provider vault ID in Settings.

- With no token enrolled, inspect a request naming an explicit entry: approval is unavailable and Deny
  remains possible. Enrollment uses the system paste control or local QR scan;
  verify input refusal, clipboard clearing and camera-permission behavior.
- Use Test connection with fresh authorization. An empty accessible vault
  succeeds without displaying names/counts or publishing anything.
- With Roger open, run `roger secrets vaults` from an enrolled requester before
  enrollment, after enrollment and after forgetting an entry. Check the returned
  entry IDs and confirm there is no approval prompt.
- With one entry, omit `--vault` on an item list. Verify that the phone shows
  that entry and requires biometrics. With two entries, verify the same command
  returns a denial asking for an explicit entry ID.
- Use `roger secrets list --vault ENTRY` to verify approval-and-seal listing of
  IDs/names/categories only. Distinct items with duplicate names stay distinct.
- Use `roger secrets exec ITEM-ID --vault ENTRY --name "Exact name"` with explicit
  env/file bindings and `-- COMMAND`. Have the command assert nonempty/equal
  values without printing them. Verify file modes and removal after exit.
- Check that the release review leads with the enrolled vault name, requester-supplied
  item name and registered requester label. Expand Technical details to compare the
  exact vault, item and requester IDs and the key fingerprint. At a larger Dynamic Type
  size, verify that long summary values can be expanded.
- Repeat a warm read: another biometric approval is required. Cancellation must
  perform no provider read or release. Rename/delete an item between review and
  approval and verify final name-mismatch/item-not-found behavior.
- With a warm vault client for a synthetic item, interrupt a read by interrupting
  provider connectivity while keeping the broker reachable. Restore connectivity
  and approve the still-pending request with fresh biometrics in the same app
  launch. Verify that the interrupted attempt released nothing and that the
  new approval succeeds. Repeat after leaving Roger in the background and
  opening the next request from its alert if push is configured.
- Exercise synthetic output boundaries, two-entry isolation, phone restart and
  update/reinstall persistence. Successful Forget or a token generation change must invalidate the old review without changing the SSH CA/transport identities.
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

## AWS SSO compatibility

This check is separate from AWS enrollment. It obtains/discards an SSO access
token, not role credentials, and performs no trust-anchor mutation. Follow
[the current contract](../design/aws-sso.md). Physical results remain under
#0014 until actually observed.

1. Have the AWS operator verify the Identity Center Issuer URL and SSO region
   against the active instance (console or documented live-instance derivation). Keep the value on the phone/private coordination surface; do not
   infer it from the portal start URL or copy credentials into a fixture.
2. Build/install with the existing identifiers through the signing
   guide. Do not run setup/identity replacement or change a running broker.
3. Open Settings → AWS setup and status. Accept/review the intended
   public profile if necessary; profile acceptance still grants no requester.
4. Under **Advanced AWS recovery** for the accepted profile, choose **Check AWS sign-in compatibility**. Verify
   the profile/portal/region, paste the verified Issuer URL, review the human SSO
   access disclosure, then acknowledge it and start the check.
5. Observe registration. If rejected, record only the fixed category/stage and
   stop; coordinate the loopback callback candidate with the AWS operator. Do not silently
   substitute device flow or change the anchor. Do not export raw responses.
6. If the browser opens, verify the intended organization/federation and perform
   the sign-in. Observe whether Google actually requests NFC YubiKey MFA and
   whether the phone can complete it. Private mode alone is not evidence.
7. Observe return to Roger and the token-exchange result. Record device/OS/build,
   callback accepted or rejected, final stage/category and the actual MFA event
   (or absence). Do not capture codes, tokens, client secrets or authorization URLs.
8. Exercise explicit cancellation and a fresh attempt. Verify cancellation does
   not continue to token exchange. A fresh attempt must get new state/verifier
   and client registration; the app shows no enrollment-ready state afterward.

Do not claim later AWS role/OU/anchor authentication, session duration, renewal
or credential delivery from this compatibility check. Those remain under #0012.

## Recovery and destructive drills

Run independent recovery, CA overlap/removal, KRL revocation and fresh setup after simulated phone loss only against prepared scenario state. Existing certificates retain
their cryptographic lifetime; requester revocation does not revoke a provider token.
Verify retained tokens and SSH key identities follow the documented boundaries.

Perform biometric enrollment/key invalidation last, after the other device work,
and only with confirmed recovery access. Verify that invalidated token/CA keys
cannot authorize reads/signatures and require the documented new enrollment.

Record device/build, scenario, observation and limitations in the relevant issue
closure. Clean up only the temporary containers/routes you created; keep or
remove private local evidence deliberately, independently of source cleanup.

### Roger local-data reset

Run this only after completing other device checks and establishing independent
SSH, broker, 1Password and AWS recovery/revocation paths. Use synthetic vault and
AWS generations; never use the action merely to clean up an ordinary source test.

1. Record only public fingerprints/status for the current SSH CA, transport key,
   enrolled synthetic vault token and staged AWS generations. Include enrolled or
   uncertain local AWS state and confirm it does not block local reset.
2. Open Settings → Device retirement → **Erase all local Roger data**. Verify an
   incorrect confirmation phrase cannot continue. Cancel biometrics and confirm
   the CA, transport, token and AWS key references remain unchanged.
3. Repeat with the exact phrase and successful fresh biometrics. Confirm the app
   reports completion, disconnects locally, offers CA creation again, reports no
   enrolled vault token, has empty histories/requester trust/AWS configuration,
   and still shows empty stores after relaunch.
4. Using a permitted metadata-only diagnostic, confirm Roger's exact private
   Keychain access group contains no Secure Enclave key and its wrapped-token
   service has no record. Do not export or read private material.
5. Confirm pending/delivered Roger notifications are cleared, while the iOS
   notification authorization is unchanged. Confirm deployed SSH trust, broker
   phone registration/push state, the synthetic 1Password service account and any
   AWS anchor are unchanged until removed through their separate administrative
   paths. Repeating the local action is idempotent.

A successful software test or `SecItemDelete` return is not a physical-device
observation. Record the actual device/build and any incomplete deletion result.

The operator observed the complete local reset on the physical development phone,
including its success state and fresh local app state. This does not establish
deletion of any external provider, broker or host record, or independently verify
every Keychain and notification check above.

## Guided AWS setup

Use a fresh authorized test setup and the intended broker origin. Obtain separate
operator approval for app installation and for the exact live AWS anchor
operation. To observe the failure path without authorizing anchor mutation,
cancel the browser before approval.

1. Open **Settings → AWS setup and status**. Verify that it shows no
   accepted profile and offers profile review for the configured broker. Accept the test
   profile and verify that its display name appears and no grant was applied
   by profile acceptance.
2. Open the requester grant review, confirm the exact requester and key, and
   save the grant separately. Follow **Review local key staging** and complete
   the separate confirmation and three biometric prompts. On return, verify
   that the status is staged and **Review AWS enrollment** is the next action.
3. Open enrollment, verify the exact anchor and CA fingerprint, and use the
   verified Identity Center issuer. Observe browser progress independently
   of generation status. For a cancelled or rejected authorization, dismiss
   the sheet and relaunch. Verify the staged state, saved failure category,
   and text showing that no anchor operation started for those keys.
4. If the exact live operation was approved, verify the saved enrollment
   after remote readback and authentication, or capture the safe failure
   category and mutation status after relaunch. Follow **Review generation
   recovery** for an interrupted or uncertain generation and verify it offers
   no ordinary replacement. The reconciliation review explicitly authorizes
   enabling or disabling the exact anchor. Check that a matching CA can be
   re-enabled and verified, and that a mismatching CA is not enabled or replaced.

Record the actual phone observation in #0022, with only public status and
no tokens or provider responses in the tracker.

## AWS local key staging

Use synthetic public profile settings and preserve the app's existing signing
identity and all unrelated local state. Installation is a separate operator
action; source changes and unsigned CI do not authorize installing a build.
No AWS account, SSO, anchor or role operation is needed for this procedure.

1. Accept a synthetic profile for the intended exact broker origin, approve a
   requester grant, open **Review local key staging**, review
   revision/OU/lifetimes, then
   explicitly confirm staging. Observe separate fresh biometric authorization
   for CA self-signing, leaf signing and the authentication-key proof; do not
   count software tests or a key-reference check as biometric evidence.
2. Confirm the state says locally staged and never remotely enrolled/usable.
   Record only public generation/fingerprint metadata as needed. Observe that
   existing SSH, transport and vault identities remain unchanged.
3. Cancel each biometric prompt in separate attempts. Relaunch after interruption;
   the attempt must remain interrupted, with no automatic signing retry. Discard
   only that attempt from **Advanced AWS recovery**. Return to setup and
   retry staging explicitly. Exercise explicit deletion and relaunch.
4. Reopen Settings after profile replacement/removal. Retained generations remain
   available for explicit cleanup under the same broker origin; an old revision
   cannot be used to stage a current accepted profile silently.
5. Confirm **Local key metadata protection verified: complete file protection
   and excluded from backup** in **Advanced AWS recovery** after relaunch. This read-only
   startup check inspects the actual archive attributes. Lock the phone and
   attempt a bounded read of only the public metadata, then repeat unlocked;
   developer services may independently refuse locked-device access, so a failed
   read alone does not establish the protection class.
6. Check Keychain attributes using a permitted local diagnostic without exposing
   key material: distinct Secure Enclave CA/authentication tags per generation,
   ThisDeviceOnly and biometric-current-set protection. Verify metadata complete
   file protection and backup exclusion on the device. Observe lock/relaunch
   behavior; successful atomic-write fakes do not cover that boundary.
7. With explicit operator approval for changing device biometrics, observe key
   invalidation and refusal to sign without silently creating replacement keys
   or using passcode fallback. This optional destructive device-state check is
   not implied by the code change. Keep it open if not performed.

No stage proves remote Roles Anywhere acceptance, hardware MFA, remote revocation
or release correctness. Those require the later enrollment/credential slices.


## AWS leaf certificate renewal

Use an enrolled test profile with a valid CA. In **Settings → AWS setup and
status**, note the current leaf expiry and open **Review certificate renewal**.
Confirm the reviewed profile and exact anchor, then approve the two separate
biometric prompts for CA signing and Roles Anywhere verification. Confirm that
AWS Setup shows the later expiry after relaunch. Compare public generation
metadata for an unchanged CA fingerprint and authentication public key and a
changed leaf serial and validity. Run a separate approved requester release
with a read-only identity check. Observe that no browser sign-in or anchor
replacement is needed. Verify cancellation preserves the previous certificate.
Do not change the device clock or attempt to reset unrelated state for this
procedure. Record physical results under #0023.
