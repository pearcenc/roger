# Upgrade, reset or retire Roger

## Upgrade with compatible state

Build the new broker binary and run
`config validate` with it as the broker account. Stop the broker, copy the
whole state directory to a
protected backup (the database with its `-wal` and `-shm` files, and
`phone-ca/`), install the binary and start it. Keep any backup with the release
that can read it. Install the app with the same signing identifiers to keep its
keys and replace the requester binary to keep the existing profile.

**Back up the state directory** while the broker is stopped. It holds no private
keys or secret values in the clear, but it does hold phone and requester public
keys, enrollments, revocation records, request metadata, denial notes, push
tokens, and sealed ciphertext until each request's deadline. Keep the backup
owner-only. Restoring an older copy can restore older requester authority.

## Reset incompatible state

For an incompatible pre-1.0 change, install the app and both Go binaries from
the same release and reset affected state explicitly:

- **iPhone.** Use **Settings → Device retirement → Erase all local Roger data**
  while the existing app can still open its stores. After installing, pair the
  phone to a fresh installation and reestablish SSH host trust, requester and vault
  enrollment as applicable. The reset deletes Roger's local keys, including
  its SSH CA, and leaves external services and host trust in place.
- **Requester CLI.** Delete the selected Roger profile's config, identity and
  runtime files, then re-register and rebuild its Roger known-hosts file from
  trusted host keys. Check the [profile lookup order](requester.md#requester-profile-lookup)
  or the `--config FILE` override to identify the selected profile. Verify the
  identity and known-hosts paths and remove only files dedicated to that
  profile. Remove each managed alias directory for that profile using its
  `configFile` path as a reference. Pass `--config FILE` to re-register at
  the same path after removal.
- **Broker.** Stop it, discard the incompatible data in its dedicated state
  directory, and start with an empty, owner-only state directory. Update and
  validate the broker configuration for the new release, then pair and enroll
  again. Preserve external signing inputs and provider keys.

**Upgrading from broker API v1.** The broker API uses `/v2` and requires SQLite
schema 8. Verify independent access to each SSH host. Reset all three
components and replace the old SSH CA explicitly.

## Revoke or retire

**Revoke a requester** in Roger Settings. This disables approval locally and,
when received by the broker, expires its pending requests and blocks retrieval.
That key cannot register again on the installation. Use a new key and requester
profile with fresh approval. Already issued certificates and provider
credentials obey their own lifetimes and revocation rules.

**Recover after phone loss or retirement.** Take the old broker offline.
Use independent SSH access to retire its CA, revoke the phone's provider
credentials upstream, and start with empty broker state, a fresh phone and
new requester profiles. When the old phone is available, erase Roger's local
data in Settings. See [the recovery procedures](../testing/device.md#recovery-and-destructive-drills).
