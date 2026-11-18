# Development cleanup notes

Roger's one-button reset is deliberately local. On the phone, open **Settings →
Device retirement → Erase all local Roger data**, type `ERASE ROGER DATA`, and
complete fresh Face ID or Touch ID. The action deletes all keys, credentials,
configuration, histories, trust decisions, exports and preferences created by
Roger after installation, then reloads the bundled phone policy. It does not wait
for or perform any external cleanup.

External test state can be cleaned up independently, before or after the phone:

- **AWS Roles Anywhere:** no AWS action is required for phone reset. Destroying
  the Secure Enclave private keys makes that phone generation unusable. A later
  Roger enrollment replaces the anchor's single current certificate bundle. If
  the test anchor/profile/role itself is no longer wanted, delete those exact
  resources separately with the normal AWS administrative tools.
- **1Password:** phone reset deletes Roger's wrapped token and enclave key. It
  does not delete the vault, service account or provider token. Delete or revoke
  those later in the 1Password administrative interface if they were test-only;
  this is never a prerequisite for the phone button.
- **Broker:** development broker configs and state belong in the repository's
  ignored `e2e/current/` directory. Stop the broker, open that folder, inspect the
  files to confirm they are the development scenario, and treat the entire
  folder as disposable. Move it to Trash or delete it. Do not delete a retained
  broker's config/state folder merely because it is named Roger.
- **SSH hosts:** with independent recovery access, remove the test Roger CA from
  each host's `TrustedUserCAKeys` file (or delete its dedicated CA file), remove
  test-only principals, validate the `sshd` configuration, and reload `sshd`.
  Confirm the old Roger certificate is refused and recovery access still works.
  Containerized test-host runtime data is ephemeral; only the intentionally
  bind-mounted SSH configuration under `e2e/current/sshd/` persists.

## Development workspace convention

All ongoing manual Roger development uses the same ignored locations:

| Purpose | Location |
| --- | --- |
| Physical-phone scenario, broker config/state, requester identities and host SSH configuration | `e2e/current/` |
| Automated build/interoperability output | `build/` |
| Short-lived agent coordination files | `tmp/` |

Do not create dated or milestone-specific scenario directories. Reuse the fixed
folder, and clear it explicitly when a fresh scenario is wanted. `.gitignore`
excludes all three locations.

When a test starts a container, use `--rm` (or the equivalent ephemeral-container
setting) so its writable layer, generated host keys and runtime data disappear
when it stops. Bind-mount only inputs that intentionally persist in the fixed
project folder. The physical-device SSH harness is the exception for host
configuration: `e2e/current/sshd/` is mounted read-only so CA/principals/KRL edits
remain visible and controllable from the project workspace. Never mount broker
database state from an unnamed external directory.
