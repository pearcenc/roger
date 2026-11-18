# 0020 — Reset all local Roger data

**Found:** Operator asked for reliable cleanup before app removal after confirming that uninstall does not guarantee Keychain cleanup
**Affects:** iOS Settings, Keychain/Secure Enclave adapters, protected local metadata, recovery documentation and device validation

## What happens

Roger offers per-token and per-AWS-generation cleanup, but it has no single action
that returns the app to first-launch local state. The initial device-key action
left approval histories, requester trust, AWS profile decisions and preferences.
Removing the app deletes its container but is not a reliable Keychain erasure
contract.

## Why it matters

An operator retiring or reinstalling a phone needs an explicit, observable and
retryable cleanup path. Local deletion does not revoke host trust, broker phone
registration, 1Password service accounts, AWS anchors or already issued sessions,
and must not be presented as remote revocation.

## What would close this

- Add a Settings action with explicit destructive confirmation and fresh
  biometric-only authorization. Cancellation changes nothing.
- Invalidate live vault clients before mutation, then empty Roger's exact private
  Keychain access group, protected support directory and preferences domain.
  Clear pending/delivered notifications and reload empty stores plus the bundled
  policy as at first launch. Make retry idempotent.
- Delete local AWS keys and records in every generation state without requiring
  an AWS operation. External anchor state is an independent follow-up note.
- State that iOS notification authorization remains system-owned and that host
  trust, broker registration/push state, provider credentials, AWS anchors and
  existing sessions require separate remote cleanup. Never claim that app
  uninstall or a software test proves physical Keychain erasure.
- Add focused regression coverage, compile the unsigned iPhone app, and document
  a physical-device observation procedure without running it implicitly.

## Outcome

Settings now provides a typed-confirmation and biometric-only local factory
reset. It invalidates vault clients, empties Roger's private Keychain group,
protected support directory and preferences, clears local notifications, and
reloads empty stores with the bundled policy. No external AWS, 1Password, broker
or host state blocks reset. The UI and specifications retain those external
cleanup notes and the system-notification limitation. Full Swift CI, the
unsigned iPhone production build, state tests and documentation checks pass. The
complete action was subsequently observed on the physical development phone,
including the success state and fresh local app state; that observation does not
prove deletion of any external provider, broker or host record.
