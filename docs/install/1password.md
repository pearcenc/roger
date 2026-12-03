# Set up 1Password item release

**You need** a [paired iPhone](iphone.md), an [enrolled requester](requester.md), and a 1Password account that can create a service account with read access to the vault. The phone needs network access to 1Password. Vault enrollment happens in the installed app.

## Enroll a vault

1. On 1Password.com, create a dedicated vault for the items the agent may request. Built-in personal, employee and default shared vaults are ineligible. Create a service account, select just that vault, grant read access and set an expiry. 1Password shows its token once. Obtain the vault ID, for example with `op vault get "infra" --format json | jq -r .id` if you use the 1Password CLI and jq. [1Password service account setup](https://developer.1password.com/docs/service-accounts/get-started/)
2. On the phone, open **Settings → Enroll a vault**. Enter a short **Entry ID** (for example `infra`), a display name, and the actual **1Password vault ID**. Tap **Continue to token**.
3. Use the system paste control or scan a QR code generated locally. Pasting can expose the token to clipboard history and synced devices. Clear the source clipboard afterwards. A QR code is visible to anyone who can see the screen. Keep the token off web-based QR generators and dismiss the code after scanning.
4. Under the enrolled vault in Settings, tap **Test connection** and authorize with biometrics. Look for **Connection verified**.

## Make a request

You can enroll additional vaults from **Settings → Enroll a vault**. Give each its own entry ID and read-only token.

With one configured vault, omit `--vault`. List the items and approve the request on the phone. The result contains item IDs, names and categories.

```sh
roger secrets list --reason "Find a deployment item"
```

With several vaults, run `roger secrets vaults`. If [push notifications](push.md) are enabled, tap the Roger alert to open the app. You can also open Roger directly. The app automatically returns the configured Roger entry IDs, for example `{"v":1,"vaults":["infra","staging"]}`. Choose one with `--vault infra` on either `list` or `exec`. A configured entry with an invalidated token still appears here. Replace its token on the phone before requesting items.

Replace the item ID, exact name, field and command below. The requester receives the approved item. The CLI passes the selected field to the child process through its environment. Use a trusted command that keeps the value out of its output.

```sh
roger secrets exec ITEM-ID --name "Exact item name" \
  --env SERVICE_TOKEN=credential -- COMMAND ARGUMENTS
```

The broker relays ciphertext. The phone and requester handle plaintext, and other processes running as the requester’s OS user may read it. Output redaction covers matching values of at least eight bytes. Short or transformed values can appear in output.

## What Roger caches

Vault discovery reads the phone’s current Roger configuration. The broker and requester keep no reusable vault directory.

The phone keeps an authenticated 1Password SDK client in memory for each vault entry and token generation. Every new item list still requires fresh biometric approval and calls the SDK again. Roger does not cache item lists for later requests. During delivery, the phone can retry the same encrypted response and the broker can return it to the original requester until that request expires.

## Revoke access

An extracted token works independently of the phone. Deleting the service account in 1Password revokes it. Forgetting the token in Roger or uninstalling the app leaves the upstream token valid. If the phone is lost, delete the service account. After a biometric enrollment change, create a fresh service account. When 1Password retires the bundled SDK version, update and rebuild Roger. [Vault custody and release limits](../design/secret-release.md#2-trust-boundary)
