# 1Password from the iOS app

Branch `spike/ios-1password`. Goal: resolve a 1Password secret directly on the
phone by running 1Password's SDK core (Rust compiled to Wasm) inside the app.

**Spec conflict.** This deviates from [05 Secret release](../../docs/spec/05-secret-release.md)
SEC-002: "No master password, service token, or vault secret is embedded in the
phone app." On-device resolution needs a service-account token on the phone, and
anyone who extracts it gets the same vault access. The spec puts that token in the
vault gate behind `sshd` instead. Treat this spike as exploratory. Scope the
service account to a throwaway vault and do not reuse its token.

## Token provisioning: paste or QR code

The token is never in the build. The user enters it once, at runtime, and the
phone keeps it in the Keychain. Both entry paths below feed the same validation
and storage.

**Paste (build first).** It's the simplest to build: a `SecureField` in Settings plus a
`UIPasteControl` paste button, which reads the clipboard only when tapped and
triggers no paste prompt. Getting it there from the Mac
(`op read ... | pbcopy`) sends it through Universal Clipboard. While it sits on
the clipboard, Mac clipboard managers can record it and other apps can read it.
After saving, clear the phone clipboard, and on the Mac copy something else or
run `pbcopy < /dev/null`.

**QR code (cleaner hygiene).** The phone scans it from a QR code shown on the Mac.

- **Mac side:** render the QR in the terminal straight from 1Password, so the token
  never touches disk, the clipboard or shell history:
  `op read "op://<vault>/<item>/credential" | qrencode -t ansiutf8`, then clear the
  screen. Never use a web QR generator.
- **Phone side:** an in-app scanner (VisionKit `DataScannerViewController`), not
  the system Camera app, which offers to copy the text (and Universal Clipboard
  syncs it). Accept only payloads that start with `ops_`. The app needs
  `NSCameraUsageDescription`.
- **Storage:** a Keychain item with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`
  and `.biometryCurrentSet` access control, so it is excluded from backups and
  sync and needs Face ID to read, like the CA key. Settings gets **Replace token**
  and **Forget token**.

What it fixes: decompiling the IPA no longer gives up a token, and each install
can have its own revocable service account. What remains: the plaintext token is
in memory whenever it is passed to `init_client`. A jailbroken or compromised
phone can still read it, and unlike the Secure Enclave CA key, an extracted token
works anywhere until it is revoked. The QR is also exposed while it is on screen.
If that matters, encrypt the payload to a Secure Enclave key on the phone so that
a photo of the code is useless.

## Which module to run (checked 2026-11-13)

1Password ships no iOS native build and no Swift SDK. Both public Wasm builds of
the core were downloaded and their import sections read:

| | Go SDK `onepassword-sdk-go` v0.4.1 | JS SDK `@1password/sdk-core` 0.5.0 |
|---|---|---|
| File | `internal/wasm/core.wasm`, 9.5 MB | `nodejs/core_bg.wasm`, 14 MB |
| Host interface | Extism plugin, 20 imports | wasm-bindgen, 93 imports, all `__wbindgen_placeholder__` |
| Entry points | `init_client`, `invoke`, `release_client` | JS glue in `core.js` |
| License | MIT | MIT |

**Use the Go SDK's module.** Its imports are 16 Extism kernel functions plus 4
small 1Password ones. The JS module's hash-suffixed glue imports would mean
emulating JS objects, Promises and `fetch` in Swift. (The Go module also exports
some leftover `__wbindgen_describe_*` functions. They aren't imports, so the host
can ignore them.)

Go module imports:

- `extism:host/env`: `alloc`, `free`, `length`, `length_unsafe`, `load_u8`,
  `load_u64`, `store_u8`, `store_u64`, `input_length`, `input_load_u8`,
  `input_load_u64`, `output_set`, `error_set`, `http_request`,
  `http_status_code`, `http_headers`
- `op-extism-core :: random_fill_imported(i32 len) -> i64`: writes `len` random
  bytes into Extism memory and returns their offset
- `op-now :: unix_time_milliseconds_imported() -> i64` and the same function under
  `zxcvbn`
- `op-time :: utc_offset_seconds() -> i64`

No WASI imports.

## Protocol, from the Go SDK's `internal/core.go`

All calls exchange JSON bytes through Extism input and output, and run on a
single-threaded instance behind a lock.

1. `init_client` takes `{"serviceAccountToken", "programmingLanguage",
   "sdkVersion" (Go SDK value "0040102"), "integrationName",
   "integrationVersion", "requestLibraryName", "requestLibraryVersion", "os",
   "osVersion", "architecture", "account_name"}` and returns a JSON `u64` client
   ID.
2. `invoke` takes `{"invocation": {"clientId": N, "parameters": {"name":
   "SecretsResolve", "parameters": {"secret_reference": "op://..."}}}}` and
   returns a JSON string.
3. `release_client` takes the JSON client ID.

The Go host limits HTTP to `*.1password.com`, `.ca` and `.eu`, plus 1Password's
internal staging domains. The Swift host should enforce the same allowlist in
`http_request`.

## Swift host (built)

- `Sources/OnePasswordCore`: `ExtismKernel` (host byte store, reset per call),
  `OnePasswordCore` (WasmKit imports, `init_client`/`invoke`/`release_client`),
  `BlockingHTTP` (synchronous ephemeral `URLSession`, HTTPS to `*.1password.com`,
  `.ca` and `.eu` only), and `OnePasswordRunner` (one instance, own 16 MB-stack
  thread, live trace).
- `scripts/fetch-op-core.sh` fetches `core.wasm` from the Go module at v0.4.1 and
  checks its SHA-256. `build.sh` runs it, and `bundle.py` copies the core in as
  `OnePasswordCore.wasm`. The binary is not committed.
- Settings → **1Password spike** (`Sources/Rogers/OnePasswordSpike.swift`): paste
  a token, which is encrypted to a Face ID Secure Enclave key (ECIES), then resolve
  an `op://` reference. A trace without secrets goes to `Documents/op-trace.log`.
- `swift test --filter OnePasswordCoreTests` covers the kernel, the host
  allowlist, and the real core rejecting a malformed token on macOS.

Gotchas found on the device:

- The core accepts only `darwin`, `linux` or `windows` as `os`. Sending `ios` fails
  at device registration: "The OS name is invalid: ios".
- Build in release mode (`ROGERS_CONFIGURATION=release ./build.sh --install`).
  With a debug WasmKit, sign-in had not finished after 6 minutes.

## Run it

Commands run from `scratch/`. `build.sh` fetches the core, so it needs `go` and
network access on the first build.

1. **Build and install** as a separate app, so the push-enabled Roger and its CA
   key are left alone. A wildcard development profile works, because this app
   needs no push. Put the signing values in `build.env` (see
   `build.env.example`) or pass them inline:

   ```sh
   ROGERS_CONFIGURATION=release \
   ROGERS_BUNDLE_ID=com.jjp.rogers.op-spike ROGERS_DISPLAY_NAME="Roger 1P" \
   ROGERS_TEAM_ID=… ROGERS_SIGNING_IDENTITY="Apple Development: …" \
   ROGERS_PROFILE=/path/to/wildcard.mobileprovision ROGERS_DEVICE_ID=… \
   ./build.sh --install
   ```

   Always build in release mode; see the gotchas above.

2. **Create a read-only service account** for the test vault. Creating one
   changes your 1Password account, so it is a manual step. The token is shown
   only once:

   ```sh
   op service-account create "Roger iOS spike" --vault infra:read_items --expires-in 7d --raw | pbcopy
   ```

3. **On the phone:** open Roger 1P → Settings → 1Password spike, tap **Paste**
   (Universal Clipboard brings the token across), then clear the Mac clipboard
   with `pbcopy < /dev/null`. Enter an `op://vault/item/field` reference and tap
   **Resolve with Face ID**.

4. **Read the trace** if a resolve fails or hangs. It is written live:

   ```sh
   xcrun devicectl device copy from --device "$ROGERS_DEVICE_ID" \
     --domain-type appDataContainer --domain-identifier com.jjp.rogers.op-spike \
     --source Documents/op-trace.log --destination op-trace.log
   ```

5. **Clean up:** tap **Forget token** in the app. Delete the service account on
   1Password.com rather than waiting for it to expire.
   Delete Roger 1P from the phone when you are done; Roger is unaffected.

Tests: `swift test --filter OnePasswordCoreTests`. The test against the real core
is skipped until `scripts/fetch-op-core.sh` has run.

## Result on the iPhone 16e (2026-11-13)

The release build was installed as a separate app (`com.jjp.rogers.op-spike`,
"Roger 1P", wildcard development profile, no push). It resolved
`op://infra/odds-api-key/credential` with a service account scoped to the `infra`
vault (read only, 7-day expiry). Times from the trace, measured from the tap after
Face ID:

| Stage | Elapsed |
|---|---|
| Load core (read, parse, instantiate 9.5 MB) | 0.04 s |
| `auth/start` returns | 0.26 s |
| SRP compute, then `auth` | 1.04 s |
| Key compute, then `confirm-key` | 2.68 s |
| `auth/complete`, signed in | 2.86 s |
| vaults, keysets, item overviews, item: resolved | 3.77 s |

Each request took 0.03–0.16 s, so about 2.4 s of the total is interpreted crypto,
which happens on every sign-in. Holding the client between resolves would bring a
repeat lookup down to about 0.9 s, but would keep a live session in memory.

Risks still open: 1Password deprecates old SDK versions, so the embedded core needs
periodic refreshing. The Extism host interface is not a public 1Password API. The
token is plaintext in process memory during each sign-in.
