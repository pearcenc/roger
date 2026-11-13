# scratch: the iPhone spike

This directory holds the throwaway code from the spike that closed on 2026-11-12 (branch `spike/ssh-certificate-poc`). It is proof-of-concept quality. It is kept so that the design it explored can be looked at again. It is not the Rogers implementation, and the implementation does not start from it.

What the spike taught is now in the [specification](../docs/spec/00-overview.md#spike-findings). Where this code and the specification disagree, the specification is right.

## Contents

| Path | What it is |
| --- | --- |
| `Package.swift`, `Sources/`, `Tests/` | SwiftPM package: `RogersCore` (certificate encoding, the guardrail check), the `Rogers` iPhone app, and `certificate-spike`, a macOS command with a software CA |
| `Resources/` | `Logo.svg` and the two PNGs rendered from it |
| `build.sh`, `build.env.example`, `scripts/bundle.py` | Cross-compile, bundle, sign, and install the app without Xcode |
| `scripts/push_bridge.py`, `scripts/push.sh` | The Python push helper that stood in for the broker, with its tests in `scripts/test_push_bridge.py` |
| `scripts/e2e.py`, `scripts/e2e.sh`, `test/sshd/` | The disposable Docker `sshd` and requester, and the checks run against them |
| `scripts/render-logo.sh`, `scripts/export-logo.swift`, `scripts/apns-sign.swift` | Icon rendering with native macOS tools, and APNs token signing |
| `docs/spike.md` | Notes on the desktop certificate spike |
| `docs/phone-spike.md` | Notes on the phone spike, in the order things were tried, with the recorded evidence |
| `Sources/OnePasswordCore/`, `Sources/Rogers/OnePasswordSpike.swift`, `scripts/fetch-op-core.sh` | 1Password spike (branch `spike/ios-1password`): 1Password's SDK core run in WasmKit on the phone, and its test screen |
| `docs/1password-spike.md` | Notes on the 1Password spike: findings, how to run it, and device results |

`build.env`, `build/`, and `e2e/` are git-ignored local state: signing inputs, build output and screenshots (including the fetched `build/onepassword/core.wasm`), and test keys and evidence. They exist only on the machine that ran the spike.

## Running it

Every script expects this directory as its working directory. The paths in the two notes are relative to it.

```sh
cd scratch
swift test
python3 scripts/test_push_bridge.py
./build.sh --unsigned
```

Signing, installing, push, and the Docker checks need the inputs described in `docs/phone-spike.md`.

## Do not carry these over

The spike took shortcuts to get to a screen quickly. None of them is part of the specification:

- a Python helper in place of the broker, with its `/responses` routes, CLI strings, and file layouts;
- a bearer token baked into the app, and hard-coded Docker hosts, identities, and addresses;
- requests with no requester intent signature, and uploads with no phone transport signature;
- a default account when a request named none;
- a principal taken from the request or built as the account plus `@test`;
- the response member name `reason` for what the specification calls `denialReason`;
- a success message or a broker response treated as proof that a host accepted a certificate;
- a simulated 1Password approval, which contacted no vault and released nothing;
- IPv4-only source addresses, which was a limit of the spike and not a decision.

The notification-icon problem recorded at the end of `docs/phone-spike.md` was never resolved. The specification tracks it as E2E-307.
