# Build and install Roger

The app supports authenticated online certificate requests and enclave-backed
approval. Physical-device M2 exit tests remain pending; see
[online approvals](../docs/testing/m2-online.md). Approval-file import and
certificate-return share sheets are not supported.
`scratch/` remains reference material.

Use macOS with Xcode selected by `xcode-select`, Swift 6.3 or newer, and a paid
Apple Developer membership. Enable Developer Mode on a physical iPhone running
iOS 18 or newer and pair it with this Mac. Go (the toolchain in `go.mod`) is
needed for Go development and CI; the optional public 1Password core is vendored.

Run from the repository root:

```sh
./signing/setup.sh
./build.sh --install
```

Setup reads Apple Development identities from the login keychain, asks which one
to use if necessary, derives the team ID from the certificate's subject OU, asks
for a reverse-DNS prefix, and selects a physical iPhone from `devicectl`.
It derives `<prefix>.roger` as the bundle ID. It uses the optional authenticated
`asc` CLI to register that ID with Push Notifications, register the phone and
create/download a development profile. Otherwise it explains the corresponding
steps at <https://developer.apple.com/account/resources/> and asks for the
profile's absolute path. It never creates a signing certificate or exports a
private key. `./signing/setup.sh --force` replaces an existing local config.

All seven settings are documented in [local.config.example](local.config.example).
The generated `local.config`, downloaded profiles and `installed` identity record
are ignored by Git. Environment variables override config values, including an
explicitly empty `APNS_ENVIRONMENT` to omit push entitlements. `DEVICE_ID` must be
the hardware UDID covered by the profile. `POLICY_FILE` defaults to the bundled
empty policy, which enrolls no requesters or hosts. Replace it with your own
policy as implementation proceeds; it never contains a 1Password token.

For a 1Password vault, first retrieve its ID with
`op vault get "infra" --format json | jq -r .id` (replace `infra` with your vault
name). Put the result in the vault entry's `vaultId` before rebuilding. See
[Find the 1Password vault ID](../README.md#find-the-1password-vault-id) for the
setup and token-enrollment steps.

`./build.sh` builds and signs without installing. Both modes compile an arm64
iPhone release binary, render `Resources/Logo.svg` with native macOS tools,
assemble the icon catalog and bundle, embed the exact policy bytes and profile,
and verify the signed entitlements. A vault policy causes the public SDK core
to be read from `third_party/onepassword/`, digest-verified, and bundled with its
license; without one, no core is bundled. A corrupt vendored or staged core fails
verification. The RogerCore policy validator runs during the build and at app launch.

A profile must have the exact application identifier `<TEAM_ID>.<BUNDLE_ID>` and
use the team ID as its App ID prefix. A legacy prefix is refused: register a new
explicit App ID. Exactly one keychain access group is signed, the app's own.

After each successful install, `signing/installed` records the identifiers for
that device. A later install with changed identifiers is refused before profile
validation or compilation. `./build.sh --install --new-identity` explicitly
allows it: once keys exist, that change loses access to the CA key, transport
key and enrolled tokens and requires new host trust, pairing and enrollment.
Renewing a profile under the same identifiers preserves keychain access.

Provisioning and installation on a real phone remain E2E-101 validation; M0's
automated signing tests use synthetic certificates and stub tools, without an
Apple account or a phone. No CI job signs or installs the app.
