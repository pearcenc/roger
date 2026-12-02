# Sign and install the iPhone app

Check the [Mac, iPhone and signing prerequisites](../README.md#build-and-sign-the-iphone-app) first. Have your Apple Development identity in the login keychain and your iPhone paired and visible to Xcode.

Run once from the repository root for the first install.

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

The six settings are documented in [local.config.example](local.config.example).
The generated `local.config`, downloaded profiles and `installed` identity record
are ignored by Git. Environment variables override config values, including an
explicitly empty `APNS_ENVIRONMENT` to omit push entitlements. `DEVICE_ID` must be
the hardware UDID covered by the profile.

`./build.sh` builds and signs the app. Both build modes compile the arm64
iPhone release, render the icons, verify and bundle the pinned 1Password SDK
core and its license, embed the provisioning profile, and verify the signed
entitlements. Configure vaults later in [Roger Settings](../docs/install/1password.md).
Use `BUILD_NUMBER` to override the app build number. The release version comes
from [the shared version file](../internal/version/VERSION).

A profile must have the exact application identifier `<TEAM_ID>.<BUNDLE_ID>` and
use the team ID as its App ID prefix. A legacy prefix is refused: register a new
explicit App ID. Exactly one keychain access group is signed, the app's own.

After each successful install, `signing/installed` records the identifiers for
that device. A later install with changed identifiers is refused before profile
validation or compilation. `./build.sh --install --new-identity` explicitly
allows it: once keys exist, that change loses access to the CA key, transport
key and enrolled tokens and requires new host trust, pairing and enrollment.
Renewing a profile under the same identifiers preserves keychain access.

Automated signing tests use synthetic certificates and stub tools, without an
Apple account or a phone. Device checks are documented in
[the reusable validation guide](../docs/testing/device.md). No CI job signs or installs the app.
