# Sign and install the iPhone app

## Prepare the signing Mac and iPhone

1. Check the [toolchain and device requirements](../README.md#build-and-sign-the-iphone-app). Open full Xcode once to finish first-launch setup. Select that Xcode under **Settings → Locations → Command Line Tools**. From the Roger checkout, `xcrun --sdk iphoneos --show-sdk-version` should print an SDK version.
2. In **Xcode → Settings → Apple Accounts**, sign in and select your paid developer team. Under **Manage Certificates**, use an existing **Apple Development** identity with its private key on this Mac, or use **+ → Apple Development** to create one. Setup looks in the login keychain. Check that `security find-identity -v -p codesigning ~/Library/Keychains/login.keychain-db` lists a valid Apple Development identity for that team. [Apple’s signing identity guide](https://developer.apple.com/documentation/xcode/sharing-your-teams-signing-certificates)
3. Connect and unlock the iPhone, accept the trust prompt, and pair it in Xcode. On the phone, enable **Settings → Privacy & Security → Developer Mode** and complete the restart and confirmation. Check that `xcrun devicectl list devices` shows the phone.

## Provision the app

From the checkout root, run `./signing/setup.sh`. Select the signing identity and phone if prompted. Enter a reverse-DNS prefix you control (for example, `com.example` produces `com.example.roger`). Keep that bundle ID for future builds.

If the [App Store Connect CLI](https://asccli.sh/) (`asc`) is authenticated for the team and can manage its identifiers, devices and profiles, setup provisions the app automatically. Otherwise setup pauses for a downloaded profile. While it waits, open the team’s [Certificates, Identifiers & Profiles](https://developer.apple.com/account/resources/) and complete these steps with an account that can manage those resources.

1. Under **Identifiers**, select or register an explicit App ID with the exact bundle ID from setup and the team ID as its prefix. Enable **Push Notifications** and save. [Register an App ID](https://developer.apple.com/help/account/identifiers/register-an-app-id)
2. Under **Devices**, register the iPhone using the hardware UDID printed by setup, or confirm that device is already enabled.
3. Under **Profiles**, generate an **iOS App Development** profile for that App ID, the development certificate selected on the Mac, and that iPhone. Generate a fresh profile if you just enabled Push Notifications on an existing ID. Download the `.mobileprovision` and enter its absolute path at the waiting prompt. [Create a development profile](https://developer.apple.com/help/account/provisioning-profiles/create-a-development-provisioning-profile/)

Setup validates the profile and writes `signing/local.config` with `APNS_ENVIRONMENT='development'`. Run `./build.sh --install`, then [pair the phone](../docs/install/iphone.md#pair-the-phone). To receive background alerts, also [configure the broker’s APNs key](../docs/install/push.md). Foreground requests work with broker push disabled.

## Local configuration and upgrades

Use `./signing/setup.sh --force` to replace an existing local config.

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
