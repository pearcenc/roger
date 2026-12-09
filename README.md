# Roger

With Roger, you can approve an agent’s SSH login, macOS sudo access, or 1Password secret release from your iPhone. Enable push notifications to get alerts while the app is in the background. Tap an alert to review the request and approve it with Face ID or Touch ID.

The Secure Enclave on your iPhone holds the signing keys for SSH and sudo certificates and protects the stored 1Password vault tokens. The phone verifies signed requests and requires fresh biometrics for approval. The broker you run carries requests and decisions and relays released secrets encrypted for the requester.

**Broker trust.** The requester trusts the broker and its HTTPS proxy to relay the phone’s responses faithfully. A compromised broker or proxy can substitute secret results or withhold requests. Genuine secret results stay encrypted for the requester. [Secret result authentication](docs/reference/protocol.md#92-sealing)

Roger is early-stage, self-hosted software for a single operator. **Use it at your own risk.** Automated tests cover approval and credential handling. Before deploying, read the [security page](SECURITY.md) for the design limits and what you need to secure yourself.

### iPhone screenshots

<table>
  <tr>
    <td align="center">
      <img src="docs/screenshots/ssh-approval.png" width="240" alt="SSH approval showing the host, account, window for new logins, and source scope."><br>
      SSH approval<br>
      Review the window for new logins to a specific host and account.
    </td>
    <td align="center">
      <img src="docs/screenshots/onepassword-list-items.png" width="240" alt="1Password item listing request for the enrolled Demo Vault."><br>
      1Password item listing<br>
      Review a request to list item metadata from an enrolled vault.
    </td>
  </tr>
  <tr>
    <td align="center">
      <img src="docs/screenshots/sudo-approval.png" width="240" alt="sudo approval showing the Mac, invoking user, and terminal."><br>
      sudo approval<br>
      Review a request to open a sudo authentication window on a Mac.
    </td>
    <td align="center">
      <img src="docs/screenshots/onepassword-release.png" width="240" alt="1Password secret release showing the vault, item name, requester, and credential lifetime."><br>
      1Password secret release<br>
      Review a request to release a specific vault item.
    </td>
  </tr>
</table>

## Set up Roger

For a first installation, start with SSH. Use the same Roger revision for the broker, phone and requester. The current development release is 0.1.0. Pre-1.0 upgrades can require a fresh setup.

1. **Install one broker.** Choose a [Linux server with systemd](docs/install/broker-linux.md) or a [Mac with launchd](docs/install/broker-macos.md). We recommend a [private Tailscale HTTPS endpoint](docs/install/broker.md#choose-the-broker-address) reachable from the iPhone and agent machine.
2. **Install and pair the iPhone app.** You need a Mac for signing and a physical iPhone with biometrics. If you use Tailscale for the broker, connect the phone and the agent machine to its tailnet. [iPhone setup](docs/install/iphone.md)
3. **Enroll the requester.** Install the CLI on the machine where the agent runs. Approve its fingerprint on your phone. [Requester setup](docs/install/requester.md)
4. **Enable the access you want.** Each guide lists its own prerequisites and a first request to verify setup.

| To approve | Configure |
| --- | --- |
| A window for new SSH logins to a specific account on a host | [SSH host and first login](docs/install/ssh.md) |
| A local sudo authentication window on a Mac | [macOS sudo and recovery account](docs/install/sudo.md) |
| Release of a 1Password item to a command | [1Password vault](docs/install/1password.md) |
| A 15-minute AWS role session | [AWS Roles Anywhere](docs/install/aws.md) (experimental, further validation paused) |

Roger can receive requests while the app is open. For background alerts, see [push notifications](docs/install/push.md).

## Configure agent environments

Once a workflow works, tell your agents when to use Roger for SSH, macOS sudo,
and 1Password. Roger finds the [default requester profile](docs/install/requester.md#requester-profile-lookup)
for the agent's OS account. If you set up a separate profile, give agents its
`--config` path. The [agent configuration guide](docs/install/agent-guidance.md)
has a copyable instruction file and skills for Codex and Claude, with setup and
testing steps.

## Build the command-line tools

On the first build machine, clone Roger and record the commit with `git rev-parse HEAD`. On each additional build machine, select that commit with `git checkout --detach COMMIT` in a fresh clone. Run the build commands from the checkout root.

```sh
git clone https://github.com/pearcenc/roger.git
cd roger
```

Go builds use the toolchain pinned in [go.mod](go.mod), currently Go 1.27.4. CI builds for Apple silicon macOS and x86-64 or ARM64 Linux.

```sh
mkdir -p build
CGO_ENABLED=0 go build -o build/roger ./cmd/roger
CGO_ENABLED=0 go build -o build/roger-broker ./cmd/roger-broker
build/roger --version
build/roger-broker --version
```

To build for another host, add its target to the build command, for example `GOOS=linux GOARCH=amd64` for x86-64 Linux. Transfer the matching binary to that host.

### Build with Nix

With Nix and the `nix-command` and `flakes` features enabled, build only the package you need. These commands give each result a separate path.

```sh
nix build .#roger -o result-roger
nix build .#roger-broker -o result-broker
nix build .#roger-pam -o result-pam     # Apple silicon macOS only
```

The binaries are `result-roger/bin/roger` and `result-broker/bin/roger-broker`. The PAM module, helper and callback shell are in `result-pam/libexec/roger/`. Another flake can use `inputs.roger.url = "github:pearcenc/roger";` and select `inputs.roger.packages.${system}.roger`, `.roger-broker` or the Darwin `.roger-pam` package. The default package is the requester. Apple silicon nix-darwin configurations can import `darwinModules.roger-sudo`. See the [sudo installation guide](docs/install/sudo.md#install-with-nix-darwin).

## Build and sign the iPhone app

- **Mac:** Full Xcode selected with `xcode-select`, Swift 6.3 or newer, the iPhoneOS SDK, and Python 3 for icon generation. Xcode 26.4 includes Swift 6.3 and runs on macOS Tahoe 26.2 or later. Check compatibility with your Mac and iPhone when choosing Xcode. [Apple’s Xcode requirements](https://developer.apple.com/xcode/system-requirements/)
- **Signing:** A paid Apple Developer membership and an Apple Development certificate with its private key in your login keychain. On a fresh Mac, [create the signing identity and prepare the phone](signing/README.md#prepare-the-signing-mac-and-iphone) before running setup.
- **Device:** A physical iPhone running iOS 18 or later with a passcode, Face ID or Touch ID enrolled, Developer Mode enabled, and the device paired with the Mac in Xcode.

On the signing Mac, use the same [source checkout](#build-the-command-line-tools) as the broker. Roger is a Swift package. The scripts build and sign it directly. Check the selected tools, then run setup for the first install. See the [provisioning steps](signing/README.md#provision-the-app) for the choices at each prompt.

```sh
swift --version
xcrun --sdk iphoneos --show-sdk-version
./signing/setup.sh
./build.sh --install
```

To build a signed app without installing it, run `./build.sh`. Keep the team and bundle identifiers stable on upgrades so the app can open its keys. Setup enables the app’s development push entitlement. For background alerts, also [configure APNs on the broker](docs/install/push.md). [Pair the installed app](docs/install/iphone.md#pair-the-phone)

## Reset, upgrade and remove

For an existing installation, follow the [upgrade, reset and recovery guide](docs/install/recovery.md) before changing signing identifiers, replacing a phone, or discarding broker state.

[Command reference](docs/reference/commands.md) · [Architecture](docs/architecture.md) · [Development](AGENTS.md) · [Testing](docs/testing/README.md) · [Open issues](issues/README.md)

## License

Roger's original code and documentation are available under the [MIT License](LICENSE).
Third-party components carry their own license terms, including the [vendored
1Password SDK core](third_party/onepassword/LICENSE).
