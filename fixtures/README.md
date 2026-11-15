# Public test fixtures

Fixtures are synthetic or public parser inputs. No deployment CA private key,
provider token or real vault data belongs here. `inventory.json` lists generated
artifacts; it is not a progress tracker.

```sh
./fixtures/generate.sh
./fixtures/generate.sh --check
./fixtures/generate.sh --check --producer go  # Linux: verify the Go producer
```

Generation requires Python 3, `ssh-keygen`, Go and Swift on macOS. Normal
regeneration is reproducible and does not require private reference keys.
The generator calls dedicated Go/Swift test entry points with temporary files;
both languages verify both producers' signed-message/certificate/HPKE vectors.
Randomized public signatures and encapsulations are preserved only after their
messages, keys and opening/verification match the current inputs.

## Contents

| Location | Purpose |
| --- | --- |
| `certs/` | OpenSSH parser inputs, malformed mutations and independently generated fixed-shape certificate prefixes |
| `der/` | ECDSA signature conversion cases |
| `policy/` | Valid/invalid phone policy and exact-byte digests |
| `broker/` | Valid/invalid consolidated broker configuration, including forbidden credential/legacy fields |
| `vectors/certificate-*` | Canonical certificate bytes and independently signed software-CA vectors |
| `vectors/messages-*` | HTTP authentication, certificate/secret intents and sealing context bytes |
| `vectors/sealed-*` | Native CryptoKit/Go HPKE list/release interoperability vectors |
| `vectors/source-addresses.json` | Canonical and invalid CIDR ordering cases |
| `onepassword/` | Rich, duplicate-name, empty, OTP-only and oversize synthetic SDK snapshots/projection boundaries |

Historical certificate validity is intentional for parser fixtures; live
interoperability harnesses generate fresh software-CA certificates. Synthetic
recipient/signing keys in public vectors must never be enrolled in a deployment.
SDK snapshots do not establish a successful live provider read.

`./fixtures/generate.sh --refresh-keys` explicitly replaces public reference
inputs with new throwaway keys/signatures and regenerates derivatives. Private
reference keys stay under ignored, owner-only `.keys/`. Review and commit the
public changes together after an intentional refresh. Live harness artifacts
stay under ignored `build/` and never replace parser fixtures.
