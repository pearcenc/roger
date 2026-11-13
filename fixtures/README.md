# Public fixtures

```sh
./fixtures/generate.sh
./fixtures/generate.sh --check
```

Requires Python 3 and `ssh-keygen`. The first command regenerates derived
fixtures; the second compares their bytes without writing. The committed P-256
CA public key, Ed25519 leaf public key and two OpenSSH certificates are the
reference inputs. They were issued with `ssh-keygen`, starting with `-O clear`,
adding only `permit-pty` and the requested source addresses. Certificates have
fixed historical validity (2026-01-01 00:00:00–00:05:00 UTC) and are parser
fixtures; live interoperability tests need fresh certificates.

`./fixtures/generate.sh --refresh-keys` explicitly replaces those reference
inputs with new throwaway keys and signatures, then regenerates everything.
Private keys stay under the ignored, mode-0700 `.keys/` directory. They are never
needed to regenerate derived fixtures or to run `--check`, including on a fresh
clone. Randomized OpenSSH signatures and nonces are preserved as public inputs
so normal regeneration produces no diff. Review and commit public fixture
changes together after an explicit refresh.

M0 includes valid certificates with one and several sources; malformed
certificate mutations; DER conversion cases; valid/invalid source-address
arrays; initial policy fixtures and exact-byte digests; and a synthetic SDK item.
Every malformed mutation is expected to be rejected; changing certificate fields
also invalidates the original signature. No real vault data, provider token or
CA private key belongs here.

[inventory.json](inventory.json) records generated files and remaining fixture
work: M1 adds canonical signed-message vectors from the independent Go and Swift
codecs; M3 adds the manifest/registry catalog; M5 adds HPKE vectors and the full
SDK item catalog. M0 does not claim the SWT, GOT or IOP test groups pass.
