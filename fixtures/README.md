# Public fixtures

```sh
./fixtures/generate.sh
./fixtures/generate.sh --check
```

Requires Python 3, `ssh-keygen`, Go, and Swift on macOS. The first command regenerates derived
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

The initial scaffold includes valid certificates with one and several sources; malformed
certificate mutations; DER conversion cases; valid/invalid source-address
arrays; initial policy fixtures and exact-byte digests; and a synthetic SDK item.
Every malformed mutation is expected to be rejected; changing certificate fields
also invalidates the original signature. No real vault data, provider token or
CA private key belongs here.

M1 adds `vectors/certificate-inputs.json` and two independently produced sets,
`certificate-go.json` and `certificate-swift.json`. Each production codec builds
the canonical bytes; its fixture test signs them using a deterministic synthetic
Ed25519 key. On the current CryptoKit runtime, repeated signatures differ;
the Swift generator preserves an existing public signature after verifying it
against freshly rebuilt bytes and its derived public key. A changed message gets
a fresh signature. Both test suites reproduce every message and verify both producers'
signatures, including rejection after changes to signed fields. Inputs cover one
source, several sources, overlaps, unsigned IPv4 ordering, equal-network prefix
ordering, UTF-8 reasons, and the offline audience. These fixture keys are public
test material and must never be enrolled in a deployment.

The generator invokes dedicated Go and Swift test entry points with temporary
input/output files. `--check` regenerates both sets without changing committed
files. On Linux, use `./fixtures/generate.sh --check --producer go`: it regenerates
the Go set and preserves the committed Swift set; Go tests still verify both.
`--producer swift` is also available. The macOS CI job regenerates both sets.

M1 also adds `messages-inputs.json`, `messages-go.json` and
`messages-swift.json`: release/list secret intents and sealing `info`, plus every
combination of HTTP body/query present or absent, using Ed25519 requester keys
and P-256 transport keys. Each producer derives synthetic signing keys and puts
its actual public-key fingerprint in the HTTP fields before signing. Both
languages reproduce and verify the other producer's bytes and signatures.
P-256 signatures are preserved only after verifying them against the freshly
rebuilt message and derived key, so `--check` remains reproducible.

[inventory.json](inventory.json) records generated artifacts and later work.
M1 is complete; its [exit report](../docs/testing/m1-evidence-2026-11-13.md) and
[coverage table](../docs/testing/m1-interop.md#coverage-boundaries) distinguish
the wire/software-CA gate from later phone, broker and release cases. M3 adds
`broker/valid` and `broker/invalid`: the consolidated SSH inventory/config catalog,
including absent/null/empty account lists, malformed hosts and legacy/credential
field rejection. Requester grants are tested through durable phone-approved
enrollment, rather than a legacy registry file. M5 adds vault config acceptance
and forbidden SSH/provider-member fixtures. `vectors/sealed-inputs.json` contains
two synthetic recipient key pairs and list/release plaintexts. Native Go HPKE and
Apple CryptoKit independently produce `sealed-go.json` and `sealed-swift.json`;
both languages open both sets. Random encapsulations are preserved only after
checking all inputs, canonical context and successful opening, so `--check`
remains reproducible. These recipient private keys are public test material and
must never be used in a deployment.

`onepassword/catalog.json` indexes the generated rich, duplicate-name, empty,
OTP-only and oversize items. `overviews.json` deliberately carries extra provider
properties to catch accidental forwarding. Projection tests retain every
overview, exclude OTP/attachment/extra properties, preserve allowed fields and
sections, and refuse oversize output. This catalog is synthetic decoder input;
it does not establish successful invocation of the real core or device acceptance.

`certs/prefix/` contains independently generated unsigned prefixes for the fixed
issuance shape. They preserve the reference nonce, leaf, serial, key ID,
principals and options but extend the reference window to Roger's 60-second
backdate plus 300-second forward validity. Swift compares exact encoded bytes
against these prefixes. Fresh software-CA artifacts for live logins are generated
by `scripts/interop.sh`, retained under ignored `build/interop/`, and never replace
the historical parser fixtures.
