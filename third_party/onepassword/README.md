# Vendored 1Password SDK core

`core.wasm` is the unmodified WebAssembly core from
`github.com/1password/onepassword-sdk-go` **v0.4.1**, archive member
`internal/wasm/core.wasm`. Its upstream license is included in [LICENSE](LICENSE).
The iPhone build verifies the module and bundles it with the license. Operators enroll vaults later in the app.

- Upstream commit: `f60aea196b471a9c35ddad5f9096e5fd2b5c939c`
- Go module checksum: `h1:My/Q2QXemep0I0qHgGrOs7EEzpPh2QZ1/II+S3YqOG0=`
- WASM SHA-256: `23d115f4ac7519b48172df3e8615945572dbda7033d51b44c9490fd533ae0f23`

The module is checked into Git as a regular binary. Building uses this local
copy and verifies its digest; it does not fetch the SDK. The app never downloads
or updates the core at runtime. No provider credentials or vault data are here.

To refresh it, explicitly select an SDK version, retrieve it with
`go mod download -json github.com/1password/onepassword-sdk-go@<version>` so Go
checks the archive against its checksum database, and copy the module and license
from that archive. Review the upstream release and license, record the new
version, commit and checksums here, and update the matching version/digest pins in
`scripts/fetch-op-core.sh` and `Sources/OnePasswordCore/OnePasswordCore.swift` in
the same change. Remove `build/onepassword/core.wasm` before staging an updated
pin, then run the shell and Swift tests and rebuild the app. The legacy script
name is retained for the build workflow; it now only verifies and stages files.
