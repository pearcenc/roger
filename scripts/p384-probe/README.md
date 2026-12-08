# Secure Enclave signing probe

Open [P384Probe.xcodeproj](P384Probe.xcodeproj/project.pbxproj) in Xcode, select
a development team for the standalone target, and run it on a physical iPhone
with biometrics enrolled. The target uses its own bundle ID and Keychain access
group. It has no Roger or broker dependencies.

## Composite SSH certificate

On iOS 26 or later, tap **Sign SSH probe certificate** and authorize each
signature. The probe creates fresh Secure Enclave ML-DSA-87 and P-384 CA keys
and a disposable Ed25519 public leaf, discarding the leaf private key. The
certificate has a random test principal, loopback source restriction, a
forced `/usr/bin/false` command, and a five-minute expiry. The probe exports
only the public certificate into its own app container.

Copy the certificate to the ignored `build/` directory and verify it using
an OpenSSH build with `ssh-mldsa87-p384` support. The verifier checks the
original certificate and requires rejection after corrupting each signature
component independently. It does not install a trusted CA or attempt a login.

```sh
mkdir -p build/p384-probe
xcrun devicectl device copy from --device "$PROBE_DEVICE" \
  --domain-type appDataContainer --domain-identifier org.rogerprobe.p384 \
  --source Documents/ssh-probe-cert.pub --destination build/p384-probe/ssh-probe-cert.pub
python3 scripts/p384-probe/verify-certificate.py "$PROBE_SSH_KEYGEN" \
  build/p384-probe/ssh-probe-cert.pub
```

## Hybrid user authentication

Use an OpenSSH build with both `ssh-mldsa44-ed25519-cert` user authentication
and `ssh-mldsa87-p384` CA support. The build directory also needs `sshd`,
`sshd-auth`, and `sshd-session`. Create a fresh run directory under ignored
`build/`, then generate the disposable user and host keys. Copy only the public
user key to the phone.

```sh
mkdir -p build
run=$(mktemp -d "$PWD/build/p384-probe-hybrid.XXXXXX")
"$PROBE_OPENSSH/ssh-keygen" -q -t mldsa44-ed25519 -N '' -f "$run/leaf"
"$PROBE_OPENSSH/ssh-keygen" -q -t ed25519 -N '' -f "$run/host"
xcrun devicectl device copy to --device "$PROBE_DEVICE" \
  --domain-type appDataContainer --domain-identifier org.rogerprobe.p384 \
  --source "$run/leaf.pub" --destination Documents/hybrid-leaf.pub
```

Tap **Sign hybrid login certificate** and approve both signatures on the
iPhone. Copy the result back and run the checks before the certificate expires.
The login harness binds only IPv4 loopback, pins its disposable host key, and
configures the one-off server to accept only the certificate and run
`/usr/bin/false`. It also tries the same leaf without its certificate.

```sh
xcrun devicectl device copy from --device "$PROBE_DEVICE" \
  --domain-type appDataContainer --domain-identifier org.rogerprobe.p384 \
  --source Documents/hybrid-probe-cert.pub --destination "$run/hybrid-cert.pub"
python3 scripts/p384-probe/verify-certificate.py "$PROBE_OPENSSH/ssh-keygen" \
  "$run/hybrid-cert.pub"
python3 scripts/p384-probe/test-hybrid-login.py "$PROBE_OPENSSH" \
  "$run" "$run/hybrid-cert.pub"
```

## P-384 signing check

1. Tap **Create probe key**. Expect confirmation that the returned key is
   P-384 and uses the Secure Enclave token.
2. Quit and reopen the probe. Tap **Authorize and sign**, then cancel the
   biometric prompt. Expect an authorization failure and zero signatures.
3. Tap **Authorize and sign** and approve biometrically. Expect independent
   CryptoKit verification and a private-key export failure. Repeat immediately
   and confirm that the probe requires fresh authorization.
4. To test invalidation, use a disposable test phone where changing the
   enrolled biometric set is expected. Change enrollment after a successful
   run, then retry signing with the original key and confirm it fails. Changing
   biometric enrollment can invalidate existing keys on that phone, including
   Roger keys.
5. Tap **Delete probe key** and confirm absence before removing the test app.
   Record the model, iOS version, and results in [issue #0047](../../issues/0047-story-med-new-post-quantum-readiness.md).

For a build-only check from the repository root, use the iPhoneOS SDK.

```sh
xcodebuild -project scripts/p384-probe/P384Probe.xcodeproj \
  -scheme P384Probe -destination 'generic/platform=iOS' \
  -derivedDataPath build/p384-probe CODE_SIGNING_ALLOWED=NO build
```
