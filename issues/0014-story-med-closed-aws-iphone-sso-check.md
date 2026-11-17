# 0014 — Verify iPhone Identity Center authorization compatibility

**Found:** AWS-007 requires physical callback and authorization/token observation before enrollment callback plumbing is selected
**Affects:** AWSAuth, iOS AWS Settings, synthetic tests and device procedure
**Depends on:** #0012, #0013

## What happens

Accepted AWS profiles initially had no runtime phone OIDC check. Private callback
support and complete browser authorization/token exchange needed actual evidence
before selecting enrollment callback plumbing.

## Why it matters

SSO is confined to explicit phone enrollment/recovery. Desktop authentication,
software tests or private browser mode cannot establish iPhone callback support
or which factor satisfied the identity provider's authentication policy.

## What would close this

- Provide an explicit accepted-profile Settings check using runtime public
  registration, only sso:account:access, authorization_code, PKCE S256, fresh state
  and exact one-use callback validation.
- Keep OIDC custody/networking outside RogerCore, broker and CLI, with bounded
  ephemeral sessions, cancellation and metadata-only outcomes. Obtain no role
  credentials and perform no anchor/key enrollment operation.
- Require an independently verified issuer rather than inferring the portal URL;
  refuse caller/provider endpoint overrides.
- Cover malformed responses, substitutions, cancellation/timeout and OAuth
  extension compatibility with synthetic regressions and the iPhone build.
- Observe actual phone registration, browser return, token validation and browser
  cancellation. Record the MFA result accurately, with unresolved hardware MFA
  validation retained under #0012 rather than claimed successful.

## Outcome

Implemented the isolated AWSAuth check, explicit Settings review and a short-lived
IPv4 loopback listener on the phone. Live prerequisite probes by the AWS management
agent rejected the private app callback and accepted loopback registration. The
operator then observed the complete phone sign-in, exact callback/state check and
successful token-response validation. A fresh attempt cancelled in the browser
stopped with the cancellation result without proceeding to token exchange.

Observed device: iPhone17,5, iOS 27.2 (24B119), Roger 0.1.0 build 1, installed with
the existing app/signing identity. Public configuration acceptance survived test
build updates. The app reported discarding tokens; no independent memory-erasure
measurement was performed. The check obtained no role credentials, enrolled no
keys and changed no anchor.

The HTTP/form warning persisted. A 1Password passkey offer and credential filling
were reported; no separate NFC YubiKey event was observed. Which factor satisfied
the IdP policy remains unverified under #0012. This closes callback/token
compatibility, not positive hardware MFA verification or full AWS enrollment.

Validation: full Swift CI (including unsigned iPhone release, signing harness and
72 public fixtures), 13 focused synthetic/real-Mac-loopback tests, documentation
checks, and the explicit physical observations above. Current contracts and
limits are in [the SSO specification](../docs/spec/08-aws-sso-check.md).
