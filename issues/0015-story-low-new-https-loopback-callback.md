# 0015 — Investigate trusted HTTPS for the phone SSO callback

**Found:** Operator observed an insecure-form/HTTP warning during the successful physical SSO compatibility check and requested later investigation
**Affects:** AWSAuth loopback listener, iOS TLS identity/trust setup, AWS OIDC registration and device validation
**Depends on:** #0014

## What happens

The current SSO check uses an ephemeral HTTP listener bound to 127.0.0.1 on the
phone. Registration, callback/state validation, token exchange and cancellation
work, but the browser displays an insecure-form warning. The exact browser
warning mechanism has not been independently inspected. Installing a trusted
certificate alone does not change an HTTP callback into HTTPS.

AWS acceptance of an HTTPS loopback redirect and removal of the observed warning
remain unverified. The operator requested that this optional warning-reduction
work be deferred; it is not a prerequisite for AWS enrollment or credential
release under #0012.

## Why it matters

A warning-free callback could improve sign-in usability. A local CA would add a
device-wide trust anchor and require certificate/key lifecycle management, so its
cost and actual benefit need evidence before changing the phone's trust store.

## What would close this

- First verify whether AWS accepts the exact HTTPS loopback redirect shape,
  including an OS-selected port, without changing grant type, permissions,
  running infrastructure or introducing a broker OAuth relay.
- Establish which transition produces the browser warning and whether trusted
  HTTPS removes it on the actual iPhone; do not infer this from registration or
  software tests alone.
- If viable, implement loopback-only TLS with a dedicated identity and a server
  certificate containing the 127.0.0.1 IP SAN. Keep its CA/private keys separate
  from SSH, transport, vault and AWS Roles Anywhere keys; preserve PKCE, fresh
  state, exact callback binding, deadlines, cancellation and bounded parsing.
- Provide explicit operator-controlled installation/full-trust and removal
  instructions for the public CA certificate. Define private-key custody,
  renewal/replacement and recovery; never silently install trust, bypass browser
  certificate validation or expose private keys/tokens in artifacts or logs.
- Exercise trusted, untrusted, wrong-IP and expired certificates, plus callback
  isolation and cancellation. Observe the complete phone sign-in/token path and
  warning outcome. Retain the existing distinction between sign-in compatibility,
  MFA evidence, AWS key enrollment and credential release.
- Close with either an implemented, physically verified HTTPS workflow and
  updated contracts, or an explicit decision to retain HTTP with its documented
  warning and supporting evidence.

Current behavior and observations are in the
[SSO specification](../docs/spec/08-aws-sso-check.md). Apple documents
[manual certificate trust](https://support.apple.com/en-us/102390) and
[local TLS identities/IP SANs](https://developer.apple.com/documentation/network/creating-an-identity-for-local-network-tls).
[RFC 8252 section 8.3](https://www.rfc-editor.org/rfc/rfc8252.html#section-8.3)
permits HTTP loopback callbacks for native OAuth clients; this issue does not
claim that the existing callback requires TLS for standards compliance.
