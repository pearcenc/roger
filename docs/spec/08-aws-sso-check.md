# AWS phone SSO compatibility check

Roger implements an explicit Identity Center sign-in compatibility check for an
accepted AWS profile. It is an observation tool for AWS-007/012, not AWS key
enrollment, requester authorization or credential release. The implemented contract
and observed compatibility are described here; remaining authentication and key
enrollment work remains under [#0012](../../issues/0012-feature-med-in-progress-aws-roles-anywhere.md).
The [Roles Anywhere design](proposed/aws-roles-anywhere.md) remains a proposal for
the later enrollment/issuance pipeline.

## Operator boundary

In AWS profile Settings, **Check AWS sign-in compatibility** opens a separate
review. It displays the accepted profile, SSO region and portal start URL. The
operator separately enters the Identity Center Issuer URL copied from AWS
Settings and acknowledges the temporary human SSO access. Roger does not infer
an issuer from the portal URL, accept a requester-supplied issuer, or change the
accepted profile/revision. This conservative check accepts only the exact
`https://identitycenter.amazonaws.com/ssoins-` plus 16 lowercase hexadecimal digits
form. Other issuer forms require a reviewed extension; syntax validation cannot
prove the issuer belongs to the profile. The operator must verify that association.

A successful sign-in can authorize access to other accounts/roles assigned to the
human, not merely the configured bootstrap role. The UI states that exposure.
This check requests no role credentials and changes no anchor, profile or AWS
key. It exposes no enrollment-ready flag. Success means only that this attempt
received a structurally valid token response. It does not validate an ID token,
assert an identity, establish role authorization, or prove hardware MFA.

## Runtime flow (partial AWS-007)

`AWSAuth` owns provider networking, client material, PKCE and response validation;
the iOS adapter owns AuthenticationServices/UI. `RogerCore` remains free of
provider models/credentials/networking. AWSAuth uses only its generic bounded
strict-JSON parser, not its trust/approval state. No new dependency is fetched.

1. Generate independent 32-byte cryptographic state and verifier entropy for each
   explicit attempt. Encode both as unpadded base64url; challenge is base64url
   SHA-256 of the ASCII verifier (S256).
2. Register a new `public` client at the locally derived regional
   `https://oidc.REGION.amazonaws.com/client/register`, requesting only
   `sso:account:access`, `authorization_code` and one exact candidate redirect.
   No client material is bundled, shared, cached or loaded from another device.
3. Use only the locally derived `/authorize` and `/token` endpoints. Registration
   may omit `authorizationEndpoint` and `tokenEndpoint` (as observed by the AWS
   management agent). If supplied, each must equal its locally derived endpoint
   exactly; their absence never enables an endpoint override. Validate client/secret
   presence, size, issue time (at most 90 seconds ahead), and enough registration
   validity to cover this bounded attempt. Reject missing/malformed/mixed fields,
   duplicate JSON members and substituted endpoints before opening the browser.
4. Open `/authorize` with response_type, client_id, redirect_uri, state,
   code_challenge_method=S256, code_challenge and `scopes=sso:account:access`.
   AWS's authorization parameter uses plural `scopes`, as in its CLI implementation.
5. Start an ephemeral Network.framework listener with its required local endpoint
   set to IPv4 `127.0.0.1` and port zero (OS-selected). Register the exact resulting
   `http://127.0.0.1:PORT/oauth/callback` URI. No wildcard/LAN bind, Bonjour service,
   broker relay or caller-supplied callback address is allowed. Use
   `ASWebAuthenticationSession` with `callbackURLScheme: nil` and request
   `prefersEphemeralWebBrowserSession`. This currently available initializer is
   deprecated in favor of the custom/HTTPS callback matcher; the local HTTP
   listener receives the callback and explicitly ends the browser session.
   No signing identifiers or entitlements change. The listener accepts at most
   four concurrent connections, limits each header block to 16 KiB and five
   seconds, and accepts a single HTTP/1.1 GET to the exact callback path/Host with
   no body, duplicate headers, transfer encoding, fragments or absolute target.
   It returns static no-store text, reflecting no code, state or provider data.
   The callback still requires the state/PKCE checks below; local peer access is
   not authentication. Any local process can deny service to a local listener.
6. Consume at most one callback. Its exact URI prefix, path, state and query shape
   must match this attempt; no fragment, alternate authority/path, unknown query
   member, duplicate/escaped-alias name, empty code or mixed code/error is accepted.
   The parser form-decodes values and rejects control characters. Error descriptions
   and error URIs are never displayed or opened. Any callback ends the attempt;
   wrong state or malformed/error callbacks never exchange a code.
7. Exchange once with JSON `/token`, using the same client ID/secret, code,
   codeVerifier, redirectUri and `grantType=authorization_code`. Require a nonempty
   bounded access token, `tokenType=Bearer` (case insensitive under OAuth) and positive expiration no more than
   86,400 seconds. Under OAuth section 5.1, unrecognized response members are
   ignored; only the access token, type and expiration are decoded into the model.
   Refresh/ID tokens and extension members are unused and discarded with the raw
   response. Valid extensions cannot change endpoints, requested scopes or grants,
   callback binding, or any local trust. Strict bounded JSON validation still
   rejects duplicate members (including within extensions), malformed JSON,
   non-object roots and trailing input; contradictory success/error members are
   rejected. Roger's own proposal/request boundaries still reject unknown fields.
   No refresh grant is requested, and no automatic retry occurs after uncertainty.

The API/parameter shapes follow [AWS RegisterClient](https://docs.aws.amazon.com/singlesignon/latest/OIDCAPIReference/API_RegisterClient.html),
[AWS CreateToken](https://docs.aws.amazon.com/singlesignon/latest/OIDCAPIReference/API_CreateToken.html),
and [AWS CLI's authorization implementation](https://github.com/aws/aws-cli/blob/v2/awscli/botocore/utils.py).
These sources do not establish tenant-specific redirect acceptance. The browser
adapter uses [Apple's nullable callback-scheme initializer](https://developer.apple.com/documentation/authenticationservices/aswebauthenticationsession/init(url:callbackurlscheme:completionhandler:)).

## Lifetime, failure and custody (partial AWS-012)

The check has a five-minute monotonic deadline; each HTTP call is limited to the
remaining time or 30 seconds, whichever is shorter. Browser timeout/cancellation
cancels its session and resumes its waiter once. A per-attempt ID prevents a late
completion from an old session from affecting a newer one. The parent closes the
listener on every exit; it also has its own five-minute lifetime and closes on
callback receipt. All accepted connections/buffers/timers are cancelled together. The flow checks
cancellation/deadline before requests and after the callback/token response;
**Cancel**, sheet dismissal or timeout stops the attempt. iOS suspension may
postpone execution; no real-time background callback/timer guarantee is claimed.

Each API call uses an ephemeral URLSession without cookie/cache/credential
storage, follows no redirects, limits streamed responses to 64 KiB and cancels
its session on exit. Browser federation necessarily navigates to the identity
provider; the API endpoint allowlist does not constrain browser navigation.
The browser's private-session request is not a guarantee of a fresh MFA event.

Client secrets, authorization URLs/codes, state/verifier and all token material
stay in the check's memory. They are not written to disk, Keychain, history,
phone trust, broker, CLI, diagnostics or audit. Sensitive model descriptions are
redacted; fixed errors discard provider/decoder/browser/network error text.
Mutable response/request byte buffers are overwritten when their scopes exit.
Swift, Foundation, URLSession, the browser and the OS may retain hidden copies;
this is best-effort cleanup, not proof of erasure or revocation. Remote client
registration/consent or an issued token may outlive the discarded local material.

The UI reports only the last stage and a fixed category: invalid issuer/region/
redirect configuration, registration rejected, endpoint rejected, invalid response,
invalid callback, authorization denied, token rejected, cancelled, timed out or
network failure. Token validation separately reports malformed JSON/field types,
missing/empty/oversized access token, unsupported token type,
or unsupported expiration, using only fixed categories displayed in brackets.
No provider field name/value, response body or decoder detail is displayed. `registrationRejected` does not claim a specific provider cause:
redirect rejection and tenant/client configuration may require different remedies.
No automatic device-code, HTTPS relay or alternative callback retry occurs.
Loopback is the explicitly selected follow-up to the observed private-scheme
registration rejection; it is a separate new attempt, not an automatic fallback.

## Validation boundary

`Tests/AWSAuthTests` uses synthetic HTTP responses and browser callbacks for PKCE,
exact callback binding/one use, state mismatch, real loopback receipt/cancellation,
HTTP Host/target/body isolation, malformed/mixed/duplicate responses,
endpoint substitutions, token validation and stage cancellation. Full Swift CI
compiles the actual unsigned iPhone adapter. Neither these tests nor compilation
observe AWS, the iPhone browser, Google federation or NFC YubiKey MFA. Follow
[the device procedure](../testing/device.md#aws-sso-compatibility) for that boundary.


## Observed compatibility and remaining limitations

The AWS management agent reported live CLI prerequisite checks: the exact private
app callback registration was rejected with `InvalidRedirectUriException`, an
IPv4 loopback control registered and reached an initial AWS sign-in redirect,
and accepted registration responses omitted the optional authorization/token
endpoint fields. That redirect was not followed; the CLI checks did not observe
interactive login or token exchange. The issuer was derived from the live ACTIVE
instance ID and AWS's documented issuer format, not the portal start URL or a
console copy. Runtime identifiers remain on the private coordination surface.

The operator subsequently observed the complete compatibility check on the real
iPhone: manual public-profile acceptance, runtime registration, browser sign-in,
loopback return with valid state, and completion after token-response validation.
The app displayed that it completed token exchange and discarded its tokens.
This is an operator-observed app result, not a memory-erasure measurement or AWS
key/role/anchor authentication test. No role credentials or anchor mutations were
performed by the check. The phone's public configuration remained accepted across
test-build updates using its existing signing identity. In a fresh attempt, browser
cancellation returned the cancellation result without advancing to token exchange.
The observed device was iPhone17,5 on iOS 27.2 (24B119), Roger 0.1.0 build 1.

The browser displayed an insecure-form/HTTP warning, and the operator proceeded.
That warning remains a usability limitation of this HTTP loopback flow; its exact
browser mechanism was not independently inspected. A 1Password passkey offer and
credential filling were reported, with no separate NFC YubiKey challenge observed.
Which factor satisfied the identity provider's policy is not established; the
check does not enforce or attest MFA. Positive NFC hardware-key verification and
any resulting federation-policy decision remain under #0012.

OAuth token types are case insensitive, and unused token response extensions must
be ignored under [RFC 6749 section 5.1](https://www.rfc-editor.org/rfc/rfc6749#section-5.1).
The implementation follows both rules, with bounded duplicate-aware parsing and
required-field validation. Synthetic regressions cover both behaviors. No user
identifier, authorization code, token, extension name/value or raw provider body
is retained in these observations.
