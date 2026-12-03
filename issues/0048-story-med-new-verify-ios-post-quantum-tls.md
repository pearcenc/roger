# 0048 — Verify post-quantum broker TLS from iOS

**Found:** iOS post-quantum options review (#0047)\
**Affects:** iPhone broker client, Go requester, HTTPS reverse proxy, installation guidance

## What happens

Roger uses platform TLS defaults and terminates HTTPS at an external proxy.
Apple offers post-quantum TLS key exchange through URLSession starting in
iOS 26. The installed client and proxy determine the negotiated profile.
[Broker setup](../docs/install/broker.md#choose-the-broker-address) ·
[Apple TLS guidance](https://developer.apple.com/videos/play/wwdc2025/314/)

## Why it matters

Recorded broker traffic can contain approval details and request metadata.
Support for a post-quantum group on one endpoint provides no evidence that a
connection used it.

## What would close this

- In an authorized test deployment, record the proxy version, phone OS and
  requester build. Verify the negotiated TLS version, key-exchange group,
  cipher suite and certificate type for the physical iPhone and Go requester.
- Test the intended TLS 1.3 hybrid profile and observe what happens when the
  proxy cannot offer that group. Document which profile was observed and
  whether fallback is permitted.
- Update the broker setup guide with the verified configuration and a
  repeatable way for an operator to check the negotiated profile.
