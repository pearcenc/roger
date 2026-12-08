# 0056 — Document Tailscale broker endpoints

**Found:** Broker installation guide review
**Affects:** README, broker installation, and iPhone setup

## What happens

The broker guide describes Tailscale Serve as an option. The service examples
and phone pairing guide leave tailnet setup implicit.

## What would close this

Recommend a private Tailscale HTTPS endpoint, explain how to connect the
iPhone, and include a tsnsrv systemd sidecar example that forwards to the
broker's loopback listener.

## Outcome

The [broker guide](../docs/install/broker.md) recommends Tailscale and links the
[Linux sidecar](../docs/install/broker-linux.md#add-the-tsnsrv-sidecar)
and [phone setup](../docs/install/iphone.md#connect-to-the-brokers-tailnet).
