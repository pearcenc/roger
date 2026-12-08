# Install and pair the iPhone

**You need** a running [broker](broker.md) with a private HTTPS origin, a physical iPhone with biometrics enrolled, and the signing Mac described in the [build prerequisites](../../README.md#build-and-sign-the-iphone-app).

## Install

On the signing Mac, [prepare the development identity and phone](../../signing/README.md#prepare-the-signing-mac-and-iphone), then [provision, build and install Roger](../../signing/README.md#provision-the-app). Open Roger on the iPhone.

## Connect to the broker's tailnet

For the recommended Tailscale setup, [install Tailscale on iOS](https://tailscale.com/docs/install/ios),
allow it to add its VPN configuration, and connect to the broker's tailnet.
Before pairing, open the broker's full HTTPS URL followed by `/healthz` in
Safari. Expect `{"status":"ok"}`. Keep Tailscale connected when using Roger
with this endpoint.

## Pair the phone

1. In Roger, open **Settings → Certificate authority → Create CA key**. The phone keeps the private key in its Secure Enclave. Note the **CA fingerprint**.
2. Under **Broker**, enter the exact **HTTPS broker origin** from the broker configuration and tap **Register this phone**. Keep the fresh broker reachable only by trusted devices until pairing finishes. The first successful registration claims it.
3. Tap **Check connection**. On the broker host, run the following as its service account and compare the listed CA fingerprint to the phone. If they differ, stop before trusting the CA on a host and follow the [recovery guide](recovery.md).

```sh
sudo -u roger /usr/local/bin/roger-broker phone list --config /etc/roger/broker.json
```

Next, [enroll the requester](requester.md). Leave Roger open for the first request, or [enable push notifications](push.md).
