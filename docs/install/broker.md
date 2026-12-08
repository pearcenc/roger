# Configure the broker and HTTPS

Start with the host instructions for [Linux](broker-linux.md) or [macOS](broker-macos.md). Both use this configuration.

## Choose the broker address

Choose one HTTPS origin reachable from the agent machine and iPhone, such as `https://broker.example`. Include the port if it is nonstandard. Configure your HTTPS reverse proxy to forward to `http://127.0.0.1:8443` on the broker host. Restrict access to trusted devices before the first phone pairs.

If your devices already share a tailnet with HTTPS enabled, one option is Tailscale Serve. Run the following on the broker host and use the HTTPS origin it prints. [Tailscale Serve reference](https://tailscale.com/docs/reference/tailscale-cli/serve)

```sh
tailscale serve --bg --https=443 http://127.0.0.1:8443
```

## Write the configuration

Save this as `broker.json` in your working directory. Set `advertisedOrigin` to the exact HTTPS origin, without a trailing slash. On macOS set `stateDir` to `/private/var/db/roger-broker`. The Linux example uses `/var/lib/roger`.

```json
{
  "brokerId": "broker-01",
  "advertisedOrigin": "https://broker.example",
  "listen": "127.0.0.1:8443",
  "stateDir": "/var/lib/roger",
  "limits": {"pendingPerRequester": 5, "pendingTotal": 100, "createPerMinute": 6},
  "apns": {"enabled": false},
  "log": {"level": "info"}
}
```

Continue with your host guide to install the file and start the service. The broker checks ownership as its runtime account. Its config and optional APNs key must be owner-only regular files, and its state directory must be owner-only. For background alerts, follow the [APNs key and broker setup](push.md). Restart the service after configuration changes.
