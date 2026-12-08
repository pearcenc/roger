# Configure the broker and HTTPS

Start with the host instructions for [Linux](broker-linux.md) or [macOS](broker-macos.md). Both use this configuration.

## Choose the broker address

We recommend Tailscale for the broker endpoint. Enable MagicDNS and HTTPS
certificates for your tailnet, and connect the iPhone and requester machine to
that tailnet. Use the full HTTPS name assigned to the endpoint, including the
port if nonstandard. Restrict access to trusted phones and requesters in your
tailnet policy before the first phone pairs. Keep Funnel disabled.
[Tailscale HTTPS setup](https://tailscale.com/docs/how-to/set-up-https-certificates)

Choose how to forward HTTPS to the broker's local HTTP listener:

- **Tailscale Serve.** If the broker host already runs Tailscale, run the
  command below on that host and use the HTTPS origin it prints.
  [Tailscale Serve reference](https://tailscale.com/docs/reference/tailscale-cli/serve)

  ```sh
  tailscale serve --bg --https=443 http://127.0.0.1:8443
  ```

- **tsnsrv.** A [tsnsrv sidecar](https://github.com/boinkor-net/tsnsrv) gives
  Roger its own tailnet node and HTTPS name. Run it on the broker host.
  [Linux systemd example](broker-linux.md#add-the-tsnsrv-sidecar)

You can also use another private HTTPS reverse proxy on the broker host.
Forward to `http://127.0.0.1:8443` and use the same HTTPS origin in the broker
configuration, on the phone, and when enrolling the requester.

## Write the configuration

Save this as `broker.json` in your working directory. Set `advertisedOrigin`
to your broker's exact HTTPS origin, without a trailing slash.
On macOS set `stateDir` to `/private/var/db/roger-broker`. The Linux example
uses `/var/lib/roger`.

```json
{
  "brokerId": "broker-01",
  "advertisedOrigin": "https://roger-broker.example-tailnet.ts.net",
  "listen": "127.0.0.1:8443",
  "stateDir": "/var/lib/roger",
  "limits": {"pendingPerRequester": 5, "pendingTotal": 100, "createPerMinute": 6},
  "apns": {"enabled": false},
  "log": {"level": "info"}
}
```

Continue with your host guide to install the file and start the service. The broker checks ownership as its runtime account. Its config and optional APNs key must be owner-only regular files, and its state directory must be owner-only. For background alerts, follow the [APNs key and broker setup](push.md). Restart the service after configuration changes.
