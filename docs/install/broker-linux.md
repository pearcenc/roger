# Install the broker on Linux

**You need** an ARM64 or x86-64 Linux host with systemd, administrator access, and a [broker binary](../../README.md#build-the-command-line-tools) for that architecture. The broker runs as a dedicated account that agents cannot use.

## Install and validate

1. Prepare [HTTPS and broker.json](broker.md) with `stateDir` set to `/var/lib/roger`.
2. Create the service account on first install. Install the binary and config. For Nix, substitute `result-broker/bin/roger-broker` for `build/roger-broker`.

   ```sh
   sudo useradd --system --user-group --home-dir /var/lib/roger --shell /usr/sbin/nologin roger
   sudo install -d -m 0755 /usr/local/bin /etc/roger
   sudo install -o root -g root -m 0755 build/roger-broker /usr/local/bin/roger-broker
   sudo install -d -o roger -g roger -m 0700 /var/lib/roger
   sudo install -o roger -g roger -m 0600 broker.json /etc/roger/broker.json
   sudo -u roger /usr/local/bin/roger-broker config validate --config /etc/roger/broker.json
   ```

## Start and check the service

Save this unit as `/etc/systemd/system/roger-broker.service`, owned by root.

```ini
[Unit]
Description=Roger approval broker
After=network.target

[Service]
User=roger
Group=roger
ExecStart=/usr/local/bin/roger-broker serve --config /etc/roger/broker.json
Restart=on-failure
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now roger-broker
curl -fsS http://127.0.0.1:8443/healthz
```

Expect `{"status":"ok"}`. If startup fails, inspect
`journalctl -u roger-broker`. If you chose tsnsrv, add the sidecar below.
Then [check the HTTPS endpoint](#check-the-https-endpoint).

## Add the tsnsrv sidecar

Use this optional companion service if you chose
[tsnsrv](https://github.com/boinkor-net/tsnsrv) for HTTPS. It runs alongside the
broker under a separate systemd identity and forwards to the same loopback
listener. Choose an unused tailnet node name. The example uses `roger-broker`.

The example uses systemd 247 or later for `LoadCredential`. Install tsnsrv
as a root-owned executable at `/usr/local/bin/tsnsrv`. Create a one-off,
non-ephemeral [Tailscale auth key](https://tailscale.com/docs/features/access-control/auth-keys)
for this node. Store only the key in `/etc/roger/tsnsrv-authkey` as a
root-owned file with mode `0600`. systemd passes the key as a service
credential. Keep the sidecar's state directory across restarts so the node
keeps its identity.

Save this unit as `/etc/systemd/system/roger-tsnsrv.service`, owned by root.

```ini
[Unit]
Description=Tailscale HTTPS sidecar for Roger
Wants=network-online.target roger-broker.service
After=network-online.target roger-broker.service

[Service]
DynamicUser=yes
StateDirectory=roger-tsnsrv
StateDirectoryMode=0700
LoadCredential=authkey:/etc/roger/tsnsrv-authkey
ExecStart=/usr/local/bin/tsnsrv -name=roger-broker \
    -stateDir=${STATE_DIRECTORY} -authkeyPath=${CREDENTIALS_DIRECTORY}/authkey \
    -suppressTailnetDialer -suppressWhois -prometheusAddr= \
    http://127.0.0.1:8443
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now roger-tsnsrv
```

If the sidecar fails to join, inspect `journalctl -u roger-tsnsrv` and
check whether the new node needs device approval. In the Tailscale admin
console, confirm its full DNS name and that your policy permits only the
intended devices to reach the endpoint on TCP port 443. If the assigned name
differs from the one in `advertisedOrigin`, correct the broker config and
restart `roger-broker` before pairing.

## Check the HTTPS endpoint

From the requester machine, check your HTTPS origin followed by `/healthz`
and expect `{"status":"ok"}`. Then [pair the iPhone](iphone.md).
