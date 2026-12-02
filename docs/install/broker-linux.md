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

Expect `{"status":"ok"}`. Repeat the check from the requester machine using your HTTPS origin followed by `/healthz`. If startup fails, inspect `journalctl -u roger-broker`. Then [pair the iPhone](iphone.md).
