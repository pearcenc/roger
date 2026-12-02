# Install the broker on macOS

**You need** an Apple silicon Mac that stays online, administrator access, and the [Darwin broker binary](../../README.md#build-the-command-line-tools). Use a dedicated non-administrator account for the broker. The example assumes its short name is `roger`. Create a Standard account in **System Settings → Users & Groups** if you need one. Keep agents on a separate account.

## Install and validate

1. Prepare [HTTPS and broker.json](broker.md). Set `stateDir` to `/private/var/db/roger-broker`.
2. Install the files. For Nix, use `result-broker/bin/roger-broker` in place of `build/roger-broker`.

   ```sh
   sudo install -d -m 0755 /usr/local/bin /etc/roger
   sudo install -o root -g wheel -m 0755 build/roger-broker /usr/local/bin/roger-broker
   sudo install -d -o roger -m 0700 /private/var/db/roger-broker
   sudo install -o roger -m 0600 broker.json /etc/roger/broker.json
   sudo -u roger /usr/local/bin/roger-broker config validate --config /etc/roger/broker.json
   ```

## Start and check the service

Save this as `org.example.roger-broker.plist` in your working directory.

```xml
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>Label</key><string>org.example.roger-broker</string>
  <key>UserName</key><string>roger</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/roger-broker</string>
    <string>serve</string><string>--config</string><string>/etc/roger/broker.json</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>/var/log/roger-broker.log</string>
  <key>StandardErrorPath</key><string>/var/log/roger-broker.err</string>
</dict>
</plist>
```

On first installation, create private log files and load the daemon.

```sh
plutil -lint org.example.roger-broker.plist
sudo touch /var/log/roger-broker.log /var/log/roger-broker.err
sudo chown roger /var/log/roger-broker.log /var/log/roger-broker.err
sudo chmod 0600 /var/log/roger-broker.log /var/log/roger-broker.err
sudo install -o root -g wheel -m 0644 org.example.roger-broker.plist /Library/LaunchDaemons/
sudo launchctl bootstrap system /Library/LaunchDaemons/org.example.roger-broker.plist
curl -fsS http://127.0.0.1:8443/healthz
```

Expect `{"status":"ok"}`. Repeat the check from the requester machine using your HTTPS origin followed by `/healthz`. If startup fails, check `launchctl print system/org.example.roger-broker` and the broker error log. Then [pair the iPhone](iphone.md).
