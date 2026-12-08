# Enable push notifications

Foreground requests work as soon as the [phone is paired](iphone.md#pair-the-phone). Background alerts also need a push-enabled app, an Apple Push Notification service (APNs) provider key on the broker, and notification permission on the phone.

## Check the signed app

The [signing setup](../../signing/README.md#provision-the-app) enables Push Notifications on Roger’s explicit App ID and selects `APNS_ENVIRONMENT='development'` for the build. This selects the APNs sandbox. If your installed build already uses these settings, continue with the broker key. If it was built without push, enable the capability on the same App ID, regenerate the development profile, point `PROVISIONING_PROFILE` at that file and set `APNS_ENVIRONMENT='development'` in `signing/local.config`. Run `./build.sh --install` on the signing Mac with the same team and bundle ID.

## Configure the broker

1. As Account Holder or Admin on the app’s developer team, open **Certificates, Identifiers & Profiles → Keys → +**, name the key, enable **Apple Push Notifications service** and choose **Configure**. Select **Sandbox** for Roger’s development build. For a **Topic Specific** key, select Roger’s exact `BUNDLE_ID` as the topic. Register the key, record its Key ID and save its one-time `.p8` download in a private location. The Team ID is the app’s `TEAM_ID` from signing setup. [Apple’s APNs key configuration](https://developer.apple.com/help/account/keys/create-a-private-key/)
2. Transfer the key privately to the broker host. Using the service account from the broker guide, stage it at an absolute path outside the checkout. Replace the source path below with the private copy on that host.

   ```sh
   sudo install -d -o roger -m 0700 /etc/roger/private
   sudo install -o roger -m 0600 /private/path/AuthKey.p8 /etc/roger/private/apns.p8
   ```

3. Set the value of the existing `apns` member in the installed [broker configuration](broker.md#write-the-configuration) to this object. Substitute your Team ID and Key ID. Keep the config owned by the service account with mode `0600`.

   ```json
   {
     "enabled": true,
     "teamId": "ABCDE12345",
     "keyId": "KEY1234567",
     "keyFile": "/etc/roger/private/apns.p8"
   }
   ```

4. Run `sudo -u roger /usr/local/bin/roger-broker config validate --config /etc/roger/broker.json`. After it succeeds, restart the installed service with `sudo systemctl restart roger-broker` on Linux or `sudo launchctl kickstart -k system/org.example.roger-broker` on macOS. The broker loads the key at startup and needs outbound HTTPS to `api.sandbox.push.apple.com` for development alerts.

## Verify an alert

In Roger, use **Settings → Broker → Check connection**, then look under **Notifications**. Pairing attempts notification setup automatically. If prompted, allow alerts. If permission was denied, tap **Open notification settings** and allow notifications in iOS. With permission granted, use **Retry notification setup** if needed. Look for **Broker sending** configured, an issued device token and broker acceptance.

To check delivery, put Roger in the background and submit a new request from an [enrolled requester](requester.md). Tap the alert and confirm Roger opens the pending request for review. If the alert is missing, open Roger to check the queue. The setup indicators confirm token registration, while the alert itself verifies delivery.
