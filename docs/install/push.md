# Enable push notifications

Pair the [iPhone](iphone.md) and check that it receives requests with Roger open. Enable push if you want to see an alert with Roger in the background.

1. In the Apple Developer account, under **Certificates, Identifiers & Profiles →
   Keys**, create a key with Apple Push Notifications service enabled. Download
   its `.p8` file and note its key ID.
2. Build the app with `APNS_ENVIRONMENT` set in `signing/local.config`.
   `development` uses the APNs sandbox and matches a development profile. Rebuild and install the app if you change this setting.
3. Copy the key to the broker host as a file owned by the broker account with
   mode `0600`, for example `/etc/roger/private/apns.p8`.
4. Set the `apns` block and restart the broker. `keyFile` must be an absolute path.

   ```json
   {"apns": {"enabled": true, "teamId": "ABCDE12345", "keyId": "KEY1234567",
            "keyFile": "/etc/roger/private/apns.p8"}}
   ```

5. On the phone, open **Settings → Notifications → Enable notifications**. Use **Retry notification setup** if needed. Put Roger in the background, make a request from the requester, and check that an alert arrives. The phone supplies its APNs environment and topic when registering its token.
