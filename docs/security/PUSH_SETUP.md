# Push notifications: owner setup (manual)

The server code for content-free wake-ups is done (`v2/crates/server/src/push.rs`).
What remains is creating the accounts and keys, which only the owner can do.
**Never paste any key or JSON file below into a chat, issue, pull request or
commit.** They go straight from your computer to the server.

What a push contains: a constant marker `{"v":"1"}` (Android) or a constant
"New message" key (iOS). No sender, text, conversation or count. Google and
Apple learn only that a device got something at some time.

## 1. Android: Firebase Cloud Messaging (free)

1. Go to <https://console.firebase.google.com> and sign in with the Google
   account that will own the app. Click **Add project**, name it (e.g.
   `velochat`), and turn **Google Analytics off** (not needed, and it adds
   tracking).
2. In the project, click the Android icon (**Add app**). Enter the Android
   package name of the v2 app (decide it once, e.g. `org.velochat.app`; it
   can't be changed later). Download `google-services.json`: it goes into the
   Android app project later and contains no secret.
3. Open **Project settings → Service accounts**. Click **Generate new private
   key** and confirm. A JSON file downloads. **This file is a secret.**
4. Copy it to the server (not into the repository), for example:
   `scp velochat-firebase.json server:/etc/velochat/fcm-service-account.json`
   then on the server:
   `sudo chown velochat:velochat /etc/velochat/fcm-service-account.json && sudo chmod 600 /etc/velochat/fcm-service-account.json`
5. Delete the downloaded copy from your computer's Downloads folder.
6. In the server environment set
   `VELOCHAT_FCM_SERVICE_ACCOUNT_FILE=/etc/velochat/fcm-service-account.json`.

## 2. iOS: Apple Push Notification service

Needs an Apple Developer Program membership (99 USD per year), which is also
needed to publish on the App Store at all.

1. At <https://developer.apple.com/account>, go to **Certificates, Identifiers
   & Profiles → Identifiers**, add an **App ID** with the iOS bundle id (e.g.
   `org.velochat.app`) and tick **Push Notifications**.
2. Go to **Keys**, click **+**, name it `velochat-apns`, tick **Apple Push
   Notifications service (APNs)**, continue and register. Download the
   `AuthKey_XXXXXXXXXX.p8` file. **Apple lets you download it only once, and
   it is a secret.** Note the 10-character **Key ID** shown on that page.
3. Note your 10-character **Team ID** (top right of the developer account,
   or **Membership details**).
4. Copy the `.p8` file to the server, e.g. `/etc/velochat/apns.p8`, then
   `sudo chown velochat:velochat /etc/velochat/apns.p8 && sudo chmod 600 /etc/velochat/apns.p8`.
   Keep one offline backup (e.g. an encrypted USB stick); delete other copies.
5. In the server environment set:
   ```
   VELOCHAT_APNS_KEY_FILE=/etc/velochat/apns.p8
   VELOCHAT_APNS_KEY_ID=<Key ID>
   VELOCHAT_APNS_TEAM_ID=<Team ID>
   VELOCHAT_APNS_TOPIC=org.velochat.app
   VELOCHAT_APNS_SANDBOX=false        # true for development builds
   ```
   The Key ID, Team ID and topic are not secrets; the `.p8` file is.

## 3. Check

Restart the server. The log should say `push wake-ups enabled`. If a file or
value is wrong the server refuses to start (exit code 2) and logs which
setting is invalid, never the key itself. Without either platform configured
the server starts and logs that devices are not woken.

## If a key leaks

* Firebase: **Project settings → Service accounts → Manage service account
  permissions**, delete the key, generate a new one, replace the file.
* Apple: **Keys**, revoke the key, create a new one, replace the file and
  `VELOCHAT_APNS_KEY_ID`.

A leaked push key lets someone send wake-ups to Velochat users, but never
read messages: pushes carry no content and the key gives no access to the
server.
