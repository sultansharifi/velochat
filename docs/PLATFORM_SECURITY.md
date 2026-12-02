# Platform security limits (V2 app)

One app, one backend, six platforms. The encryption is the same everywhere
(the shared Rust core), but what protects the keys on the device differs.
This page says, per platform, what is in place today and what is not.

Status words: **works** (built and tested), **built** (compiles in CI, not
tested on a real device), **not yet** (no code).

| | Android | Linux | iOS | macOS | Windows | Web |
|---|---|---|---|---|---|---|
| App builds | built (CI APK) | works (CI, Xvfb tests) | not yet | not yet | not yet | not yet |
| Rust core + encrypted database (SQLCipher) | built | works | not yet | not yet | not yet | not possible as-is (see below) |
| Database key in OS keystore | built (Android Keystore via flutter_secure_storage) | works (libsecret) | not yet (Keychain) | not yet (Keychain) | not yet (DPAPI) | weak (browser storage) |
| Passkey sign-up / sign-in | built (Credential Manager), not yet tried on a phone | **not available**: no platform passkey API wired | not yet | not yet | not yet | not yet |
| Screen lock | built (biometric or device PIN) | not available | not yet | not yet | not yet | not available |
| Cloud backup of app data | disabled (`allowBackup=false`, data extraction rules) | n/a | to do | to do | n/a | n/a |
| Push wake-ups | not yet | n/a | not yet | not yet | not yet | not yet |
| New-message notifications (content chosen on device; lock screen hides content on Android) | built, only while the app is open | works while open (needs a desktop notification service) | not yet | not yet | not yet | not yet |

## What each limit means for a user

* **Android.** Closest to complete. The database key is held by Android
  Keystore and never leaves the phone. Sign-in needs a passkey, so the
  server's domain must publish `/.well-known/assetlinks.json` naming the app's
  signing certificate; until a test server and domain exist, an APK can be
  installed but cannot create an account.
* **Linux.** Used for development and automated tests. There is no system
  passkey service on Linux desktops, so the app explains that signing in is
  not possible there yet instead of offering a weaker password.
* **Web.** Lowest assurance by nature: the code is delivered by the server on
  every visit, so a compromised server could ship code that reads messages.
  The current store (SQLCipher through native SQLite) does not run in a
  browser; web needs a separate storage backend. It will be labelled as
  reduced-assurance when it ships.
* **iOS / macOS / Windows.** Same Flutter code; each needs its passkey and
  keystore wiring (AuthenticationServices / Keychain, Windows Hello / DPAPI)
  before it can sign in.

## Things that hold on every platform

* Keys, sessions and decrypted messages stay in the Rust core; the Flutter UI
  receives only the text to display.
* The server stores only padded sealed-sender ciphertext and does not learn
  who sent a message (tested: `client-core` c01).
* Signing out deletes the local database and the keystore entry.

Nothing here has had an external review yet.
