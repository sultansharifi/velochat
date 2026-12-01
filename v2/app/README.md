# Velochat V2 app

Flutter UI over the shared Rust core (`../crates/client-core`), connected with
flutter_rust_bridge 2.13. Keys, sessions and ciphertext stay in Rust; Dart
gets message text and error codes only (`rust/src/api/core.rs`).

Platform status and security limits: `../../docs/PLATFORM_SECURITY.md`.

## Build

Needs Flutter 3.50.0, Rust stable and `protoc`.

    flutter pub get
    flutter build linux                 # or: flutter build apk --target-platform android-arm64

A build only talks to a server when given one:

    --dart-define=VELOCHAT_SERVER_URL=https://chat.example.org/
    --dart-define=VELOCHAT_TRUST_ROOT=<TRUST_ROOT_PUBLIC printed by velochat-certgen>

Without them the app starts and says it has no server.

## Tests

    flutter test                                   # Dart unit tests
    xvfb-run -a flutter test integration_test -d linux
    (cd rust && VELOCHAT_TEST_DATABASE_URL=... VELOCHAT_SERVER_BIN=... \
       cargo test -- --include-ignored)            # bridge API vs. real server

After changing `rust/src/api/`, regenerate the bindings:

    flutter_rust_bridge_codegen generate
