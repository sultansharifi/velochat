/// Build-time settings. A build without a server shows that plainly instead
/// of pretending to work.
///
///   flutter build apk \
///     --dart-define=VELOCHAT_SERVER_URL=https://chat.example.org/ \
///     --dart-define=VELOCHAT_TRUST_ROOT=BASE64_SEALED_SENDER_ROOT_KEY
class Config {
  static const serverUrl = String.fromEnvironment('VELOCHAT_SERVER_URL');
  static const trustRoot = String.fromEnvironment('VELOCHAT_TRUST_ROOT');

  static bool get hasServer => serverUrl.isNotEmpty && trustRoot.isNotEmpty;
}
