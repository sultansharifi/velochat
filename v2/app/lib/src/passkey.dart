import 'dart:convert';
import 'dart:io' show Platform;

import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:flutter/services.dart';

/// The platform passkey authenticator. Options and answers are standard
/// WebAuthn JSON, passed through unchanged to and from the Rust core.
///
/// Android uses Credential Manager (MainActivity.kt). Other platforms are not
/// wired yet; see docs/PLATFORM_SECURITY.md.
class Passkeys {
  static const _ch = MethodChannel('org.velochat/passkey');

  static bool get supported => !kIsWeb && Platform.isAndroid;

  static Future<String> create(String optionsJson) async =>
      (await _ch.invokeMethod<String>('create', _publicKey(optionsJson)))!;

  static Future<String> get(String optionsJson) async =>
      (await _ch.invokeMethod<String>('get', _publicKey(optionsJson)))!;

  /// The server answers `{"publicKey": {...}}` (webauthn-rs); Credential
  /// Manager wants the inner object.
  static String _publicKey(String json) {
    final v = jsonDecode(json);
    if (v is Map<String, dynamic> && v['publicKey'] is Map) {
      return jsonEncode(v['publicKey']);
    }
    return json;
  }
}
