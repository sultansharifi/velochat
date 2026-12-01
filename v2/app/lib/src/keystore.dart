import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';

import 'rust/api/core.dart' as core;

/// The local database key lives in the platform keystore (Android Keystore,
/// iOS/macOS Keychain, libsecret on Linux). It never leaves the device and is
/// deleted when the user signs out.
class Keystore {
  static const _name = 'velochat.store_key.v1';
  static const _storage = FlutterSecureStorage(
    // Never silently wipe the key on a keystore error: that would make the
    // local history unreadable. Surface the error instead.
    aOptions: AndroidOptions(resetOnError: false),
  );

  static Future<Uint8List?> read() async {
    final v = await _storage.read(key: _name);
    return v == null ? null : base64Decode(v);
  }

  /// The existing key, or a new one saved before it is used.
  static Future<Uint8List> readOrCreate() async {
    final existing = await read();
    if (existing != null) return existing;
    final k = core.newStoreKey();
    await _storage.write(key: _name, value: base64Encode(k));
    return k;
  }

  static Future<void> delete() => _storage.delete(key: _name);
}
