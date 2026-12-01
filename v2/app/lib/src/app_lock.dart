import 'dart:io' show Platform;

import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:local_auth/local_auth.dart';

/// Screen lock with the device's own unlock (biometrics or PIN/pattern).
/// Locks at start and after the app was in the background for [grace].
///
/// Only Android is wired for now; elsewhere [available] is false and the app
/// says so in Settings (docs/PLATFORM_SECURITY.md).
class AppLock {
  static const grace = Duration(seconds: 30);
  final _auth = LocalAuthentication();
  DateTime? _backgroundedAt;
  bool locked = true;

  Future<bool> get available async {
    if (kIsWeb || !Platform.isAndroid) return false;
    try {
      return await _auth.isDeviceSupported();
    } catch (_) {
      return false;
    }
  }

  void backgrounded() => _backgroundedAt = DateTime.now();

  /// Whether returning to the foreground should lock.
  bool shouldLockOnResume() {
    final t = _backgroundedAt;
    _backgroundedAt = null;
    return t != null && DateTime.now().difference(t) > grace;
  }

  Future<bool> unlock() async {
    if (!await available) {
      locked = false;
      return true;
    }
    try {
      final ok = await _auth.authenticate(
        localizedReason: 'Unlock Velochat',
        persistAcrossBackgrounding: true,
      );
      locked = !ok;
      return ok;
    } catch (_) {
      return false;
    }
  }
}
