import 'package:flutter/foundation.dart';
import 'package:flutter_local_notifications/flutter_local_notifications.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

/// How much a new-message notification shows. Decided on this device only:
/// the server never sees message content, names or this setting.
enum Preview {
  /// Contact name and message text.
  full,

  /// Contact name only.
  nameOnly,

  /// Only "New message".
  none,
}

const _previewLabels = {
  Preview.full: 'Name and message',
  Preview.nameOnly: 'Name only',
  Preview.none: 'Nothing (only "New message")',
};

String previewLabel(Preview p) => _previewLabels[p]!;

/// Title and body for a notification. Pure, so it can be tested.
({String title, String body}) notificationText(
  Preview p, {
  required String? name,
  required String text,
}) {
  const app = 'Velochat';
  final who = (name == null || name.isEmpty) ? 'New contact' : name;
  switch (p) {
    case Preview.full:
      final t = text.trim();
      return (
        title: who,
        body: t.isEmpty
            ? 'New message'
            : (t.length > 200 ? '${t.substring(0, 200)}…' : t),
      );
    case Preview.nameOnly:
      return (title: who, body: 'New message');
    case Preview.none:
      return (title: app, body: 'New message');
  }
}

/// Shows new-message notifications. One notification per conversation,
/// replaced by the newest message and removed when the chat is opened.
abstract class Notifier {
  Future<void> init();
  Future<Preview> preview();
  Future<void> setPreview(Preview p);
  Future<void> show(String conversation, String title, String body);
  Future<void> clear(String conversation);
}

/// Stable notification id for a conversation (Android needs an int).
int notificationId(String conversation) {
  // FNV-1a, 31 bits: the same id on every run, unlike String.hashCode.
  var h = 0x811c9dc5;
  for (final c in conversation.codeUnits) {
    h = ((h ^ c) * 0x01000193) & 0xffffffff;
  }
  return h & 0x7fffffff;
}

class LocalNotifier implements Notifier {
  static const _key = 'velochat.notification_preview.v1';
  static const _storage = FlutterSecureStorage(
    aOptions: AndroidOptions(resetOnError: false),
  );
  final _plugin = FlutterLocalNotificationsPlugin();
  bool _ready = false;
  Preview? _preview;

  @override
  Future<void> init() async {
    if (_ready) return;
    try {
      final ok = await _plugin.initialize(
        settings: const InitializationSettings(
          android: AndroidInitializationSettings('@mipmap/ic_launcher'),
          linux: LinuxInitializationSettings(defaultActionName: 'Open'),
        ),
      );
      _ready = ok ?? false;
      if (_ready && defaultTargetPlatform == TargetPlatform.android) {
        await _plugin
            .resolvePlatformSpecificImplementation<
              AndroidFlutterLocalNotificationsPlugin
            >()
            ?.requestNotificationsPermission();
      }
    } catch (_) {
      // No notification service (e.g. a desktop without one): the app
      // works without notifications.
      _ready = false;
    }
  }

  @override
  Future<Preview> preview() async {
    if (_preview != null) return _preview!;
    try {
      final v = await _storage.read(key: _key);
      _preview = Preview.values.firstWhere(
        (p) => p.name == v,
        orElse: () => Preview.nameOnly,
      );
    } catch (_) {
      _preview = Preview.nameOnly;
    }
    return _preview!;
  }

  @override
  Future<void> setPreview(Preview p) async {
    _preview = p;
    await _storage.write(key: _key, value: p.name);
  }

  @override
  Future<void> show(String conversation, String title, String body) async {
    if (!_ready) return;
    await _plugin.show(
      id: notificationId(conversation),
      title: title,
      body: body,
      notificationDetails: const NotificationDetails(
        android: AndroidNotificationDetails(
          'messages',
          'Messages',
          channelDescription: 'New messages',
          importance: Importance.high,
          priority: Priority.high,
          category: AndroidNotificationCategory.message,
          // On the lock screen, show only "Velochat" unless unlocked.
          visibility: NotificationVisibility.private,
        ),
      ),
    );
  }

  @override
  Future<void> clear(String conversation) async {
    if (!_ready) return;
    await _plugin.cancel(id: notificationId(conversation));
  }
}
