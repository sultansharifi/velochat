import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:path_provider/path_provider.dart';

import 'config.dart';
import 'keystore.dart';
import 'notifications.dart';
import 'passkey.dart';
import 'rust/api/core.dart' as core;

enum Phase { loading, signedOut, ready, failed }

/// App state above the Rust core: which account is open, the conversation
/// list, and a receive loop while the app is in the foreground.
class AppModel extends ChangeNotifier {
  AppModel({Notifier? notifier}) : notifier = notifier ?? LocalNotifier();

  final Notifier notifier;
  Phase phase = Phase.loading;

  /// The chat on screen: its new messages need no notification.
  String? openConversation;
  final Map<String, String> _notified = {};
  core.AccountInfo? account;
  List<core.ConversationItem> conversations = const [];
  String? error;

  String _dir = '';
  Timer? _poll;
  bool _receiving = false;
  final _changes = StreamController<List<String>>.broadcast();

  /// Conversation ids whose messages changed (new, edited, deleted).
  Stream<List<String>> get changes => _changes.stream;

  Future<void> start() async {
    phase = Phase.loading;
    error = null;
    notifyListeners();
    try {
      if (_dir.isEmpty) {
        _dir = '${(await getApplicationSupportDirectory()).path}/account';
      }
      if (core.hasAccount(dir: _dir)) {
        final key = await Keystore.read();
        if (key == null) {
          // The database exists but its key is gone (keystore reset). The
          // history cannot be read; say so instead of creating a new key.
          throw StateError('The key for this device\'s messages is missing. '
              'Sign out to start again.');
        }
        account = await core.openAccount(dir: _dir, storeKey: key);
        await _enterReady();
      } else {
        phase = Phase.signedOut;
        notifyListeners();
      }
    } catch (e) {
      error = describe(e);
      phase = Phase.failed;
      notifyListeners();
    }
  }

  /// Create an account (`newAccount`) or add this device to one. Runs the
  /// platform passkey prompt between the two core steps.
  Future<void> enrol(String username, {required bool newAccount}) async {
    if (!Config.hasServer) throw StateError('This build has no server set.');
    if (!Passkeys.supported) {
      throw StateError('Passkeys are not available on this platform yet.');
    }
    final options = await core.beginEnrolment(
      dir: _dir,
      serverUrl: Config.serverUrl,
      trustRoot: Config.trustRoot,
      username: username.trim(),
      newAccount: newAccount,
    );
    final String credential;
    try {
      credential = newAccount
          ? await Passkeys.create(options)
          : await Passkeys.get(options);
    } catch (_) {
      await core.cancelEnrolment();
      rethrow;
    }
    final key = await Keystore.readOrCreate();
    account = await core.finishEnrolment(
      dir: _dir,
      storeKey: key,
      credential: credential,
    );
    await _enterReady();
  }

  Future<void> _enterReady() async {
    phase = Phase.ready;
    await notifier.init();
    await refreshConversations();
    resume();
  }

  Future<void> refreshConversations() async {
    conversations = await core.conversations(limit: 200);
    notifyListeners();
  }

  /// Poll for messages every few seconds while the app is visible. (Push
  /// wake-ups come later; until then a closed app receives nothing.)
  void resume() {
    if (phase != Phase.ready) return;
    _poll?.cancel();
    _poll = Timer.periodic(const Duration(seconds: 4), (_) => receiveNow());
    receiveNow();
  }

  void pause() {
    _poll?.cancel();
    _poll = null;
  }

  Future<void> receiveNow() async {
    if (_receiving || phase != Phase.ready) return;
    _receiving = true;
    try {
      final r = await core.receive();
      if (r.changed.isNotEmpty) {
        _changes.add(r.changed);
        await refreshConversations();
        await _notify(r.changed);
      }
    } on core.AppError catch (e) {
      if (e.code == 'signed_out') {
        error = 'This device was signed out. Sign in again.';
        phase = Phase.failed;
        pause();
        notifyListeners();
      }
      // Network errors: try again on the next tick.
    } finally {
      _receiving = false;
    }
  }

  /// One notification per conversation for a new incoming message (see
  /// [shouldNotify]). Content is chosen by the on-device preview setting.
  Future<void> _notify(List<String> changed) async {
    final mode = await notifier.preview();
    for (final id in changed) {
      if (id == openConversation) continue;
      final conv = conversations.where((c) => c.id == id).firstOrNull;
      if (conv == null || conv.state == 'blocked') continue;
      final newest =
          (await core.messages(conversation: id, limit: 1)).firstOrNull;
      if (!shouldNotify(
        conversation: id,
        open: openConversation,
        state: conv.state,
        newest: newest,
        lastNotified: _notified[id],
      )) {
        continue;
      }
      _notified[id] = newest!.id;
      final t = notificationText(mode, name: conv.name, text: newest.text);
      await notifier.show(id, t.title, t.body);
    }
  }

  /// Called by the chat screen when it opens or closes.
  void setOpenConversation(String? id) {
    openConversation = id;
    if (id != null) notifier.clear(id);
  }

  Future<void> signOut() async {
    pause();
    await core.signOutAndWipe(dir: _dir);
    await Keystore.delete();
    account = null;
    conversations = const [];
    error = null;
    phase = Phase.signedOut;
    notifyListeners();
  }

  @override
  void dispose() {
    pause();
    _changes.close();
    super.dispose();
  }
}

/// Whether the newest message of a changed conversation deserves a
/// notification: not for the open chat, a blocked contact, your own or a
/// deleted message, or one already shown (an edit or reaction keeps the id).
bool shouldNotify({
  required String conversation,
  required String? open,
  required String? state,
  required core.MessageItem? newest,
  required String? lastNotified,
}) =>
    conversation != open &&
    state != null &&
    state != 'blocked' &&
    newest != null &&
    !newest.fromMe &&
    !newest.deleted &&
    newest.id != lastNotified;

/// A sentence for the user. Never includes message content.
String describe(Object e) {
  if (e is core.AppError) {
    switch (e.code) {
      case 'network':
        return 'Cannot reach the server. Check your connection.';
      case 'rate_limited':
        return 'Too many attempts. Wait a while and try again.';
      case 'exists':
        return 'That username is taken.';
      case 'not_found':
        return 'Not found.';
      case 'passkey':
        return 'The passkey was not accepted.';
      case 'signed_out':
        return 'This device was signed out.';
      case 'identity_changed':
        return 'This contact\'s security key changed.';
      case 'invalid':
        return 'That is not valid.';
    }
    return 'Something went wrong (${e.code}).';
  }
  if (e is StateError) return e.message;
  return 'Something went wrong.';
}
