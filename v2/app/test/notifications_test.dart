import 'package:flutter_test/flutter_test.dart';
import 'package:velochat/src/model.dart';
import 'package:velochat/src/notifications.dart';
import 'package:velochat/src/rust/api/core.dart' as core;

void main() {
  test('preview modes reveal only what the user chose', () {
    const secret = 'meet at 5';
    final full = notificationText(Preview.full, name: 'ali', text: secret);
    expect(full.title, 'ali');
    expect(full.body, secret);

    final name = notificationText(Preview.nameOnly, name: 'ali', text: secret);
    expect(name.title, 'ali');
    expect(name.body, 'New message');

    final none = notificationText(Preview.none, name: 'ali', text: secret);
    expect('${none.title} ${none.body}', isNot(contains('ali')));
    expect('${none.title} ${none.body}', isNot(contains(secret)));
  });

  test('unknown sender and long or empty text', () {
    expect(
      notificationText(Preview.full, name: null, text: 'hi').title,
      'New contact',
    );
    expect(
      notificationText(Preview.full, name: 'a', text: '  ').body,
      'New message',
    );
    final long = notificationText(Preview.full, name: 'a', text: 'x' * 500);
    expect(long.body.length, 201);
  });

  test('notification ids are stable and non-negative', () {
    const c = '6f1c2a40-1111-4222-8333-944455556666';
    expect(notificationId(c), notificationId(c));
    expect(notificationId(c), greaterThanOrEqualTo(0));
    expect(notificationId(c), isNot(notificationId('other')));
  });

  test('only new incoming messages in closed, unblocked chats notify', () {
    bool decide({
      String? open,
      String? state = 'accepted',
      core.MessageItem? newest,
      String? last,
      bool noMessage = false,
    }) => shouldNotify(
      conversation: 'c1',
      open: open,
      state: state,
      newest: noMessage ? null : (newest ?? _msg()),
      lastNotified: last,
    );
    expect(decide(), isTrue);
    expect(decide(state: 'request'), isTrue, reason: 'message requests too');
    expect(decide(open: 'c1'), isFalse, reason: 'chat is on screen');
    expect(decide(open: 'c2'), isTrue);
    expect(decide(state: 'blocked'), isFalse);
    expect(decide(state: null), isFalse, reason: 'unknown conversation');
    expect(decide(newest: _msg(fromMe: true)), isFalse);
    expect(decide(newest: _msg(deleted: true)), isFalse);
    expect(decide(last: 'a1'), isFalse, reason: 'edit or reaction');
    expect(decide(last: 'a0'), isTrue);
    expect(decide(noMessage: true), isFalse);
  });
}

core.MessageItem _msg({bool fromMe = false, bool deleted = false}) =>
    core.MessageItem(
      id: 'a1',
      fromMe: fromMe,
      sentAt: 1,
      receivedAt: 2,
      text: 'hi',
      edited: false,
      deleted: deleted,
      reactions: const [],
    );
