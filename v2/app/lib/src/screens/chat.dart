import 'dart:async';

import 'package:material_ui/material_ui.dart';

import '../model.dart';
import '../rust/api/core.dart' as core;
import 'group.dart';

const _page = 50;
const _emojis = ['👍', '❤️', '😂', '😮', '😢'];

/// One conversation (1:1 or group): read, send, reply, edit, delete, react,
/// and answer a message request or group invitation.
class ChatScreen extends StatefulWidget {
  const ChatScreen({
    super.key,
    required this.model,
    required this.peer,
    this.name,
  });
  final AppModel model;
  final String peer;
  final String? name;

  @override
  State<ChatScreen> createState() => _ChatScreenState();
}

class _ChatScreenState extends State<ChatScreen> {
  final _input = TextEditingController();
  final _scroll = ScrollController();
  List<core.MessageItem> _msgs = [];
  bool _more = true;
  bool _loadingOlder = false;
  bool _sending = false;
  core.MessageItem? _replyTo;
  core.MessageItem? _editing;
  StreamSubscription<List<String>>? _sub;
  core.GroupInfo? _group;

  core.ConversationItem? get _conv {
    for (final c in widget.model.conversations) {
      if (c.id == widget.peer) return c;
    }
    return null;
  }

  @override
  void initState() {
    super.initState();
    widget.model.setOpenConversation(widget.peer);
    _loadGroup();
    _reload();
    _sub = widget.model.changes.listen((ids) {
      if (ids.contains(widget.peer)) {
        _loadGroup();
        _reload();
      }
    });
    _scroll.addListener(() {
      if (_scroll.position.pixels > _scroll.position.maxScrollExtent - 200) {
        _older();
      }
    });
  }

  @override
  void dispose() {
    if (widget.model.openConversation == widget.peer) {
      widget.model.setOpenConversation(null);
    }
    _sub?.cancel();
    _input.dispose();
    _scroll.dispose();
    super.dispose();
  }

  Future<void> _loadGroup() async {
    try {
      final g = await core.groupInfo(id: widget.peer);
      if (mounted) setState(() => _group = g);
    } catch (_) {}
  }

  /// Who wrote an incoming group message.
  String _sender(core.MessageItem m) {
    for (final x in _group?.members ?? const <core.GroupMember>[]) {
      if (x.account == m.sender) return memberLabel(x);
    }
    final s = m.sender;
    return s == null ? 'Unknown' : 'Former member ${s.substring(0, 8)}';
  }

  /// Reload everything currently shown (at least one page).
  Future<void> _reload() async {
    final n = _msgs.length < _page ? _page : _msgs.length;
    try {
      final m = await core.messages(conversation: widget.peer, limit: n);
      if (!mounted) return;
      setState(() {
        _msgs = m;
        _more = m.length >= n;
      });
    } catch (e) {
      _snack(describe(e));
    }
  }

  Future<void> _older() async {
    if (!_more || _loadingOlder || _msgs.isEmpty) return;
    _loadingOlder = true;
    final last = _msgs.last;
    try {
      final m = await core.messages(
        conversation: widget.peer,
        beforeSentAt: last.sentAt,
        beforeId: last.id,
        limit: _page,
      );
      if (!mounted) return;
      setState(() {
        _msgs = [..._msgs, ...m];
        _more = m.length >= _page;
      });
    } catch (e) {
      _snack(describe(e));
    } finally {
      _loadingOlder = false;
    }
  }

  Future<void> _send() async {
    final text = _input.text.trim();
    if (text.isEmpty || _sending) return;
    setState(() => _sending = true);
    try {
      final editing = _editing;
      if (editing != null) {
        await core.editMessage(to: widget.peer, target: editing.id, text: text);
      } else {
        await core.sendText(to: widget.peer, text: text, replyTo: _replyTo?.id);
      }
      _input.clear();
      setState(() {
        _replyTo = null;
        _editing = null;
      });
      await _reload();
      await widget.model.refreshConversations();
    } on core.AppError catch (e) {
      if (e.code == 'identity_changed') {
        await _identityChanged(e.account ?? widget.peer);
      } else {
        _snack(describe(e));
      }
    } catch (e) {
      _snack(describe(e));
    } finally {
      if (mounted) setState(() => _sending = false);
    }
  }

  Future<void> _identityChanged(String account) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('Security key changed'),
        content: Text(
          '${account == widget.peer ? 'This contact' : 'A member'}\'s '
          'security key changed. That happens when they '
          'reinstall or use a new phone, but it can also mean someone is '
          'trying to intercept your messages. Nothing was sent. If you '
          'are unsure, confirm with them in person first.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(context, true),
            child: const Text('Accept new key'),
          ),
        ],
      ),
    );
    if (ok == true) {
      await core.acceptNewIdentity(account: account);
      _snack('New key accepted. Send again.');
    }
  }

  Future<void> _actions(core.MessageItem m) async {
    if (m.deleted) return;
    final choice = await showModalBottomSheet<String>(
      context: context,
      builder: (context) => SafeArea(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Padding(
              padding: const EdgeInsets.all(8),
              child: Row(
                mainAxisAlignment: MainAxisAlignment.spaceEvenly,
                children: [
                  for (final e in _emojis)
                    IconButton(
                      onPressed: () => Navigator.pop(context, 'react:$e'),
                      icon: Text(e, style: const TextStyle(fontSize: 24)),
                    ),
                ],
              ),
            ),
            ListTile(
              leading: const Icon(Icons.reply),
              title: const Text('Reply'),
              onTap: () => Navigator.pop(context, 'reply'),
            ),
            if (m.fromMe)
              ListTile(
                leading: const Icon(Icons.edit_outlined),
                title: const Text('Edit'),
                onTap: () => Navigator.pop(context, 'edit'),
              ),
            if (m.fromMe)
              ListTile(
                leading: const Icon(Icons.delete_forever_outlined),
                title: const Text('Delete for everyone'),
                onTap: () => Navigator.pop(context, 'delete_all'),
              ),
            ListTile(
              leading: const Icon(Icons.delete_outline),
              title: const Text('Delete for me'),
              onTap: () => Navigator.pop(context, 'delete_me'),
            ),
          ],
        ),
      ),
    );
    if (choice == null || !mounted) return;
    try {
      if (choice.startsWith('react:')) {
        final e = choice.substring(6);
        final mine = m.reactions
            .where((r) => r.account == widget.model.account?.account)
            .map((r) => r.emoji);
        await core.react(
          to: widget.peer,
          target: m.id,
          emoji: mine.contains(e) ? '' : e,
        );
      } else if (choice == 'reply') {
        setState(() {
          _replyTo = m;
          _editing = null;
        });
      } else if (choice == 'edit') {
        setState(() {
          _editing = m;
          _replyTo = null;
          _input.text = m.text;
        });
      } else if (choice == 'delete_all') {
        await core.deleteForEveryone(to: widget.peer, target: m.id);
      } else if (choice == 'delete_me') {
        await core.deleteForMe(conversation: widget.peer, target: m.id);
      }
      await _reload();
    } on core.AppError catch (e) {
      if (e.code == 'identity_changed') {
        await _identityChanged(e.account ?? widget.peer);
      } else {
        _snack(describe(e));
      }
    }
  }

  Future<void> _answerRequest(bool accept) async {
    try {
      if (accept) {
        await core.acceptConversation(conversation: widget.peer);
      } else {
        await core.blockConversation(conversation: widget.peer);
      }
      await widget.model.refreshConversations();
      if (!accept && mounted) Navigator.pop(context);
      if (mounted) setState(() {});
    } catch (e) {
      _snack(describe(e));
    }
  }

  void _snack(String text) {
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(text)));
  }

  Future<void> _openInfo() async {
    await Navigator.of(context).push(
      MaterialPageRoute<void>(
        builder: (_) => GroupInfoScreen(model: widget.model, id: widget.peer),
      ),
    );
    await _loadGroup();
  }

  core.MessageItem? _find(String id) {
    for (final m in _msgs) {
      if (m.id == id) return m;
    }
    return null;
  }

  @override
  Widget build(BuildContext context) {
    final g = _group;
    final title = g != null
        ? (g.name.isEmpty ? 'Group' : g.name)
        : widget.name ?? _conv?.name ?? widget.peer.substring(0, 8);
    final isRequest = _conv?.state == 'request';
    final removed = g != null && !g.active;
    final scheme = Theme.of(context).colorScheme;
    return Scaffold(
      appBar: AppBar(
        title: g == null
            ? Text(title)
            : InkWell(
                onTap: _openInfo,
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(title),
                    Text(
                      '${g.members.length} members',
                      style: Theme.of(context).textTheme.bodySmall,
                    ),
                  ],
                ),
              ),
        actions: [
          if (g != null)
            IconButton(
              tooltip: 'Group info',
              icon: const Icon(Icons.info_outline),
              onPressed: _openInfo,
            ),
        ],
      ),
      body: Column(
        children: [
          if (isRequest)
            MaterialBanner(
              content: Text(
                g != null
                    ? 'You were added to this group. Accept or reply to '
                          'continue, or block it.'
                    : 'Message request from someone you have not '
                          'chatted with. Accept or reply to continue, or block them.',
              ),
              actions: [
                TextButton(
                  onPressed: () => _answerRequest(false),
                  child: const Text('Block'),
                ),
                FilledButton(
                  onPressed: () => _answerRequest(true),
                  child: const Text('Accept'),
                ),
              ],
            ),
          Expanded(
            child: ListView.builder(
              controller: _scroll,
              reverse: true,
              padding: const EdgeInsets.all(8),
              itemCount: _msgs.length,
              itemBuilder: (context, i) {
                final m = _msgs[i];
                final quoted = m.replyTo == null ? null : _find(m.replyTo!);
                return Align(
                  alignment: m.fromMe
                      ? Alignment.centerRight
                      : Alignment.centerLeft,
                  child: GestureDetector(
                    onLongPress: () => _actions(m),
                    child: Container(
                      constraints: const BoxConstraints(maxWidth: 320),
                      margin: const EdgeInsets.symmetric(vertical: 3),
                      padding: const EdgeInsets.all(10),
                      decoration: BoxDecoration(
                        color: m.fromMe
                            ? scheme.primaryContainer
                            : scheme.surfaceContainerHighest,
                        borderRadius: BorderRadius.circular(12),
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          if (g != null && !m.fromMe)
                            Text(
                              _sender(m),
                              style: TextStyle(
                                fontWeight: FontWeight.w600,
                                color: scheme.primary,
                              ),
                            ),
                          if (m.replyTo != null)
                            Text(
                              quoted == null
                                  ? 'Reply to an older message'
                                  : quoted.deleted
                                  ? 'Reply to a deleted message'
                                  : quoted.text,
                              maxLines: 2,
                              overflow: TextOverflow.ellipsis,
                              style: TextStyle(
                                fontStyle: FontStyle.italic,
                                color: scheme.onSurfaceVariant,
                              ),
                            ),
                          Text(
                            m.deleted ? 'This message was deleted' : m.text,
                            style: m.deleted
                                ? const TextStyle(fontStyle: FontStyle.italic)
                                : null,
                          ),
                          const SizedBox(height: 2),
                          Text(
                            [
                              if (m.edited && !m.deleted) 'edited',
                              if (m.reactions.isNotEmpty)
                                m.reactions.map((r) => r.emoji).join(' '),
                            ].join('  '),
                            style: Theme.of(context).textTheme.bodySmall,
                          ),
                        ],
                      ),
                    ),
                  ),
                );
              },
            ),
          ),
          if (_replyTo != null || _editing != null)
            ListTile(
              dense: true,
              leading: Icon(_editing != null ? Icons.edit : Icons.reply),
              title: Text(
                (_editing ?? _replyTo)!.text,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
              ),
              trailing: IconButton(
                icon: const Icon(Icons.close),
                onPressed: () => setState(() {
                  if (_editing != null) _input.clear();
                  _replyTo = null;
                  _editing = null;
                }),
              ),
            ),
          if (removed)
            const SafeArea(
              top: false,
              child: Padding(
                padding: EdgeInsets.all(16),
                child: Text(
                  'You were removed from this group and can no '
                  'longer send messages here.',
                ),
              ),
            )
          else
            SafeArea(
              top: false,
              child: Padding(
                padding: const EdgeInsets.fromLTRB(8, 4, 8, 8),
                child: Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _input,
                        minLines: 1,
                        maxLines: 5,
                        maxLength: 4096,
                        decoration: const InputDecoration(
                          hintText: 'Message',
                          counterText: '',
                          border: OutlineInputBorder(),
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    IconButton.filled(
                      tooltip: 'Send',
                      onPressed: _sending ? null : _send,
                      icon: const Icon(Icons.send),
                    ),
                  ],
                ),
              ),
            ),
        ],
      ),
    );
  }
}
