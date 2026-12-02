import 'package:material_ui/material_ui.dart';

import '../model.dart';
import '../rust/api/core.dart' as core;
import 'chat.dart';
import 'group.dart';
import 'settings.dart';

class ChatsScreen extends StatelessWidget {
  const ChatsScreen({super.key, required this.model});
  final AppModel model;

  Future<void> _start(BuildContext context) async {
    final choice = await showModalBottomSheet<String>(
      context: context,
      builder: (context) => SafeArea(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            ListTile(
              leading: const Icon(Icons.person_outline),
              title: const Text('New chat'),
              onTap: () => Navigator.pop(context, 'chat'),
            ),
            ListTile(
              leading: const Icon(Icons.group_outlined),
              title: const Text('New group'),
              onTap: () => Navigator.pop(context, 'group'),
            ),
          ],
        ),
      ),
    );
    if (!context.mounted) return;
    if (choice == 'chat') {
      await _newChat(context);
    } else if (choice == 'group') {
      await _newGroup(context);
    }
  }

  Future<void> _newGroup(BuildContext context) async {
    final id = await Navigator.of(context).push<String>(
      MaterialPageRoute(builder: (_) => NewGroupScreen(model: model)),
    );
    if (id != null && context.mounted) _open(context, id, null);
  }

  Future<void> _newChat(BuildContext context) async {
    final name = await showDialog<String>(
      context: context,
      builder: (_) => const UsernameDialog(title: 'New chat', action: 'Find'),
    );
    if (name == null || !context.mounted) return;
    try {
      final id = await core.findUser(username: name);
      if (!context.mounted) return;
      if (id == null) {
        _snack(context, 'No one has the username "$name".');
        return;
      }
      if (id == model.account?.account) {
        _snack(context, 'That is you.');
        return;
      }
      _open(context, id, name);
    } catch (e) {
      if (context.mounted) _snack(context, describe(e));
    }
  }

  void _open(BuildContext context, String id, String? name) {
    Navigator.of(context).push(
      MaterialPageRoute<void>(
        builder: (_) => ChatScreen(model: model, peer: id, name: name),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('Velochat'),
        actions: [
          IconButton(
            tooltip: 'Settings',
            icon: const Icon(Icons.settings_outlined),
            onPressed: () => Navigator.of(context).push(
              MaterialPageRoute<void>(
                builder: (_) => SettingsScreen(model: model),
              ),
            ),
          ),
        ],
      ),
      floatingActionButton: FloatingActionButton(
        tooltip: 'New chat or group',
        onPressed: () => _start(context),
        child: const Icon(Icons.edit_outlined),
      ),
      body: ListenableBuilder(
        listenable: model,
        builder: (context, _) {
          final list = model.conversations
              .where((c) => c.state != 'blocked')
              .toList();
          if (list.isEmpty) {
            return const Center(
              child: Padding(
                padding: EdgeInsets.all(32),
                child: Text(
                  'No chats yet. Start one with the pencil button '
                  'and a username.',
                ),
              ),
            );
          }
          return RefreshIndicator(
            onRefresh: model.receiveNow,
            child: ListView.builder(
              itemCount: list.length,
              itemBuilder: (context, i) {
                final c = list[i];
                final title =
                    c.name ??
                    (c.isGroup ? 'Group' : 'Unknown (${c.id.substring(0, 8)})');
                return ListTile(
                  leading: CircleAvatar(
                    child: c.isGroup
                        ? const Icon(Icons.group_outlined)
                        : Text(title[0].toUpperCase()),
                  ),
                  title: Text(title),
                  subtitle: Text(
                    c.state == 'request'
                        ? (c.isGroup ? 'Group invitation' : 'Message request')
                        : (c.preview?.isEmpty ?? true)
                        ? ''
                        : c.preview!,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                  ),
                  trailing: c.lastAt == 0
                      ? null
                      : Text(_time(c.lastAt.toInt())),
                  onTap: () => _open(context, c.id, c.name),
                );
              },
            ),
          );
        },
      ),
    );
  }
}

void _snack(BuildContext context, String text) =>
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(text)));

String _time(int ms) {
  final t = DateTime.fromMillisecondsSinceEpoch(ms);
  final now = DateTime.now();
  String two(int n) => n.toString().padLeft(2, '0');
  if (t.year == now.year && t.month == now.month && t.day == now.day) {
    return '${two(t.hour)}:${two(t.minute)}';
  }
  return '${t.year}-${two(t.month)}-${two(t.day)}';
}
