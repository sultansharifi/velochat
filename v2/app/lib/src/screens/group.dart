import 'package:material_ui/material_ui.dart';

import '../model.dart';
import '../rust/api/core.dart' as core;

/// A member's label: their username if this device knows it.
String memberLabel(core.GroupMember m) =>
    m.isMe ? 'You' : (m.name ?? 'Member ${m.account.substring(0, 8)}');

/// Ask for an exact username and look it up. Returns (account, name), or
/// null after telling the user why not.
Future<(String, String)?> pickUser(
  BuildContext context,
  AppModel model, {
  String title = 'Add member',
}) async {
  final name = await showDialog<String>(
    context: context,
    builder: (_) => UsernameDialog(title: title, action: 'Add'),
  );
  if (name == null || name.isEmpty || !context.mounted) return null;
  try {
    final id = await core.findUser(username: name);
    if (!context.mounted) return null;
    if (id == null) {
      snack(context, 'No one has the username "$name".');
      return null;
    }
    if (id == model.account?.account) {
      snack(context, 'That is you.');
      return null;
    }
    return (id, name);
  } catch (e) {
    if (context.mounted) snack(context, describe(e));
    return null;
  }
}

void snack(BuildContext context, String text) =>
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(text)));

/// Explain a failed group change in words the user can act on.
String describeGroupError(Object e) {
  if (e is core.AppError) {
    if (e.code == 'identity_changed') {
      return 'A member\'s security key changed. Open your chat with them '
          'and accept the new key first.';
    }
    if (e.code == 'invalid' && e.detail.contains('no MLS keys')) {
      return 'That person needs to open the latest app version once '
          'before they can be added to groups.';
    }
  }
  return describe(e);
}

class UsernameDialog extends StatefulWidget {
  const UsernameDialog({super.key, required this.title, required this.action});
  final String title;
  final String action;

  @override
  State<UsernameDialog> createState() => _UsernameDialogState();
}

class _UsernameDialogState extends State<UsernameDialog> {
  final _c = TextEditingController();

  @override
  void dispose() {
    _c.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: Text(widget.title),
      content: TextField(
        controller: _c,
        autofocus: true,
        autocorrect: false,
        decoration: const InputDecoration(
          labelText: 'Exact username',
          helperText: 'Lookups are limited per hour.',
        ),
        onSubmitted: (v) => Navigator.pop(context, v.trim().toLowerCase()),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: const Text('Cancel'),
        ),
        FilledButton(
          onPressed: () => Navigator.pop(context, _c.text.trim().toLowerCase()),
          child: Text(widget.action),
        ),
      ],
    );
  }
}

/// Name a new group and pick its members. Pops with the new group's id.
class NewGroupScreen extends StatefulWidget {
  const NewGroupScreen({super.key, required this.model});
  final AppModel model;

  @override
  State<NewGroupScreen> createState() => _NewGroupScreenState();
}

class _NewGroupScreenState extends State<NewGroupScreen> {
  final _name = TextEditingController();
  final _members = <String, String>{}; // account -> username
  bool _busy = false;

  @override
  void dispose() {
    _name.dispose();
    super.dispose();
  }

  Future<void> _add() async {
    final u = await pickUser(context, widget.model);
    if (u == null || !mounted) return;
    setState(() => _members[u.$1] = u.$2);
  }

  Future<void> _create() async {
    final name = _name.text.trim();
    if (name.isEmpty) {
      snack(context, 'Give the group a name.');
      return;
    }
    if (_members.isEmpty) {
      snack(context, 'Add at least one member.');
      return;
    }
    setState(() => _busy = true);
    try {
      final id = await core.createGroup(
        name: name,
        members: _members.keys.toList(),
      );
      await widget.model.refreshConversations();
      if (mounted) Navigator.pop(context, id);
    } catch (e) {
      if (mounted) snack(context, describeGroupError(e));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('New group')),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          TextField(
            controller: _name,
            maxLength: 64,
            decoration: const InputDecoration(
              labelText: 'Group name',
              helperText: 'Only members can see the name.',
            ),
          ),
          const SizedBox(height: 16),
          Text('Members', style: Theme.of(context).textTheme.titleMedium),
          for (final e in _members.entries)
            ListTile(
              leading: CircleAvatar(child: Text(e.value[0].toUpperCase())),
              title: Text(e.value),
              trailing: IconButton(
                tooltip: 'Remove',
                icon: const Icon(Icons.close),
                onPressed: () => setState(() => _members.remove(e.key)),
              ),
            ),
          ListTile(
            leading: const Icon(Icons.person_add_outlined),
            title: const Text('Add member by username'),
            onTap: _busy ? null : _add,
          ),
          const SizedBox(height: 24),
          FilledButton(
            onPressed: _busy ? null : _create,
            child: _busy
                ? const SizedBox(
                    width: 20,
                    height: 20,
                    child: CircularProgressIndicator(strokeWidth: 2),
                  )
                : const Text('Create group'),
          ),
        ],
      ),
    );
  }
}

/// Group name and members: rename, add, remove.
class GroupInfoScreen extends StatefulWidget {
  const GroupInfoScreen({super.key, required this.model, required this.id});
  final AppModel model;
  final String id;

  @override
  State<GroupInfoScreen> createState() => _GroupInfoScreenState();
}

class _GroupInfoScreenState extends State<GroupInfoScreen> {
  core.GroupInfo? _info;
  bool _busy = false;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    final i = await core.groupInfo(id: widget.id);
    if (mounted) setState(() => _info = i);
  }

  Future<void> _run(Future<void> Function() f) async {
    setState(() => _busy = true);
    try {
      await f();
      await _load();
      await widget.model.refreshConversations();
    } catch (e) {
      if (mounted) snack(context, describeGroupError(e));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _rename() async {
    final c = TextEditingController(text: _info?.name ?? '');
    final name = await showDialog<String>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('Rename group'),
        content: TextField(controller: c, autofocus: true, maxLength: 64),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(context, c.text.trim()),
            child: const Text('Save'),
          ),
        ],
      ),
    );
    c.dispose();
    if (name == null || name.isEmpty) return;
    await _run(() => core.renameGroup(id: widget.id, name: name));
  }

  Future<void> _add() async {
    final u = await pickUser(context, widget.model);
    if (u == null) return;
    await _run(() => core.addGroupMembers(id: widget.id, members: [u.$1]));
  }

  Future<void> _remove(core.GroupMember m) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text('Remove ${memberLabel(m)}?'),
        content: const Text(
          'They will no longer receive new messages in '
          'this group. Messages they already have stay on their devices.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(context, true),
            child: const Text('Remove'),
          ),
        ],
      ),
    );
    if (ok != true) return;
    await _run(() => core.removeGroupMember(id: widget.id, account: m.account));
  }

  @override
  Widget build(BuildContext context) {
    final i = _info;
    return Scaffold(
      appBar: AppBar(title: const Text('Group info')),
      body: i == null
          ? const Center(child: CircularProgressIndicator())
          : ListView(
              children: [
                if (_busy) const LinearProgressIndicator(),
                ListTile(
                  leading: const Icon(Icons.group_outlined),
                  title: Text(i.name.isEmpty ? 'Group' : i.name),
                  subtitle: Text('${i.members.length} members'),
                  trailing: i.active
                      ? IconButton(
                          tooltip: 'Rename',
                          icon: const Icon(Icons.edit_outlined),
                          onPressed: _busy ? null : _rename,
                        )
                      : null,
                ),
                if (!i.active)
                  const ListTile(
                    leading: Icon(Icons.info_outline),
                    title: Text('You were removed from this group.'),
                  ),
                const Divider(),
                for (final m in i.members)
                  ListTile(
                    leading: CircleAvatar(
                      child: Text(memberLabel(m)[0].toUpperCase()),
                    ),
                    title: Text(memberLabel(m)),
                    trailing: i.active && !m.isMe
                        ? IconButton(
                            tooltip: 'Remove from group',
                            icon: const Icon(Icons.person_remove_outlined),
                            onPressed: _busy ? null : () => _remove(m),
                          )
                        : null,
                  ),
                if (i.active)
                  ListTile(
                    leading: const Icon(Icons.person_add_outlined),
                    title: const Text('Add member'),
                    onTap: _busy ? null : _add,
                  ),
                const Padding(
                  padding: EdgeInsets.all(16),
                  child: Text(
                    'Any member can add or remove members and rename the '
                    'group. Leaving a group is not available yet.',
                  ),
                ),
              ],
            ),
    );
  }
}
