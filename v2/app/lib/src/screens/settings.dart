import 'package:material_ui/material_ui.dart';

import '../model.dart';
import '../notifications.dart';

class SettingsScreen extends StatelessWidget {
  const SettingsScreen({super.key, required this.model});
  final AppModel model;

  Future<void> _signOut(BuildContext context) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('Sign out and erase?'),
        content: const Text('This signs this device out and deletes every '
            'message stored on it. Messages are not backed up yet, so they '
            'cannot be recovered.'),
        actions: [
          TextButton(
              onPressed: () => Navigator.pop(context, false),
              child: const Text('Cancel')),
          FilledButton(
              onPressed: () => Navigator.pop(context, true),
              child: const Text('Sign out and erase')),
        ],
      ),
    );
    if (ok != true || !context.mounted) return;
    Navigator.of(context).popUntil((r) => r.isFirst);
    await model.signOut();
  }

  @override
  Widget build(BuildContext context) {
    final a = model.account;
    return Scaffold(
      appBar: AppBar(title: const Text('Settings')),
      body: ListView(children: [
        if (a != null) ...[
          ListTile(
            title: const Text('Account id'),
            subtitle: SelectableText(a.account),
          ),
          ListTile(
            title: const Text('This device'),
            subtitle: SelectableText(a.device),
          ),
        ],
        _PreviewSetting(notifier: model.notifier),
        const ListTile(
          title: Text('Screen lock'),
          subtitle: Text('On Android, Velochat asks for your fingerprint, '
              'face or screen lock when it opens and after 30 seconds in the '
              'background. Other platforms do not have this yet.'),
        ),
        const Divider(),
        ListTile(
          leading: const Icon(Icons.logout),
          title: const Text('Sign out and erase this device'),
          onTap: () => _signOut(context),
        ),
      ]),
    );
  }
}

/// What new-message notifications show. Stored on this device only.
class _PreviewSetting extends StatefulWidget {
  const _PreviewSetting({required this.notifier});
  final Notifier notifier;

  @override
  State<_PreviewSetting> createState() => _PreviewSettingState();
}

class _PreviewSettingState extends State<_PreviewSetting> {
  Preview? _value;

  @override
  void initState() {
    super.initState();
    widget.notifier.preview().then((v) {
      if (mounted) setState(() => _value = v);
    });
  }

  Future<void> _pick() async {
    final v = await showDialog<Preview>(
      context: context,
      builder: (context) => SimpleDialog(
        title: const Text('Notifications show'),
        children: [
          for (final p in Preview.values)
            SimpleDialogOption(
              onPressed: () => Navigator.pop(context, p),
              child: Row(
                children: [
                  Icon(
                    p == _value
                        ? Icons.radio_button_checked
                        : Icons.radio_button_unchecked,
                  ),
                  const SizedBox(width: 12),
                  Expanded(child: Text(previewLabel(p))),
                ],
              ),
            ),
        ],
      ),
    );
    if (v == null) return;
    await widget.notifier.setPreview(v);
    if (mounted) setState(() => _value = v);
  }

  @override
  Widget build(BuildContext context) {
    final v = _value;
    return ListTile(
      leading: const Icon(Icons.notifications_outlined),
      title: const Text('Notifications show'),
      subtitle: Text(
        v == null
            ? '…'
            : '${previewLabel(v)}. Shown only while Velochat is open for now; '
                  'the lock screen hides the content.',
      ),
      onTap: v == null ? null : _pick,
    );
  }
}
