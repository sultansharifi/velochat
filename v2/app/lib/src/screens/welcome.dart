import 'package:material_ui/material_ui.dart';

import '../config.dart';
import '../model.dart';
import '../passkey.dart';

/// Sign up, or add this device to an existing account, with a passkey.
class WelcomeScreen extends StatefulWidget {
  const WelcomeScreen({super.key, required this.model});
  final AppModel model;

  @override
  State<WelcomeScreen> createState() => _WelcomeScreenState();
}

class _WelcomeScreenState extends State<WelcomeScreen> {
  final _name = TextEditingController();
  bool _busy = false;
  String? _error;

  static final _valid = RegExp(r'^[a-z][a-z0-9_]{4,31}$');

  Future<void> _go(bool newAccount) async {
    final name = _name.text.trim().toLowerCase();
    if (!_valid.hasMatch(name)) {
      setState(() => _error =
          'Use 5 to 32 letters, digits or _, starting with a letter.');
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await widget.model.enrol(name, newAccount: newAccount);
    } catch (e) {
      if (mounted) setState(() => _error = describe(e));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final blocker = !Config.hasServer
        ? 'This build is not connected to a server.'
        : !Passkeys.supported
            ? 'Signing in needs a passkey, which this platform does not '
                'support in Velochat yet. Use the Android app.'
            : null;
    return Scaffold(
      body: SafeArea(
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 420),
            child: ListView(
              padding: const EdgeInsets.all(24),
              shrinkWrap: true,
              children: [
                Text('Velochat',
                    style: Theme.of(context).textTheme.headlineMedium),
                const SizedBox(height: 8),
                const Text('Development preview. Messages are encrypted on '
                    'this device before they are sent. There is no password: '
                    'your account is protected by a passkey.'),
                const SizedBox(height: 24),
                TextField(
                  controller: _name,
                  enabled: !_busy && blocker == null,
                  autocorrect: false,
                  decoration: const InputDecoration(
                    labelText: 'Username',
                    border: OutlineInputBorder(),
                  ),
                ),
                const SizedBox(height: 16),
                FilledButton(
                  onPressed: _busy || blocker != null ? null : () => _go(true),
                  child: const Text('Create account'),
                ),
                const SizedBox(height: 8),
                OutlinedButton(
                  onPressed: _busy || blocker != null ? null : () => _go(false),
                  child: const Text('Sign in on this device'),
                ),
                if (_busy) ...[
                  const SizedBox(height: 16),
                  const Center(child: CircularProgressIndicator()),
                ],
                if (_error != null || blocker != null) ...[
                  const SizedBox(height: 16),
                  Text(_error ?? blocker!,
                      style: TextStyle(
                          color: Theme.of(context).colorScheme.error)),
                ],
              ],
            ),
          ),
        ),
      ),
    );
  }
}
