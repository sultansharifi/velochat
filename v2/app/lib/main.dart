import 'package:material_ui/material_ui.dart';

import 'src/app_lock.dart';
import 'src/model.dart';
import 'src/rust/frb_generated.dart';
import 'src/screens/chats.dart';
import 'src/screens/welcome.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  await RustLib.init();
  runApp(VelochatApp(model: AppModel()..start()));
}

class VelochatApp extends StatefulWidget {
  const VelochatApp({super.key, required this.model});
  final AppModel model;

  @override
  State<VelochatApp> createState() => _VelochatAppState();
}

class _VelochatAppState extends State<VelochatApp> with WidgetsBindingObserver {
  final _lock = AppLock();
  bool _unlocking = false;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _unlock();
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    switch (state) {
      case AppLifecycleState.paused:
      case AppLifecycleState.hidden:
        _lock.backgrounded();
        widget.model.pause();
      case AppLifecycleState.resumed:
        if (_lock.shouldLockOnResume()) {
          setState(() => _lock.locked = true);
          _unlock();
        } else if (!_lock.locked) {
          widget.model.resume();
        }
      default:
    }
  }

  Future<void> _unlock() async {
    if (_unlocking) return;
    setState(() => _unlocking = true);
    final ok = await _lock.unlock();
    if (!mounted) return;
    setState(() => _unlocking = false);
    if (ok) widget.model.resume();
  }

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'Velochat',
      theme: ThemeData(colorSchemeSeed: const Color(0xFF2A7FD4)),
      darkTheme: ThemeData(
        colorSchemeSeed: const Color(0xFF2A7FD4),
        brightness: Brightness.dark,
      ),
      home: _lock.locked
          ? _Locked(onUnlock: _unlocking ? null : _unlock)
          : ListenableBuilder(
              listenable: widget.model,
              builder: (context, _) {
                final m = widget.model;
                switch (m.phase) {
                  case Phase.loading:
                    return const Scaffold(
                        body: Center(child: CircularProgressIndicator()));
                  case Phase.signedOut:
                    return WelcomeScreen(model: m);
                  case Phase.ready:
                    return ChatsScreen(model: m);
                  case Phase.failed:
                    return _Failed(model: m);
                }
              },
            ),
    );
  }
}

class _Locked extends StatelessWidget {
  const _Locked({required this.onUnlock});
  final VoidCallback? onUnlock;

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: Center(
        child: FilledButton.icon(
          onPressed: onUnlock,
          icon: const Icon(Icons.lock_open),
          label: const Text('Unlock Velochat'),
        ),
      ),
    );
  }
}

class _Failed extends StatelessWidget {
  const _Failed({required this.model});
  final AppModel model;

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(mainAxisSize: MainAxisSize.min, children: [
            Text(model.error ?? 'Something went wrong.'),
            const SizedBox(height: 16),
            FilledButton(
              onPressed: model.start,
              child: const Text('Try again'),
            ),
            TextButton(
              onPressed: model.signOut,
              child: const Text('Sign out and erase this device'),
            ),
          ]),
        ),
      ),
    );
  }
}
