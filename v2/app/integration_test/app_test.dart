// Runs the real app (Rust core loaded through the bridge) on a desktop or
// device: `flutter test integration_test -d linux`.
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:velochat/main.dart';
import 'package:velochat/src/model.dart';
import 'package:velochat/src/rust/api/core.dart' as core;
import 'package:velochat/src/rust/frb_generated.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  setUpAll(() async => RustLib.init());

  testWidgets('starts signed out and says why it cannot sign in',
      (tester) async {
    final model = AppModel();
    await tester.pumpWidget(VelochatApp(model: model..start()));
    await tester.pumpAndSettle();
    expect(find.text('Velochat'), findsOneWidget);
    // Built without --dart-define server settings: nothing pretends to work.
    expect(find.text('This build is not connected to a server.'),
        findsOneWidget);
  });

  test('core: store keys are random, ids are validated', () async {
    final a = core.newStoreKey();
    final b = core.newStoreKey();
    expect(a.length, 32);
    expect(a, isNot(equals(b)));
    await expectLater(
      core.messages(conversation: 'not-a-uuid', limit: 10),
      throwsA(isA<core.AppError>().having((e) => e.code, 'code', 'invalid')),
    );
    // No account is open, so reads fail cleanly instead of crashing.
    await expectLater(
      core.conversations(limit: 10),
      throwsA(isA<core.AppError>().having((e) => e.code, 'code', 'no_account')),
    );
  });

  test('core: group calls validate ids and need an account', () async {
    final invalid =
        throwsA(isA<core.AppError>().having((e) => e.code, 'code', 'invalid'));
    final noAccount = throwsA(
        isA<core.AppError>().having((e) => e.code, 'code', 'no_account'));
    await expectLater(core.groupInfo(id: 'x'), invalid);
    await expectLater(
        core.createGroup(name: 'g', members: ['not-a-uuid']), invalid);
    await expectLater(
      core.createGroup(
          name: 'g', members: ['00000000-0000-4000-8000-000000000001']),
      noAccount,
    );
    await expectLater(
      core.groupInfo(id: '00000000-0000-4000-8000-000000000002'),
      noAccount,
    );
  });
}
