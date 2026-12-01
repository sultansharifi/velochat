import 'package:flutter_test/flutter_test.dart';
import 'package:velochat/src/model.dart';
import 'package:velochat/src/rust/api/core.dart' as core;

void main() {
  test('errors become sentences without internal detail', () {
    const e = core.AppError(code: 'rate_limited', detail: 'secret detail');
    expect(describe(e), contains('Too many attempts'));
    expect(describe(e), isNot(contains('secret')));
    expect(describe(const core.AppError(code: 'weird', detail: 'x')),
        'Something went wrong (weird).');
    expect(describe(StateError('No server.')), 'No server.');
  });
}
