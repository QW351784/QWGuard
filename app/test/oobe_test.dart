import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../lib/oobe.dart';

void main() {
  testWidgets('OOBE 收束后交棒，进度停在 1', (tester) async {
    final progress = ValueNotifier<double>(0);
    var done = false;

    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: OobeIntro(
            progress: progress,
            onDone: () => done = true,
          ),
        ),
      ),
    );

    await tester.pump(const Duration(milliseconds: 500));
    expect(done, isFalse);
    expect(progress.value, lessThan(0.56));

    await tester.pump(const Duration(milliseconds: 1800));
    expect(done, isTrue);
    expect(progress.value, 1.0);
  });

  testWidgets('点「开始使用」可以提前收束，不重复交棒', (tester) async {
    var done = 0;

    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: OobeIntro(onDone: () => done++),
        ),
      ),
    );

    await tester.pump(const Duration(milliseconds: 850));
    await tester.tap(find.text('开始使用'));
    await tester.pump(const Duration(milliseconds: 150));
    await tester.pump(const Duration(milliseconds: 900));
    expect(done, 1);

    await tester.pump(const Duration(seconds: 2));
    expect(done, 1);
  });
}
