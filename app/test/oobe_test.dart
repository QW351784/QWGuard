import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../lib/oobe.dart';

void main() {
  testWidgets('入场不自动跳过，点开始后才交棒', (tester) async {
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

    await tester.pump(const Duration(milliseconds: 2200));
    expect(done, isFalse);
    // 入场阶段不推动主界面，避免 OOBE 还没走完桌面就提前落定。
    expect(progress.value, 0);

    await tester.tap(find.text('开始使用'));
    await tester.pump(const Duration(milliseconds: 120));
    await tester.pump(const Duration(milliseconds: 900));
    expect(done, isTrue);
    expect(progress.value, 1.0);
  });

  testWidgets('开始使用只交棒一次', (tester) async {
    var done = 0;

    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: OobeIntro(onDone: () => done++),
        ),
      ),
    );

    await tester.pump(const Duration(milliseconds: 900));
    await tester.tap(find.text('开始使用'));
    await tester.pump(const Duration(milliseconds: 150));
    await tester.pump(const Duration(milliseconds: 900));
    expect(done, 1);

    await tester.pump(const Duration(seconds: 2));
    expect(done, 1);
  });
}
