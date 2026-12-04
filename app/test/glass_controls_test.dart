import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:system_toolbox/theme.dart';

void main() {
  testWidgets('GlassSwitch 点击后回调取反', (tester) async {
    bool? got;
    await tester.pumpWidget(MaterialApp(
      home: Scaffold(
        body: Center(
          child: GlassSwitch(value: false, onChanged: (v) => got = v),
        ),
      ),
    ));
    await tester.tap(find.byType(GlassSwitch));
    await tester.pumpAndSettle();
    expect(got, isTrue);
  });

  testWidgets('GlassChip 可点，选中态不影响点击', (tester) async {
    var taps = 0;
    await tester.pumpWidget(MaterialApp(
      home: Scaffold(
        body: Center(
          child: GlassChip(
            label: '简体中文',
            selected: true,
            onTap: () => taps++,
          ),
        ),
      ),
    ));
    await tester.tap(find.text('简体中文'));
    await tester.pumpAndSettle();
    expect(taps, 1);
  });
}
