import 'package:flutter_test/flutter_test.dart';
import 'package:system_toolbox/pages.dart';
import 'package:system_toolbox/personalize.dart';

void main() {
  group('首页保护天数', () {
    test('安装当天算第 1 天', () {
      final since = DateTime(2026, 12, 3, 9, 30).millisecondsSinceEpoch;
      final now = DateTime(2026, 12, 3, 23, 59);
      expect(HomePage.daysSince(since, now: now), 1);
    });

    test('跨自然日按日期差加一，不看具体时刻', () {
      final since = DateTime(2026, 11, 30, 23, 50).millisecondsSinceEpoch;
      final now = DateTime(2026, 12, 3, 0, 5);
      expect(HomePage.daysSince(since, now: now), 4);
    });

    test('系统时间被往回调也不出现 0 天或负数', () {
      final since = DateTime(2026, 12, 5, 8).millisecondsSinceEpoch;
      final now = DateTime(2026, 12, 3, 8);
      expect(HomePage.daysSince(since, now: now), 1);
    });
  });

  group('启动音效', () {
    test('非 Windows 平台没有系统启动音，返回 null 而不是兜底提示音', () async {
      expect(await BootSound.systemPath(), isNull);
    });
  });
}
