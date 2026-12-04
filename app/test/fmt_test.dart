import 'package:flutter_test/flutter_test.dart';
import 'package:system_toolbox/fmt.dart';

void main() {
  group('字节大小格式化', () {
    test('阈值边界', () {
      expect(fmtBytes(0), '0 B');
      expect(fmtBytes(1023), '1023 B');
      expect(fmtBytes(1024), '1.0 KB');
      expect(fmtBytes(1024 * 1024 - 1), '1024.0 KB');
      expect(fmtBytes(1024 * 1024), '1.0 MB');
      expect(fmtBytes(1024 * 1024 * 1024 - 1), '1024.0 MB');
      expect(fmtBytes(1024 * 1024 * 1024), '1.00 GB');
    });

    test('小数位：GB 两位，其余一位', () {
      expect(fmtBytes(1536), '1.5 KB');
      expect(fmtBytes(1024 * 1024 * 1.5), '1.5 MB');
      expect(fmtBytes(1024 * 1024 * 1024 * 1.5), '1.50 GB');
    });

    test('负数不崩（异常来源数据）', () {
      // 小于 1024 一律按 B 输出，负数走同一支，不会抛异常
      expect(fmtBytes(-1), '-1 B');
    });
  });

  group('定时清理间隔文案', () {
    test('关闭', () {
      expect(fmtInterval(0), '关闭');
      expect(fmtInterval(-10), '关闭');
    });

    test('不足一天按小时，向下取整', () {
      expect(fmtInterval(60), '1 小时');
      expect(fmtInterval(90), '1 小时');
      expect(fmtInterval(1439), '23 小时');
    });

    test('满一天按天', () {
      expect(fmtInterval(1440), '1 天');
      expect(fmtInterval(2880), '2 天');
      expect(fmtInterval(1441), '1 天');
    });
  });

  group('Unix 秒时间戳格式化', () {
    test('空值返回空串', () {
      expect(fmtEpochTime(null), '');
      expect(fmtEpochTime(0), '');
    });

    test('补零到 yyyy-MM-dd HH:mm', () {
      const t = 1764590400; // 2025-12-01 12:00 UTC 附近
      final d = DateTime.fromMillisecondsSinceEpoch(t * 1000);
      String two(int v) => v.toString().padLeft(2, '0');
      final expected = '${d.year}-${two(d.month)}-${two(d.day)} '
          '${two(d.hour)}:${two(d.minute)}';
      expect(fmtEpochTime(t), expected);
      expect(fmtEpochTime(t), matches(r'^\d{4}-\d{2}-\d{2} \d{2}:\d{2}$'));
    });
  });

  group('命令行参数解析', () {
    test('取前缀后的值', () {
      final args = ['--silent', r'--dir=D:\QWGuard', '--asset-time=2026-11-20T00:00:00Z'];
      expect(argValue(args, '--dir='), r'D:\QWGuard');
      expect(argValue(args, '--asset-time='), '2026-11-20T00:00:00Z');
      expect(argValue(args, '--silent'), '');
    });

    test('没有该参数返回空串', () {
      expect(argValue(['--silent'], '--dir='), '');
      expect(argValue([], '--dir='), '');
    });

    test('重复参数取第一个，行为稳定', () {
      expect(argValue(['--dir=A', '--dir=B'], '--dir='), 'A');
    });
  });
}
