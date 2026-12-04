import 'package:flutter_test/flutter_test.dart';
import 'package:system_toolbox/update_util.dart';

void main() {
  group('版本号解析与比较', () {
    test('末位 0 视为等价', () {
      expect(UpdateUtil.sameVersion('1.2.0', '1.2'), isTrue);
      expect(UpdateUtil.sameVersion('1.2', '1.2.0.0'), isTrue);
      expect(UpdateUtil.sameVersion('v1.2.0', '1.2.0'), isTrue);
    });

    test('真实的差异不算同版本', () {
      expect(UpdateUtil.sameVersion('1.2.1', '1.2.0'), isFalse);
      expect(UpdateUtil.sameVersion('1.3', '1.2.9'), isFalse);
    });

    test('预发布后缀按主数字比较', () {
      // 1.2.0-beta 取到的数字是 [1,2,0]，与 1.2.0 等价；
      // 这是刻意的：更新判断只看数字，dev 后缀不该被当成新版本反复提示。
      expect(UpdateUtil.sameVersion('1.2.0-beta', '1.2.0'), isTrue);
      expect(UpdateUtil.isNewer('1.2.0-beta', '1.2.0'), isFalse);
    });

    test('逐段比较，不是字符串比较', () {
      expect(UpdateUtil.isNewer('1.10.0', '1.9.9'), isTrue);
      expect(UpdateUtil.isNewer('2.0', '1.99.99'), isTrue);
      expect(UpdateUtil.isNewer('1.2.0', '1.2'), isFalse);
      expect(UpdateUtil.isNewer('1.2', '1.2.1'), isFalse);
    });

    test('畸形版本号按 0 处理，不抛异常', () {
      expect(UpdateUtil.sameVersion('', ''), isTrue);
      expect(UpdateUtil.sameVersion('abc', '0'), isTrue);
      expect(UpdateUtil.isNewer('abc', '1.0'), isFalse);
    });
  });

  group('是否提示更新', () {
    const baseline = '2026-11-01T10:00:00Z';

    test('服务端说 has_update 就直接更新', () async {
      final r = await UpdateUtil.shouldUpdate({'has_update': true});
      expect(r, isTrue);
    });

    test('远端版本不同且没标记 has_update：交给服务端判断，不自己弹', () async {
      final r = await UpdateUtil.shouldUpdate({
        'has_update': false,
        'latest': '1.3.0',
        'published_at': '2026-11-20T00:00:00Z',
      }, baselineOverride: baseline);
      expect(r, isFalse);
    });

    test('同版本重发：发布时间晚于基线 60 秒以上才算', () async {
      final newer = await UpdateUtil.shouldUpdate({
        'has_update': false,
        'latest': '1.2.0',
        'published_at': '2026-11-01T10:02:00Z',
      }, baselineOverride: baseline);
      expect(newer, isTrue);
    });

    test('只晚 30 秒不算，避免安装写盘时间抖动导致来回升级', () async {
      final r = await UpdateUtil.shouldUpdate({
        'has_update': false,
        'latest': '1.2.0',
        'published_at': '2026-11-01T10:00:30Z',
      }, baselineOverride: baseline);
      expect(r, isFalse);
    });

    test('两个时间取较晚的那个（只重传安装包也会被发现）', () async {
      final r = await UpdateUtil.shouldUpdate({
        'has_update': false,
        'latest': '1.2.0',
        'published_at': '2026-11-01T09:00:00Z',
        'download_updated_at': '2026-11-05T09:00:00Z',
      }, baselineOverride: baseline);
      expect(r, isTrue);
    });

    test('没有可信时间 / 基线为空时不升级', () async {
      expect(
        await UpdateUtil.shouldUpdate({'has_update': false, 'latest': '1.2.0'},
            baselineOverride: baseline),
        isFalse,
      );
      expect(
        await UpdateUtil.shouldUpdate({
          'has_update': false,
          'latest': '1.2.0',
          'published_at': '2026-11-05T00:00:00Z',
        }, baselineOverride: ''),
        isFalse,
      );
    });
  });
}
