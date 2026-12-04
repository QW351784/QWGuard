import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:system_toolbox/update_util.dart';

/// 版本号散落在 pubspec / Dart 常量 / Rust Cargo.toml / 安装脚本里，
/// 以前靠人肉改，漏一处就会出现“关于页写 1.1、安装包写 1.2”。
/// 这个测试只读文件，不联网，把三处最关键的版本钉在一起。
void main() {
  test('pubspec 的版本前缀与 UpdateUtil.currentVersion 一致', () {
    final f = File('pubspec.yaml');
    expect(f.existsSync(), isTrue, reason: '测试应在 app/ 目录下运行');
    final m = RegExp(r'^version:\s*([0-9.]+)\+', multiLine: true)
        .firstMatch(f.readAsStringSync());
    expect(m, isNotNull, reason: 'pubspec.yaml 缺少 version: x.y.z+n');
    expect(m!.group(1), UpdateUtil.currentVersion);
  });

  test('Rust 侧 Cargo.toml 版本一致', () {
    final f = File('../native/Cargo.toml');
    expect(f.existsSync(), isTrue);
    final m = RegExp(r'^version\s*=\s*"([0-9.]+)"', multiLine: true)
        .firstMatch(f.readAsStringSync());
    expect(m, isNotNull);
    expect(m!.group(1), UpdateUtil.currentVersion);
  });

  test('Dart 源码里写死的 QWGuard 版本号都是当前版本', () {
    // 只查 “QW GUARD · x.y.z” / “SETUP x.y.z” / “'x.y.z'” 这几种展示位，
    // 不动业务里可能出现的其他数字串。
    final re = RegExp(r'''(QW GUARD · |SETUP |版本 )(\d+\.\d+\.\d+)''');
    final hits = <String>[];
    for (final f in Directory('lib')
        .listSync(recursive: true)
        .whereType<File>()
        .where((f) => f.path.endsWith('.dart'))) {
      final src = f.readAsStringSync();
      for (final m in re.allMatches(src)) {
        hits.add('${f.path}: ${m.group(0)}');
        expect(m.group(2), UpdateUtil.currentVersion,
            reason: '${f.path} 里的版本号没跟上 currentVersion');
      }
    }
    expect(hits, isNotEmpty, reason: '至少应匹配到 about/installer 的版本展示');
  });
}
