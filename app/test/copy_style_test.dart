import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

/// 界面文案的“反 AI 腔”约束。
///
/// 这套界面以前出现过一批很典型的模型腔：夸张承诺（“一键”“无需另装”）、
/// 情绪绑架（“没人盯着”“不设防”）、卖惨求赞助（“一杯奶茶钱”）、
/// 空话占位（“新功能陆续推送，敬请期待”）。它们不影响功能，但会让软件
/// 看起来像生成的 demo，而不是一个工具。
///
/// 这里把规则固化成测试：以后谁再写回这些词，CI 直接红。
void main() {
  // 只列“出现在界面里就一定不对”的词。技术名词（如“一键还原”类系统功能）
  // 若确实需要，走 allow 注释说明后再放开。
  // 赞助语（“一杯奶茶钱”）、按钮“仍然退出 / 继续保护 / 保持开启”、
  // 以及“新功能陆续推送，敬请期待”是作者明确要保留的，不在禁用之列。
  const banned = <String>[
    '一键',
    '极致',
    '无需另装',
    '不设防',
    '没人盯着',
    '捞不回来',
    '彻底没了',
    '震撼',
    '赋能',
    '丝滑',
    '守护你',
    '温馨提示',
  ];

  test('界面中文字符串不含营销腔 / 情绪绑架词', () {
    final hits = <String>[];
    final files = Directory('lib')
        .listSync(recursive: true)
        .whereType<File>()
        .where((f) => f.path.endsWith('.dart'));

    final literal = RegExp(r"'([^'\n]*[\u4e00-\u9fff][^'\n]*)'");
    for (final f in files) {
      final lines = f.readAsLinesSync();
      for (var i = 0; i < lines.length; i++) {
        final code = lines[i].replaceAll(RegExp(r'//.*$'), '');
        for (final m in literal.allMatches(code)) {
          final s = m.group(1)!;
          for (final w in banned) {
            if (s.contains(w)) {
              hits.add('${f.path}:${i + 1} 「$w」 → $s');
            }
          }
          if (s.contains('！')) {
            hits.add('${f.path}:${i + 1} 感叹号 → $s');
          }
        }
      }
    }
    expect(hits, isEmpty, reason: '界面文案违反风格约束：\n${hits.join('\n')}');
  });

  test('对话框按钮不混用“确定/好/OK”三套写法', () {
    final bad = <String>['好的', '好嘞', 'OK'];
    final hits = <String>[];
    for (final f in Directory('lib')
        .listSync(recursive: true)
        .whereType<File>()
        .where((f) => f.path.endsWith('.dart'))) {
      final lines = f.readAsLinesSync();
      for (var i = 0; i < lines.length; i++) {
        final code = lines[i].replaceAll(RegExp(r'//.*$'), '');
        // 只看真正渲染成按钮的字符串，别把日志里的 'OK' 也算进来
        for (final w in bad) {
          if (code.contains("Text('$w')") ||
              code.contains('Text("$w")') ||
              code.contains("label: '$w'")) {
            hits.add('${f.path}:${i + 1} $w');
          }
        }
      }
    }
    expect(hits, isEmpty, reason: '按钮文案不合格：\n${hits.join('\n')}');
  });
}
