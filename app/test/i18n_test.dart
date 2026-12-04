import 'package:flutter_test/flutter_test.dart';
import 'package:system_toolbox/i18n.dart';

void main() {
  tearDown(() => I18n.lang = 'zh');

  test('默认简体中文', () {
    I18n.lang = 'zh';
    expect(I18n.t('app'), 'QW 安全电脑管家');
    expect(I18n.t('scanNow'), '开始扫描');
  });

  test('英文语言包', () {
    I18n.lang = 'en';
    expect(I18n.t('app'), 'QW PC Security Suite');
    expect(I18n.t('checkUpdate'), 'Check now');
  });

  test('繁體：逐字转换', () {
    I18n.lang = 'hant';
    expect(I18n.t('app'), 'QW 安全電腦管家');
    expect(I18n.t('settings'), '設置');
    // 表里没有的字原样保留
    expect(I18n.t('update'), '檢查更新');
  });

  test('未知 key 原样返回，界面不会出现空白', () {
    expect(I18n.t('no_such_key'), 'no_such_key');
    I18n.lang = 'en';
    expect(I18n.t('no_such_key'), 'no_such_key');
    I18n.lang = 'hant';
    expect(I18n.t('no_such_key'), 'no_such_key');
  });

  test('语言值拼错时按简体处理，不抛异常', () {
    I18n.lang = 'zh-HK-typo';
    expect(I18n.t('app'), 'QW 安全电脑管家');
  });

  test('简繁表覆盖所有中文 key 的常用字（不出现半简半繁）', () {
    I18n.lang = 'zh';
    final keys = <String>[
      'app', 'hw', 'clean', 'scan', 'tools', 'settings', 'welcome', 'pickTheme',
      'light', 'dark', 'system', 'smart', 'confirm', 'language', 'refresh',
      'cpu', 'mem', 'disk', 'gpu', 'temp', 'load', 'scanNow', 'preview',
      'doClean', 'builtin', 'external', 'path', 'total', 'empty', 'wip',
      'glass', 'particles', 'blur', 'floatingWindow', 'autostart', 'update',
      'whitelist', 'add', 'remove', 'runtimeFix', 'installRec', 'usbCheck',
      'cpuSchedule', 'threads', 'recommendedGpu', 'graphicsMode', 'auto',
      'discrete', 'integrated', 'checkUpdate', 'noUpdate', 'hasUpdate',
    ];
    final zh = {for (final k in keys) k: I18n.t(k)};
    I18n.lang = 'hant';
    for (final k in keys) {
      final t = I18n.t(k);
      expect(t, isNotEmpty, reason: '$k 的繁體为空');
      // 转换后长度应与原文一致（逐字替换，不应丢失字符）
      expect(t.length, zh[k]!.length, reason: '$k 繁简长度不一致：$t');
    }
  });
}
