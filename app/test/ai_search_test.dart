import 'package:flutter_test/flutter_test.dart';
import 'package:system_toolbox/ai_search.dart';

/// AI 搜索是纯本地打分，这里只钉住「口语能落到条目上」这件事。
/// 规则改动时先跑这个文件，别让模糊匹配退化成只能精确搜。
void main() {
  const items = <AiDoc<String>>[
    AiDoc<String>(
      value: 'trust',
      title: '信任区（白名单）',
      keywords: <String>['白名单 信任 排除'],
    ),
    AiDoc<String>(
      value: 'boot',
      title: '自启动',
      keywords: <String>['开机启动 自启 启动'],
    ),
    AiDoc<String>(
      value: 'glass',
      title: '界面材质',
      keywords: <String>['云母 亚克力 mica acrylic 玻璃 透明'],
    ),
    AiDoc<String>(
      value: 'shred',
      title: '文件粉碎机',
      keywords: <String>['粉碎 销毁'],
    ),
  ];

  test('停用词剥掉后还能命中', () {
    expect(AiSearch.tokens('怎么关掉开机启动'), contains('开机启动'));
    expect(AiSearch.tokens('怎么关掉开机启动'), isNot(contains('怎么')));
  });

  test('口语「白名单」落到信任区', () {
    final r = AiSearch.rank(items, '白名单');
    expect(r.first.value, 'trust');
  });

  test('问句「开机启动在哪」落到自启动', () {
    final r = AiSearch.rank(items, '开机启动在哪');
    expect(r.first.value, 'boot');
  });

  test('同义词「透明」落到界面材质', () {
    final r = AiSearch.rank(items, '透明效果');
    expect(r.first.value, 'glass');
  });

  test('子序列「文粉」能匹配文件粉碎机', () {
    expect(AiSearch.isSubsequence('文粉', '文件粉碎机'), isTrue);
    final r = AiSearch.rank(items, '文粉');
    expect(r.first.value, 'shred');
  });

  test('完全无关的输入不返回结果', () {
    expect(AiSearch.rank(items, 'zzzz'), isEmpty);
  });

  test('空输入保持原顺序', () {
    expect(AiSearch.rank(items, '  ').length, items.length);
  });
}
