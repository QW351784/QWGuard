import 'package:flutter_test/flutter_test.dart';
import 'package:system_toolbox/ai_search.dart';

/// 离线搜索的四个能力各钉一条：口语、拼音、繁体、错别字。
/// 改了打分规则先跑这个文件，别让它退化回「只能精确搜」。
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
    AiDoc<String>(
      value: 'clean',
      title: '自动清理间隔',
      keywords: <String>['清理 垃圾 间隔 定时'],
    ),
    AiDoc<String>(
      value: 'gpu',
      title: '显卡渲染',
      keywords: <String>['gpu 显卡 渲染 独显 核显'],
    ),
  ];

  test('停用词剥掉后还能命中', () {
    expect(AiSearch.tokens('怎么关掉开机启动'), contains('开机启动'));
    expect(AiSearch.tokens('怎么关掉开机启动'), isNot(contains('怎么')));
  });

  test('口语「白名单」落到信任区', () {
    expect(AiSearch.rank(items, '白名单').first.value, 'trust');
  });

  test('问句「开机启动在哪」落到自启动', () {
    expect(AiSearch.rank(items, '开机启动在哪').first.value, 'boot');
  });

  test('同义词「透明」落到界面材质', () {
    expect(AiSearch.rank(items, '透明效果').first.value, 'glass');
  });

  test('子序列「文粉」能匹配文件粉碎机', () {
    expect(AiSearch.isSubsequence('文粉', '文件粉碎机'), isTrue);
    expect(AiSearch.rank(items, '文粉').first.value, 'shred');
  });

  test('全拼「qingli」能落到自动清理间隔', () {
    expect(AiSearch.rank(items, 'qingli').first.value, 'clean');
  });

  test('首字母「ql」能落到自动清理间隔', () {
    expect(AiSearch.rank(items, 'ql').first.value, 'clean');
  });

  test('繁体「顯卡」能落到显卡渲染', () {
    expect(AiSearch.rank(items, '顯卡').first.value, 'gpu');
  });

  test('错一个字「清里间隔」能落到自动清理间隔', () {
    expect(AiSearch.closeEnough('清里间隔', '清理间隔'), isTrue);
    expect(AiSearch.rank(items, '清里间隔').first.value, 'clean');
  });

  test('错两个字不强行匹配', () {
    expect(AiSearch.closeEnough('清里间格', '清理间隔'), isFalse);
  });

  test('外部词表合并后能命中', () {
    AiSearch.mergeAliases(<String, dynamic>{
      '弹广告': <String>['通知', '拦截'],
    });
    const docs = <AiDoc<String>>[
      AiDoc<String>(value: 'notify', title: '通知设置'),
    ];
    expect(AiSearch.rank(docs, '弹广告').first.value, 'notify');
  });

  test('完全无关的输入不返回结果', () {
    expect(AiSearch.rank(items, 'zzzz'), isEmpty);
  });

  test('空输入保持原顺序', () {
    expect(AiSearch.rank(items, '  ').length, items.length);
  });
}
