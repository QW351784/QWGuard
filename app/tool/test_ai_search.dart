// ignore_for_file: avoid_relative_lib_imports, avoid_print
// 纯 Dart 回归测试：多语言离线 AI 搜索的标点、虚词、同义词与排序。
import '../lib/ai_search.dart';

void expectTrue(bool ok, String label) {
  if (!ok) throw StateError('FAIL: $label');
}

void expectEq(Object? got, Object? want, String label) {
  if (got != want) throw StateError('$label: expected <$want>, got <$got>');
}

void main() {
  expectEq(AiSearch.normalize('How do I change the language?'),
      'how do i change the language', 'ascii punctuation');
  expectEq(AiSearch.normalize('主题，深色！'), '主题 深色', 'cjk punctuation');

  final zh = AiSearch.tokens('怎么关闭开机自启动');
  expectTrue(zh.contains('开机自启动'), 'zh stopwords keep content: $zh');
  expectTrue(!zh.contains('怎么') && !zh.contains('关闭'), 'zh stopwords removed: $zh');

  final en = AiSearch.tokens('How do I change the language?');
  for (final w in ['change', 'language']) {
    expectTrue(en.contains(w), 'en token $w in $en');
  }
  for (final w in ['how', 'the', 'i', 'to']) {
    expectTrue(!en.contains(w), 'en stopword $w removed in $en');
  }
  expectEq(AiSearch.tokens('theme').join(','), 'theme', 'boundary keeps theme');
  expectEq(AiSearch.tokens('a').join(','), 'a', 'single stopword falls back to raw');

  final alias = AiSearch.tokens('how to quarantine a virus');
  for (final w in ['quarantine', 'virus', 'isolation', 'malware']) {
    expectTrue(alias.contains(w), 'alias token $w in $alias');
  }

  final ja = AiSearch.tokens('言語はどうやって変更しますか');
  expectTrue(ja.any((t) => t.contains('変更')), 'ja content kept: $ja');
  expectTrue(!ja.any((t) => t.contains('どうやって') || t.contains('しますか')), 'ja phrases removed: $ja');

  final ko = AiSearch.tokens('언어를 어떻게 변경하나요');
  expectTrue(ko.any((t) => t.contains('변경')), 'ko content kept: $ko');
  expectTrue(!ko.any((t) => t.contains('어떻게') || t.contains('하나요')), 'ko phrases removed: $ko');

  final docs = <AiDoc<String>>[
    const AiDoc<String>(value: 'appearance', title: 'Appearance & animation'),
    const AiDoc<String>(value: 'language', title: 'Language'),
    const AiDoc<String>(value: 'startup', title: 'Start with Windows', keywords: ['autostart']),
    const AiDoc<String>(value: 'ja-lang', title: '言語'),
    const AiDoc<String>(value: 'ko-lang', title: '언어'),
  ];
  final hits = AiSearch.rank(docs, 'How do I change the language?');
  expectTrue(hits.isNotEmpty && hits.first.value == 'language', 'rank en -> language: ${hits.map((e) => e.value).toList()}');
  final hits2 = AiSearch.rank(docs, 'how to turn on autostart');
  expectTrue(hits2.isNotEmpty && hits2.first.value == 'startup', 'rank en alias -> startup: ${hits2.map((e) => e.value).toList()}');
  final hits3 = AiSearch.rank(docs, '言語はどうやって変更しますか');
  expectTrue(hits3.isNotEmpty && hits3.first.value == 'ja-lang', 'rank ja -> ja-lang: ${hits3.map((e) => e.value).toList()}');
  final hits4 = AiSearch.rank(docs, '언어를 어떻게 변경하나요');
  expectTrue(hits4.isNotEmpty && hits4.first.value == 'ko-lang', 'rank ko -> ko-lang: ${hits4.map((e) => e.value).toList()}');

  print('AiSearch test OK: zh/en/ja/ko stopwords, punctuation, aliases, ranking');
}
