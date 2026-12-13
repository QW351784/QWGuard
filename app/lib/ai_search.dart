/// 离线「AI 搜索」：分词 + 同义词扩展 + 子序列/字覆盖率打分。
///
/// 不联网、不加依赖，全部在本地算。用户输入口语（「怎么关掉开机启动」
/// 「垃圾在哪清」）也能落到界面条目上，不需要记住界面上的准确文案。
library;

/// 一条可被搜索的条目：标题、副标题、隐藏关键词，外加要带出去的值。
class AiDoc<T> {
  final T value;
  final String title;
  final String subtitle;
  final List<String> keywords;

  const AiDoc({
    required this.value,
    required this.title,
    this.subtitle = '',
    this.keywords = const <String>[],
  });
}

class AiSearch {
  const AiSearch._();

  /// 提问式输入里的虚词，先剥掉再匹配：「怎么关掉自启动」→「自启动」。
  static const List<String> stopwords = <String>[
    '请问', '帮我', '我想', '我要', '我在', '怎么', '如何', '怎样', '哪里', '哪儿',
    '在哪', '哪个', '一下', '打开', '关闭', '关掉', '打开', '设置', '看看', '找找',
    '有没有', '可以', '能不能', '的', '了', '吗', '呢', '吧', '呀', '啊',
  ];

  /// 口语/同义词映射：用户不会照着界面文案搜。
  static const Map<String, List<String>> aliases = <String, List<String>>{
    '信任区': ['白名单', '信任'],
    '白名单': ['信任区', '信任'],
    '隔离': ['隔离库', '病毒'],
    '隔离区': ['隔离库', '病毒'],
    '病毒': ['查杀', '扫描', '隔离'],
    '杀毒': ['查杀', '扫描', '病毒'],
    '查毒': ['查杀', '扫描', '病毒'],
    '木马': ['查杀', '扫描', '病毒'],
    '垃圾': ['清理', '清洁'],
    '清理': ['垃圾'],
    '开机启动': ['自启动', '启动'],
    '自启': ['自启动', '开机启动'],
    '启动项': ['自启动'],
    '弹窗': ['通知', '提示'],
    '音效': ['提示音', '声音', '启动音'],
    '声音': ['音效', '提示音'],
    '图标': ['logo', '任务栏'],
    '主题': ['外观', '深色', '浅色'],
    '材质': ['mica', '云母', '亚克力', 'acrylic', '玻璃'],
    '透明': ['材质', '亚克力', '云母'],
    '显卡': ['gpu', '渲染'],
    '帧': ['帧率', '性能', 'fps'],
    '卡顿': ['性能', '帧', 'gpu'],
    '更新': ['升级', '版本'],
    '升级': ['更新'],
    '密码': ['口令', '锁'],
    '卸载': ['删除', '移除'],
    'u盘': ['usb'],
    'usb': ['u盘'],
    '网速': ['测速', '速度'],
    '粉碎': ['文件粉碎机', '销毁'],
    '后缀': ['扩展名', '文件后缀'],
    '哈希': ['md5', '校验'],
    '关于': ['作者', '版本', '开源'],
    '语言': ['中文', 'english', '繁體'],
    '动画': ['动效', '过渡'],
    '悬浮': ['浮窗', '监控'],
  };

  static String normalize(String s) => s
      .toLowerCase()
      .replaceAll('\u3000', ' ')
      .replaceAll(RegExp(r'[，,、。;；/|+]+'), ' ')
      .replaceAll(RegExp(r'\s+'), ' ')
      .trim();

  /// 把一句口语拆成若干匹配单元，并补上同义词。
  static List<String> tokens(String query) {
    final base = normalize(query);
    if (base.isEmpty) return const <String>[];
    var q = base;
    for (final w in stopwords) {
      q = q.replaceAll(w, ' ');
    }
    final chunks = q
        .split(' ')
        .map((e) => e.trim())
        .where((e) => e.isNotEmpty)
        .toList();
    final source = chunks.isEmpty ? <String>[base] : chunks;
    final out = <String>[];
    for (final chunk in source) {
      if (!out.contains(chunk)) out.add(chunk);
      aliases.forEach((k, v) {
        if (chunk.contains(k)) {
          for (final a in v) {
            if (!out.contains(a)) out.add(a);
          }
        }
      });
    }
    return out;
  }

  static bool isSubsequence(String needle, String hay) {
    if (needle.isEmpty || hay.isEmpty) return false;
    var i = 0;
    for (var j = 0; j < hay.length && i < needle.length; j++) {
      if (hay[j] == needle[i]) i++;
    }
    return i == needle.length;
  }

  /// 字覆盖率：输入的字有多少出现在条目里，用于「清理垃圾」这种散装词。
  static int coverage(String token, String field) {
    if (token.isEmpty || field.isEmpty || token.length < 2) return 0;
    final hit = token.split('').where(field.contains).length;
    final need = (token.length * 0.66).ceil();
    if (hit < need) return 0;
    return 70 + (70 * hit ~/ token.length);
  }

  static int _scoreToken(String t, AiDoc<dynamic> doc) {
    final title = doc.title.toLowerCase();
    final sub = doc.subtitle.toLowerCase();
    final keys = doc.keywords.map((e) => e.toLowerCase()).toList();
    var best = 0;
    if (title == t) {
      best = 1000;
    } else if (title.startsWith(t)) {
      best = 820;
    } else if (title.contains(t)) {
      best = 640;
    }
    for (final k in keys) {
      if (k == t) {
        if (best < 560) best = 560;
      } else if (k.contains(t)) {
        if (best < 420) best = 420;
      }
    }
    if (best < 300 && sub.contains(t)) best = 300;
    if (best == 0) {
      if (isSubsequence(t, title)) {
        best = 250;
      } else if (isSubsequence(t, sub)) {
        best = 150;
      } else {
        final c = coverage(t, '$title $sub ${keys.join(' ')}');
        if (c > best) best = c;
      }
    }
    return best;
  }

  static int score(String query, AiDoc<dynamic> doc) {
    final ts = tokens(query);
    if (ts.isEmpty) return 0;
    var total = 0;
    var matched = 0;
    for (final t in ts) {
      final s = _scoreToken(t, doc);
      if (s > 0) {
        matched++;
        total += s;
      }
    }
    if (matched == 0) return 0;
    return total + matched * 30;
  }

  static List<AiDoc<T>> rank<T>(
    List<AiDoc<T>> docs,
    String query, {
    int limit = 60,
  }) {
    if (query.trim().isEmpty) return docs;
    final scored = <(int, int, AiDoc<T>)>[];
    for (var i = 0; i < docs.length; i++) {
      final s = score(query, docs[i]);
      if (s > 0) scored.add((s, i, docs[i]));
    }
    scored.sort((a, b) {
      final byScore = b.$1.compareTo(a.$1);
      return byScore != 0 ? byScore : a.$2.compareTo(b.$2);
    });
    return <AiDoc<T>>[for (final e in scored.take(limit)) e.$3];
  }
}
