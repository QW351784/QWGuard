/// 离线「AI 搜索」：繁简归一 + 拼音（全拼/首字母）+ 同义词 + 错别字容错 + 打分排序。
///
/// 不联网、不调模型，全部在本地算。目标只有一个：用户说一句人话，
/// 能把界面上的那一条找出来并跳过去；不回答问题、不执行操作。
library;

import 'package:pinyin/pinyin.dart';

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

/// 预计算好的检索视图：繁简归一后的文本 + 拼音 + 首字母。
class _Indexed {
  final String title;
  final String sub;
  final List<String> keys;
  final String pinyin;
  final String initials;

  const _Indexed(this.title, this.sub, this.keys, this.pinyin, this.initials);
}

class AiSearch {
  const AiSearch._();

  static final Map<String, _Indexed> _cache = <String, _Indexed>{};

  /// 提问式输入里的虚词，先剥掉再匹配：「怎么关掉自启动」→「自启动」。
  static const List<String> stopwords = <String>[
    '请问', '帮我', '我想', '我要', '我在', '怎么', '如何', '怎样', '哪里', '哪儿',
    '在哪', '哪个', '一下', '关闭', '关掉', '打开', '看看', '找找',
    '有没有', '可以', '能不能', '的', '了', '吗', '呢', '吧', '呀', '啊',
  ];

  /// English / 日本語 / 한국어 口语虚词：英文按整词边界剥离，避免误伤 theme 里的 the；
  /// 日韩只剥多字短语，不剥单字助词，免得把「画像」「이미지」这类词拆坏。
  static const List<String> stopwordsIntl = <String>[
    'how do i', 'how to', 'where is', 'where can i find', 'can i', 'please',
    'how', 'where', 'what', 'which', 'can', 'could', 'do', 'does', 'is', 'are',
    'the', 'a', 'an', 'to', 'i', 'my', 'me', 'in', 'of', 'for', 'on', 'with',
    'どうやって', 'どうすれば', 'どこにありますか', 'どこに', 'どこ', '方法',
    '教えて', 'ください', 'できますか', 'しますか', 'ですか', 'ますか',
    'したい', 'する', 'どの',
    '어떻게', '어디에 있나요', '어디에', '어디', '방법', '알려줘', '해줘',
    '하는', '하고', '싶어', '있나요', '있어', '하나요', '인가요', '무엇', '뭐', '좀',
  ];

  /// 内置同义词：用户不会照着界面文案搜。外部 JSON 可以继续加。
  static const Map<String, List<String>> builtinAliases = <String, List<String>>{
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
    'quarantine': ['isolation', 'virus'],
    'whitelist': ['trust', 'exclusion'],
    'virus': ['scan', 'malware', 'antivirus'],
    'malware': ['virus', 'scan'],
    'junk': ['clean', 'cleanup'],
    'startup': ['autostart', 'boot'],
    'autostart': ['startup'],
    'update': ['upgrade'],
    'password': ['lock'],
    'uninstall': ['remove'],
    'shred': ['destroy'],
    'hash': ['md5', 'checksum'],
    'language': ['english', 'chinese'],
    'animation': ['motion', 'transition'],
    'floating': ['monitor', 'widget'],
  };

  static final Map<String, List<String>> _aliases =
      Map<String, List<String>>.of(builtinAliases);

  /// 外部词表（assets JSON / 用户目录 JSON）合并进来，key 用小写。
  static void mergeAliases(Map<String, dynamic> extra) {
    extra.forEach((k, v) {
      final key = normalize(k);
      if (key.isEmpty) return;
      final list = (v is List)
          ? v.map((e) => e.toString()).where((e) => e.isNotEmpty).toList()
          : <String>[v.toString()];
      final cur = _aliases.putIfAbsent(key, () => <String>[]);
      for (final e in list) {
        if (!cur.contains(e)) cur.add(e);
      }
    });
  }

  /// 繁简归一 + 小写 + 去标点。繁体走包内置的转换表，不自己维护。
  static String normalize(String s) {
    if (s.isEmpty) return '';
    var t = s.toLowerCase();
    try {
      t = ChineseHelper.convertToSimplifiedChinese(t);
    } catch (_) {
      // 转换表异常时退回原文，别让搜索整个挂掉
    }
    return t
        .replaceAll('\u3000', ' ')
        .replaceAll(RegExp(r'''[，,、。；;：:／/|+?!！？.()\[\]{}"“”‘’～~]+'''), ' ')
        .replaceAll(RegExp(r'\s+'), ' ')
        .trim();
  }

  static bool _isLatin(String t) => RegExp(r'^[a-z0-9]+$').hasMatch(t);

  static _Indexed _indexOf(AiDoc<dynamic> doc) {
    final key = '${doc.title}\u0001${doc.subtitle}\u0001${doc.keywords.join('\u0001')}';
    final hit = _cache[key];
    if (hit != null) return hit;
    final title = normalize(doc.title);
    final sub = normalize(doc.subtitle);
    final keys = doc.keywords.map(normalize).toList();
    final all = '$title $sub ${keys.join(' ')}';
    final py = StringBuffer();
    final ini = StringBuffer();
    for (final r in all.runes) {
      final c = String.fromCharCode(r);
      if (ChineseHelper.isChinese(c)) {
        final arr = PinyinHelper.convertToPinyinArray(c, PinyinFormat.WITHOUT_TONE);
        final one = arr.isEmpty ? '' : arr.first.toLowerCase();
        py.write(one);
        if (one.isNotEmpty) ini.write(one[0]);
      } else if (RegExp(r'[a-z0-9]').hasMatch(c)) {
        py.write(c);
        ini.write(c);
      }
    }
    final built = _Indexed(title, sub, keys, py.toString(), ini.toString());
    _cache[key] = built;
    return built;
  }

  /// 拼音首字母 / 全拼匹配：qingli、ql、xianka 都能落到对应条目。
  static int _scoreLatin(String t, _Indexed idx) {
    if (idx.initials == t) return 900;
    if (idx.initials.startsWith(t)) return 760;
    if (idx.pinyin.startsWith(t)) return 700;
    if (idx.pinyin.contains(t)) return 520;
    if (idx.initials.contains(t)) return 460;
    return 0;
  }

  /// 编辑距离 ≤1：只处理「错一个字」的情况，不做更远的模糊。
  static bool closeEnough(String a, String b) {
    if (a == b) return true;
    if ((a.length - b.length).abs() > 1) return false;
    var i = 0;
    var j = 0;
    var edits = 0;
    while (i < a.length && j < b.length) {
      if (a[i] == b[j]) {
        i++;
        j++;
        continue;
      }
      if (++edits > 1) return false;
      if (a.length > b.length) {
        i++;
      } else if (b.length > a.length) {
        j++;
      } else {
        i++;
        j++;
      }
    }
    if (i < a.length || j < b.length) edits++;
    return edits <= 1;
  }

  /// 在长文本里滑窗找「差一个字」的片段，标题「自动清理间隔」能接住「清楚间隔」。
  static bool containsClose(String needle, String hay) {
    if (needle.isEmpty || hay.isEmpty) return false;
    if (needle.length > hay.length) return closeEnough(needle, hay);
    for (var s = 0; s + needle.length <= hay.length; s++) {
      if (closeEnough(needle, hay.substring(s, s + needle.length))) return true;
    }
    return false;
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
  static int coverage(String token, String field, {double need = 0.66}) {
    if (token.isEmpty || field.isEmpty || token.length < 2) return 0;
    final hit = token.split('').where(field.contains).length;
    if (hit < (token.length * need).ceil()) return 0;
    return 70 + (70 * hit ~/ token.length);
  }

  static int _scoreToken(String t, _Indexed idx) {
    var best = _isLatin(t) ? _scoreLatin(t, idx) : 0;
    if (idx.title == t) {
      best = best > 1000 ? best : 1000;
    } else if (idx.title.startsWith(t)) {
      if (best < 840) best = 840;
    } else if (idx.title.contains(t)) {
      if (best < 660) best = 660;
    }
    for (final k in idx.keys) {
      if (k == t) {
        if (best < 580) best = 580;
      } else if (k.contains(t)) {
        if (best < 430) best = 430;
      }
    }
    if (best < 320 && idx.sub.contains(t)) best = 320;
    if (best == 0 && t.length >= 2) {
      if (containsClose(t, idx.title)) {
        best = 380;
      } else if (idx.keys.any((k) => containsClose(t, k))) {
        best = 300;
      } else if (isSubsequence(t, idx.title)) {
        best = 250;
      } else if (isSubsequence(t, idx.sub)) {
        best = 150;
      } else {
        final c = coverage(t, '${idx.title} ${idx.sub} ${idx.keys.join(' ')}');
        if (c > best) best = c;
      }
    }
    return best;
  }

  static int score(String query, AiDoc<dynamic> doc) {
    final ts = tokens(query);
    if (ts.isEmpty) return 0;
    final idx = _indexOf(doc);
    var total = 0;
    var matched = 0;
    for (final t in ts) {
      final s = _scoreToken(t, idx);
      if (s > 0) {
        matched++;
        total += s;
      }
    }
    if (matched == 0) return 0;
    // 整句命中标题给一次性加分，避免长句被拆成碎词后分数虚高
    final phrase = normalize(query).replaceAll(' ', '');
    if (phrase.length >= 2 && idx.title.replaceAll(' ', '').contains(phrase)) {
      total += 260;
    }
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
    if (scored.isEmpty) return _loose(docs, query, limit);
    scored.sort((a, b) {
      final byScore = b.$1.compareTo(a.$1);
      if (byScore != 0) return byScore;
      // 同分时短的更具体，排前面
      final byLen = a.$3.title.length.compareTo(b.$3.title.length);
      return byLen != 0 ? byLen : a.$2.compareTo(b.$2);
    });
    return <AiDoc<T>>[for (final e in scored.take(limit)) e.$3];
  }

  /// 兜底：正常打分全零时放宽到「五成字命中」，宁可多给几条也别空白。
  static List<AiDoc<T>> _loose<T>(List<AiDoc<T>> docs, String query, int limit) {
    final ts = tokens(query);
    if (ts.isEmpty) return <AiDoc<T>>[];
    final scored = <(int, int, AiDoc<T>)>[];
    for (var i = 0; i < docs.length; i++) {
      final idx = _indexOf(docs[i]);
      final hay = '${idx.title} ${idx.sub} ${idx.keys.join(' ')}';
      var total = 0;
      for (final t in ts) {
        total += coverage(t, hay, need: 0.5);
      }
      if (total > 0) scored.add((total, i, docs[i]));
    }
    scored.sort((a, b) {
      final byScore = b.$1.compareTo(a.$1);
      return byScore != 0 ? byScore : a.$2.compareTo(b.$2);
    });
    return <AiDoc<T>>[for (final e in scored.take(limit)) e.$3];
  }

  /// 把一句口语拆成若干匹配单元，并补上同义词。
  static List<String> tokens(String query) {
    final base = normalize(query);
    if (base.isEmpty) return const <String>[];
    var q = base;
    for (final w in stopwords) {
      q = q.replaceAll(w, ' ');
    }
    for (final w in stopwordsIntl) {
      if (RegExp(r'^[a-z ]+$').hasMatch(w)) {
        q = q.replaceAll(
          RegExp('(?<![a-z0-9])${RegExp.escape(w)}(?![a-z0-9])'),
          ' ',
        );
      } else {
        q = q.replaceAll(w, ' ');
      }
    }
    final chunks = q
        .split(' ')
        .map((e) => e.trim())
        .where((e) => e.isNotEmpty)
        .toList();
    final source = chunks.isEmpty ? <String>[base.replaceAll(' ', '')] : chunks;
    final out = <String>[];
    for (final chunk in source) {
      if (!out.contains(chunk)) out.add(chunk);
      _aliases.forEach((k, v) {
        if (chunk.contains(k)) {
          for (final a in v) {
            final one = normalize(a);
            if (one.isNotEmpty && !out.contains(one)) out.add(one);
          }
        }
      });
    }
    return out;
  }
}
