/// 纯格式化 / 命令行解析的小工具。
///
/// 这些函数以前散在 pages.dart、main.dart 里作为私有方法存在，
/// 既没法单测，也容易被复制成第二份。集中到这里后：
/// - 逻辑只有一份，改一处全生效；
/// - flutter test 可以直接 import 验证边界（0 字节、负值、跨单位）。
library;

/// 字节数 → 人类可读大小。
/// 阈值按 1024 进位：B / KB / MB / GB（GB 保留两位，其余一位）。
String fmtBytes(num bytes) {
  if (bytes < 1024) return '${bytes.toInt()} B';
  if (bytes < 1024 * 1024) return '${(bytes / 1024).toStringAsFixed(1)} KB';
  if (bytes < 1024 * 1024 * 1024) {
    return '${(bytes / 1024 / 1024).toStringAsFixed(1)} MB';
  }
  return '${(bytes / 1024 / 1024 / 1024).toStringAsFixed(2)} GB';
}

/// 定时清理间隔（分钟）→ 文案。
/// 0 或负数表示关闭；不足一天按小时，超过一天按天。
String fmtInterval(int minutes) {
  if (minutes <= 0) return '关闭';
  if (minutes < 1440) return '${minutes ~/ 60} 小时';
  return '${minutes ~/ 1440} 天';
}

/// Unix 秒时间戳 → `yyyy-MM-dd HH:mm`（本地时区）。
/// null / 0 返回空串，让调用方决定显示“未知”还是留白。
String fmtEpochTime(num? seconds) {
  if (seconds == null || seconds == 0) return '';
  final d = DateTime.fromMillisecondsSinceEpoch(seconds.toInt() * 1000);
  String two(int v) => v.toString().padLeft(2, '0');
  return '${d.year}-${two(d.month)}-${two(d.day)} '
      '${two(d.hour)}:${two(d.minute)}';
}

/// 从命令行参数里取 `--prefix=值` 的值；没有就返回空串。
/// 参数可能来自安装包的静默安装（`--silent --dir=...`），顺序不确定。
String argValue(List<String> args, String prefix) {
  for (final a in args) {
    if (a.startsWith(prefix)) return a.substring(prefix.length);
  }
  return '';
}
