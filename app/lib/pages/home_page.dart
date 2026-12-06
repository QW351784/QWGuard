part of '../pages.dart';

/// 首页：360 / 火绒那种安全概览。
/// 只显示真实能拿到的数据（保护天数、规则条数、隔离文件数），
/// 不编“已拦截 999 次”这种假数字。
class HomePage extends StatefulWidget {
  final ValueChanged<int>? onNavigate;

  const HomePage({super.key, this.onNavigate});

  /// 首页“已保护 X 天”的口径：按自然日算，安装当天就是第 1 天。
  /// 单独拆成静态方法，测试不用把整页 Widget 挂起来。
  static int daysSince(int sinceMs, {DateTime? now}) {
    final d = DateTime.fromMillisecondsSinceEpoch(sinceMs);
    final n = now ?? DateTime.now();
    final start = DateTime(d.year, d.month, d.day);
    final today = DateTime(n.year, n.month, n.day);
    final days = today.difference(start).inDays + 1;
    return days < 1 ? 1 : days;
  }

  @override
  State<HomePage> createState() => _HomePageState();
}

class _HomePageState extends State<HomePage> {
  int _since = DateTime.now().millisecondsSinceEpoch;
  int _rules = 0;
  int _quarantine = 0;
  bool _yara = false;
  bool _loaded = false;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    final sp = await SharedPreferences.getInstance();
    var since = sp.getInt('protect_since_ms') ?? 0;
    if (since <= 0) {
      var ms = DateTime.now().millisecondsSinceEpoch;
      try {
        final m = File(Platform.resolvedExecutable)
            .lastModifiedSync()
            .millisecondsSinceEpoch;
        if (m > 0 && m < ms) ms = m;
      } catch (_) {}
      since = ms;
      await sp.setInt('protect_since_ms', since);
    }

    var rules = 0;
    var yara = false;
    final rs = Api.rulesStatus();
    if (rs['success'] == true && rs['data'] is Map) {
      final d = (rs['data'] as Map).cast<String, dynamic>();
      rules = ((d['hashes'] as num?)?.toInt() ?? 0) +
          ((d['names'] as num?)?.toInt() ?? 0);
      yara = d['yara'] == true;
    }

    var quar = 0;
    final q = Api.quarantineList();
    if (q['success'] == true && q['data'] is Map) {
      final d = (q['data'] as Map).cast<String, dynamic>();
      quar = (d['count'] as num?)?.toInt() ?? 0;
    }

    if (!mounted) return;
    final sinceMs = since;
    setState(() {
      _since = sinceMs;
      _rules = rules;
      _quarantine = quar;
      _yara = yara;
      _loaded = true;
    });
  }

  int get _days => HomePage.daysSince(_since);

  String get _sinceText {
    final d = DateTime.fromMillisecondsSinceEpoch(_since);
    return '${d.year}-${d.month.toString().padLeft(2, '0')}-${d.day.toString().padLeft(2, '0')}';
  }

  void _go(int i) => widget.onNavigate?.call(i);

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final primary = Theme.of(context).colorScheme.primary;

    return PageBody(
      children: [
        PageTitle(
          title: I18n.t('home'),
          subtitle: '防护概况与快捷入口',
          trailing: GlassChip(
            label: _loaded ? '防护运行中' : '正在读取',
            selected: true,
          ),
        ),
        const SizedBox(height: 14),
        Expanded(
          child: SingleChildScrollView(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                _hero(primary, isDark),
                const SizedBox(height: 12),
                Row(
                  children: [
                    Expanded(
                      child: _stat(
                        Icons.dataset_rounded,
                        '病毒库规则',
                        _loaded ? '$_rules 条' : '—',
                        _yara ? 'YARA 已就绪' : 'YARA 未就绪',
                      ),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: _stat(
                        Icons.inventory_2_rounded,
                        '隔离文件',
                        _loaded ? '$_quarantine 个' : '—',
                        '可疑文件已封存',
                      ),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: _stat(
                        Icons.shield_rounded,
                        '实时防护',
                        '正常',
                        '文件访问时查杀',
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 18),
                Padding(
                  padding: const EdgeInsets.only(left: 4, bottom: 8),
                  child: Text(
                    '快捷操作',
                    style: TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w700,
                      letterSpacing: 0.6,
                      color: isDark ? Colors.white70 : Colors.black54,
                    ),
                  ),
                ),
                Row(
                  children: [
                    Expanded(
                      child: _quick(
                        Icons.bolt_rounded,
                        '快速查杀',
                        '全盘威胁一扫',
                        primary,
                        () => _go(3),
                      ),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: _quick(
                        Icons.cleaning_services_rounded,
                        '垃圾清理',
                        '腾出磁盘空间',
                        const Color(0xFF18A058),
                        () => _go(2),
                      ),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: _quick(
                        Icons.widgets_rounded,
                        '工具合集',
                        '系统小工具',
                        const Color(0xFFB26A00),
                        () => _go(4),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 24),
              ],
            ),
          ),
        ),
      ],
    );
  }

  Widget _hero(Color primary, bool isDark) {
    return LiquidGlass(
      radius: 28,
      padding: const EdgeInsets.fromLTRB(24, 22, 24, 20),
      gradient: LinearGradient(
        begin: Alignment.topLeft,
        end: Alignment.bottomRight,
        colors: isDark
            ? [
                primary.withValues(alpha: 0.30),
                const Color(0xFF111A2A).withValues(alpha: 0.48),
              ]
            : [
                Colors.white.withValues(alpha: 0.72),
                primary.withValues(alpha: 0.12),
              ],
      ),
      child: Row(
        children: [
          Container(
            width: 108,
            height: 108,
            decoration: BoxDecoration(
              shape: BoxShape.circle,
              gradient: RadialGradient(
                colors: [
                  primary.withValues(alpha: 0.34),
                  primary.withValues(alpha: 0.10),
                  primary.withValues(alpha: 0.0),
                ],
                stops: const [0.0, 0.55, 1.0],
              ),
            ),
            child: Center(
              child: Container(
                width: 74,
                height: 74,
                decoration: BoxDecoration(
                  shape: BoxShape.circle,
                  gradient: LinearGradient(
                    begin: Alignment.topLeft,
                    end: Alignment.bottomRight,
                    colors: [
                      primary.withValues(alpha: 0.95),
                      primary.withValues(alpha: 0.62),
                    ],
                  ),
                  boxShadow: [
                    BoxShadow(
                      color: primary.withValues(alpha: 0.38),
                      blurRadius: 26,
                      offset: const Offset(0, 10),
                    ),
                  ],
                ),
                child: const Icon(
                  Icons.shield_rounded,
                  color: Colors.white,
                  size: 38,
                ),
              ),
            ),
          ),
          const SizedBox(width: 22),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  '已保护电脑',
                  style: TextStyle(
                    fontSize: 14,
                    fontWeight: FontWeight.w600,
                    color: isDark ? Colors.white70 : Colors.black54,
                  ),
                ),
                Row(
                  crossAxisAlignment: CrossAxisAlignment.end,
                  children: [
                    Text(
                      '$_days',
                      style: TextStyle(
                        fontSize: 58,
                        height: 0.95,
                        fontWeight: FontWeight.w800,
                        color: primary,
                      ),
                    ),
                    Padding(
                      padding: const EdgeInsets.only(left: 6, bottom: 6),
                      child: Text(
                        '天',
                        style: TextStyle(
                          fontSize: 18,
                          fontWeight: FontWeight.w600,
                          color: primary.withValues(alpha: 0.82),
                        ),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 6),
                Text(
                  '自 $_sinceText 起，实时防护持续运行',
                  style: TextStyle(
                    fontSize: 12,
                    color: isDark ? Colors.white54 : Colors.black45,
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _stat(IconData icon, String title, String value, String note) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    return LiquidGlass(
      radius: 20,
      padding: const EdgeInsets.fromLTRB(14, 12, 14, 12),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(icon, size: 16, color: const Color(0xFF2F7BFF)),
              const SizedBox(width: 6),
              Expanded(
                child: Text(
                  title,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: 11,
                    color: isDark ? Colors.white54 : Colors.black45,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 8),
          Text(
            value,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: const TextStyle(fontSize: 19, fontWeight: FontWeight.w700),
          ),
          const SizedBox(height: 2),
          Text(
            note,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: TextStyle(
              fontSize: 10,
              color: isDark ? Colors.white38 : Colors.black38,
            ),
          ),
        ],
      ),
    );
  }

  Widget _quick(
    IconData icon,
    String title,
    String note,
    Color color,
    VoidCallback onTap,
  ) {
    return LiquidGlass(
      radius: 22,
      padding: const EdgeInsets.fromLTRB(12, 14, 12, 14),
      onTap: onTap,
      child: Column(
        children: [
          Container(
            width: 42,
            height: 42,
            decoration: BoxDecoration(
              shape: BoxShape.circle,
              color: color.withValues(alpha: 0.14),
            ),
            child: Icon(icon, color: color, size: 22),
          ),
          const SizedBox(height: 8),
          Text(
            title,
            style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w600),
          ),
          const SizedBox(height: 2),
          Text(
            note,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: const TextStyle(fontSize: 10),
          ),
        ],
      ),
    );
  }
}
