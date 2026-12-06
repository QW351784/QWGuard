part of '../pages.dart';

// ======================= 硬件检测 =======================

class HardwarePage extends StatefulWidget {
  const HardwarePage({super.key});
  @override
  State<HardwarePage> createState() => _HardwarePageState();
}

class _HardwarePageState extends State<HardwarePage> {
  Map<String, dynamic>? _data;
  bool _loading = false;
  String? _error;

  /// 后端历史字段名不统一：硬件页以前读 memory_*，Rust 返回的却是 mem_*，
  /// null 直接 `as num` 会把整块 GridView 构建打断，页面就只剩一片灰。
  /// 所有数值都从这里取，缺字段/类型不对时给 0，不再让 UI 崩掉。
  static double _num(Map<String, dynamic> d, List<String> keys) {
    for (final k in keys) {
      final v = d[k];
      if (v is num) return v.toDouble();
      if (v is String) {
        final n = double.tryParse(v);
        if (n != null) return n;
      }
    }
    return 0;
  }

  static String _str(Map<String, dynamic> d, List<String> keys, String fallback) {
    for (final k in keys) {
      final v = d[k]?.toString().trim() ?? '';
      if (v.isNotEmpty && v != 'null') return v;
    }
    return fallback;
  }

  static List<Map<String, dynamic>> _maps(dynamic v) {
    if (v is! List) return const [];
    return [
      for (final e in v)
        if (e is Map) e.cast<String, dynamic>(),
    ];
  }

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    // 首屏先吃上次缓存的硬件信息：新机器第一次仍然要等，之后打开就是立即有内容。
    SharedPreferences? sp;
    try {
      final prefs = await SharedPreferences.getInstance();
      sp = prefs;
      final cached = prefs.getString('hw_cache');
      if (cached != null && _data == null) {
        final m = jsonDecode(cached);
        if (m is Map && mounted) {
          setState(() => _data = m.cast<String, dynamic>());
        }
      }
    } catch (_) {}
    if (!mounted) return;
    setState(() {
      _loading = _data == null;
      _error = null;
    });
    // 之前这里没有任何兜底：Native.hardwareAsync() 抛异常或 isolate 卡死，
    // await 就地中断，后面的 setState 永远不执行，_loading 一直是 true，
    // 界面就停在那圈转动的加载指示器上 —— 用户看到的就是「硬件检测永远空白」。
    Map<String, dynamic> res;
    try {
      res = await Native.hardwareAsync().timeout(const Duration(seconds: 25));
    } catch (e) {
      if (!mounted) return;
      // 已有缓存就别用一片错误把数据盖掉，保留上一帧
      setState(() {
        _loading = false;
        if (_data == null) _error = '读取硬件信息失败：$e';
      });
      return;
    }
    if (!mounted) return;
    String? cacheJson;
    setState(() {
      _loading = false;
      if (res['success'] == true && res['data'] is Map) {
        _data = (res['data'] as Map).cast<String, dynamic>();
        if (_data!.isEmpty) {
          _error = '没有读到硬件信息，稍后点「刷新」再试。';
        } else {
          cacheJson = jsonEncode(_data);
        }
      } else {
        final msg = res['message']?.toString().trim() ?? '';
        if (_data == null) {
          _error = msg.isEmpty
              ? '读取硬件信息失败（错误码 ${res['code'] ?? '-'}），点「刷新」重试。'
              : msg;
        }
      }
    });
    final cj = cacheJson;
    if (cj != null && sp != null) {
      await sp.setString('hw_cache', cj);
    }
  }

  void _showAbout() {
    showDialog(
      context: context,
      builder: (ctx) {
        final isDark = Theme.of(ctx).brightness == Brightness.dark;
        Widget credit(String name, String by, String note) => Padding(
              padding: const EdgeInsets.only(bottom: 9),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    name,
                    style: const TextStyle(
                      fontSize: 13,
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                  const SizedBox(height: 2),
                  Text(
                    '$by · $note',
                    style: TextStyle(
                      fontSize: 11,
                      color: isDark ? Colors.white54 : Colors.black54,
                    ),
                  ),
                ],
              ),
            );
        return AlertDialog(
          title: const Text('关于 QW 安全电脑管家'),
          content: SizedBox(
            width: 470,
            child: SingleChildScrollView(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                mainAxisSize: MainAxisSize.min,
                children: [
                  const Text(
                    '版本 1.2.0 · Flutter + Impeller + Rust',
                    style: TextStyle(fontSize: 12),
                  ),
                  const SizedBox(height: 16),
                  const Text(
                    '借鉴与致谢',
                    style: TextStyle(fontSize: 14, fontWeight: FontWeight.w700),
                  ),
                  const SizedBox(height: 10),
                  credit('Windows Defender 查杀引擎', 'Microsoft', 'MpCmdRun 命令行'),
                  credit(
                    'YARA 规则引擎（内置）',
                    'VirusTotal',
                    'BSD-3-Clause · github.com/VirusTotal/yara',
                  ),
                  credit('火绒安全 hrscan', '火绒安全', 'huorong.cn'),
                  credit('PYAS 引擎', 'PYAS 项目', '外部集成，日志回传'),
                  credit(
                    'VisualCppRedist AIO',
                    'abbodi1406',
                    'github.com/abbodi1406/vcredist',
                  ),
                  credit('DirectX Repair 增强版', 'zysoftware', 'zysoftware.top'),
                  credit(
                    '界面与底层框架',
                    'Flutter · Rust',
                    'flutter.dev / rust-lang.org',
                  ),
                  const SizedBox(height: 4),
                  Text(
                    '漏了谁、写错了谁，提 issue，我立刻补上。',
                    style: TextStyle(
                      fontSize: 11,
                      color: isDark ? Colors.white54 : Colors.black54,
                    ),
                  ),
                  const SizedBox(height: 18),
                  const Text(
                    '支持作者',
                    style: TextStyle(fontSize: 14, fontWeight: FontWeight.w700),
                  ),
                  const SizedBox(height: 8),
                  const Text(
                    '作者制作维护不容易，爱心捐款，一杯奶茶价钱，就是作者继续维护更新的动力。',
                    style: TextStyle(fontSize: 12, height: 1.5),
                  ),
                  const SizedBox(height: 12),
                  Center(
                    child: ClipRRect(
                      borderRadius: BorderRadius.circular(12),
                      child: Image.asset('assets/donate_qr.png', width: 175),
                    ),
                  ),
                  const SizedBox(height: 8),
                  Center(
                    child: Text(
                      '酷安作者账号：QW123456780',
                      style: TextStyle(
                        fontSize: 11,
                        color: isDark ? Colors.white54 : Colors.black54,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(ctx).pop(),
              child: const Text('好'),
            ),
          ],
        );
      },
    );
  }

  Widget _aboutBar() {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    return Padding(
      padding: const EdgeInsets.only(top: 12),
      child: InkWell(
        borderRadius: BorderRadius.circular(14),
        onTap: _showAbout,
        child: Container(
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
          decoration: BoxDecoration(
            color: isDark
                ? Colors.white.withValues(alpha: 0.05)
                : Colors.black.withValues(alpha: 0.035),
            borderRadius: BorderRadius.circular(14),
            border: Border.all(color: isDark ? Colors.white10 : Colors.black12),
          ),
          child: Row(
            children: [
              const Icon(
                Icons.favorite_rounded,
                size: 15,
                color: Color(0xFF2F7BFF),
              ),
              const SizedBox(width: 9),
              const Expanded(
                child: Text(
                  '关于 · 借鉴与致谢 · 支持作者',
                  style: TextStyle(fontSize: 12),
                ),
              ),
              Icon(
                Icons.chevron_right_rounded,
                size: 16,
                color: isDark ? Colors.white38 : Colors.black38,
              ),
            ],
          ),
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final d = _data;
    final grid = <Widget>[];
    if (d != null) {
      final cpuCores = _num(d, ['cpu_cores', 'cpu_count']).round();
      final cpuLoad = _num(d, ['cpu_load']);
      final memTotal = _num(d, ['mem_total_gb', 'memory_total_gb']);
      final memUsed = _num(d, ['mem_used_gb', 'memory_used_gb']);
      final memPct = memTotal > 0 ? (memUsed / memTotal * 100).clamp(0, 100) : 0;
      final gpus = _maps(d['gpus']);
      final disks = _maps(d['disks']);

      grid.add(
        _MetricCard(
          icon: Icons.memory_rounded,
          title: I18n.t('cpu'),
          name: _str(d, ['cpu_name'], '正在识别处理器…'),
          metrics: [
            (I18n.t('load'), '${cpuLoad.toStringAsFixed(0)}%'),
            if (_num(d, ['cpu_temp']) > 0)
              (I18n.t('temp'), '${_num(d, ['cpu_temp']).toStringAsFixed(0)} ℃'),
            ('Cores', cpuCores > 0 ? '$cpuCores' : '—'),
          ],
        ),
      );
      grid.add(
        _MetricCard(
          icon: Icons.developer_board_rounded,
          title: I18n.t('mem'),
          name: '${memUsed.toStringAsFixed(1)} / ${memTotal.toStringAsFixed(1)} GB',
          metrics: [
            (I18n.t('load'), '${memPct.toStringAsFixed(0)}%'),
            if (_num(d, ['gpu_temp']) > 0)
              ('GPU ${I18n.t('temp')}', '${_num(d, ['gpu_temp']).toStringAsFixed(0)} ℃'),
          ],
        ),
      );
      for (final g in gpus) {
        grid.add(
          _MetricCard(
            icon: Icons.videogame_asset_rounded,
            title: I18n.t('gpu'),
            name: _str(g, ['name'], '显卡'),
            metrics: [
              ('Score', '${_num(g, ['score']).toStringAsFixed(0)}'),
              if (_num(g, ['vram_mb']) > 0)
                ('VRAM', '${_num(g, ['vram_mb']).toStringAsFixed(0)} MB'),
              if (_num(d, ['gpu_temp']) > 0)
                (I18n.t('temp'), '${_num(d, ['gpu_temp']).toStringAsFixed(0)} ℃'),
            ],
          ),
        );
      }
      for (final m in disks) {
        grid.add(
          _MetricCard(
            icon: Icons.storage_rounded,
            title: I18n.t('disk'),
            name: _str(m, ['name'], '磁盘'),
            metrics: [
              ('Free', '${_num(m, ['free_gb']).toStringAsFixed(1)} GB'),
              ('Total', '${_num(m, ['total_gb']).toStringAsFixed(1)} GB'),
              if (_num(d, ['disk_temp']) > 0)
                (I18n.t('temp'), '${_num(d, ['disk_temp']).toStringAsFixed(0)} ℃'),
            ],
          ),
        );
      }
      // 后端返回了空数组时给一张诊断卡，别让用户对着空白猜。
      if (gpus.isEmpty) {
        grid.add(
          const _MetricCard(
            icon: Icons.videogame_asset_off_rounded,
            title: 'GPU',
            name: '暂未识别到独立显卡',
            metrics: [('状态', '使用核显 / 稍后刷新')],
          ),
        );
      }
      if (disks.isEmpty) {
        grid.add(
          const _MetricCard(
            icon: Icons.storage_rounded,
            title: 'Disk',
            name: '暂未读到磁盘信息',
            metrics: [('状态', '稍后刷新')],
          ),
        );
      }
    }

    return PageBody(
      children: [
          PageTitle(
            title: I18n.t('hw'),
            subtitle: I18n.lang == 'en'
                ? 'Live CPU, memory and disk status'
                : '实时读取处理器、内存与磁盘状态',
            trailing: Row(
              children: [
                LiquidButton(
                  text: I18n.t('refresh'),
                  icon: Icons.refresh_rounded,
                  primary: false,
                  onTap: _loading ? null : _load,
                ),
              ],
            ),
          ),
          const SizedBox(height: 16),
          if (_loading)
            Expanded(
              child: Center(
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    // 不用 CircularProgressIndicator：它停不下来时本身就在
                    // 60fps 转圈，硬件查询卡住会把 GPU 白烧到 20%。
                    // 用固定进度环 + 文案，查询结束前不产生持续动画。
                    const SizedBox(
                      width: 34,
                      height: 34,
                      child: CircularProgressIndicator(
                        value: 0.62,
                        strokeWidth: 3,
                      ),
                    ),
                    const SizedBox(height: 12),
                    Text(
                      '正在读取硬件信息…',
                      style: TextStyle(
                        fontSize: 12,
                        color: Theme.of(context).brightness == Brightness.dark
                            ? Colors.white54
                            : Colors.black54,
                      ),
                    ),
                  ],
                ),
              ),
            )
          else if (_error != null)
            Expanded(child: Center(child: Text(_error!)))
          else if (grid.isEmpty)
            const Expanded(child: Center(child: Text('No data')))
          else
            Expanded(
              child: GridView.count(
                crossAxisCount:
                    MediaQuery.of(context).size.width > 1180 ? 3 : 2,
                mainAxisSpacing: 14,
                crossAxisSpacing: 14,
                childAspectRatio: 1.55,
                children: [
                  for (var i = 0; i < grid.length; i++)
                    _Entrance(index: i, child: grid[i]),
                ],
              ),
            ),
          _aboutBar(),
        ],
    );
  }
}

class _MetricCard extends StatelessWidget {
  final IconData icon;
  final String title;
  final String name;
  final List<(String, String)> metrics;

  const _MetricCard({
    required this.icon,
    required this.title,
    required this.name,
    required this.metrics,
  });

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    return LiquidGlass(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Container(
                width: 38,
                height: 38,
                decoration: BoxDecoration(
                  shape: BoxShape.circle,
                  color:
                      const Color(0xFF2F7BFF).withValues(alpha: isDark ? 0.22 : 0.14),
                ),
                child: Icon(icon, size: 19, color: const Color(0xFF2F7BFF)),
              ),
              const Spacer(),
              Text(
                title,
                style: TextStyle(
                  fontSize: 12,
                  color: isDark ? Colors.white54 : Colors.black45,
                ),
              ),
            ],
          ),
          const SizedBox(height: 12),
          Text(
            name,
            maxLines: 2,
            overflow: TextOverflow.ellipsis,
            style: const TextStyle(
              fontSize: 15,
              fontWeight: FontWeight.w700,
              height: 1.25,
            ),
          ),
          const Spacer(),
          Wrap(
            spacing: 18,
            runSpacing: 6,
            children: [
              for (final m in metrics)
                Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      m.$1,
                      style: TextStyle(
                        fontSize: 11,
                        color: isDark ? Colors.white38 : Colors.black38,
                      ),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      m.$2,
                      style: const TextStyle(
                        fontSize: 16,
                        fontWeight: FontWeight.w700,
                        color: Color(0xFF2F7BFF),
                      ),
                    ),
                  ],
                ),
            ],
          ),
        ],
      ),
    );
  }
}

/// 卡片入场：关闭动画时直接显示
class _Entrance extends StatefulWidget {
  final int index;
  final Widget child;
  const _Entrance({required this.index, required this.child});

  @override
  State<_Entrance> createState() => _EntranceState();
}

class _EntranceState extends State<_Entrance>
    with SingleTickerProviderStateMixin {
  late final AnimationController _c = AnimationController(
    vsync: this,
    duration: Ui.isOn('cardEntrance')
        ? const Duration(milliseconds: 420)
        : Duration.zero,
  );

  @override
  void initState() {
    super.initState();
    if (!Ui.isOn('cardEntrance')) {
      _c.value = 1;
    } else {
      Future.delayed(Duration(milliseconds: 60 * widget.index), () {
        if (mounted) _c.forward();
      });
    }
  }

  @override
  void dispose() {
    _c.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    if (!Ui.isOn('cardEntrance')) return widget.child;
    final curved = CurvedAnimation(parent: _c, curve: Ui.spring);
    return FadeTransition(
      opacity: curved,
      child: SlideTransition(
        position: Tween(
          begin: const Offset(0, 0.12),
          end: Offset.zero,
        ).animate(curved),
        child: widget.child,
      ),
    );
  }
}

// ======================= Tuba 风格硬件实时监控 =======================

class _LiveHardwareDialog extends StatefulWidget {
  const _LiveHardwareDialog();

  @override
  State<_LiveHardwareDialog> createState() => _LiveHardwareDialogState();
}

class _LiveHardwareDialogState extends State<_LiveHardwareDialog> {
  Timer? _timer;
  bool _busy = false;
  String? _error;
  Map<String, dynamic> _m = const {};
  final List<double> _cpuLoad = [];
  final List<double> _cpuTemp = [];
  final List<double> _gpuTemp = [];
  final List<double> _mem = [];

  @override
  void initState() {
    super.initState();
    _tick();
    _timer = Timer.periodic(const Duration(seconds: 1), (_) => _tick());
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  Future<void> _tick() async {
    if (_busy || !mounted) return;
    _busy = true;
    try {
      final r = await Native.hardwareMetricsAsync().timeout(
        const Duration(seconds: 8),
      );
      if (!mounted) return;
      if (r['success'] != true || r['data'] is! Map) {
        setState(() => _error = r['message']?.toString() ?? '读取失败');
        return;
      }
      final d = (r['data'] as Map).cast<String, dynamic>();
      final load = (d['cpu_load'] as num?)?.toDouble() ?? 0;
      final ct = (d['cpu_temp'] as num?)?.toDouble() ?? 0;
      final gt = (d['gpu_temp'] as num?)?.toDouble() ?? 0;
      final mt = (d['mem_total_gb'] as num?)?.toDouble() ?? 0;
      final mu = (d['mem_used_gb'] as num?)?.toDouble() ?? 0;
      final mp = mt <= 0 ? 0.0 : (mu / mt * 100);
      setState(() {
        _m = d;
        _error = null;
        _add(_cpuLoad, load);
        _add(_cpuTemp, ct);
        _add(_gpuTemp, gt);
        _add(_mem, mp);
      });
    } catch (e) {
      if (mounted) setState(() => _error = e.toString());
    } finally {
      _busy = false;
    }
  }

  void _add(List<double> list, double v) {
    if (v.isNaN || v.isInfinite) v = 0;
    list.add(v.clamp(0.0, 100.0).toDouble());
    if (list.length > 60) list.removeAt(0);
  }

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final d = _m;
    final cpuName = d['cpu_name']?.toString() ?? 'CPU';
    final gpuName = d['recommended_gpu']?.toString() ??
        ((d['gpus'] is List && (d['gpus'] as List).isNotEmpty)
            ? (d['gpus'] as List).first.toString()
            : 'GPU');
    final freq = (d['cpu_freq_mhz'] as num?)?.toInt() ?? 0;
    final load = (d['cpu_load'] as num?)?.toDouble() ?? 0;
    final ct = (d['cpu_temp'] as num?)?.toDouble() ?? 0;
    final gt = (d['gpu_temp'] as num?)?.toDouble() ?? 0;
    final mt = (d['mem_total_gb'] as num?)?.toDouble() ?? 0;
    final mu = (d['mem_used_gb'] as num?)?.toDouble() ?? 0;

    return ConstrainedBox(
      constraints: const BoxConstraints(
        minWidth: 640, minHeight: 500, maxWidth: 820, maxHeight: 620),
      child: LiquidGlass(
        radius: 26,
        padding: const EdgeInsets.all(20),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(Icons.monitor_heart_rounded,
                    color: isDark ? Colors.white70 : Colors.black87, size: 20),
                const SizedBox(width: 10),
                const Expanded(
                  child: Text(
                    'QW 安全电脑管家 · 硬件实时监控',
                    style: TextStyle(fontWeight: FontWeight.w700, fontSize: 16),
                  ),
                ),
                IconButton(
                  onPressed: () => Navigator.of(context).pop(),
                  icon: const Icon(Icons.close_rounded, size: 20),
                ),
              ],
            ),
            const SizedBox(height: 4),
            Text(
              '$cpuName${freq > 0 ? ' · ${(freq / 1000).toStringAsFixed(2)} GHz' : ''}'
              '\n$gpuName',
              style: TextStyle(
                fontSize: 12,
                height: 1.5,
                color: isDark ? Colors.white54 : Colors.black54,
              ),
            ),
            const SizedBox(height: 14),
            Row(
              children: [
                _Metric(label: 'CPU 负载', value: '${load.toStringAsFixed(1)}%', color: const Color(0xFF69B7FF)),
                _Metric(label: 'CPU 温度', value: ct > 0 ? '${ct.toStringAsFixed(0)}°C' : '—', color: const Color(0xFFFFB86B)),
                _Metric(label: 'GPU 温度', value: gt > 0 ? '${gt.toStringAsFixed(0)}°C' : '—', color: const Color(0xFFB48CFF)),
                _Metric(label: '内存', value: mt > 0 ? '${mu.toStringAsFixed(1)} / ${mt.toStringAsFixed(1)} GB' : '—', color: const Color(0xFF62D8A5)),
              ],
            ),
            const SizedBox(height: 14),
            Expanded(
              child: Container(
                padding: const EdgeInsets.fromLTRB(12, 12, 12, 8),
                decoration: BoxDecoration(
                  borderRadius: BorderRadius.circular(20),
                  color: isDark
                      ? Colors.white.withValues(alpha: 0.04)
                      : Colors.black.withValues(alpha: 0.03),
                  border: Border.all(
                    color: isDark ? Colors.white12 : Colors.black12,
                  ),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Wrap(
                      spacing: 14,
                      children: const [
                        _Legend(color: Color(0xFF69B7FF), text: 'CPU 负载'),
                        _Legend(color: Color(0xFFFFB86B), text: 'CPU 温度'),
                        _Legend(color: Color(0xFFB48CFF), text: 'GPU 温度'),
                        _Legend(color: Color(0xFF62D8A5), text: '内存占用'),
                      ],
                    ),
                    const SizedBox(height: 6),
                    Expanded(
                      child: CustomPaint(
                        painter: _LinePainter(
                          series: [_cpuLoad, _cpuTemp, _gpuTemp, _mem],
                          colors: const [
                            Color(0xFF69B7FF),
                            Color(0xFFFFB86B),
                            Color(0xFFB48CFF),
                            Color(0xFF62D8A5),
                          ],
                          gridColor: isDark ? Colors.white12 : Colors.black12,
                        ),
                        child: const SizedBox.expand(),
                      ),
                    ),
                  ],
                ),
              ),
            ),
            const SizedBox(height: 10),
            Row(
              children: [
                Text(
                  _error != null
                      ? '读取异常：$_error'
                      : '每秒刷新 · 最近 60 秒 · 曲线为 0–100% 归一化',
                  style: TextStyle(
                    fontSize: 11,
                    color: _error != null
                        ? const Color(0xFFFF7A7A)
                        : (isDark ? Colors.white38 : Colors.black38),
                  ),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}

class _Metric extends StatelessWidget {
  final String label;
  final String value;
  final Color color;
  const _Metric({required this.label, required this.value, required this.color});

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    return Expanded(
      child: Container(
        margin: const EdgeInsets.only(right: 8),
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
        decoration: BoxDecoration(
          borderRadius: BorderRadius.circular(14),
          color: isDark ? Colors.white.withValues(alpha: 0.05) : Colors.black.withValues(alpha: 0.04),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Container(width: 7, height: 7, decoration: BoxDecoration(color: color, shape: BoxShape.circle)),
                const SizedBox(width: 6),
                Text(label, style: TextStyle(fontSize: 11, color: isDark ? Colors.white54 : Colors.black54)),
              ],
            ),
            const SizedBox(height: 5),
            Text(value, style: const TextStyle(fontWeight: FontWeight.w700, fontSize: 15)),
          ],
        ),
      ),
    );
  }
}

class _Legend extends StatelessWidget {
  final Color color;
  final String text;
  const _Legend({required this.color, required this.text});

  @override
  Widget build(BuildContext context) {
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        Container(width: 14, height: 3, decoration: BoxDecoration(color: color, borderRadius: BorderRadius.circular(2))),
        const SizedBox(width: 6),
        Text(text, style: const TextStyle(fontSize: 11)),
      ],
    );
  }
}

class _LinePainter extends CustomPainter {
  final List<List<double>> series;
  final List<Color> colors;
  final Color gridColor;
  _LinePainter({required this.series, required this.colors, required this.gridColor});

  @override
  void paint(Canvas canvas, Size size) {
    final grid = Paint()
      ..color = gridColor
      ..strokeWidth = 1;
    for (var i = 0; i <= 4; i++) {
      final y = size.height / 4 * i;
      canvas.drawLine(Offset(0, y), Offset(size.width, y), grid);
    }
    for (var s = 0; s < series.length; s++) {
      final data = series[s];
      if (data.length < 2) continue;
      final paint = Paint()
        ..color = colors[s]
        ..strokeWidth = 1.8
        ..style = PaintingStyle.stroke;
      final path = Path();
      for (var i = 0; i < data.length; i++) {
        final x = size.width / (data.length - 1) * i;
        final y = size.height -
            (data[i].clamp(0.0, 100.0).toDouble() / 100) * size.height;
        if (i == 0) {
          path.moveTo(x, y);
        } else {
          path.lineTo(x, y);
        }
      }
      canvas.drawPath(path, paint);
    }
  }

  @override
  bool shouldRepaint(covariant _LinePainter old) => true;
}
