part of '../pages.dart';

// ======================= 病毒查杀 =======================

class ScanPage extends StatefulWidget {
  const ScanPage({super.key});
  @override
  State<ScanPage> createState() => _ScanPageState();
}

class _ScanPageState extends State<ScanPage> {
  final _pathCtrl = TextEditingController();

  final List<Map<String, dynamic>> _results = [];
  bool _busy = false;
  int _wlCount = 0;
  Map<String, dynamic> _rules = {};
  Map<String, dynamic> _pyas = {};
  // 扫描动效的实时数据（每次轮询刷新）
  String _stage = '正在启动查杀引擎';
  final ValueNotifier<ScanFxData> _fx = ValueNotifier(
    const ScanFxData(stage: '正在启动查杀引擎'),
  );

  @override
  void initState() {
    super.initState();
    _loadWl();
    _loadRules();
  }

  void _loadRules() {
    final r = Api.rulesStatus();
    final d = r['data'];
    if (d is Map && mounted) {
      setState(() => _rules = Map<String, dynamic>.from(d));
    }
    final p = Api.pyasRulesStatus();
    if (p['success'] == true && p['data'] is Map && mounted) {
      setState(() => _pyas = Map<String, dynamic>.from(p['data'] as Map));
    }
  }

  void _loadWl() {
    final r = Api.whitelist();
    if (r['success'] == true && r['data'] is Map) {
      _wlCount = ((r['data']['items'] as List?) ?? const []).length;
    }
    if (mounted) setState(() {});
  }

  Future<void> _wl(bool add) async {
    final p = _pathCtrl.text.trim();
    if (p.isEmpty) return;
    if (!await strictAuth(context, add ? '添加信任文件' : '移除信任文件')) return;
    final r = add ? Api.whitelistAdd(p) : Api.whitelistRemove(p);
    if (!mounted) return;
    setState(() {
      _wlCount = ((r['data'] is Map ? r['data']['count'] : _wlCount) as num?)
              ?.toInt() ??
          _wlCount;
    });
    ScaffoldMessenger.of(context)
        .showSnackBar(SnackBar(content: Text(r['message']?.toString() ?? '')));
  }

  @override
  void dispose() {
    _fx.dispose();
    _pathCtrl.dispose();
    super.dispose();
  }

  Future<void> _runScan(
    Future<Map<String, dynamic>> Function() task,
    String stage,
  ) async {
    if (_busy) return;
    // 查杀是只读操作，不再要求密码；否则开了严格模式点“快速扫描”
    // 只会弹密码框或没反应。隔离/删除仍然会验密。
    setState(() {
      _busy = true;
      _results.clear();
      _stage = stage;
    });
    _fx.value = ScanFxData(stage: stage, progress: 0);

    final future = task();
    var last = '';
    final recent = <String>[];
    final ticker = Timer.periodic(const Duration(milliseconds: 150), (_) {
      if (!mounted) return;
      final d =
          (Native.scanProgress()['data'] as Map?)?.cast<String, dynamic>();
      if (d == null) return;
      final cur = d['current']?.toString() ?? '';
      final total = (d['total'] as num?)?.toInt() ?? 0;
      final done = (d['done'] as num?)?.toInt() ?? 0;
      // 流式扫描没有总数，就别假造百分比
      final progress = total > 0 ? done / total : null;
      final hits = (d['hits'] as num?)?.toInt() ?? 0;
      final scope = d['scope']?.toString() ?? '';
      var stageText = scope.isNotEmpty ? '$scope中' : _stage;
      final found = (d['found'] as List?) ?? const [];
      if (found.isNotEmpty) {
        stageText = '$scope中 · 已发现 ${found.length} 项';
        recent
          ..clear()
          ..addAll(
            found
                .map((e) => ((e as Map)['file'] ?? '').toString())
                .where((e) => e.isNotEmpty)
                .toList()
                .reversed
                .take(7),
          );
      }
      final cloud = (d['cloud'] as Map?)?.cast<String, dynamic>();
      if (cloud != null &&
          cloud['running'] == true &&
          ((cloud['total'] as num?)?.toInt() ?? 0) > 0) {
        final cd = (cloud['done'] as num?)?.toInt() ?? 0;
        final ct = (cloud['total'] as num?)?.toInt() ?? 0;
        final ch = (cloud['hits'] as num?)?.toInt() ?? 0;
        stageText = '云查杀 $cd/$ct${ch > 0 ? " · 命中 $ch" : ""}';
      }
      if (cur.isNotEmpty && cur != last) {
        last = cur;
        recent.add(cur);
        if (recent.length > 7) recent.removeAt(0);
      }
      // 只让 ScanFx 重建，整页列表/按钮不动
      _fx.value = ScanFxData(
        stage: stageText,
        recent: recent,
        progress: progress,
        hits: hits,
        scanned: done,
      );
    });

    Map<String, dynamic> r;
    try {
      r = await future;
    } catch (e) {
      // Isolate / FFI 异常时不要让按钮永远卡在“扫描中”。
      r = {'success': false, 'message': '扫描失败：$e'};
    } finally {
      ticker.cancel();
    }
    if (!mounted) return;

    if (r['success'] == true && r['data'] is Map) {
      final d = (r['data'] as Map).cast<String, dynamic>();
      final list = ((d['engines'] as List?) ?? const [])
          .map((e) => (e as Map).cast<String, dynamic>())
          .toList();
      final files = (d['files'] as num?)?.toInt() ?? 0;
      final scope = d['scope']?.toString() ?? stage;
      final threats = list
          .expand((m) => (m['threats'] as List?) ?? const <dynamic>[])
          .toList();
      final infected = d['infected'] == true;
      final canceled = d['canceled'] == true;
      final behaviors = ((d['behaviors'] as List?) ?? const [])
          .map((e) => (e as Map).cast<String, dynamic>())
          .toList();
      setState(() {
        if (list.isEmpty) {
          _results.add({
            'engine': 'QW 安全电脑管家 · 查杀引擎',
            'ok': true,
            'message': d['empty'] == true ? '没有可扫描的文件' : '已跳过（白名单）',
            'infected': false,
            'threats': const [],
          });
        } else {
          _results.add({
            'engine': 'QW 安全电脑管家 · 查杀引擎',
            'ok': true,
            'message': '$scope · 扫描 $files 个文件'
                '${canceled ? " · 已中止" : ""}'
                '${infected ? " · 发现 ${threats.length} 项威胁" : " · 未发现威胁"}',
            'infected': infected,
            'threats': threats,
          });
        }
        _busy = false;
      });
      if (infected && !canceled) {
        await _handleThreats(scope, threats);
      }
      if (behaviors.isNotEmpty && !canceled) {
        await _showBehaviors(behaviors);
      }
      return;
    }

    setState(() {
      _busy = false;
      _results.add({
        'engine': 'QW 安全电脑管家 · 查杀引擎',
        'ok': false,
        'message': r['message']?.toString() ?? '失败',
        'infected': false,
        'threats': const [],
      });
    });
  }

  Future<void> _showBehaviors(List<Map<String, dynamic>> items) async {
    await showDialog<void>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.rule_rounded,
        title: 'PYAS 行为审计',
        body: '命中 ${items.length} 条进程行为。这里只报告，不自动结束进程；'
            '确认可疑后请手动处理，避免误杀系统进程。',
        okText: '知道了',
        child: SizedBox(
          height: 280,
          width: 380,
          child: ListView.separated(
            itemCount: items.length,
            separatorBuilder: (_, __) => const SizedBox(height: 8),
            itemBuilder: (context, i) {
              final b = items[i];
              final kill = b['kill'] == true;
              return Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Icon(
                    kill ? Icons.dangerous_rounded : Icons.info_rounded,
                    size: 18,
                    color: kill ? Colors.redAccent : const Color(0xFF2F7BFF),
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          '${b['rule']}  ·  PID ${b['pid']}',
                          style: const TextStyle(
                            fontSize: 12,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                        const SizedBox(height: 2),
                        Text(
                          '${b['process']}  ${b['command']}',
                          maxLines: 2,
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(fontSize: 10.5),
                        ),
                      ],
                    ),
                  ),
                ],
              );
            },
          ),
        ),
      ),
    );
  }

  Future<void> _scanQuick() =>
      _runScan(() => Isolate.run(() => Api.scanByMode('quick', '')), '快速扫描');

  Future<void> _scanFull() =>
      _runScan(() => Isolate.run(() => Api.scanByMode('full', '')), '全盘扫描');

  Future<void> _scanUsb() =>
      _runScan(() => Isolate.run(() => Api.scanByMode('usb', '')), 'U 盘扫描');

  Future<void> _scanCustom() async {
    final t = _pathCtrl.text.trim();
    if (t.isEmpty) return;
    await _runScan(
      () => Isolate.run(() => Api.scanByMode('custom', t)),
      '指定位置扫描',
    );
  }

  Future<void> _cancelScan() async {
    if (!await strictAuth(context, '停止查杀')) return;
    Api.scanCancel();
    if (mounted) {
      _fx.value = ScanFxData(stage: '正在停止…');
    }
  }

  Widget _rulesCard() {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final hashes = (_rules['hashes'] as num?)?.toInt() ?? 0;
    final names = (_rules['names'] as num?)?.toInt() ?? 0;
    final yara = _rules['yara'] == true;
    final pyas = (_pyas['process_rules'] as num?)?.toInt() ?? 0;
    return LiquidGlass(
      radius: 26,
      padding: const EdgeInsets.all(14),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              const Icon(Icons.dataset_rounded, size: 18),
              const SizedBox(width: 8),
              const Text(
                'QW 引擎 · 病毒库',
                style: TextStyle(fontSize: 13, fontWeight: FontWeight.w600),
              ),
              const Spacer(),
              TextButton.icon(
                onPressed: _loadRules,
                icon: const Icon(Icons.refresh_rounded, size: 16),
                label: const Text('刷新', style: TextStyle(fontSize: 12)),
              ),
            ],
          ),
          Text(
            '哈希 $hashes 条 · 文件名规则 $names 条 · 内置 YARA ${yara ? '就绪' : '缺失'} · PYAS 进程规则 $pyas 条',
            style: TextStyle(
              fontSize: 11.5,
              color: isDark ? Colors.white54 : Colors.black54,
            ),
          ),
          const SizedBox(height: 8),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              FilledButton.tonalIcon(
                onPressed: _importHashes,
                icon: const Icon(Icons.file_open_rounded, size: 16),
                label: const Text('导入哈希文件', style: TextStyle(fontSize: 12)),
              ),
              FilledButton.tonalIcon(
                onPressed: _auditNow,
                icon: const Icon(Icons.rule_rounded, size: 16),
                label: const Text('PYAS 行为审计', style: TextStyle(fontSize: 12)),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Future<void> _auditNow() async {
    final r = Api.pyasAudit();
    if (!mounted) return;
    if (r['success'] != true || r['data'] is! Map) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(r['message']?.toString() ?? '审计失败')),
      );
      return;
    }
    final d = (r['data'] as Map).cast<String, dynamic>();
    final hits = ((d['hits'] as List?) ?? const [])
        .map((e) => (e as Map).cast<String, dynamic>())
        .toList();
    if (hits.isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(d['message']?.toString() ?? '没有命中')),
      );
      return;
    }
    await _showBehaviors(hits);
  }

  Future<void> _importHashes() async {
    if (!await strictAuth(context, '导入病毒哈希库')) return;
    final ctrl = TextEditingController();
    final path = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('导入哈希文件', style: TextStyle(fontSize: 16)),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text(
              '选一个 txt，一行一个 SHA-256（64 位十六进制），# 开头是注释',
              style: TextStyle(fontSize: 12),
            ),
            const SizedBox(height: 10),
            TextField(
              controller: ctrl,
              decoration: const InputDecoration(
                hintText: r'C:\Users\me\hashes.txt',
                isDense: true,
              ),
            ),
          ],
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx),
            child: const Text('取消'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, ctrl.text.trim()),
            child: const Text('导入'),
          ),
        ],
      ),
    );
    if (path == null || path.isEmpty) return;
    final r = Api.rulesImport(path);
    if (r['success'] == true) {
      final a = (r['data']?['added'] as num?)?.toInt() ?? 0;
      final t = (r['data']?['total'] as num?)?.toInt() ?? 0;
      _toastScan('已导入：新增 $a 条，库内共 $t 条');
    } else {
      _toastScan(r['message']?.toString() ?? '导入失败');
    }
    _loadRules();
  }

  void _toastScan(String m) {
    if (m.isEmpty) return;
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(m)));
  }

  Future<void> _handleThreats(String scope, List<dynamic> threats) async {
    // 取第一条命中记录里的真实文件路径（"路径 · 描述"），拿它去隔离/弹窗
    var target = scope;
    if (threats.isNotEmpty) {
      final s0 = threats.first.toString();
      final i = s0.indexOf(' · ');
      if (i > 0) target = s0.substring(0, i);
    }
    if (!mounted) return;
    if (!_results.any((r) => r['infected'] == true)) return;

    final sec = Api.securitySettings();
    final action = (sec['success'] == true && sec['data'] is Map)
        ? (sec['data']['virus_action']?.toString() ?? 'ask')
        : 'ask';

    if (action == 'record') {
      _toastScan('已记录这条威胁，没有动文件');
      return;
    }
    if (action == 'auto') {
      if (!await strictAuth(context, '将威胁移入隔离库')) {
        _toastScan('严格模式：已取消自动隔离');
        return;
      }
      final r = Api.quarantineAdd(target, 'multi', '查杀命中，自动隔离');
      _toastScan(
        r['success'] == true
            ? '已自动移入隔离库，原目录里看不到它了'
            : (r['message']?.toString() ?? '隔离失败'),
      );
      return;
    }
    await _virusDialog(target);
  }

  /// 发现病毒的弹窗：立即处理 / 展开详情（仅允许一次、加信任区）
  Future<void> _virusDialog(String target) async {
    var expanded = false;
    final act = await showDialog<String>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setS) => Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 430),
            child: LiquidGlass(
              radius: 30,
              padding: const EdgeInsets.all(24),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      const Icon(
                        Icons.gpp_maybe_rounded,
                        color: Colors.redAccent,
                        size: 26,
                      ),
                      const SizedBox(width: 10),
                      const Expanded(
                        child: Text(
                          '发现威胁',
                          style: TextStyle(
                            fontSize: 18,
                            fontWeight: FontWeight.w800,
                          ),
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 12),
                  Text(
                    target,
                    maxLines: 2,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(fontSize: 11.5),
                  ),
                  const SizedBox(height: 6),
                  Wrap(
                    spacing: 6,
                    runSpacing: 4,
                    children: [
                      for (final r in _results.where(
                        (e) => e['infected'] == true,
                      ))
                        Chip(
                          label: Text(
                            '${r['engine']}',
                            style: const TextStyle(fontSize: 10),
                          ),
                          visualDensity: VisualDensity.compact,
                        ),
                    ],
                  ),
                  const SizedBox(height: 8),
                  InkWell(
                    onTap: () => setS(() => expanded = !expanded),
                    child: Row(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        Text(
                          expanded ? '收起详情' : '展开详情',
                          style: const TextStyle(fontSize: 11.5),
                        ),
                        Icon(
                          expanded
                              ? Icons.expand_less_rounded
                              : Icons.expand_more_rounded,
                          size: 16,
                        ),
                      ],
                    ),
                  ),
                  if (expanded)
                    Padding(
                      padding: const EdgeInsets.only(top: 10),
                      child: Column(
                        children: [
                          _wideBtn(
                            '仅允许这一次',
                            Icons.check_rounded,
                            () => Navigator.of(ctx).pop('once'),
                          ),
                          const SizedBox(height: 8),
                          _wideBtn(
                            '把这个文件放进信任区（以后不再扫它）',
                            Icons.shield_rounded,
                            () => Navigator.of(ctx).pop('trust'),
                          ),
                        ],
                      ),
                    ),
                  const SizedBox(height: 18),
                  Row(
                    mainAxisAlignment: MainAxisAlignment.end,
                    children: [
                      TextButton(
                        onPressed: () => Navigator.of(ctx).pop('later'),
                        child: const Text('稍后'),
                      ),
                      const SizedBox(width: 8),
                      LiquidButton(
                        text: '立即处理',
                        icon: Icons.security_rounded,
                        onTap: () => Navigator.of(ctx).pop('handle'),
                      ),
                    ],
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );

    if (!mounted) return;
    switch (act) {
      case 'handle':
        if (!await strictAuth(context, '将威胁移入隔离库')) break;
        final r = Api.quarantineAdd(target, 'multi', '用户选择立即处理');
        _toastScan(
          r['success'] == true
              ? '已移入隔离库，原目录里看不到它了，要还原去隔离库点恢复'
              : (r['message']?.toString() ?? '处理失败'),
        );
        break;
      case 'once':
        _toastScan('已放行这一次');
        break;
      case 'trust':
        if (!await strictAuth(context, '加入信任区')) break;
        Api.whitelistAdd(target);
        _toastScan('已加入信任区，以后不再扫它');
        break;
      default:
        break;
    }
  }

  Widget _wideBtn(String text, IconData icon, VoidCallback onTap) {
    return InkWell(
      onTap: onTap,
      borderRadius: BorderRadius.circular(10),
      child: Container(
        width: double.infinity,
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
        decoration: BoxDecoration(
          borderRadius: BorderRadius.circular(10),
          border: Border.all(color: Colors.white.withValues(alpha: 0.12)),
        ),
        child: Row(
          children: [
            Icon(icon, size: 16),
            const SizedBox(width: 8),
            Expanded(child: Text(text, style: const TextStyle(fontSize: 12))),
          ],
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    return PageBody(
      children: [
        PageTitle(
          title: I18n.t('scan'),
          subtitle: I18n.lang == 'en'
              ? 'Built-in engines scan, external tools launch in one click'
              : '内置引擎扫描，也可调用外部工具',
        ),
        const SizedBox(height: 16),
        LiquidGlass(
          padding: const EdgeInsets.all(16),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text(
                'QW 安全电脑管家 · 查杀引擎',
                style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700),
              ),
              const SizedBox(height: 6),
              Text(
                '四个引擎：特征库、启发式、Defender、YARA。均为内置，不依赖外部安装。',
                style: TextStyle(fontSize: 11, color: Colors.grey.shade600),
              ),
              const SizedBox(height: 10),
              _rulesCard(),
              const SizedBox(height: 14),
              Text(
                I18n.t('path'),
                style: const TextStyle(
                  fontSize: 13,
                  fontWeight: FontWeight.w600,
                ),
              ),
              const SizedBox(height: 8),
              TextField(
                controller: _pathCtrl,
                decoration: InputDecoration(
                  hintText: I18n.lang == 'en'
                      ? 'e.g. C:\\Users\\me\\Downloads'
                      : '例如 C:\\Users\\me\\Downloads',
                  isDense: true,
                  border: OutlineInputBorder(
                    borderRadius: BorderRadius.circular(12),
                  ),
                ),
              ),
              const SizedBox(height: 14),
              Row(
                children: [
                  Text(
                    '${I18n.t('whitelist')} ($_wlCount)',
                    style: const TextStyle(
                      fontSize: 13,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                  const SizedBox(width: 10),
                  LiquidButton(
                    text: I18n.t('add'),
                    icon: Icons.playlist_add_rounded,
                    primary: false,
                    onTap: () {
                      _wl(true);
                    },
                  ),
                  const SizedBox(width: 8),
                  LiquidButton(
                    text: I18n.t('remove'),
                    icon: Icons.playlist_remove_rounded,
                    primary: false,
                    onTap: () {
                      _wl(false);
                    },
                  ),
                  const Spacer(),
                  Text(
                    I18n.t('external'),
                    style: const TextStyle(
                      fontSize: 13,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 12),
              Row(
                children: [
                  LiquidButton(
                    text: '快速扫描',
                    icon: Icons.bolt_rounded,
                    onTap: _busy ? null : _scanQuick,
                  ),
                  const SizedBox(width: 8),
                  LiquidButton(
                    text: '全盘扫描',
                    icon: Icons.storage_rounded,
                    primary: false,
                    onTap: _busy ? null : _scanFull,
                  ),
                  const SizedBox(width: 8),
                  LiquidButton(
                    text: 'U 盘扫描',
                    icon: Icons.usb_rounded,
                    primary: false,
                    onTap: _busy ? null : _scanUsb,
                  ),
                  const SizedBox(width: 8),
                  LiquidButton(
                    text: '指定位置扫描',
                    icon: Icons.folder_open_rounded,
                    primary: false,
                    onTap: _busy ? null : _scanCustom,
                  ),
                  const Spacer(),
                  if (_busy)
                    LiquidButton(
                      text: '停止',
                      icon: Icons.stop_circle_rounded,
                      primary: false,
                      onTap: () {
                        _cancelScan();
                      },
                    ),
                ],
              ),
              const SizedBox(height: 10),

              // 只留内置引擎：火绒离不开它的服务和驱动，PYAS 已并进来，外挂按钮只会点出「没检测到」。
            ],
          ),
        ),
        const SizedBox(height: 14),
        Expanded(
          child: _busy
              ? Center(
                  // 页面上下都排满时给的高度不够，雷达会被直接裁掉一半。
                  // scaleDown 让它按可用高度等比缩小，永远完整显示。
                  child: FittedBox(
                    fit: BoxFit.scaleDown,
                    child: ScanFxLive(data: _fx),
                  ),
                )
              : _results.isEmpty
                  ? Center(
                      child: Text(
                        I18n.t('empty'),
                        style: TextStyle(
                          color: isDark ? Colors.white54 : Colors.black45,
                        ),
                      ),
                    )
                  : ListView.separated(
                      itemCount: _results.length,
                      separatorBuilder: (_, __) => const SizedBox(height: 10),
                      itemBuilder: (context, i) {
                        final r = _results[i];
                        final ok = r['ok'] == true;
                        final infected = r['infected'] == true;
                        final color = !ok
                            ? Colors.orange
                            : (infected
                                ? const Color(0xFFFF453A)
                                : const Color(0xFF34C759));
                        return LiquidGlass(
                          padding: const EdgeInsets.all(14),
                          radius: 26,
                          child: Row(
                            children: [
                              Icon(
                                infected
                                    ? Icons.warning_rounded
                                    : (ok
                                        ? Icons.verified_rounded
                                        : Icons.info_rounded),
                                color: color,
                                size: 22,
                              ),
                              const SizedBox(width: 12),
                              Expanded(
                                child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: [
                                    Text(
                                      r['engine'].toString(),
                                      style: const TextStyle(
                                        fontSize: 14,
                                        fontWeight: FontWeight.w600,
                                      ),
                                    ),
                                    const SizedBox(height: 3),
                                    Text(
                                      ok
                                          ? (infected
                                              ? (I18n.lang == 'en'
                                                  ? 'Threat found'
                                                  : '发现威胁')
                                              : (I18n.lang == 'en'
                                                  ? 'No threat'
                                                  : '未发现威胁'))
                                          : r['message'].toString(),
                                      style: TextStyle(
                                        fontSize: 12,
                                        color: isDark
                                            ? Colors.white54
                                            : Colors.black54,
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                            ],
                          ),
                        );
                      },
                    ),
        ),
      ],
    );
  }
}
