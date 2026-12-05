part of '../pages.dart';

// ======================= 系统清理 =======================

class CleanPage extends StatefulWidget {
  const CleanPage({super.key});
  @override
  State<CleanPage> createState() => _CleanPageState();
}

class _CleanPageState extends State<CleanPage> {
  List<Map<String, dynamic>> _items = [];
  final Set<String> _checked = {};
  bool _scanning = false;
  bool _busy = false;
  String? _note;
  String _stage = '正在扫描可清理项';
  final TextEditingController _cleanPath = TextEditingController();
  final ValueNotifier<ScanFxData> _fx = ValueNotifier(
    const ScanFxData(stage: '正在扫描可清理项'),
  );

  @override
  void dispose() {
    _fx.dispose();
    _cleanPath.dispose();
    super.dispose();
  }

  Future<void> _scan() => _cleanScan(mode: 'quick');

  /// 清理扫描统一执行器：三模式 + 后台 isolate + 文件名滚动
  Future<void> _cleanScan({String mode = 'quick', String path = ''}) async {
    if (_scanning) return;
    // 扫描是只读操作，不再要求密码；否则开了严格模式后点“扫描”
    // 只会弹密码框或直接没反应，看起来像按钮坏了。删除前仍会验密。
    setState(() {
      _scanning = true;
      _note = null;
      _stage = mode == 'full'
          ? '全盘清理扫描'
          : mode == 'custom'
              ? '指定位置清理扫描'
              : '快速清理扫描';
    });
    _fx.value = ScanFxData(stage: _stage);

    final future = Isolate.run(() => Api.cleanupScanMode(mode, path));
    final ticker = Timer.periodic(const Duration(milliseconds: 150), (_) {
      if (!mounted) return;
      final d =
          (Api.cleanupProgress()['data'] as Map?)?.cast<String, dynamic>();
      if (d == null) return;
      final files = (d['files'] as num?)?.toInt() ?? 0;
      final bytes = (d['bytes'] as num?)?.toInt() ?? 0;
      // 每发现一类垃圾就先报出来，别让用户盯着「0」等整轮结束
      final cats = ((d['items'] as List?) ?? const []).length;
      final detail = cats > 0
          ? '已发现 $cats 类可清理项 · 已扫 $files 个文件 · ${fmtBytes(bytes)}'
          : '已扫 $files 个文件 · ${fmtBytes(bytes)}';
      // 只更新小部件，不 setState 重建整页
      _fx.value = ScanFxData(
        stage: _stage,
        detail: detail,
        progress: null,
        scanned: files,
        bytes: bytes,
      );
    });

    Map<String, dynamic> res;
    try {
      res = await future;
    } catch (e) {
      // Isolate 里 FFI 抛错时，过去会一直停在扫描动画；现在把错误落到页面上。
      res = {'success': false, 'message': '扫描失败：$e'};
    } finally {
      ticker.cancel();
    }
    if (!mounted) return;
    setState(() {
      _scanning = false;
      final data = res['data'];
      if (res['success'] == true && data is Map) {
        final d = data.cast<String, dynamic>();
        _items = ((d['items'] as List?) ?? const [])
            .whereType<Map>()
            .map((e) => e.cast<String, dynamic>())
            .toList();
        _checked
          ..clear()
          ..addAll(
            _items
                .where((e) => e['default_checked'] == true)
                .map((e) => e['path'].toString()),
          );
        if (_items.isEmpty) _note = '没有发现可清理项';
      } else {
        _items = [];
        _checked.clear();
        _note = res['message']?.toString() ?? '扫描失败，请稍后重试';
      }
    });
  }

  /// 长按“指定位置清理”或路径为空时点击，都走系统目录选择框。
  Future<void> _pickCustom() async {
    if (_scanning) return;
    final p = await Personalize.pickFolder();
    if (p == null || !mounted) return;
    _cleanPath.text = p;
    setState(() {});
    await _cleanScan(mode: 'custom', path: p);
  }

  Future<void> _run({required bool dryRun}) async {
    final paths = _checked.toList();
    if (paths.isEmpty) return;
    if (!dryRun) {
      final ok = await showDialog<bool>(
        context: context,
        builder: (c) => AlertDialog(
          title: Text(I18n.lang == 'en' ? 'Delete these files?' : '确认删除这些文件？'),
          content: Text(
            I18n.lang == 'en'
                ? '${paths.length} items, cannot be undone.'
                : '共 ${paths.length} 项，删除后不可恢复。',
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(c, false),
              child: Text(I18n.lang == 'en' ? 'Cancel' : '取消'),
            ),
            TextButton(
              onPressed: () => Navigator.pop(c, true),
              child: Text(I18n.lang == 'en' ? 'Confirm' : '确认'),
            ),
          ],
        ),
      );
      if (ok != true) return;
      // 密码框要放在最终确认之后：先验密、再让用户犹豫一分钟，
      // 原生层的一次性授权窗口只有 5 秒，删除会被拒绝。
      if (!await strictAuth(context, '清理选中文件')) return;
    }

    setState(() => _busy = true);
    final res = Native.executeCleanup(paths, dryRun: dryRun);
    if (!mounted) return;
    setState(() => _busy = false);
    final data = res['data'];
    if (data is Map) {
      final freed = data['freed_bytes'] ?? 0;
      final n = data['deleted_files'] ?? 0;
      setState(
        () => _note =
            '${dryRun ? 'Dry run' : 'Done'}: $n files / ${fmtBytes(freed as num)}',
      );
      if (!dryRun) _scan();
    } else {
      setState(() => _note = res['message']?.toString());
    }
  }

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final total = _items.fold<num>(
      0,
      (s, e) => s + ((e['size_bytes'] as num?) ?? 0),
    );

    return PageBody(
      children: [
        PageTitle(
          title: I18n.t('clean'),
          subtitle: I18n.lang == 'en'
              ? 'Scan → select → confirm, three steps before deletion'
              : '扫描 → 勾选 → 二次确认，三步才删除',
          trailing: LiquidButton(
            text: '快速清理',
            icon: Icons.bolt_rounded,
            primary: false,
            onTap: _scanning ? null : () => _cleanScan(mode: 'quick'),
          ),
        ),
        const SizedBox(height: 12),
        Row(
          children: [
            LiquidButton(
              text: '全盘清理',
              icon: Icons.storage_rounded,
              primary: false,
              onTap: _scanning ? null : () => _cleanScan(mode: 'full'),
            ),
            const SizedBox(width: 8),
            Expanded(
              child: TextField(
                controller: _cleanPath,
                style: const TextStyle(fontSize: 13),
                decoration: InputDecoration(
                  hintText: '要清理的目录，比如 D:\\Downloads',
                  isDense: true,
                  contentPadding: const EdgeInsets.symmetric(
                    horizontal: 12,
                    vertical: 10,
                  ),
                  border: OutlineInputBorder(
                    borderRadius: BorderRadius.circular(12),
                  ),
                ),
              ),
            ),
            const SizedBox(width: 8),
            LiquidButton(
              text: '指定位置清理',
              icon: Icons.folder_open_rounded,
              primary: false,
              onTap: _scanning
                  ? null
                  : () {
                      final t = _cleanPath.text.trim();
                      if (t.isEmpty) {
                        _pickCustom();
                      } else {
                        _cleanScan(mode: 'custom', path: t);
                      }
                    },
              // 路径框被挡住 / 用户懒得手打路径时，长按直接选目录。
              onLongPress: _scanning ? null : _pickCustom,
            ),
          ],
        ),
        const SizedBox(height: 6),
        Align(
          alignment: Alignment.centerRight,
          child: Text(
            '长按「指定位置清理」可直接选择文件夹',
            style: TextStyle(
              fontSize: 11,
              color: isDark ? Colors.white38 : Colors.black38,
            ),
          ),
        ),
        const SizedBox(height: 10),
        Expanded(
          child: _scanning
              ? Center(child: ScanFxLive(data: _fx, size: 180))
              : _items.isEmpty
                  ? Center(
                      child: Column(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          Icon(
                            Icons.cleaning_services_rounded,
                            size: 46,
                            color: isDark ? Colors.white24 : Colors.black26,
                          ),
                          const SizedBox(height: 12),
                          Text(
                            I18n.t('empty'),
                            style: TextStyle(
                              color: isDark ? Colors.white54 : Colors.black45,
                            ),
                          ),
                          const SizedBox(height: 16),
                          LiquidButton(
                            text: '开始扫描',
                            icon: Icons.search_rounded,
                            onTap: _scanning ? null : _scan,
                          ),
                        ],
                      ),
                    )
                  : ListView.separated(
                      itemCount: _items.length,
                      separatorBuilder: (_, __) => const SizedBox(height: 10),
                      itemBuilder: (context, i) {
                        final it = _items[i];
                        final path = it['path'].toString();
                        final on = _checked.contains(path);
                        return LiquidGlass(
                          padding: const EdgeInsets.symmetric(
                            horizontal: 12,
                            vertical: 8,
                          ),
                          radius: 26,
                          onTap: () => setState(
                            () =>
                                on ? _checked.remove(path) : _checked.add(path),
                          ),
                          child: Row(
                            children: [
                              Checkbox(
                                value: on,
                                onChanged: (v) => setState(
                                  () => v!
                                      ? _checked.add(path)
                                      : _checked.remove(path),
                                ),
                              ),
                              const SizedBox(width: 4),
                              Expanded(
                                child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: [
                                    Row(
                                      children: [
                                        Text(
                                          it['category'].toString(),
                                          style: const TextStyle(
                                            fontSize: 14,
                                            fontWeight: FontWeight.w600,
                                          ),
                                        ),
                                      ],
                                    ),
                                    const SizedBox(height: 3),
                                    Text(
                                      path,
                                      maxLines: 1,
                                      overflow: TextOverflow.ellipsis,
                                      style: TextStyle(
                                        fontSize: 11,
                                        color: isDark
                                            ? Colors.white38
                                            : Colors.black38,
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                              const SizedBox(width: 8),
                              Text(
                                fmtBytes((it['size_bytes'] as num?) ?? 0),
                                style: const TextStyle(
                                  fontSize: 14,
                                  fontWeight: FontWeight.w700,
                                  color: Color(0xFF2F7BFF),
                                ),
                              ),
                            ],
                          ),
                        );
                      },
                    ),
        ),
        const SizedBox(height: 14),
        Row(
          children: [
            ValueListenableBuilder<ScanFxData>(
              valueListenable: _fx,
              builder: (_, fx, __) => Text(
                _scanning
                    ? '已扫 ${fx.scanned} 个文件 · 发现 ${fmtBytes(fx.bytes)}'
                    : '${I18n.t('total')}: ${fmtBytes(total)}',
                style: TextStyle(
                  fontSize: 13,
                  color: isDark ? Colors.white60 : Colors.black54,
                ),
              ),
            ),
            const Spacer(),
            if (_note != null) ...[
              Flexible(
                child: Text(
                  _note!,
                  style: const TextStyle(
                    fontSize: 12,
                    color: Color(0xFF2F7BFF),
                  ),
                  overflow: TextOverflow.ellipsis,
                ),
              ),
              const SizedBox(width: 12),
            ],
            LiquidButton(
              text: I18n.t('preview'),
              icon: Icons.science_rounded,
              primary: false,
              onTap:
                  (_busy || _checked.isEmpty) ? null : () => _run(dryRun: true),
            ),
            const SizedBox(width: 10),
            LiquidButton(
              text: I18n.t('doClean'),
              icon: Icons.cleaning_services_rounded,
              onTap: (_busy || _checked.isEmpty)
                  ? null
                  : () => _run(dryRun: false),
            ),
          ],
        ),
      ],
    );
  }
}
