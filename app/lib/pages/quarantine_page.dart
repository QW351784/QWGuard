part of '../pages.dart';

// ======================= 隔离库 =======================

class QuarantinePage extends StatefulWidget {
  const QuarantinePage({super.key});

  @override
  State<QuarantinePage> createState() => _QuarantinePageState();
}

class _QuarantinePageState extends State<QuarantinePage> {
  List<Map<String, dynamic>> _items = [];
  final Set<String> _sel = {};
  final TextEditingController _search = TextEditingController();
  String _kw = '';

  @override
  void initState() {
    super.initState();
    _load();
  }

  @override
  void dispose() {
    _search.dispose();
    super.dispose();
  }

  Future<void> _load() async {
    final r = Api.quarantineList();
    if (!mounted) return;
    setState(() {
      _items = r['success'] == true && r['data'] is Map
          ? ((r['data']['items'] as List?) ?? const [])
              .map((e) => (e as Map).cast<String, dynamic>())
              .toList()
          : [];
      _sel.removeWhere((id) => !_items.any((i) => i['id'] == id));
    });
  }

  List<Map<String, dynamic>> get _filtered {
    if (_kw.trim().isEmpty) return _items;
    final docs = <AiDoc<Map<String, dynamic>>>[
      for (final i in _items)
        AiDoc<Map<String, dynamic>>(
          value: i,
          title: (i['name'] ?? '未知文件').toString(),
          subtitle: (i['origin'] ?? '').toString(),
        ),
    ];
    return AiSearch.rank(docs, _kw).map((d) => d.value).toList();
  }

  void _toast(String msg) {
    if (msg.isEmpty) return;
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(msg)));
  }

  Future<void> _restore(String id) async {
    if (!await strictAuth(context, '从隔离库恢复文件')) return;
    final r = Api.quarantineRestore(id);
    await _load();
    if (mounted) {
      _toast(
        r['success'] == true
            ? '已恢复：${r['data']['restored_to'] ?? ''}'
            : (r['message']?.toString() ?? '恢复失败'),
      );
    }
  }

  Future<void> _delete(String id) async {
    if (!await strictAuth(context, '彻底删除隔离文件')) return;
    final r = Api.quarantineDelete(id);
    await _load();
    if (mounted)
      _toast(
        r['success'] == true ? '已彻底删除' : (r['message']?.toString() ?? '删除失败'),
      );
  }

  Future<void> _clear() async {
    if (_items.isEmpty) return;
    final ok = await showDialog<bool>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.delete_sweep_rounded,
        title: '清空隔离库',
        body: '清空后无法恢复。\n\n'
            '共 ${_items.length} 项，${fmtBytes(_total)}。确定清空？',
        okText: '清空',
        cancelText: '取消',
      ),
    );
    if (ok != true) return;
    if (!await strictAuth(context, '清空隔离库')) return;
    final r = Api.quarantineClear();
    await _load();
    if (mounted) _toast(r['success'] == true ? '隔离库已清空' : '清空失败');
  }

  int get _total =>
      _items.fold(0, (a, b) => a + ((b['size'] as num?)?.toInt() ?? 0));

  String fmtEpochTime(num? t) {
    if (t == null || t == 0) return '';
    final d = DateTime.fromMillisecondsSinceEpoch(t.toInt() * 1000);
    String two(int v) => v.toString().padLeft(2, '0');
    return '${d.year}-${two(d.month)}-${two(d.day)} ${two(d.hour)}:${two(d.minute)}';
  }

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final list = _filtered;

    return PageBody(
      children: [
          PageTitle(title: '隔离库', subtitle: '查到的威胁存放在这里，不会自动删除，可以随时恢复'),
          const SizedBox(height: 12),
          Row(
            children: [
              Expanded(
                child: Container(
                  height: 38,
                  padding: const EdgeInsets.symmetric(horizontal: 12),
                  decoration: BoxDecoration(
                    borderRadius: BorderRadius.circular(12),
                    color: isDark
                        ? Colors.white.withValues(alpha: 0.06)
                        : Colors.black.withValues(alpha: 0.04),
                  ),
                  child: Row(
                    children: [
                      Icon(
                        Icons.search_rounded,
                        size: 17,
                        color: isDark ? Colors.white38 : Colors.black38,
                      ),
                      const SizedBox(width: 8),
                      Expanded(
                        child: TextField(
                          controller: _search,
                          decoration: const InputDecoration(
                            hintText: 'AI 搜索：文件名 / 原路径 / 病毒名',
                            border: InputBorder.none,
                            isDense: true,
                          ),
                          style: const TextStyle(fontSize: 12),
                          onChanged: (v) => setState(() => _kw = v),
                        ),
                      ),
                      if (_kw.isNotEmpty)
                        InkWell(
                          onTap: () {
                            _search.clear();
                            setState(() => _kw = '');
                          },
                          child: const Icon(Icons.close_rounded, size: 15),
                        ),
                    ],
                  ),
                ),
              ),
              const SizedBox(width: 10),
              Text(
                '${_items.length} 项 · ${fmtBytes(_total)}',
                style: TextStyle(
                  fontSize: 11.5,
                  color: isDark ? Colors.white54 : Colors.black54,
                ),
              ),
              const SizedBox(width: 8),
              IconButton(
                tooltip: '刷新',
                onPressed: _load,
                icon: const Icon(Icons.refresh_rounded, size: 18),
              ),
            ],
          ),
          const SizedBox(height: 10),
          Row(
            children: [
              TextButton(
                onPressed: () => setState(() {
                  final ids = list.map((e) => e['id'].toString()).toSet();
                  if (_sel.containsAll(ids) && ids.isNotEmpty) {
                    _sel.removeAll(ids);
                  } else {
                    _sel.addAll(ids);
                  }
                }),
                child: Text(_sel.isEmpty ? '全选' : '反选'),
              ),
              TextButton(
                onPressed: _sel.isEmpty
                    ? null
                    : () async {
                        if (!await strictAuth(context, '删除选中的隔离文件')) return;
                        for (final id in _sel.toList()) {
                          Api.quarantineDelete(id);
                        }
                        await _load();
                        if (mounted) _toast('已删除选中的 ${_sel.length} 项');
                      },
                child: const Text('删除选中'),
              ),
              const Spacer(),
              TextButton(
                onPressed: _items.isEmpty ? null : _clear,
                child: const Text(
                  '清除全部',
                  style: TextStyle(color: Colors.redAccent),
                ),
              ),
            ],
          ),
          const SizedBox(height: 4),
          Expanded(
            child: list.isEmpty
                ? Center(
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        Icon(
                          Icons.inbox_rounded,
                          size: 38,
                          color: isDark ? Colors.white24 : Colors.black26,
                        ),
                        const SizedBox(height: 10),
                        Text(
                          '隔离库是空的',
                          style: TextStyle(
                            fontSize: 12.5,
                            color: isDark ? Colors.white38 : Colors.black45,
                          ),
                        ),
                        const SizedBox(height: 4),
                        Text(
                          '查到病毒后会自动收进来，原目录里就看不到那个文件了',
                          style: TextStyle(
                            fontSize: 10.5,
                            color: isDark ? Colors.white24 : Colors.black26,
                          ),
                        ),
                      ],
                    ),
                  )
                : ListView.separated(
                    itemCount: list.length,
                    separatorBuilder: (_, __) => SizedBox(height: 8),
                    itemBuilder: (ctx, i) {
                      final it = list[i];
                      final id = it['id'].toString();
                      final checked = _sel.contains(id);
                      return LiquidGlass(
                        radius: 20,
                        padding: const EdgeInsets.symmetric(
                          horizontal: 12,
                          vertical: 10,
                        ),
                        child: Row(
                          children: [
                            Checkbox(
                              value: checked,
                              visualDensity: VisualDensity.compact,
                              onChanged: (v) => setState(() {
                                if (v == true) {
                                  _sel.add(id);
                                } else {
                                  _sel.remove(id);
                                }
                              }),
                            ),
                            const SizedBox(width: 2),
                            Expanded(
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  Text(
                                    '${it['name'] ?? ''}',
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: const TextStyle(
                                      fontSize: 12.5,
                                      fontWeight: FontWeight.w600,
                                    ),
                                  ),
                                  const SizedBox(height: 2),
                                  Text(
                                    '${it['origin'] ?? ''}',
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: TextStyle(
                                      fontSize: 10,
                                      color: isDark
                                          ? Colors.white38
                                          : Colors.black45,
                                    ),
                                  ),
                                  const SizedBox(height: 2),
                                  Text(
                                    '${fmtBytes((it['size'] as num?)?.toInt() ?? 0)} · ${fmtEpochTime(it['time'] as num?)} · ${it['engine'] ?? ''}',
                                    style: TextStyle(
                                      fontSize: 9.5,
                                      color: isDark
                                          ? Colors.white24
                                          : Colors.black38,
                                    ),
                                  ),
                                ],
                              ),
                            ),
                            TextButton(
                              onPressed: () => _restore(id),
                              child: const Text(
                                '恢复',
                                style: TextStyle(fontSize: 12),
                              ),
                            ),
                            TextButton(
                              onPressed: () => _delete(id),
                              child: const Text(
                                '清除',
                                style: TextStyle(
                                  fontSize: 12,
                                  color: Colors.redAccent,
                                ),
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
