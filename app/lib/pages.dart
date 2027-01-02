import 'dart:async';
import 'dart:convert';
import 'dart:isolate';
import 'dart:io';
import 'dart:typed_data';

import 'package:desktop_drop/desktop_drop.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_acrylic/flutter_acrylic.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'ai_search.dart';
import 'api.dart';
import 'bridge.dart';
import 'desktop_monitor.dart';
import 'state.dart';
import 'i18n.dart';
import 'harmony_slider.dart';
import 'magnetic_card.dart';
import 'scan_fx.dart';
import 'theme.dart';
import 'treemap.dart';
import 'update_util.dart';

String _num0(dynamic v) {
  final n = (v as num?)?.toDouble() ?? 0;
  return n.toStringAsFixed(0);
}

/// 设置页要读的几组原生配置一次性在后台 isolate 里取完。
/// 这些 FFI 调用在 Windows 上可能被注册表/磁盘/驱动枚举卡住几百毫秒，
/// 以前直接在 UI isolate 里串行调用，切到设置页就会整窗「未响应」。
Map<String, dynamic> _settingsBundleTask() {
  return {
    'cfg': Api.settings(),
    'wl': Api.whitelist(),
    'cpu': Api.cpuProfile(),
    'sec': Api.securitySettings(),
    'gpu': Api.gpu(),
  };
}

Map<String, dynamic> _rulesStatusTask() => Api.rulesStatus();
Map<String, dynamic> _whitelistTask() => Api.whitelist();

/// 首页那一屏的计数：病毒库条数 + 隔离区条数。
/// 这两个 FFI 在 Windows 上要扫目录/读配置，放 UI isolate 会让首页首帧卡住。
Map<String, dynamic> _homeCountsTask() => {
      'rules': Api.rulesStatus(),
      'quarantine': Api.quarantineList(),
    };

/// 作者二维码：点一下放大，可双指/滚轮缩放。
void _showQr(BuildContext context) {
  showDialog<void>(
    context: context,
    barrierColor: Colors.black.withOpacity(0.72),
    builder: (_) => Dialog(
      backgroundColor: Colors.transparent,
      insetPadding: const EdgeInsets.all(24),
      child: GestureDetector(
        onTap: () => Navigator.of(context).maybePop(),
        child: InteractiveViewer(
          minScale: 0.8,
          maxScale: 5,
          child: ClipRRect(
            borderRadius: BorderRadius.circular(18),
            child: Image.asset('assets/donate_qr.png'),
          ),
        ),
      ),
    ),
  );
}

String _size(num bytes) {
  if (bytes < 1024) return '${bytes.toInt()} B';
  if (bytes < 1024 * 1024) return '${(bytes / 1024).toStringAsFixed(1)} KB';
  if (bytes < 1024 * 1024 * 1024)
    return '${(bytes / 1024 / 1024).toStringAsFixed(1)} MB';
  return '${(bytes / 1024 / 1024 / 1024).toStringAsFixed(2)} GB';
}

/// 全局密码验证框：设置页、隔离库、查杀页共用一个，避免每页各写一套。
Future<bool> askPasswordFor(BuildContext context, String action) async {
  final ctrl = TextEditingController();
  var err = '';
  final ok = await showDialog<bool>(
    context: context,
    builder: (ctx) => StatefulBuilder(
      builder: (ctx, setS) => QDialog(
        icon: Icons.lock_rounded,
        title: I18n.t('mAuthTitle'),
        body: I18n.ts('mAuthBody', {'action': action, 'err': err.isEmpty ? '' : '\n$err'}),
        okText: I18n.t('mVerify'),
        cancelText: I18n.t('mCancel'),
        child: TextField(
          controller: ctrl,
          obscureText: true,
          autofocus: true,
          decoration: InputDecoration(
            hintText: I18n.t('pAuthHintLong'),
            isDense: true,
          ),
        ),
        onOk: () {
          final r = Api.passwordVerify(ctrl.text);
          if (r['success'] == true) {
            Navigator.of(ctx).pop(true);
          } else {
            setS(() => err = r['message']?.toString() ?? I18n.t('mPwdWrong'));
          }
        },
      ),
    ),
  );
  ctrl.dispose();
  return ok == true;
}

/// 严格模式：密码保护开着且严格模式打开时，每个敏感动作单独验一次密码。
/// 没开密码保护时直接放行（此时严格模式开关本身是灰的）。
Future<bool> strictAuth(BuildContext context, String action) async {
  if (!context.mounted) return false;
  final r = Api.securitySettings();
  final d = (r['success'] == true && r['data'] is Map)
      ? (r['data'] as Map).cast<String, dynamic>()
      : null;
  if (d == null) {
    // 配置读不到时不能直接放行，否则删掉/写坏 config.json 就能绕过严格模式。
    // 退一步只信 pwd.json：只要密码凭据还在，就按最严格处理。
    final ps = Api.passwordState();
    final hasPwd = ps['success'] == true &&
        ps['data'] is Map &&
        (ps['data'] as Map)['has_password'] == true;
    if (!hasPwd) {
      // 连密码状态都读不到，说明原生层已经异常；这时同样不放行。
      final psOk = ps['success'] == true && ps['data'] is Map;
      if (!psOk) {
        if (context.mounted) {
          ScaffoldMessenger.of(context).showSnackBar(
            SnackBar(content: Text(I18n.t('pSecReadFail'))),
          );
        }
        return false;
      }
      return true;
    }
    return askPasswordFor(context, I18n.ts('pAuthStrict', {'action': action}));
  }
  final active = d['pwd_enabled'] == true && d['strict_mode'] != false;
  if (!active) return true;
  return askPasswordFor(context, action);
}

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
        if (_data == null) _error = I18n.ts('pHwFail', {'e': '$e'});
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
          _error = I18n.t('pHwEmpty');
        } else {
          cacheJson = jsonEncode(_data);
        }
      } else {
        final msg = res['message']?.toString().trim() ?? '';
        if (_data == null) {
          _error = msg.isEmpty
              ? I18n.ts('pHwFailCode', {'code': '${res['code'] ?? '-'}'})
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
          title: Text(I18n.t('pHwAboutTitle')),
          content: SizedBox(
            width: 470,
            child: SingleChildScrollView(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                mainAxisSize: MainAxisSize.min,
                children: [
                  Text(
                    I18n.t('pHwVersion'),
                    style: const TextStyle(fontSize: 12),
                  ),
                  const SizedBox(height: 16),
                  Text(
                    I18n.t('pHwCredits'),
                    style: const TextStyle(fontSize: 14, fontWeight: FontWeight.w700),
                  ),
                  const SizedBox(height: 10),
                  credit(I18n.t('pHwCreditDefender'), 'Microsoft', I18n.t('pHwMpCmdRun')),
                  credit(
                    I18n.t('pHwYara'),
                    'VirusTotal',
                    'BSD-3-Clause · github.com/VirusTotal/yara',
                  ),
                  credit(I18n.t('pHwHuorong'), '火绒安全', 'huorong.cn'),
                  credit(I18n.t('pHwPyas'), 'PYAS', I18n.t('pHwPyasNote')),
                  credit(
                    'VisualCppRedist AIO',
                    'abbodi1406',
                    'github.com/abbodi1406/vcredist',
                  ),
                  credit(I18n.t('pHwDxRepair'), 'zysoftware', 'zysoftware.top'),
                  credit(
                    I18n.t('pHwFrameworks'),
                    'Flutter · Rust',
                    'flutter.dev / rust-lang.org',
                  ),
                  const SizedBox(height: 4),
                  Text(
                    I18n.t('pHwThanks'),
                    style: TextStyle(
                      fontSize: 11,
                      color: isDark ? Colors.white54 : Colors.black54,
                    ),
                  ),
                  const SizedBox(height: 18),
                  Text(
                    I18n.t('pHwSupport'),
                    style: const TextStyle(fontSize: 14, fontWeight: FontWeight.w700),
                  ),
                  const SizedBox(height: 8),
                  Text(
                    I18n.t('pHwSupportNote'),
                    style: const TextStyle(fontSize: 12, height: 1.5),
                  ),
                  const SizedBox(height: 12),
                  Center(
                    child: GestureDetector(
                      onTap: () => _showQr(context),
                      child: ClipRRect(
                        borderRadius: BorderRadius.circular(12),
                        child: Image.asset('assets/donate_qr.png', width: 175),
                      ),
                    ),
                  ),
                  const SizedBox(height: 8),
                  Center(
                    child: Text(
                      I18n.t('pHwCoolapk'),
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
              child: Text(I18n.t('pHwOk')),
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
                ? Colors.white.withOpacity(0.05)
                : Colors.black.withOpacity(0.035),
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
              Expanded(
                child: Text(
                  I18n.t('pHwAboutBar'),
                  style: const TextStyle(fontSize: 12),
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
      grid.add(
        _MetricCard(
          icon: Icons.memory_rounded,
          title: I18n.t('cpu'),
          name: d['cpu_name']?.toString() ?? '-',
          metrics: [
            if ((d['cpu_load'] as num?) != null)
              (I18n.t('load'), '${_num0(d['cpu_load'])}%'),
            if (d['cpu_temp'] != null) (I18n.t('temp'), '${d['cpu_temp']} ℃'),
            ('Cores', '${d['cpu_cores']}'),
          ],
        ),
      );
      grid.add(
        _MetricCard(
          icon: Icons.developer_board_rounded,
          title: I18n.t('mem'),
          name: '${d['memory_used_gb']} / ${d['memory_total_gb']} GB',
          metrics: [
            (
              I18n.t('load'),
              '${_num0((d['memory_used_gb'] as num) / (d['memory_total_gb'] as num) * 100)}%',
            ),
            if (d['gpu_temp'] != null)
              ('GPU ${I18n.t('temp')}', '${d['gpu_temp']} ℃'),
          ],
        ),
      );
      for (final gpu in (d['gpus'] as List?) ?? const []) {
        final g = (gpu as Map).cast<String, dynamic>();
        grid.add(
          _MetricCard(
            icon: Icons.videogame_asset_rounded,
            title: I18n.t('gpu'),
            name: g['name']?.toString() ?? '-',
            metrics: [
              ('Score', '${g['score']}'),
              if (d['gpu_load'] != null)
                (I18n.t('load'), '${_num0(d['gpu_load'])}%'),
              if (g['vram_mb'] != null && (g['vram_mb'] as num) > 0)
                ('VRAM', '${g['vram_mb']} MB'),
              if (d['gpu_temp'] != null) (I18n.t('temp'), '${d['gpu_temp']} ℃'),
            ],
          ),
        );
      }
      if (d['npu'] is Map) {
        final n = (d['npu'] as Map).cast<String, dynamic>();
        grid.add(
          _MetricCard(
            icon: Icons.psychology_rounded,
            title: 'NPU',
            name: n['name']?.toString() ?? '-',
            metrics: [
              if (n['load'] != null) (I18n.t('load'), '${_num0(n['load'])}%'),
            ],
          ),
        );
      }
      for (final disk in (d['disks'] as List?) ?? const []) {
        final m = (disk as Map).cast<String, dynamic>();
        grid.add(
          _MetricCard(
            icon: Icons.storage_rounded,
            title: I18n.t('disk'),
            name: m['name']?.toString() ?? '-',
            metrics: [
              ('Free', '${m['free_gb']} GB'),
              ('Total', '${m['total_gb']} GB'),
              if (d['disk_temp'] != null)
                (I18n.t('temp'), '${d['disk_temp']} ℃'),
            ],
          ),
        );
      }
    }

    return Padding(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          PageTitle(
            title: I18n.t('hw'),
            subtitle: I18n.t('pHwSub'),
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
            const Expanded(child: Center(child: CircularProgressIndicator()))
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
      ),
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
                      const Color(0xFF2F7BFF).withOpacity(isDark ? 0.22 : 0.14),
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
  bool _trash = true;
  bool _showTreemap = false;
  String? _note;
  String _stage = I18n.t('pClScanStage');
  final TextEditingController _cleanPath = TextEditingController();
  final ValueNotifier<ScanFxData> _fx = ValueNotifier(
    ScanFxData(stage: I18n.t('pClScanStage')),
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
    if (!await strictAuth(context, I18n.t('pClAuthScan'))) return;
    setState(() {
      _scanning = true;
      _note = null;
      _stage = mode == 'full'
          ? I18n.t('pClStageFull')
          : mode == 'custom'
              ? I18n.t('pClStageCustom')
              : mode == 'projects'
                  ? I18n.t('pClStageProject')
                  : mode == 'duplicates'
                      ? I18n.t('pClStageDup')
                      : mode == 'bigfiles'
                          ? I18n.t('pClStageBig')
                          : mode == 'tree'
                              ? I18n.t('pClStageTree')
                              : mode == 'emptydirs'
                                  ? I18n.t('pClStageEmpty')
                                  : mode == 'badlinks'
                                      ? I18n.t('pClStageBadLink')
                                      : I18n.t('pClStageQuick');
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
          ? I18n.ts('pClFound', {'cats': '$cats', 'files': '$files', 'size': _size(bytes)})
          : I18n.ts('pClScanned', {'files': '$files', 'size': _size(bytes)});
      // 只更新小部件，不 setState 重建整页
      _fx.value = ScanFxData(
        stage: _stage,
        detail: detail,
        progress: null,
        hits: files,
      );
    });

    Map<String, dynamic> res;
    try {
      res = await future;
    } finally {
      ticker.cancel();
    }
    if (!mounted) return;
    setState(() {
      _scanning = false;
      if (res['success'] == true) {
        final data = (res['data'] as Map).cast<String, dynamic>();
        _items = ((data['items'] as List?) ?? const [])
            .map((e) => (e as Map).cast<String, dynamic>())
            .toList();
        _checked
          ..clear()
          ..addAll(
            _items
                .where((e) => e['default_checked'] == true)
                .map((e) => e['path'].toString()),
          );
        // 清理加速（GPU 无上限多卡 / CPU 多核 AVX2）分析结果
        final acc = data['accelerator'];
        if (acc is Map && acc['ok'] == true) {
          final zb = (acc['zero_bytes'] as num?)?.toInt() ?? 0;
          final db = (acc['duplicate_bytes'] as num?)?.toInt() ?? 0;
          _note = I18n.ts('pClAccel', {
            'backend': '${acc['backend'] ?? '-'}',
            'files': '${acc['analyzed_files'] ?? 0}',
            'mb': '${acc['analyzed_mb'] ?? 0}',
            'zb': _size(zb),
            'db': _size(db),
            'ms': '${acc['elapsed_ms'] ?? 0}',
          });
        }
        final busy = ((data['busy_apps'] as List?) ?? const [])
            .map((e) => e.toString())
            .toList();
        if (busy.isNotEmpty) {
          _note = I18n.ts('pClBusy', {
            'prev': _note ?? '',
            'apps': busy.join(I18n.lang == 'zh' || I18n.lang == 'hant' ? '、' : ', '),
          });
        }
      } else {
        _note = res['message']?.toString();
      }
    });
  }

  void _scanScope(String mode) {
    final typed = _cleanPath.text.trim();
    final root = typed.isNotEmpty
        ? typed
        : (Platform.environment['HOME'] ??
            Platform.environment['USERPROFILE'] ??
            '');
    if (root.isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(I18n.t('pClPathHint'))),
      );
      return;
    }
    _cleanScan(mode: mode, path: root);
  }

  Future<void> _importWinapp2() async {
    if (!await strictAuth(context, I18n.t('pClAuthImport'))) return;
    final ctrl = TextEditingController();
    final path = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(I18n.t('pClImportTitle'), style: const TextStyle(fontSize: 16)),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              I18n.t('pClImportDesc'),
              style: const TextStyle(fontSize: 12),
            ),
            const SizedBox(height: 10),
            TextField(
              controller: ctrl,
              decoration: const InputDecoration(hintText: r'C:\Users\me\winapp2.ini', isDense: true),
            ),
          ],
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx), child: Text(I18n.t('mCancel'))),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, ctrl.text.trim()),
            child: Text(I18n.t('pClImportBtn')),
          ),
        ],
      ),
    );
    if (path == null || path.isEmpty || !mounted) return;
    final r = Api.winapp2Import(path);
    if (!mounted) return;
    final d = r['data'] as Map?;
    final msg = r['success'] == true
        ? I18n.ts('pClImported', {'s': '${d?['sections'] ?? 0}', 'n': '${d?['file_keys'] ?? 0}'})
        : (r['message']?.toString() ?? I18n.t('pClImportFail'));
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(msg)));
  }

  Widget _treemapTile(
    List<Map<String, dynamic>> entries,
    List<double> values,
    double total,
    TreemapRect rect,
    List<Color> palette,
    bool isDark,
  ) {
    final it = entries[rect.index];
    final path = it['path'].toString();
    final name = path.split(RegExp(r'[\\/]')).where((s) => s.isNotEmpty).lastOrNull ?? path;
    final on = _checked.contains(path);
    final color = palette[rect.index % palette.length];
    final pct = total > 0 ? values[rect.index] / total * 100 : 0.0;
    final showLabel = rect.width >= 88 && rect.height >= 44;
    final showSmall = rect.width >= 46 && rect.height >= 24;
    final w = rect.width > 2 ? rect.width - 2 : rect.width;
    final h = rect.height > 2 ? rect.height - 2 : rect.height;
    return Positioned(
      left: rect.left,
      top: rect.top,
      width: w,
      height: h,
      child: Tooltip(
        message: '$path\n${_size(values[rect.index])} · ${pct.toStringAsFixed(1)}%',
        child: GestureDetector(
          key: ValueKey('treemap-cell-$path'),
          onTap: () => setState(() => on ? _checked.remove(path) : _checked.add(path)),
          child: Container(
            decoration: BoxDecoration(
              color: color.withAlpha(on ? 220 : 150),
              borderRadius: BorderRadius.circular(8),
              border: Border.all(
                color: on ? Colors.white : color.withAlpha(60),
                width: on ? 2 : 1,
              ),
            ),
            padding: const EdgeInsets.all(6),
            child: showLabel
                ? Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    mainAxisAlignment: MainAxisAlignment.center,
                    children: [
                      Text(
                        name,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w700, color: Colors.white),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        '${_size(values[rect.index])} · ${pct.toStringAsFixed(0)}%',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(fontSize: 10, color: Colors.white70),
                      ),
                    ],
                  )
                : showSmall
                    ? Center(
                        child: Text(
                          '${pct.toStringAsFixed(0)}%',
                          style: const TextStyle(fontSize: 10, color: Colors.white),
                        ),
                      )
                    : const SizedBox.shrink(),
          ),
        ),
      ),
    );
  }

  Widget _buildTreemap(bool isDark) {
    final entries = <Map<String, dynamic>>[];
    final values = <double>[];
    for (final it in _items) {
      final b = (it['size_bytes'] as num?)?.toDouble() ?? 0;
      if (b > 0) {
        entries.add(it);
        values.add(b);
      }
    }
    if (entries.isEmpty) {
      return Center(
        child: Text(
          I18n.t('empty'),
          style: TextStyle(color: isDark ? Colors.white54 : Colors.black45),
        ),
      );
    }
    final total = values.fold<double>(0, (s, v) => s + v);
    const palette = [
      Color(0xFF2F7BFF),
      Color(0xFF22A06B),
      Color(0xFFE08A00),
      Color(0xFF9B51E0),
      Color(0xFF00A3C4),
      Color(0xFFD9486F),
      Color(0xFF5C6BC0),
      Color(0xFF3F8F5F),
    ];
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          I18n.t('pClTreemapHint'),
          style: TextStyle(fontSize: 11, color: isDark ? Colors.white54 : Colors.black54),
        ),
        const SizedBox(height: 6),
        Expanded(
          child: LayoutBuilder(
            builder: (context, constraints) {
              final w = constraints.maxWidth;
              final h = constraints.maxHeight;
              if (w <= 0 || h <= 0) return const SizedBox.shrink();
              final rects = squarify(values, w, h);
              return ClipRRect(
                key: const ValueKey('cleanup-treemap'),
                borderRadius: BorderRadius.circular(14),
                child: Stack(
                  children: [
                    for (final r in rects) _treemapTile(entries, values, total, r, palette, isDark),
                  ],
                ),
              );
            },
          ),
        ),
      ],
    );
  }

  Future<void> _undoLast() async {
    if (!await strictAuth(context, I18n.t('pClAuthUndo'))) return;
    setState(() => _busy = true);
    final res = Native.undoLastCleanup();
    if (!mounted) return;
    setState(() => _busy = false);
    final data = res['data'];
    if (data is Map) {
      final restored = (data['restored'] as num?)?.toInt() ?? 0;
      final failed = ((data['failed'] as List?) ?? const []).length;
      setState(() => _note = I18n.ts('pClUndoDone', {
            'n': '$restored',
            'f': '$failed',
          }));
    } else {
      setState(() => _note = res['message']?.toString());
    }
  }

  Future<void> _run({required bool dryRun}) async {
    final paths = _checked.toList();
    if (paths.isEmpty) return;
    if (!dryRun) {
      final ok = await showDialog<bool>(
        context: context,
        builder: (c) => AlertDialog(
          title: Text(I18n.t('pClDeleteTitle')),
          content: Text(I18n.ts('pClDeleteBody', {'n': '${paths.length}'})),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(c, false),
              child: Text(I18n.t('mCancel')),
            ),
            TextButton(
              onPressed: () => Navigator.pop(c, true),
              child: Text(I18n.t('pClConfirm')),
            ),
          ],
        ),
      );
      if (ok != true) return;
      // 密码框要放在最终确认之后：先验密、再让用户犹豫一分钟，
      // 原生层的一次性授权窗口只有 5 秒，删除会被拒绝。
      if (!await strictAuth(context, I18n.t('pClAuthClean'))) return;
    }

    setState(() => _busy = true);
    final res = Native.executeCleanup(paths, dryRun: dryRun, trash: _trash);
    if (!mounted) return;
    setState(() => _busy = false);
    final data = res['data'];
    if (data is Map) {
      final freed = data['freed_bytes'] ?? 0;
      final n = data['deleted_files'] ?? 0;
      final movedToTrash = data['trash'] == true;
      setState(
        () => _note = I18n.ts(
          dryRun
              ? 'pClDryRun'
              : movedToTrash
                  ? 'pClTrashDone'
                  : 'pClDoneRun',
          {
            'n': '$n',
            'size': _size(freed as num),
          },
        ),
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

    return Padding(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          PageTitle(
            title: I18n.t('clean'),
            subtitle: I18n.t('pClSub'),
            trailing: LiquidButton(
              text: I18n.t('pClQuick'),
              icon: Icons.bolt_rounded,
              primary: false,
              onTap: _scanning ? null : () => _cleanScan(mode: 'quick'),
            ),
          ),
          const SizedBox(height: 12),
          Row(
            children: [
              LiquidButton(
                text: I18n.t('pClFull'),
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
                    hintText: I18n.t('pClPathHint'),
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
                text: I18n.t('pClCustom'),
                icon: Icons.folder_open_rounded,
                primary: false,
                onTap: _scanning
                    ? null
                    : () {
                        final t = _cleanPath.text.trim();
                        if (t.isNotEmpty) _cleanScan(mode: 'custom', path: t);
                      },
              ),
            ],
          ),
          const SizedBox(height: 6),
          Wrap(
            spacing: 4,
            children: [
              TextButton.icon(
                onPressed: _scanning ? null : _importWinapp2,
                icon: const Icon(Icons.rule_folder_rounded, size: 16),
                label: Text(I18n.t('pClImportLabel'), style: const TextStyle(fontSize: 12)),
              ),
              TextButton.icon(
                onPressed: _scanning
                    ? null
                    : () => _scanScope('projects'),
                icon: const Icon(Icons.auto_awesome_rounded, size: 16),
                label: Text(I18n.t('pClProjectJunk'), style: const TextStyle(fontSize: 12)),
              ),
              TextButton.icon(
                onPressed: _scanning
                    ? null
                    : () => _scanScope('duplicates'),
                icon: const Icon(Icons.copy_all_rounded, size: 16),
                label: Text(I18n.t('pClDuplicateScan'), style: const TextStyle(fontSize: 12)),
              ),
              TextButton.icon(
                onPressed: _scanning
                    ? null
                    : () => _scanScope('bigfiles'),
                icon: const Icon(Icons.zoom_out_map_rounded, size: 16),
                label: Text(I18n.t('pClBigScan'), style: const TextStyle(fontSize: 12)),
              ),
              TextButton.icon(
                onPressed: _scanning
                    ? null
                    : () => _scanScope('tree'),
                icon: const Icon(Icons.account_tree_rounded, size: 16),
                label: Text(I18n.t('pClTreeScan'), style: const TextStyle(fontSize: 12)),
              ),
              TextButton.icon(
                onPressed: _scanning
                    ? null
                    : () => _scanScope('emptydirs'),
                icon: const Icon(Icons.folder_delete_rounded, size: 16),
                label: Text(I18n.t('pClEmptyScan'), style: const TextStyle(fontSize: 12)),
              ),
              TextButton.icon(
                onPressed: _scanning
                    ? null
                    : () => _scanScope('badlinks'),
                icon: const Icon(Icons.link_off_rounded, size: 16),
                label: Text(I18n.t('pClBadLinkScan'), style: const TextStyle(fontSize: 12)),
              ),
              TextButton.icon(
                onPressed: (_scanning || _busy || _items.isEmpty)
                    ? null
                    : () => setState(() => _showTreemap = !_showTreemap),
                icon: Icon(_showTreemap ? Icons.view_list_rounded : Icons.grid_view_rounded, size: 16),
                label: Text(
                  I18n.t(_showTreemap ? 'pClListView' : 'pClTreemap'),
                  style: const TextStyle(fontSize: 12),
                ),
              ),
            ],
          ),
          Row(
            children: [
              SizedBox(
                width: 26,
                height: 26,
                child: Checkbox(
                  value: _trash,
                  materialTapTargetSize: MaterialTapTargetSize.shrinkWrap,
                  visualDensity: VisualDensity.compact,
                  onChanged: (_scanning || _busy)
                      ? null
                      : (v) => setState(() => _trash = v ?? true),
                ),
              ),
              const SizedBox(width: 2),
              Text(
                I18n.t('pClTrashFirst'),
                style: TextStyle(
                  fontSize: 12,
                  color: isDark ? Colors.white60 : Colors.black54,
                ),
              ),
              const Spacer(),
              TextButton.icon(
                onPressed: (_scanning || _busy) ? null : _undoLast,
                icon: const Icon(Icons.undo_rounded, size: 16),
                label: Text(
                  I18n.t('pClUndoLast'),
                  style: const TextStyle(fontSize: 12),
                ),
              ),
            ],
          ),
          const SizedBox(height: 6),
          Expanded(
            child: _scanning
                ? Center(child: ScanFxLive(data: _fx, size: 180))
                : _items.isEmpty
                    ? Center(
                        child: Text(
                          I18n.t('empty'),
                          style: TextStyle(
                            color: isDark ? Colors.white54 : Colors.black45,
                          ),
                        ),
                      )
                    : _showTreemap
                        ? _buildTreemap(isDark)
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
                              () => on
                                  ? _checked.remove(path)
                                  : _checked.add(path),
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
                                    crossAxisAlignment:
                                        CrossAxisAlignment.start,
                                    children: [
                                      Row(
                                        children: [
                                          if ((it['risk'] ?? 'review').toString() == 'safe')
                                            Container(
                                              margin: const EdgeInsets.only(right: 6),
                                              padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 1),
                                              decoration: BoxDecoration(
                                                color: const Color(0xFF22A06B).withAlpha(28),
                                                borderRadius: BorderRadius.circular(8),
                                              ),
                                              child: Text(
                                                I18n.t('pClRiskSafe'),
                                                style: const TextStyle(fontSize: 10, color: Color(0xFF22A06B), fontWeight: FontWeight.w600),
                                              ),
                                            )
                                          else
                                            Container(
                                              margin: const EdgeInsets.only(right: 6),
                                              padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 1),
                                              decoration: BoxDecoration(
                                                color: const Color(0xFFE08A00).withAlpha(28),
                                                borderRadius: BorderRadius.circular(8),
                                              ),
                                              child: Text(
                                                I18n.t('pClRiskReview'),
                                                style: const TextStyle(fontSize: 10, color: Color(0xFFE08A00), fontWeight: FontWeight.w600),
                                              ),
                                            ),
                                          Expanded(
                                            child: Text(
                                              it['category'].toString(),
                                              maxLines: 1,
                                              overflow: TextOverflow.ellipsis,
                                              style: const TextStyle(
                                                fontSize: 14,
                                                fontWeight: FontWeight.w600,
                                              ),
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
                                      if ((it['reason'] ?? it['source'] ?? '').toString().isNotEmpty)
                                        Text(
                                          (it['reason'] ?? it['source']).toString(),
                                          maxLines: 1,
                                          overflow: TextOverflow.ellipsis,
                                          style: TextStyle(
                                            fontSize: 10,
                                            color: isDark
                                                ? Colors.white38
                                                : Colors.black38,
                                          ),
                                        ),
                                      if ((it['source'] ?? '').toString().isNotEmpty && (it['reason'] ?? '').toString().isNotEmpty)
                                        Text(
                                          it['source'].toString(),
                                          maxLines: 1,
                                          overflow: TextOverflow.ellipsis,
                                          style: TextStyle(
                                            fontSize: 9,
                                            color: isDark
                                                ? Colors.white24
                                                : Colors.black26,
                                          ),
                                        ),
                                    ],
                                  ),
                                ),
                                const SizedBox(width: 8),
                                Text(
                                  _size((it['size_bytes'] as num?) ?? 0),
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
              Text(
                '${I18n.t('total')}: ${_size(total)}',
                style: TextStyle(
                  fontSize: 13,
                  color: isDark ? Colors.white60 : Colors.black54,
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
                text: I18n.t('doClean'),
                icon: Icons.cleaning_services_rounded,
                onTap: (_busy || _checked.isEmpty)
                    ? null
                    : () => _run(dryRun: false),
              ),
            ],
          ),
        ],
      ),
    );
  }
}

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
  // 扫描动效的实时数据（每次轮询刷新）
  String _stage = I18n.t('正在启动查杀引擎');
  final ValueNotifier<ScanFxData> _fx = ValueNotifier(
    ScanFxData(stage: I18n.t('正在启动查杀引擎')),
  );
  // 硬件虚拟化探测 + 查杀网络驱动器 / 云查杀开关
  bool _virtSupported = false;
  String _virtText = I18n.t('检测中…');
  bool _scanNetDrives = false;
  bool _cloudScan = true;

  @override
  void initState() {
    super.initState();
    _loadWl();
    _loadRules();
    _loadScanOpts();
    // U 盘事件由 Shell 全局检测；这里只负责接住事件并弹选择窗。
    Ui.usbRequest.addListener(_onUsbRequest);
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (Ui.usbRequest.value != null) _onUsbRequest();
    });
  }

  void _onUsbRequest() {
    if (!mounted) return;
    final letter = Ui.usbRequest.value;
    if (letter == null) return;
    Ui.usbRequest.value = null;
    if (_busy) return;
    _scanUsb();
  }

  @override
  void dispose() {
    Ui.usbRequest.removeListener(_onUsbRequest);
    _pathCtrl.dispose();
    _fx.dispose();
    super.dispose();
  }

  Future<void> _loadRules() async {
    Map<String, dynamic> r = const {};
    try {
      r = await Isolate.run(_rulesStatusTask);
    } catch (_) {}
    final d = r['data'];
    if (d is Map && mounted) {
      setState(() => _rules = Map<String, dynamic>.from(d));
    }
  }

  /// 探测硬件虚拟化并读取「查杀网络驱动器」「云查杀」两个开关
  Future<void> _loadScanOpts() async {
    try {
      final v = await Native.virtualizationProbeAsync();
      final d = (v['data'] as Map?)?.cast<String, dynamic>() ?? <String, dynamic>{};
      if (mounted) {
        setState(() {
          _virtSupported = d['supported'] == true;
          _virtText = _virtSupported
              ? I18n.ts('支持（{v}）', {'v': '${d['virt'] ?? I18n.t('硬件虚拟化')}'})
              : I18n.t('不支持 / 未检测到');
        });
      }
    } catch (_) {}
    try {
      final sec = Api.securitySettings();
      if (sec['success'] == true && sec['data'] is Map && mounted) {
        final d = sec['data'] as Map;
        setState(() {
          _scanNetDrives = d['scan_network_drives'] == true;
          _cloudScan = d['cloud_enabled'] == true;
        });
      }
    } catch (_) {}
  }

  Future<void> _setScanOpt(String key, bool v) async {
    final r = Api.securitySet(key, v);
    if (r['success'] != true && mounted) {
      _toastScan(I18n.ts('保存失败：{msg}', {'msg': '${r['message'] ?? '-'}'}));
    }
  }

  /// 云查杀设置：沿用之前逆向 PYAS 的云查杀协议（PYAS / VirusTotal / 通用 HTTP 接口），只查 SHA-256、不上传文件。
  Future<void> _cloudConfigDialog() async {
    final sec = Api.securitySettings();
    final d = (sec['success'] == true && sec['data'] is Map)
        ? (sec['data'] as Map).cast<String, dynamic>()
        : <String, dynamic>{};
    var provider = d['cloud_provider']?.toString() ?? 'pyas';
    var scope = d['cloud_scope']?.toString() ?? 'executables';
    var keySet = d['cloud_api_key_set'] == true;
    var multi = d['cloud_multi_enabled'] == true;
    var vtSet = d['cloud_vt_key_set'] == true;
    var pyasSet = d['cloud_pyas_key_set'] == true;
    var genericSet = d['cloud_generic_key_set'] == true;
    var privateSecretSet = d['cloud_private_secret_set'] == true;
    var msg = I18n.t('只发送 SHA-256 哈希，不发文件名、路径和文件内容；多源模式会分别发往已配置的服务商，结果缓存 24 小时。');
    final epCtrl = TextEditingController(text: d['cloud_endpoint']?.toString() ?? '');
    final keyCtrl = TextEditingController();
    final vtCtrl = TextEditingController();
    final pyasCtrl = TextEditingController();
    final gEpCtrl = TextEditingController(text: d['cloud_generic_endpoint']?.toString() ?? '');
    final gKeyCtrl = TextEditingController();
    final privSecretCtrl = TextEditingController();
    final maxCtrl = TextEditingController(text: '${d['cloud_max_files'] ?? 40}');
    final toCtrl = TextEditingController(text: '${d['cloud_timeout_secs'] ?? 8}');
    if (!mounted) return;
    await showDialog<void>(
      context: context,
      builder: (ctx) => StatefulBuilder(builder: (ctx, setS) {
        Future<void> save(String k, Object v) async {
          final r = Api.securitySet(k, v);
          if (r['success'] != true && ctx.mounted) {
            setS(() => msg = I18n.ts('保存失败：{msg}', {'msg': '${r['message'] ?? '-'}'}));
          }
        }
        return AlertDialog(
          title: Text(I18n.t('云查杀设置'), style: TextStyle(fontSize: 16)),
          content: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(I18n.t('服务商'), style: TextStyle(fontSize: 12)),
                DropdownButton<String>(
                  value: provider,
                  isExpanded: true,
                  items: [
                    DropdownMenuItem(value: 'virustotal', child: Text('VirusTotal v3（/files/{sha256}）', style: TextStyle(fontSize: 12))),
                    DropdownMenuItem(value: 'pyas', child: Text(I18n.t('PYAS 云查杀（/api/report/{sha256}）'), style: TextStyle(fontSize: 12))),
                    DropdownMenuItem(value: 'generic', child: Text(I18n.t('通用 HTTP 接口（{endpoint}/{sha256}）'), style: TextStyle(fontSize: 12))),
                    DropdownMenuItem(value: 'private', child: Text(I18n.t('私有云协议（POST /api/v1/query + HMAC-SHA256）'), style: TextStyle(fontSize: 12))),
                  ],
                  onChanged: (v) async {
                    if (v == null) return;
                    setS(() => provider = v);
                    await save('cloud_provider', v);
                  },
                ),
                SwitchListTile(
                  dense: true,
                  contentPadding: EdgeInsets.zero,
                  title: Text(I18n.t('统一云查杀（多源聚合）'), style: TextStyle(fontSize: 12, fontWeight: FontWeight.w600)),
                  subtitle: Text(I18n.t('合并 PYAS + VirusTotal + 通用接口 + 私有云；多源一致才直接判毒，分歧降为可疑。私有云支持自建/兼容网关的 HMAC-SHA256 协议。'), style: TextStyle(fontSize: 10.5, height: 1.25)),
                  value: multi,
                  onChanged: (v) async {
                    setS(() => multi = v);
                    await save('cloud_multi_enabled', v);
                  },
                ),
                if (multi) ...[
                  TextField(
                    controller: vtCtrl,
                    obscureText: true,
                    decoration: InputDecoration(labelText: vtSet ? I18n.t('VirusTotal Key（已设置，留空不变）') : 'VirusTotal API Key', isDense: true),
                    style: const TextStyle(fontSize: 12),
                  ),
                  const SizedBox(height: 6),
                  TextField(
                    controller: pyasCtrl,
                    obscureText: true,
                    decoration: InputDecoration(labelText: pyasSet ? I18n.t('PYAS Key（已设置，留空不变）') : 'PYAS API Key', isDense: true),
                    style: const TextStyle(fontSize: 12),
                  ),
                  const SizedBox(height: 6),
                  TextField(
                    controller: gEpCtrl,
                    decoration: InputDecoration(labelText: I18n.t('通用接口地址（可选，{hash} 模板）'), isDense: true),
                    style: const TextStyle(fontSize: 12),
                  ),
                  const SizedBox(height: 6),
                  TextField(
                    controller: gKeyCtrl,
                    obscureText: true,
                    decoration: InputDecoration(labelText: genericSet ? I18n.t('通用接口 Key（已设置，留空不变）') : I18n.t('通用接口 Key（可选）'), isDense: true),
                    style: const TextStyle(fontSize: 12),
                  ),
                  const SizedBox(height: 6),
                ],
                if (provider == 'private') ...[
                  TextField(
                    controller: privSecretCtrl,
                    obscureText: true,
                    decoration: InputDecoration(labelText: privateSecretSet ? I18n.t('HMAC 签名密钥（已设置，留空不变）') : I18n.t('HMAC 签名密钥（留空用 API Key）'), isDense: true),
                    style: const TextStyle(fontSize: 12),
                  ),
                  const SizedBox(height: 6),
                ],
                const SizedBox(height: 6),
                TextField(
                  controller: epCtrl,
                  decoration: InputDecoration(labelText: I18n.t('接口地址（留空用服务商默认）'), isDense: true),
                  style: const TextStyle(fontSize: 12),
                  onSubmitted: (v) => save('cloud_endpoint', v.trim()),
                ),
                const SizedBox(height: 6),
                TextField(
                  controller: keyCtrl,
                  obscureText: true,
                  decoration: InputDecoration(labelText: keySet ? I18n.t('API Key（已设置，留空不变）') : 'API Key', isDense: true),
                  style: const TextStyle(fontSize: 12),
                  onSubmitted: (v) {
                    if (v.trim().isNotEmpty) save('cloud_api_key', v.trim());
                  },
                ),
                const SizedBox(height: 6),
                Text(I18n.t('查询范围'), style: TextStyle(fontSize: 12)),
                DropdownButton<String>(
                  value: scope,
                  isExpanded: true,
                  items: [
                    DropdownMenuItem(value: 'executables', child: Text(I18n.t('仅 PE 可执行文件（默认）'), style: TextStyle(fontSize: 12))),
                    DropdownMenuItem(value: 'suspicious', child: Text(I18n.t('仅本地引擎判可疑的文件'), style: TextStyle(fontSize: 12))),
                    DropdownMenuItem(value: 'all', child: Text(I18n.t('全部文件（仍只发哈希）'), style: TextStyle(fontSize: 12))),
                    DropdownMenuItem(value: 'off', child: Text(I18n.t('关闭查询（保留配置）'), style: TextStyle(fontSize: 12))),
                  ],
                  onChanged: (v) async {
                    if (v == null) return;
                    setS(() => scope = v);
                    await save('cloud_scope', v);
                  },
                ),
                Row(children: [
                  Expanded(
                    child: TextField(
                      controller: maxCtrl,
                      keyboardType: TextInputType.number,
                      decoration: InputDecoration(labelText: I18n.t('单次上限(1-200)'), isDense: true),
                      style: const TextStyle(fontSize: 12),
                    ),
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: TextField(
                      controller: toCtrl,
                      keyboardType: TextInputType.number,
                      decoration: InputDecoration(labelText: I18n.t('超时秒(3-30)'), isDense: true),
                      style: const TextStyle(fontSize: 12),
                    ),
                  ),
                ]),
                const SizedBox(height: 8),
                Text(msg, style: const TextStyle(fontSize: 11, height: 1.4)),
              ],
            ),
          ),
          actions: [
            TextButton(
              onPressed: () {
                final r = Api.cloudCacheClear();
                setS(() => msg = r['success'] == true
                    ? I18n.ts('已清除云查杀缓存 {n} 条，下次扫描重新查询', {'n': '${r['data']?['cleared'] ?? 0}'})
                    : (r['message']?.toString() ?? I18n.t('清除缓存失败')));
              },
              child: Text(I18n.t('清除缓存')),
            ),
            TextButton(
              onPressed: () async {
                final r = await Native.cloudTestAsync();
                if (!ctx.mounted) return;
                setS(() => msg = '${r['success'] == true ? I18n.t('测试通过：') : I18n.t('测试失败：')}${r['message'] ?? '-'}');
              },
              child: Text(I18n.t('测试连接')),
            ),
            TextButton(
              onPressed: () async {
                await save('cloud_endpoint', epCtrl.text.trim());
                if (keyCtrl.text.trim().isNotEmpty) {
                  await save('cloud_api_key', keyCtrl.text.trim());
                  keySet = true;
                }
                await save('cloud_multi_enabled', multi);
                if (vtCtrl.text.trim().isNotEmpty) {
                  await save('cloud_vt_key', vtCtrl.text.trim());
                  vtSet = true;
                }
                if (pyasCtrl.text.trim().isNotEmpty) {
                  await save('cloud_pyas_key', pyasCtrl.text.trim());
                  pyasSet = true;
                }
                await save('cloud_generic_endpoint', gEpCtrl.text.trim());
                if (gKeyCtrl.text.trim().isNotEmpty) {
                  await save('cloud_generic_key', gKeyCtrl.text.trim());
                  genericSet = true;
                }
                if (privSecretCtrl.text.trim().isNotEmpty) {
                  await save('cloud_private_secret', privSecretCtrl.text.trim());
                  privateSecretSet = true;
                }
                await save('cloud_max_files', int.tryParse(maxCtrl.text.trim()) ?? 40);
                await save('cloud_timeout_secs', int.tryParse(toCtrl.text.trim()) ?? 8);
                if (!ctx.mounted) return;
                setS(() => msg = I18n.t('已保存'));
                await _loadScanOpts();
                if (ctx.mounted) Navigator.of(ctx).pop();
              },
              child: Text(I18n.t('保存')),
            ),
            TextButton(onPressed: () => Navigator.of(ctx).pop(), child: Text(I18n.t('关闭'))),
          ],
        );
      }),
    );
  }

  Future<void> _loadWl() async {
    Map<String, dynamic> r = const {};
    try {
      r = await Isolate.run(_whitelistTask);
    } catch (_) {}
    if (r['success'] == true && r['data'] is Map) {
      _wlCount = ((r['data']['items'] as List?) ?? const []).length;
    }
    if (mounted) setState(() {});
  }

  Future<void> _runScan(
    Future<Map<String, dynamic>> Function() task,
    String stage,
  ) async {
    if (_busy) return;
    if (!await strictAuth(context, I18n.t('开始查杀'))) return;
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
      var stageText = scope.isNotEmpty ? I18n.ts('{scope}中', {'scope': scope}) : _stage;
      final found = (d['found'] as List?) ?? const [];
      if (found.isNotEmpty) {
        stageText = I18n.ts('{scope}中 · 已发现 {n} 项', {'scope': scope, 'n': '${found.length}'});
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
      final warnings = ((d['warnings'] as List?) ?? const [])
          .map((e) => e.toString())
          .toList();
      final scanFilesLabel = I18n.t('scanFiles');
      final itemsLabel = I18n.t('items');
      final abortedLabel = I18n.t('scanAborted');
      final threatLabel = I18n.t('threatFound');
      final noThreatLabel = I18n.t('noThreat');
      setState(() {
        if (list.isEmpty) {
          _results.add({
            'engine': I18n.t('QW 安全电脑管家 · 查杀引擎'),
            'ok': true,
            'message': d['empty'] == true
                ? I18n.t('noScannable')
                : I18n.t('skippedWhitelist'),
            'infected': false,
            'threats': const [],
          });
        } else {
          _results.add({
            'engine': I18n.t('QW 安全电脑管家 · 查杀引擎'),
            'ok': true,
            'message': '$scope · $scanFilesLabel $files $itemsLabel'
                '${canceled ? " · $abortedLabel" : ""}'
                '${infected ? " · $threatLabel ${threats.length} $itemsLabel" : " · $noThreatLabel"}'
                '${warnings.isNotEmpty ? I18n.ts(' · 可疑启动项/持久化点 {n} 项', {'n': '${warnings.length}'}) : ""}'
                '${d['cloud'] is Map && ((d['cloud'] as Map)['message']?.toString() ?? '').isNotEmpty ? " · ${(d['cloud'] as Map)['message']}" : ""}',
            'infected': infected,
            'threats': threats,
            'warnings': warnings,
          });
        }
        _busy = false;
      });
      if (infected && !canceled) {
        await _handleThreats(scope, threats);
      }
      return;
    }

    setState(() {
      _busy = false;
      _results.add({
        'engine': I18n.t('QW 安全电脑管家 · 查杀引擎'),
        'ok': false,
        'message': r['message']?.toString() ?? I18n.t('scanFailed'),
        'infected': false,
        'threats': const [],
      });
    });
  }

  /// 防护开关中心：实时防护 / 内核防护 / 云查杀 / 网络驱动器查杀 / 硬件虚拟化状态
  Future<void> _protectionCenter(BuildContext context) async {
    final rt0 = await Native.realtimeStatusAsync();
    final ks0 = await Native.kernelStatusAsync();
    final fs0 = await Native.fsHipsStatusAsync();
    final sec0 = Api.securitySettings();
    final hv0 = await Native.hvmStatusAsync();
    if (!context.mounted) return;
    var rtOn = ((rt0['data'] as Map?)?['enabled']) == true;
    var rtBlock = ((rt0['data'] as Map?)?['block_enabled']) == true;
    var rtAutoBackup = ((rt0['data'] as Map?)?['auto_backup_enabled']) == true;
    var kOn = ((ks0['data'] as Map?)?['available']) == true;
    var kVer = ((ks0['data'] as Map?)?['version'])?.toString() ?? '-';
    var kHips = ((ks0['data'] as Map?)?['hips_enabled']) == true;
    var fsOn = ((fs0['data'] as Map?)?['available']) == true && ((fs0['data'] as Map?)?['enabled']) == true;
    var fsOnline = ((fs0['data'] as Map?)?['available']) == true;
    var fsRules = (((fs0['data'] as Map?)?['rules'] as List?) ?? const []).map((e) => e.toString()).toList();
    final sd0 = (sec0['success'] == true && sec0['data'] is Map) ? (sec0['data'] as Map).cast<String, dynamic>() : <String, dynamic>{};
    final hd0 = (hv0['success'] == true && hv0['data'] is Map) ? (hv0['data'] as Map).cast<String, dynamic>() : <String, dynamic>{};
    var hvmPlatform = hd0['platform']?.toString() ?? '';
    var hvmSupported = hd0['supported'] == true;
    var hvmRunning = hd0['running'] == true;
    var hvmConfigured = hd0['hvci_configured'] == true;
    var hvmReboot = hd0['reboot_required'] == true;
    var hvmLocked = hd0['hvci_locked'] == true;
    var hvmCan = hd0['can_configure'] == true;
    var hvmVirt = hd0['virt']?.toString() ?? I18n.t('硬件虚拟化');
    var hvmOn = hvmRunning || hvmConfigured;
    var cloudOn = sd0['cloud_enabled'] == true;
    var netOn = sd0['scan_network_drives'] == true;
    var busy = false;
    var note = '';
    await showDialog<void>(
      context: context,
      builder: (ctx) => StatefulBuilder(builder: (ctx, setS) {
        Future<void> toggleRt(bool v) async {
          setS(() => busy = true);
          if (v) { Native.realtimeStart(); } else { Native.realtimeStop(); }
          final sp = await SharedPreferences.getInstance();
          await sp.setBool('realtime_on', v);
          final r = await Native.realtimeStatusAsync();
          if (ctx.mounted) setS(() { rtOn = ((r['data'] as Map?)?['enabled']) == true; busy = false; });
        }
        Future<void> toggleKernel(bool v) async {
          setS(() => busy = true);
          if (v) {
            final r = await Native.kernelInstallAsync();
            final dd = (r['data'] as Map?)?.cast<String, dynamic>() ?? {};
            kOn = dd['installed'] == true;
            kVer = dd['version']?.toString() ?? kVer;
            final ks1 = await Native.kernelStatusAsync();
            kHips = ((ks1['data'] as Map?)?['hips_enabled']) == true;
            note = kOn ? '${I18n.t('内核防护已开启')}${dd['self_protected'] == true ? I18n.t('，进程自我保护已就绪') : I18n.t('（自我保护未就绪）')}' : (dd['message']?.toString() ?? I18n.t('内核驱动未加载，请确认管理员权限与测试签名模式'));
          } else {
            final r = await Native.kernelUninstallAsync();
            final st = await Native.kernelStatusAsync();
            kOn = ((st['data'] as Map?)?['available']) == true;
            if (!kOn) kHips = false;
            note = r['message']?.toString() ?? (kOn ? I18n.t('卸载未完成') : I18n.t('内核防护已关闭'));
          }
          if (ctx.mounted) setS(() => busy = false);
        }
        Future<void> toggleSec(String key, bool v) async {
          final r = Api.securitySet(key, v);
          if (r['success'] != true) note = r['message']?.toString() ?? I18n.t('保存失败');
        }
        Future<void> refreshHvm() async {
          final r = await Native.hvmStatusAsync();
          final d = (r['success'] == true && r['data'] is Map)
              ? (r['data'] as Map).cast<String, dynamic>()
              : <String, dynamic>{};
          hvmPlatform = d['platform']?.toString() ?? '';
          hvmSupported = d['supported'] == true;
          hvmRunning = d['running'] == true;
          hvmConfigured = d['hvci_configured'] == true;
          hvmReboot = d['reboot_required'] == true;
          hvmLocked = d['hvci_locked'] == true;
          hvmCan = d['can_configure'] == true;
          hvmVirt = d['virt']?.toString() ?? I18n.t('硬件虚拟化');
          hvmOn = hvmRunning || hvmConfigured;
        }
        return AlertDialog(
          title: Text(I18n.t('防护开关'), style: TextStyle(fontSize: 16)),
          content: SizedBox(
            width: 460,
            child: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  SwitchListTile(
                    dense: true, contentPadding: EdgeInsets.zero,
                    title: Text(I18n.t('实时防护'), style: TextStyle(fontSize: 13, fontWeight: FontWeight.w600)),
                    subtitle: Text(I18n.t('轮询新进程/启动项/驱动并记录事件'), style: TextStyle(fontSize: 11)),
                    value: rtOn, onChanged: busy ? null : (v) => toggleRt(v),
                  ),
                  SwitchListTile(
                    dense: true, contentPadding: EdgeInsets.zero,
                    title: Text(I18n.t('实时行为拦截（自动结束高危进程）'), style: TextStyle(fontSize: 13, fontWeight: FontWeight.w600)),
                    subtitle: Text(I18n.t('默认关闭；开启后实时防护对评分≥6的新进程执行 taskkill /F（需管理员权限，可能误伤）'), style: TextStyle(fontSize: 11)),
                    value: rtBlock,
                    onChanged: busy ? null : (v) async {
                      setS(() => busy = true);
                      final r = await Native.realtimeSetBlockAsync(v);
                      rtBlock = (r['success'] == true) ? v : rtBlock;
                      if (ctx.mounted) setS(() => busy = false);
                    },
                  ),
                  SwitchListTile(
                    dense: true, contentPadding: EdgeInsets.zero,
                    title: Text(I18n.t('文档自动快照（每 6 小时）'), style: TextStyle(fontSize: 13, fontWeight: FontWeight.w600)),
                    subtitle: Text(I18n.t('开启后，实时防护在最近 6 小时无备份时自动备份桌面/文档/图片中的常见文档到本地快照区'), style: TextStyle(fontSize: 11)),
                    value: rtAutoBackup,
                    onChanged: busy ? null : (v) async {
                      setS(() => busy = true);
                      final r = await Native.realtimeSetAutobackupAsync(v);
                      rtAutoBackup = (r['success'] == true) ? v : rtAutoBackup;
                      note = r['message']?.toString() ?? note;
                      if (ctx.mounted) setS(() => busy = false);
                    },
                  ),
                  SwitchListTile(
                    dense: true, contentPadding: EdgeInsets.zero,
                    title: Text(I18n.ts('内核防护（WDM 驱动 {ver}）', {'ver': kOn ? kVer : ''}), style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w600)),
                    subtitle: Text(I18n.t('进程创建回调拦截 + 进程自我保护；关闭会停止并卸载驱动'), style: TextStyle(fontSize: 11)),
                    value: kOn, onChanged: busy ? null : (v) => toggleKernel(v),
                  ),
                  SwitchListTile(
                    dense: true, contentPadding: EdgeInsets.zero,
                    title: Text(I18n.t('内核注册表防护（HIPS）'), style: TextStyle(fontSize: 13, fontWeight: FontWeight.w600)),
                    subtitle: Text(I18n.t('内核回调拦截 Run/RunOnce/Winlogon/IFEO/BHO 持久化键的写入与删除，需内核驱动在线'), style: TextStyle(fontSize: 11)),
                    value: kHips,
                    onChanged: (busy || !kOn) ? null : (v) async {
                      setS(() => busy = true);
                      final r = await Native.kernelSetHipsAsync(v);
                      kHips = (r['success'] == true) ? v : kHips;
                      note = r['message']?.toString() ?? (kHips ? I18n.t('已开启内核注册表防护') : I18n.t('已关闭内核注册表防护'));
                      if (ctx.mounted) setS(() => busy = false);
                    },
                  ),
                  SwitchListTile(
                    dense: true, contentPadding: EdgeInsets.zero,
                    title: Text(I18n.ts('文件级 HIPS（Minifilter 驱动{ver}）', {'ver': fsOnline ? ' 1.0.0' : ''}), style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w600)),
                    subtitle: Text(I18n.t('拦截对文档/桌面/图片等受保护目录的写入、删除、重命名和覆盖；关闭仅停用规则不卸载驱动'), style: TextStyle(fontSize: 11)),
                    value: fsOn,
                    onChanged: busy ? null : (v) async {
                      setS(() => busy = true);
                      if (v) {
                        if (!fsOnline) {
                          final r = await Native.fsHipsDriverAsync('install');
                          final dd = (r['data'] as Map?)?.cast<String, dynamic>() ?? {};
                          fsOnline = dd['online'] == true;
                          if (dd['rules'] is List) fsRules = (dd['rules'] as List).map((e) => e.toString()).toList();
                          note = r['message']?.toString() ?? '';
                        } else {
                          final r = await Native.fsHipsConfigAsync(jsonEncode({'rules': fsRules, 'defaults': fsRules.isEmpty, 'enabled': true}));
                          note = r['message']?.toString() ?? '';
                        }
                        final st = await Native.fsHipsStatusAsync();
                        final sd = (st['data'] as Map?)?.cast<String, dynamic>() ?? {};
                        fsOnline = sd['available'] == true;
                        fsOn = fsOnline && sd['enabled'] == true;
                        if (sd['rules'] is List) fsRules = (sd['rules'] as List).map((e) => e.toString()).toList();
                      } else {
                        final r = await Native.fsHipsConfigAsync(jsonEncode({'rules': fsRules, 'enabled': false}));
                        note = r['success'] == true ? I18n.t('已关闭文件级 HIPS 规则（驱动保持加载）') : (r['message']?.toString() ?? I18n.t('关闭失败'));
                        fsOn = r['success'] == true ? false : fsOn;
                      }
                      if (ctx.mounted) setS(() => busy = false);
                    },
                  ),
                  ListTile(
                    dense: true, contentPadding: EdgeInsets.zero,
                    leading: const Icon(Icons.folder_copy_rounded, size: 20),
                    title: Text(I18n.t('自定义受保护目录'), style: TextStyle(fontSize: 13, fontWeight: FontWeight.w600)),
                    subtitle: Text(fsRules.isEmpty ? I18n.t('尚未配置；开启文件级 HIPS 时默认保护文档/桌面/图片/公共文档') : fsRules.join('；'), maxLines: 2, overflow: TextOverflow.ellipsis, style: const TextStyle(fontSize: 11)),
                    trailing: OutlinedButton(
                      onPressed: busy ? null : () async {
                        final edited = await _fsHipsRulesDialog(ctx, fsRules);
                        if (edited == null || !ctx.mounted) return;
                        setS(() => busy = true);
                        final r = await Native.fsHipsConfigAsync(jsonEncode({'rules': edited, 'enabled': fsOn}));
                        if (r['success'] == true) {
                          fsRules = edited;
                          note = r['message']?.toString() ?? I18n.t('保护目录已保存');
                          final st = await Native.fsHipsStatusAsync();
                          final sd = (st['data'] as Map?)?.cast<String, dynamic>() ?? {};
                          fsOnline = sd['available'] == true;
                          fsOn = fsOnline && sd['enabled'] == true;
                          if (sd['rules'] is List) fsRules = (sd['rules'] as List).map((e) => e.toString()).toList();
                        } else {
                          note = r['message']?.toString() ?? I18n.t('保存保护目录失败');
                        }
                        if (ctx.mounted) setS(() => busy = false);
                      },
                      child: Text(I18n.t('编辑'), style: TextStyle(fontSize: 12)),
                    ),
                  ),
                  SwitchListTile(
                    dense: true, contentPadding: EdgeInsets.zero,
                    title: Text(I18n.t('云查杀'), style: TextStyle(fontSize: 13, fontWeight: FontWeight.w600)),
                    subtitle: Text(I18n.t('只发送 SHA-256 哈希，不上传文件'), style: TextStyle(fontSize: 11)),
                    value: cloudOn, onChanged: busy ? null : (v) async { setS(() => cloudOn = v); await toggleSec('cloud_enabled', v); },
                  ),
                  SwitchListTile(
                    dense: true, contentPadding: EdgeInsets.zero,
                    title: Text(I18n.t('查杀网络驱动器'), style: TextStyle(fontSize: 13, fontWeight: FontWeight.w600)),
                    subtitle: Text(_virtSupported ? I18n.t('依赖硬件虚拟化加速') : I18n.t('需要硬件虚拟化支持，当前不可用'), style: TextStyle(fontSize: 11)),
                    value: netOn, onChanged: (busy || !_virtSupported) ? null : (v) async { setS(() => netOn = v); await toggleSec('scan_network_drives', v); },
                  ),
                  const Divider(height: 16),
                  SwitchListTile(
                    dense: true, contentPadding: EdgeInsets.zero,
                    title: Text(I18n.t('核晶硬件虚拟化防护'), style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w600)),
                    subtitle: Text(
                      hvmPlatform != 'windows'
                          ? I18n.t('仅支持 Windows')
                          : !hvmSupported
                              ? I18n.t('未检测到 VT-x/AMD-V，当前不可配置硬件虚拟化加固')
                              : hvmRunning
                                  ? I18n.ts('已检测到 {v}；系统内核隔离（VBS/HVCI）已开启', {'v': hvmVirt})
                                  : (hvmConfigured && hvmReboot)
                                      ? I18n.ts('已检测到 {v}；已配置 VBS/HVCI，重启后生效', {'v': hvmVirt})
                                      : hvmLocked
                                          ? I18n.ts('已检测到 {v}；HVCI 被系统篡改保护锁定，请到 Windows 安全中心操作', {'v': hvmVirt})
                                          : I18n.ts('已检测到 {v}；开启后调用 Windows 内核隔离 VBS/HVCI（非自研 HVM 驱动），需管理员权限并重启', {'v': hvmVirt}),
                      style: const TextStyle(fontSize: 11),
                    ),
                    value: hvmOn,
                    onChanged: (busy || hvmPlatform != 'windows' || !hvmSupported || !hvmCan || hvmLocked) ? null : (v) async {
                      setS(() => busy = true);
                      final r = await Native.hvmConfigureAsync(v);
                      if (r['success'] == true) {
                        await refreshHvm();
                        note = r['message']?.toString() ?? '';
                      } else {
                        note = r['message']?.toString() ?? I18n.t('系统内核隔离操作失败');
                      }
                      if (ctx.mounted) setS(() => busy = false);
                    },
                  ),
                  if (note.isNotEmpty) Padding(
                    padding: const EdgeInsets.only(top: 6),
                    child: Text(note, style: const TextStyle(fontSize: 11, color: Colors.orange)),
                  ),
                ],
              ),
            ),
          ),
          actions: [TextButton(onPressed: () => Navigator.of(ctx).pop(), child: Text(I18n.t('关闭')))],
        );
      }),
    );
  }

  /// 编辑文件级 HIPS 受保护目录（最多 32 条，需为盘符开头的绝对路径）
  Future<List<String>?> _fsHipsRulesDialog(BuildContext context, List<String> initial) async {
    final ctrl = TextEditingController();
    final items = List<String>.from(initial);
    String err = '';
    return showDialog<List<String>>(
      context: context,
      builder: (ctx) => StatefulBuilder(builder: (ctx, setS) {
        void add() {
          var t = ctrl.text.trim();
          while (t.endsWith('\\')) { t = t.substring(0, t.length - 1); }
          if (t.length < 4 || !RegExp(r'^[A-Za-z]:\\').hasMatch(t) || t.contains('*') || t.contains('?') || t.contains('"')) {
            setS(() => err = I18n.t('请输入盘符开头的绝对目录，例如 D:\\Work，不支持通配符'));
            return;
          }
          if (items.contains(t)) { setS(() => err = I18n.t('该目录已在列表中')); return; }
          if (items.length >= 32) { setS(() => err = I18n.t('最多 32 个受保护目录')); return; }
          setS(() { items.add(t); ctrl.clear(); err = ''; });
        }
        return AlertDialog(
          title: Text(I18n.t('自定义受保护目录'), style: TextStyle(fontSize: 16)),
          content: SizedBox(
            width: 480,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(I18n.t('这些目录下的写入、删除、重命名、覆盖会被文件级 HIPS 拦截，只读打开不受影响。'), style: TextStyle(fontSize: 12)),
                const SizedBox(height: 8),
                Row(children: [
                  Expanded(child: TextField(controller: ctrl, decoration: const InputDecoration(hintText: r'D:\Work', isDense: true))),
                  const SizedBox(width: 8),
                  FilledButton(onPressed: add, child: Text(I18n.t('添加'))),
                ]),
                if (err.isNotEmpty) Padding(padding: const EdgeInsets.only(top: 6), child: Text(err, style: const TextStyle(fontSize: 11, color: Colors.orange))),
                const SizedBox(height: 8),
                ConstrainedBox(
                  constraints: const BoxConstraints(maxHeight: 200),
                  child: items.isEmpty
                      ? Text(I18n.t('（暂无自定义目录）'), style: TextStyle(fontSize: 12))
                      : ListView(shrinkWrap: true, children: [
                          for (final p in items)
                            ListTile(
                              dense: true, contentPadding: EdgeInsets.zero,
                              title: Text(p, style: const TextStyle(fontSize: 12)),
                              trailing: IconButton(icon: const Icon(Icons.delete_outline_rounded, size: 18), tooltip: I18n.t('移除'), onPressed: () => setS(() { items.remove(p); err = ''; })),
                            ),
                        ]),
                ),
              ],
            ),
          ),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx), child: Text(I18n.t('取消'))),
            FilledButton(onPressed: () => Navigator.pop(ctx, List<String>.from(items)), child: Text(I18n.t('保存'))),
          ],
        );
      }),
    ).whenComplete(ctrl.dispose);
  }

  Future<void> _scanQuick() =>
      _runScan(() => Isolate.run(() => Api.scanByMode('quick', '')), I18n.t('快速扫描'));

  Future<void> _scanStartup() =>
      _runScan(() => Isolate.run(() => Api.scanByMode('startup', '')), I18n.t('启动项查杀'));

  Future<void> _defenseAudit() async {
    _toastScan(I18n.t('正在做防御体检…'));
    final r = await Api.defenseAudit();
    if (!mounted) return;
    final d = (r['success'] == true && r['data'] is Map)
        ? (r['data'] as Map).cast<String, dynamic>()
        : <String, dynamic>{};
    if (d.isEmpty) {
      _toastScan(r['message']?.toString() ?? I18n.t('防御体检失败'));
      return;
    }
    final checks = ((d['checks'] as List?) ?? const []).cast<dynamic>();
    await showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(I18n.ts('防御体检 · {score} 分', {'score': '${d['score'] ?? 0}'}), style: const TextStyle(fontSize: 16)),
        content: SizedBox(
          width: 520,
          child: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(I18n.ts('{summary}（通过 {pass} · 注意 {warn} · 风险 {fail} · 未知 {unknown}）', {'summary': '${d['summary'] ?? ''}', 'pass': '${d['pass'] ?? 0}', 'warn': '${d['warn'] ?? 0}', 'fail': '${d['fail'] ?? 0}', 'unknown': '${d['unknown'] ?? 0}'}),
                    style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w600)),
                const SizedBox(height: 4),
                Text('${d['note'] ?? ''}', style: TextStyle(fontSize: 11, color: Colors.grey.shade600)),
                const SizedBox(height: 10),
                for (final c in checks.cast<Map>()) ...[
                  Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Icon(
                        c['status'] == 'pass'
                            ? Icons.check_circle_rounded
                            : c['status'] == 'fail'
                                ? Icons.error_rounded
                                : c['status'] == 'warn'
                                    ? Icons.warning_amber_rounded
                                    : Icons.help_outline_rounded,
                        size: 16,
                        color: c['status'] == 'pass'
                            ? const Color(0xFF34C759)
                            : c['status'] == 'fail'
                                ? const Color(0xFFFF3B30)
                                : const Color(0xFFFF9500),
                      ),
                      const SizedBox(width: 6),
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text('${c['name'] ?? c['id']}', style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w600)),
                            Text('${c['detail'] ?? ''}', style: const TextStyle(fontSize: 11)),
                            if ((c['recommendation'] ?? '').toString().isNotEmpty)
                              Text(I18n.ts('建议：{rec}', {'rec': '${c['recommendation']}'}), style: TextStyle(fontSize: 10.5, color: Colors.grey.shade600)),
                            const SizedBox(height: 6),
                          ],
                        ),
                      ),
                    ],
                  ),
                ],
              ],
            ),
          ),
        ),
        actions: [TextButton(onPressed: () => Navigator.of(ctx).pop(), child: Text(I18n.t('关闭')))],
      ),
    );
  }

  Future<void> _systemCheck() async {
    _toastScan(I18n.t('正在做系统加固体检…'));
    final r = await Api.systemCheck();
    if (!mounted) return;
    final d = (r['success'] == true && r['data'] is Map)
        ? (r['data'] as Map).cast<String, dynamic>()
        : <String, dynamic>{};
    if (d.isEmpty) {
      _toastScan(r['message']?.toString() ?? I18n.t('系统体检失败'));
      return;
    }
    final checks = ((d['checks'] as List?) ?? const []).cast<dynamic>();
    final repairable = ((d['repairable'] as List?) ?? const []).cast<dynamic>();
    final act = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(I18n.ts('系统加固体检 · {score} 分', {'score': '${d['score'] ?? 0}'}), style: const TextStyle(fontSize: 16)),
        content: SizedBox(
          width: 540,
          child: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(I18n.ts('{summary}（正常 {pass} · 注意 {warn} · 风险 {fail} · 未知 {unknown}）', {'summary': '${d['summary'] ?? ''}', 'pass': '${d['pass'] ?? 0}', 'warn': '${d['warn'] ?? 0}', 'fail': '${d['fail'] ?? 0}', 'unknown': '${d['unknown'] ?? 0}'}),
                    style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w600)),
                const SizedBox(height: 4),
                Text('${d['note'] ?? ''}', style: TextStyle(fontSize: 11, color: Colors.grey.shade600)),
                const SizedBox(height: 10),
                for (final c in checks.cast<Map>()) ...[
                  Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Icon(
                        c['status'] == 'pass'
                            ? Icons.check_circle_rounded
                            : c['status'] == 'fail'
                                ? Icons.error_rounded
                                : c['status'] == 'warn'
                                    ? Icons.warning_amber_rounded
                                    : Icons.help_outline_rounded,
                        size: 16,
                        color: c['status'] == 'pass'
                            ? const Color(0xFF34C759)
                            : c['status'] == 'fail'
                                ? const Color(0xFFFF3B30)
                                : const Color(0xFFFF9500),
                      ),
                      const SizedBox(width: 6),
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text('${c['name'] ?? c['id']}', style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w600)),
                            Text('${c['detail'] ?? ''}', style: const TextStyle(fontSize: 11)),
                            if ((c['recommendation'] ?? '').toString().isNotEmpty && c['status'] != 'pass')
                              Text(I18n.ts('建议：{rec}', {'rec': '${c['recommendation']}'}), style: TextStyle(fontSize: 10.5, color: Colors.grey.shade600)),
                            const SizedBox(height: 6),
                          ],
                        ),
                      ),
                    ],
                  ),
                ],
              ],
            ),
          ),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.of(ctx).pop(), child: Text(I18n.t('关闭'))),
          if (repairable.isNotEmpty)
            FilledButton(
              onPressed: () => Navigator.of(ctx).pop('repair'),
              child: Text(I18n.t('systemRepair')),
            ),
        ],
      ),
    );
    if (act == 'repair' && mounted) {
      await _systemRepair();
    }
  }

  Future<void> _systemRepair() async {
    final yes = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(I18n.t('修复系统体检项'), style: TextStyle(fontSize: 16)),
        content: Text(
          I18n.t('pScanRepairBody'),
          style: const TextStyle(fontSize: 12),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.of(ctx).pop(false), child: Text(I18n.t('取消'))),
          FilledButton(onPressed: () => Navigator.of(ctx).pop(true), child: Text(I18n.t('确认修复'))),
        ],
      ),
    );
    if (yes != true || !mounted) return;
    _toastScan(I18n.t('正在备份并修复…'));
    final r = await Api.systemRepair();
    if (!mounted) return;
    final d = (r['success'] == true && r['data'] is Map)
        ? (r['data'] as Map).cast<String, dynamic>()
        : <String, dynamic>{};
    if (d.isEmpty) {
      _toastScan(r['message']?.toString() ?? I18n.t('系统修复失败'));
      return;
    }
    final acts = ((d['actions'] as List?) ?? const []).cast<dynamic>();
    final okN = acts.where((e) => e is Map && e['ok'] == true).length;
    final bad = acts.where((e) => e is Map && e['ok'] != true).toList();
    await showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(I18n.t('系统修复结果'), style: TextStyle(fontSize: 16)),
        content: SizedBox(
          width: 460,
          child: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(I18n.ts('操作成功 {ok} 项，失败 {bad} 项；评分 {before} → {after}', {'ok': '$okN', 'bad': '${bad.length}', 'before': '${d['before_score'] ?? '-'}', 'after': '${d['after_score'] ?? '-'}'}),
                    style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w600)),
                const SizedBox(height: 6),
                Text(I18n.ts('备份目录：{dir}', {'dir': '${d['backup'] ?? ''}'}), style: TextStyle(fontSize: 11, color: Colors.grey.shade700)),
                const SizedBox(height: 8),
                for (final a in acts.whereType<Map>()) ...[
                  Text(I18n.ts('{id}：{ok}', {'id': '${a['id']}', 'ok': '${a['ok'] == true ? I18n.t('成功') : '${I18n.t('失败')} ${a['error'] ?? ''}'}${a['note'] != null ? '（${a['note']}）' : ''}'}),
                      style: TextStyle(fontSize: 11, color: a['ok'] == true ? const Color(0xFF34C759) : const Color(0xFFFF3B30))),
                ],
              ],
            ),
          ),
        ),
        actions: [TextButton(onPressed: () => Navigator.of(ctx).pop(), child: Text(I18n.t('关闭')))],
      ),
    );
  }

  Future<void> _trustRecheck() async {
    _toastScan(I18n.t('正在复核信任区…'));
    final r = await Api.trustRecheck();
    if (!mounted) return;
    final d = (r['success'] == true && r['data'] is Map)
        ? (r['data'] as Map).cast<String, dynamic>()
        : <String, dynamic>{};
    final threats = ((d['threats'] as List?) ?? const []).cast<dynamic>();
    if (threats.isNotEmpty) {
      final targets = <String>[];
      for (final t in threats) {
        if (t is! Map) continue;
        final f = t['file']?.toString() ?? '';
        if (f.isEmpty) continue;
        final hits = ((t['threats'] as List?) ?? const []).map((e) => e.toString()).join('、');
        targets.add('$f · $hits');
      }
      if (targets.isNotEmpty) {
        setState(() {
          _results.add({
            'engine': I18n.t('信任区复核'),
            'ok': true,
            'message': I18n.ts('信任区复核发现 {n} 个可疑文件', {'n': '${targets.length}'}),
            'infected': true,
            'threats': targets,
          });
        });
        await _handleThreats(I18n.t('信任区复核'), targets);
        return;
      }
    }
    _toastScan(r['message']?.toString() ?? I18n.t('信任区未发现威胁'));
  }

  Future<void> _scanFull() =>
      _runScan(() => Isolate.run(() => Api.scanByMode('full', '')), I18n.t('全盘扫描'));

  Future<void> _scanUsb() async {
    if (_busy) return;
    final r = Api.usb();
    final raw = (r['success'] == true && r['data'] is Map)
        ? ((r['data']['drives'] as List?) ?? const [])
        : const [];
    final drives =
        raw.whereType<Map>().map((e) => e.cast<String, dynamic>()).toList();
    if (drives.isEmpty) {
      _toastScan(I18n.t('没有检测到 U 盘，请插入后再试'));
      return;
    }
    final picked = await showDialog<Map<String, dynamic>>(
      context: context,
      builder: (ctx) => SimpleDialog(
        title: Text(I18n.t('选择要扫描的 U 盘')),
        children: [
          for (final d in drives)
            SimpleDialogOption(
              onPressed: () => Navigator.of(ctx).pop(d),
              child: Row(
                children: [
                  const Icon(Icons.usb_rounded, size: 20),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          '${d['letter'] ?? ''}  ${d['label'] ?? ''}',
                          style: const TextStyle(fontWeight: FontWeight.w600),
                        ),
                        Text(
                          '${d['size_gb'] ?? 0} GB · ${d['filesystem'] ?? ''}'
                          '${d['risk'] == true ? I18n.t(' · 有 autorun 风险') : ''}',
                          style: const TextStyle(fontSize: 11),
                        ),
                      ],
                    ),
                  ),
                ],
              ),
            ),
        ],
      ),
    );
    if (picked == null || !mounted) return;
    final root = '${picked['letter']}\\';
    await _runScan(
      () => Isolate.run(() => Api.scanByMode('usb', root)),
      I18n.t('U 盘扫描'),
    );
  }

  Future<void> _scanCustom() async {
    final t = _pathCtrl.text.trim();
    if (t.isEmpty) return;
    await _runScan(
      () => Isolate.run(() => Api.scanByMode('custom', t)),
      I18n.t('指定位置扫描'),
    );
  }

  Future<void> _cancelScan() async {
    if (!await strictAuth(context, I18n.t('停止查杀'))) return;
    Api.scanCancel();
    if (mounted) {
      _fx.value = ScanFxData(stage: I18n.t('正在停止…'));
    }
  }

  Widget _rulesCard() {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final hashes = (_rules['hashes'] as num?)?.toInt() ?? 0;
    final names = (_rules['names'] as num?)?.toInt() ?? 0;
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
              Text(
                I18n.t('QW 引擎 · 病毒库'),
                style: TextStyle(fontSize: 13, fontWeight: FontWeight.w600),
              ),
              const Spacer(),
              TextButton.icon(
                onPressed: _loadRules,
                icon: const Icon(Icons.refresh_rounded, size: 16),
                label: Text(I18n.t('刷新'), style: TextStyle(fontSize: 12)),
              ),
            ],
          ),
          Text(
            I18n.ts('病毒库：哈希 {h} 条 · 文件名规则 {n} 条 · 自定义 YARA {y} 条{updated}', {
              'h': '$hashes',
              'n': '$names',
              'y': '${(_rules['yara_custom_rules'] as num?)?.toInt() ?? 0}',
              'updated': _rulesUpdatedText(),
            }),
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
                label: Text(I18n.t('导入哈希文件'), style: TextStyle(fontSize: 12)),
              ),
              FilledButton.tonalIcon(
                onPressed: _importYara,
                icon: const Icon(Icons.rule_rounded, size: 16),
                label: Text(I18n.t('导入 YARA 规则'), style: TextStyle(fontSize: 12)),
              ),
              FilledButton.tonalIcon(
                onPressed: _updateRulesOnline,
                icon: const Icon(Icons.cloud_download_rounded, size: 16),
                label: Text(I18n.t('在线更新'), style: TextStyle(fontSize: 12)),
              ),
            ],
          ),
        ],
      ),
    );
  }

  String _rulesUpdatedText() {
    final ms = (_rules['last_update'] as num?)?.toInt() ?? 0;
    if (ms <= 0) return '';
    final d = DateTime.fromMillisecondsSinceEpoch(ms);
    String two(int v) => v.toString().padLeft(2, '0');
    return I18n.ts(' · 上次在线更新 {date}', {'date': '${two(d.month)}-${two(d.day)} ${two(d.hour)}:${two(d.minute)}'});
  }

  /// 在线更新病毒库：一次拉三样（SHA-256 哈希、文件名规则、YARA 在线规则）
  Future<void> _updateRulesOnline() async {
    if (!await strictAuth(context, I18n.t('在线更新病毒库'))) return;
    _toastScan(I18n.t('正在从 GitHub 拉取最新特征库…'));
    final r = await Isolate.run(() => Api.rulesUpdate());
    if (!mounted) return;
    if (r['success'] == true) {
      final d = r['data'];
      final ha = (d?['hashes']?['added'] as num?)?.toInt() ?? 0;
      final na = (d?['names']?['added'] as num?)?.toInt() ?? 0;
      final yn = (d?['yara']?['online'] as num?)?.toInt() ?? 0;
      final errs = ((d?['errors'] as List?) ?? const []).cast<dynamic>();
      final tail = errs.isEmpty ? '' : I18n.ts('（部分失败：{errs}）', {'errs': errs.join(I18n.lang == 'zh' || I18n.lang == 'hant' ? '；' : '; ')});
      _toastScan(I18n.ts('在线更新完成：哈希 +{ha}、名称规则 +{na}、YARA {yn} 条{tail}', {'ha': '$ha', 'na': '$na', 'yn': '$yn', 'tail': tail}));
    } else {
      _toastScan(r['message']?.toString() ?? I18n.t('在线更新失败'));
    }
    _loadRules();
  }

  Future<void> _importHashes() async {
    if (!await strictAuth(context, I18n.t('导入病毒哈希库'))) return;
    final ctrl = TextEditingController();
    final path = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(I18n.t('导入哈希文件'), style: TextStyle(fontSize: 16)),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              I18n.t('选一个 txt，一行一个 SHA-256（64 位十六进制），# 开头是注释'),
              style: TextStyle(fontSize: 12),
            ),
            const SizedBox(height: 10),
            TextField(
              controller: ctrl,
              decoration: InputDecoration(
                hintText: r'C:\Users\me\hashes.txt',
                isDense: true,
              ),
            ),
          ],
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx),
            child: Text(I18n.t('取消')),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, ctrl.text.trim()),
            child: Text(I18n.t('导入')),
          ),
        ],
      ),
    );
    if (path == null || path.isEmpty) return;
    final r = Api.rulesImport(path);
    if (r['success'] == true) {
      final a = (r['data']?['added'] as num?)?.toInt() ?? 0;
      final t = (r['data']?['total'] as num?)?.toInt() ?? 0;
      _toastScan(I18n.ts('已导入：新增 {a} 条，库内共 {t} 条', {'a': '$a', 't': '$t'}));
    } else {
      _toastScan(r['message']?.toString() ?? I18n.t('导入失败'));
    }
    _loadRules();
  }

  Future<void> _importYara() async {
    if (!await strictAuth(context, I18n.t('导入 YARA 规则'))) return;
    final ctrl = TextEditingController();
    final path = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(I18n.t('导入 YARA 规则'), style: TextStyle(fontSize: 16)),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              I18n.t('选一个 .yar / .yara 文件，导入后会先编译校验；语法有错会直接提示，不会影响已有规则。'),
              style: TextStyle(fontSize: 12),
            ),
            const SizedBox(height: 10),
            TextField(
              controller: ctrl,
              decoration: const InputDecoration(hintText: r'C:\Users\me\custom.yar', isDense: true),
            ),
          ],
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx), child: Text(I18n.t('取消'))),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, ctrl.text.trim()),
            child: Text(I18n.t('导入')),
          ),
        ],
      ),
    );
    if (path == null || path.isEmpty) return;
    final r = Api.yaraImport(path);
    if (r['success'] == true) {
      final a = (r['data']?['rules_added'] as num?)?.toInt() ?? 0;
      final t = (r['data']?['custom_rules'] as num?)?.toInt() ?? 0;
      _toastScan(I18n.ts('YARA 规则已导入：+{a} 条，自定义规则共 {t} 条', {'a': '$a', 't': '$t'}));
    } else {
      _toastScan(r['message']?.toString() ?? I18n.t('YARA 导入失败'));
    }
    _loadRules();
  }

  void _toastScan(String m) {
    if (m.isEmpty) return;
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(m)));
  }

  Future<void> _handleThreats(String scope, List<dynamic> threats) async {
    // 从所有命中记录里取真实文件路径（"路径 · 描述"）；云查杀/启发式可能一次命中多条，
    // 旧逻辑只拿第一条，后面的云查杀命中不会进隔离库 —— 这里改成逐条处理。
    final targets = <String>[];
    for (final t in threats) {
      final s = t.toString();
      final i = s.indexOf(' · ');
      final p = (i > 0 ? s.substring(0, i) : s).trim();
      if (p.isNotEmpty && !targets.contains(p)) targets.add(p);
    }
    if (targets.isEmpty) targets.add(scope);
    if (!mounted) return;
    if (!_results.any((r) => r['infected'] == true)) return;

    final sec = Api.securitySettings();
    final action = (sec['success'] == true && sec['data'] is Map)
        ? (sec['data']['virus_action']?.toString() ?? 'ask')
        : 'ask';

    if (action == 'record') {
      _toastScan(I18n.ts('已记录 {n} 项威胁，没有动文件', {'n': '${targets.length}'}));
      return;
    }
    if (action == 'auto') {
      if (!await strictAuth(context, I18n.t('将威胁移入隔离库'))) {
        _toastScan(I18n.t('严格模式：已取消自动隔离'));
        return;
      }
      var okCount = 0;
      var failCount = 0;
      String? lastErr;
      for (final t in targets.take(32)) {
        final r = Api.quarantineAdd(t, 'multi', I18n.t('查杀命中，自动隔离'));
        if (r['success'] == true) {
          okCount++;
        } else {
          failCount++;
          lastErr = r['message']?.toString();
        }
      }
      _toastScan(
        '${I18n.ts('已自动隔离 {ok} 项', {'ok': '$okCount'})}'
        '${failCount > 0 ? '${I18n.ts('，失败 {n} 项{err}', {'n': '$failCount', 'err': lastErr != null ? I18n.ts('：{err}', {'err': lastErr}) : ''})}' : I18n.t('，原目录里看不到它了')}',
      );
      return;
    }
    await _virusDialog(targets.first, targets);
  }

  /// 发现病毒的弹窗：立即处理 / 展开详情（仅允许一次、加信任区）
  Future<void> _virusDialog(String target, [List<String> extra = const []]) async {
    final allTargets = <String>[target, ...extra].toSet().toList();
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
                      Expanded(
                        child: Text(
                          I18n.t('threatFound'),
                          style: const TextStyle(
                            fontSize: 18,
                            fontWeight: FontWeight.w800,
                          ),
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 12),
                  Text(
                    allTargets.length > 1 ? I18n.ts('{target} 等 {n} 项', {'target': target, 'n': '${allTargets.length}'}) : target,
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
                          expanded ? I18n.t('collapse') : I18n.t('expand'),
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
                            I18n.t('仅允许这一次'),
                            Icons.check_rounded,
                            () => Navigator.of(ctx).pop('once'),
                          ),
                          const SizedBox(height: 8),
                          _wideBtn(
                            I18n.t('把这个文件放进信任区（以后不再扫它）'),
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
                        child: Text(I18n.t('稍后')),
                      ),
                      const SizedBox(width: 8),
                      LiquidButton(
                        text: I18n.t('立即处理'),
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
        if (!await strictAuth(context, I18n.t('将威胁移入隔离库'))) break;
        var okCount = 0;
        var failCount = 0;
        String? lastErr;
        for (final t in allTargets.take(32)) {
          final r = Api.quarantineAdd(t, 'multi', I18n.t('用户选择立即处理'));
          if (r['success'] == true) {
            okCount++;
          } else {
            failCount++;
            lastErr = r['message']?.toString();
          }
        }
        _toastScan(
          failCount == 0
              ? I18n.ts('已移入隔离库 {ok} 项，原目录里看不到它们了，要还原去隔离库点恢复', {'ok': '$okCount'})
              : I18n.ts('已移入隔离库 {ok} 项，失败 {fail} 项{err}', {'ok': '$okCount', 'fail': '$failCount', 'err': lastErr != null ? I18n.ts('：{err}', {'err': lastErr}) : ''}),
        );
        break;
      case 'once':
        _toastScan(I18n.t('已放行这一次'));
        break;
      case 'trust':
        if (!await strictAuth(context, I18n.t('加入信任区'))) break;
        for (final t in allTargets.take(32)) {
          Api.whitelistAdd(t);
        }
        _toastScan(I18n.ts('已把 {n} 项加入信任区，以后不再扫它', {'n': '${allTargets.length.clamp(1, 32)}'}));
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
          border: Border.all(color: Colors.white.withOpacity(0.12)),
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
    return Padding(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          PageTitle(
            title: I18n.t('scan'),
            subtitle: I18n.t('内置引擎扫描，外部工具可一键唤起'),
          ),
          const SizedBox(height: 16),
          LiquidGlass(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  I18n.t('QW 安全电脑管家 · 查杀引擎'),
                  style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700),
                ),
                const SizedBox(height: 6),
                Text(
                  I18n.t('四个子引擎合并工作：特征库 · 启发式 · Defender · YARA —— 全部内置，无需另装'),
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
                    hintText: I18n.t('例如 C:\\Users\\me\\Downloads'),
                    isDense: true,
                    border: OutlineInputBorder(
                      borderRadius: BorderRadius.circular(12),
                    ),
                  ),
                ),
                const SizedBox(height: 14),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    LiquidButton(
                      text: I18n.t('快速扫描'),
                      icon: Icons.bolt_rounded,
                      onTap: _busy ? null : _scanQuick,
                    ),
                    LiquidButton(
                      text: I18n.t('全盘扫描'),
                      icon: Icons.storage_rounded,
                      primary: false,
                      onTap: _busy ? null : _scanFull,
                    ),
                    LiquidButton(
                      text: I18n.t('启动项查杀'),
                      icon: Icons.power_settings_new_rounded,
                      primary: false,
                      onTap: _busy ? null : _scanStartup,
                    ),
                    LiquidButton(
                      text: I18n.t('防御体检'),
                      icon: Icons.health_and_safety_rounded,
                      primary: false,
                      onTap: _busy ? null : _defenseAudit,
                    ),
                    LiquidButton(
                      text: I18n.t('防护开关'),
                      icon: Icons.toggle_on_rounded,
                      primary: false,
                      onTap: _busy ? null : () => _protectionCenter(context),
                    ),
                    LiquidButton(
                      text: I18n.t('systemCheck'),
                      icon: Icons.fact_check_rounded,
                      primary: false,
                      onTap: _busy ? null : _systemCheck,
                    ),
                    LiquidButton(
                      text: I18n.t('trustRecheck'),
                      icon: Icons.verified_user_rounded,
                      primary: false,
                      onTap: _busy ? null : _trustRecheck,
                    ),
                    LiquidButton(
                      text: I18n.t('U 盘扫描'),
                      icon: Icons.usb_rounded,
                      primary: false,
                      onTap: _busy ? null : _scanUsb,
                    ),
                    LiquidButton(
                      text: I18n.t('指定位置扫描'),
                      icon: Icons.folder_open_rounded,
                      primary: false,
                      onTap: _busy ? null : _scanCustom,
                    ),
                    if (_busy)
                      LiquidButton(
                        text: I18n.t('停止'),
                        icon: Icons.stop_circle_rounded,
                        primary: false,
                        onTap: () {
                          _cancelScan();
                        },
                      ),
                  ],
                ),
                const SizedBox(height: 10),
                // 硬件虚拟化探测结果；支持时解锁「查杀网络驱动器」与「云查杀」开关
                Row(
                  children: [
                    Icon(
                      Icons.memory_rounded,
                      size: 16,
                      color: _virtSupported
                          ? const Color(0xFF34C759)
                          : Colors.grey,
                    ),
                    const SizedBox(width: 6),
                    Expanded(
                      child: Text(
                        I18n.ts('硬件虚拟化：{v}{s}', {
                          'v': _virtText,
                          's': _virtSupported ? I18n.t(' · 已解锁网络驱动器查杀与云查杀') : '',
                        }),
                        style: TextStyle(
                          fontSize: 12,
                          color: isDark ? Colors.white60 : Colors.black54,
                        ),
                      ),
                    ),
                    if (_virtSupported) ...[
                      Text(I18n.t('查杀网络驱动器'), style: TextStyle(fontSize: 12)),
                      Switch.adaptive(
                        value: _scanNetDrives,
                        onChanged: _busy
                            ? null
                            : (v) {
                                setState(() => _scanNetDrives = v);
                                _setScanOpt('scan_network_drives', v);
                              },
                      ),
                      const SizedBox(width: 6),
                      Text(I18n.t('云查杀'), style: TextStyle(fontSize: 12)),
                      Switch.adaptive(
                        value: _cloudScan,
                        onChanged: _busy
                            ? null
                            : (v) {
                                setState(() => _cloudScan = v);
                                _setScanOpt('cloud_enabled', v);
                              },
                      ),
                      IconButton(
                        tooltip: I18n.t('云查杀设置（PYAS / VirusTotal / 通用接口）'),
                        icon: const Icon(Icons.cloud_queue_rounded, size: 18),
                        onPressed: _busy ? null : () => _cloudConfigDialog(),
                        padding: const EdgeInsets.only(left: 2),
                        constraints: const BoxConstraints(),
                      ),
                    ],
                  ],
                ),
                const SizedBox(height: 10),

                // 这里原来有两个按钮：调用火绒、调用 PYAS。
                // 火绒的引擎无法脱离它的服务和驱动单独运行，留着按钮只会点出
                // 「本机没有检测到火绒」；PYAS 的启发式已经并进 QW 引擎里了，
                // 不需要再外挂一个。两个按钮一起去掉，扫描只用内置的四个子引擎。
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
                                    crossAxisAlignment:
                                        CrossAxisAlignment.start,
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
                                                ? I18n.t('threatFound')
                                                : I18n.t('noThreat'))
                                            : r['message'].toString(),
                                        style: TextStyle(
                                          fontSize: 12,
                                          color: isDark
                                              ? Colors.white54
                                              : Colors.black54,
                                        ),
                                      ),
                                      if (infected)
                                        for (final t
                                            in ((r['threats'] as List?) ??
                                                    const [])
                                                .take(5))
                                          Padding(
                                            padding:
                                                const EdgeInsets.only(top: 3),
                                            child: Text(
                                              t.toString(),
                                              maxLines: 1,
                                              overflow: TextOverflow.ellipsis,
                                              style: const TextStyle(
                                                fontSize: 10.5,
                                                color: Colors.redAccent,
                                              ),
                                            ),
                                          ),
                                      for (final w
                                          in ((r['warnings'] as List?) ??
                                                  const [])
                                              .take(5))
                                        Padding(
                                          padding: const EdgeInsets.only(top: 3),
                                          child: Text(
                                            w.toString(),
                                            maxLines: 1,
                                            overflow: TextOverflow.ellipsis,
                                            style: const TextStyle(
                                              fontSize: 10.5,
                                              color: Colors.amber,
                                            ),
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
      ),
    );
  }
}

// ======================= 白名单 =======================

/// 独立的信任区页面：添加/移除都是显式操作，失败会直接说出来，
/// 不再借用查杀页的路径输入框（之前空输入直接 return，看起来就是点了没反应）。
class WhitelistPage extends StatefulWidget {
  const WhitelistPage({super.key});
  @override
  State<WhitelistPage> createState() => _WhitelistPageState();
}

class _WhitelistPageState extends State<WhitelistPage> {
  final _ctrl = TextEditingController();
  final _fkw = TextEditingController();
  List<String> _items = const [];
  bool _busy = false;
  String _f = '';

  /// AI 搜索后的视图：拼音、繁体、错字都能命中路径。
  List<String> get _view {
    if (_f.trim().isEmpty) return _items;
    final hits = AiSearch.rank(
      _items
          .map((e) => AiDoc<String>(value: e, title: e.split(r'\').last, subtitle: e))
          .toList(),
      _f,
    );
    return hits.map((d) => d.value).toList();
  }

  @override
  void initState() {
    super.initState();
    _load();
  }

  @override
  void dispose() {
    _ctrl.dispose();
    _fkw.dispose();
    super.dispose();
  }

  void _load() {
    final r = Api.whitelist();
    if (r['success'] == true && r['data'] is Map) {
      final raw = (r['data']['items'] as List?) ?? const [];
      if (mounted) {
        setState(() => _items = raw.map((e) => e.toString()).toList());
      }
    }
  }

  void _toast(String m) {
    if (m.isEmpty || !mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(m)));
  }

  Future<void> _change(bool add, [String? preset]) async {
    final path = (preset ?? _ctrl.text).trim();
    if (path.isEmpty) {
      _toast(I18n.t('pWlEmptyPath'));
      return;
    }
    if (!await strictAuth(context, add ? I18n.t('pWlAuthAdd') : I18n.t('pWlAuthRemove'))) return;
    setState(() => _busy = true);
    final r = add ? Api.whitelistAdd(path) : Api.whitelistRemove(path);
    if (!mounted) return;
    setState(() => _busy = false);
    _toast(r['message']?.toString() ?? (r['success'] == true ? I18n.t('pWlDone') : I18n.t('pWlFail')));
    if (r['success'] == true) {
      if (add) _ctrl.clear();
      _load();
    }
  }

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    return Padding(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          PageTitle(title: I18n.t('whitelist'), subtitle: I18n.t('pWlSub')),
          const SizedBox(height: 16),
          LiquidGlass(
            radius: 26,
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                TextField(
                  controller: _ctrl,
                  decoration: InputDecoration(
                    hintText: I18n.t('pWlPathHint'),
                    isDense: true,
                    border: OutlineInputBorder(
                      borderRadius: BorderRadius.circular(12),
                    ),
                  ),
                  onSubmitted: (_) => _change(true),
                ),
                const SizedBox(height: 12),
                TextField(
                  controller: _fkw,
                  onChanged: (v) => setState(() => _f = v),
                  decoration: InputDecoration(
                    hintText: I18n.t('pWlSearchHint'),
                    prefixIcon: const Icon(Icons.search_rounded, size: 18),
                    isDense: true,
                    border: OutlineInputBorder(
                      borderRadius: BorderRadius.circular(12),
                    ),
                  ),
                ),
                const SizedBox(height: 12),
                Row(
                  children: [
                    LiquidButton(
                      text: I18n.t('pWlAddBtn'),
                      icon: Icons.playlist_add_rounded,
                      onTap: _busy ? null : () => _change(true),
                    ),
                    const SizedBox(width: 8),
                    LiquidButton(
                      text: I18n.t('pWlRemoveBtn'),
                      icon: Icons.playlist_remove_rounded,
                      primary: false,
                      onTap: _busy ? null : () => _change(false),
                    ),
                    const Spacer(),
                    Text(
                      _f.trim().isEmpty
                          ? I18n.ts('pWlCount', {'n': '${_items.length}'})
                          : I18n.ts('pWlCountFiltered', {'v': '${_view.length}', 'n': '${_items.length}'}),
                      style: TextStyle(
                        fontSize: 12,
                        color: isDark ? Colors.white54 : Colors.black45,
                      ),
                    ),
                  ],
                ),
              ],
            ),
          ),
          const SizedBox(height: 14),
          Expanded(
            child: _view.isEmpty
                ? Center(
                    child: Text(
                      I18n.t('pWlEmpty'),
                      style: TextStyle(
                        fontSize: 13,
                        color: isDark ? Colors.white54 : Colors.black45,
                      ),
                    ),
                  )
                : ListView.separated(
                    itemCount: _view.length,
                    separatorBuilder: (_, __) => const SizedBox(height: 8),
                    itemBuilder: (context, i) {
                      final path = _view[i];
                      return LiquidGlass(
                        radius: 20,
                        padding: const EdgeInsets.symmetric(
                          horizontal: 12,
                          vertical: 8,
                        ),
                        child: Row(
                          children: [
                            const Icon(
                              Icons.verified_user_rounded,
                              size: 18,
                              color: Color(0xFF34C759),
                            ),
                            const SizedBox(width: 10),
                            Expanded(
                              child: Text(
                                path,
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: const TextStyle(fontSize: 12),
                              ),
                            ),
                            IconButton(
                              tooltip: I18n.t('pWlRemoveTip'),
                              icon: const Icon(Icons.close_rounded, size: 18),
                              onPressed:
                                  _busy ? null : () => _change(false, path),
                            ),
                          ],
                        ),
                      );
                    },
                  ),
          ),
        ],
      ),
    );
  }
}

// ======================= 首页概览 =======================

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
    var quar = 0;
    // 计数在后台 isolate 读：首页一打开就在 UI 线程扫规则目录/隔离区，
    // 磁盘忙的时候会整窗卡半秒，用户看到的就是「点完首页没反应」。
    Map<String, dynamic> counts = const {};
    try {
      counts = await Isolate.run(_homeCountsTask);
    } catch (_) {}
    final rs = (counts['rules'] as Map?)?.cast<String, dynamic>() ?? const {};
    if (rs['success'] == true && rs['data'] is Map) {
      final d = (rs['data'] as Map).cast<String, dynamic>();
      rules = ((d['hashes'] as num?)?.toInt() ?? 0) +
          ((d['names'] as num?)?.toInt() ?? 0);
      yara = d['yara'] == true;
    }
    final q =
        (counts['quarantine'] as Map?)?.cast<String, dynamic>() ?? const {};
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

    return Padding(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
        PageTitle(
          title: I18n.t('home'),
          subtitle: I18n.t('homeSub'),
          trailing: _StatusChip(loaded: _loaded, primary: primary),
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
                        I18n.t('ruleBase'),
                        note: _yara
                            ? I18n.t('yaraReady')
                            : I18n.t('yaraNotReady'),
                        count: _loaded ? _rules : null,
                        unit: I18n.t('unitRules'),
                      ),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: _stat(
                        Icons.inventory_2_rounded,
                        I18n.t('quarantineFiles'),
                        note: I18n.t('quarantineNote'),
                        count: _loaded ? _quarantine : null,
                        unit: I18n.t('unitItems'),
                      ),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: _stat(
                        Icons.shield_rounded,
                        I18n.t('realtimeGuard'),
                        note: I18n.t('realtimeNote'),
                        text: I18n.t('realtimeOk'),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 18),
                Padding(
                  padding: const EdgeInsets.only(left: 4, bottom: 8),
                  child: Text(
                    I18n.t('quickActions'),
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
                        I18n.t('quickScan'),
                        I18n.t('quickScanNote'),
                        primary,
                        () => _go(3),
                      ),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: _quick(
                        Icons.cleaning_services_rounded,
                        I18n.t('quickClean'),
                        I18n.t('quickCleanNote'),
                        const Color(0xFF18A058),
                        () => _go(2),
                      ),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: _quick(
                        Icons.widgets_rounded,
                        I18n.t('quickTools'),
                        I18n.t('quickToolsNote'),
                        const Color(0xFFB26A00),
                        () => _go(6),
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
      ),
    );
  }

  Widget _hero(Color primary, bool isDark) {
    return MagneticCard(
      radius: 28,
      padding: const EdgeInsets.fromLTRB(24, 22, 24, 20),
      glowColor: primary,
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
                  I18n.t('protectedFor'),
                  style: TextStyle(
                    fontSize: 14,
                    fontWeight: FontWeight.w600,
                    color: isDark ? Colors.white70 : Colors.black54,
                  ),
                ),
                Row(
                  crossAxisAlignment: CrossAxisAlignment.end,
                  children: [
                    // 天数从 0 滚到实际值：第一次打开首页时数字是「涨」出来的，
                    // 之后每天 +1 也只是小幅滚动，不会整页跳一下
                    CountUpText(
                      value: _days,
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
                        I18n.t('days'),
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
                  I18n.t('sinceRun').replaceAll('{d}', _sinceText),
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

  /// 统计卡。count 为 null 表示还没读回来，垫骨架条；
  /// 读回来之后数字从 0 滚到实际值，单位跟在数字后面。
  /// 图标颜色跟随主题色 —— 以前写死 0xFF2F7BFF，用户在设置里换了主题色
  /// 这三个图标还是蓝的，和整页配色对不上。
  Widget _stat(
    IconData icon,
    String title, {
    required String note,
    int? count,
    String? text,
    String? unit,
  }) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final primary = Theme.of(context).colorScheme.primary;
    return MagneticCard(
      radius: 20,
      padding: const EdgeInsets.fromLTRB(14, 12, 14, 12),
      glowColor: primary,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(icon, size: 16, color: primary),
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
          if (count != null)
            Row(
              crossAxisAlignment: CrossAxisAlignment.baseline,
              textBaseline: TextBaseline.alphabetic,
              children: [
                Flexible(
                  child: CountUpText(
                    value: count,
                    style: const TextStyle(
                      fontSize: 19,
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                ),
                if (unit != null) ...[
                  const SizedBox(width: 3),
                  Text(
                    unit,
                    style: TextStyle(
                      fontSize: 11,
                      fontWeight: FontWeight.w600,
                      color: isDark ? Colors.white54 : Colors.black54,
                    ),
                  ),
                ],
              ],
            )
          else if (text != null)
            Text(
              text,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: const TextStyle(fontSize: 19, fontWeight: FontWeight.w700),
            )
          else
            const SkeletonBar(width: 56, height: 20),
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
    return MagneticCard(
      radius: 22,
      padding: const EdgeInsets.fromLTRB(12, 14, 12, 14),
      glowColor: color,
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

/// 首页右上角的状态徽标。
///
/// 读数回来之前显示「正在读取」+ 灰色静止点，回来之后变成「防护运行中」
/// + 缓慢呼吸的绿点。呼吸用一条 TweenAnimationBuilder 循环跑，不占全局
/// Ui.tick —— 全局时钟一开就是整窗重绘，为一个 6 像素的点太不划算。
class _StatusChip extends StatefulWidget {
  final bool loaded;
  final Color primary;

  const _StatusChip({required this.loaded, required this.primary});

  @override
  State<_StatusChip> createState() => _StatusChipState();
}

class _StatusChipState extends State<_StatusChip>
    with SingleTickerProviderStateMixin {
  late final AnimationController _c = AnimationController(
    vsync: this,
    duration: const Duration(milliseconds: 1800),
  );

  @override
  void initState() {
    super.initState();
    if (Ui.isOn('breathing') && !Ui.lowGpu.value) {
      _c.repeat(reverse: true);
    }
  }

  @override
  void dispose() {
    _c.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final p = widget.primary;
    final ok = widget.loaded;
    final dot = ok ? const Color(0xFF18A058) : Colors.grey;
    return AnimatedContainer(
      duration: Ui.dur('cardEntrance', 300),
      curve: Ui.soft,
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
      decoration: BoxDecoration(
        color: p.withValues(alpha: ok ? 0.14 : 0.08),
        borderRadius: BorderRadius.circular(999),
        border: Border.all(color: p.withValues(alpha: ok ? 0.35 : 0.18)),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          AnimatedBuilder(
            animation: _c,
            builder: (_, __) {
              final t = _c.value;
              return Container(
                width: 6,
                height: 6,
                decoration: BoxDecoration(
                  shape: BoxShape.circle,
                  color: dot.withValues(alpha: ok ? 0.45 + 0.55 * t : 0.5),
                  boxShadow: ok
                      ? [
                          BoxShadow(
                            color: dot.withValues(alpha: 0.45 * t),
                            blurRadius: 6 * t,
                            spreadRadius: 1.5 * t,
                          ),
                        ]
                      : null,
                ),
              );
            },
          ),
          const SizedBox(width: 6),
          Text(
            ok ? I18n.t('protectOn') : I18n.t('protectReading'),
            style: TextStyle(
              fontSize: 11,
              fontWeight: FontWeight.w600,
              color: p,
            ),
          ),
        ],
      ),
    );
  }
}

// ======================= 工具合集 =======================

class ToolsPage extends StatefulWidget {
  const ToolsPage({super.key});

  @override
  State<ToolsPage> createState() => _ToolsPageState();
}

class _ToolsPageState extends State<ToolsPage> {
  final TextEditingController _search = TextEditingController();
  String _kw = '';

  /// 工具清单：界面上一律带「QW 安全电脑管家」前缀
  /// 工具按「图吧工具箱」那种分组方式组织，不再一锅端平铺。
  static List<String> get _cats => [
    I18n.t('硬件检测'),
    I18n.t('系统优化'),
    I18n.t('磁盘与文件'),
    I18n.t('网络与安全'),
    I18n.t('外观与维护'),
  ];
  static List<(String, IconData, String, String)> get _tools => [
    (I18n.t('整机信息总览'), Icons.computer_rounded, I18n.t('CPU/主板/BIOS/内存/显卡一次看全'), I18n.t('硬件检测')),
    (I18n.t('CPU 信息'), Icons.memory_rounded, I18n.t('核心、线程、缓存、主频'), I18n.t('硬件检测')),
    (I18n.t('主板与 BIOS'), Icons.developer_board_rounded, I18n.t('主板型号、BIOS 版本与日期'), I18n.t('硬件检测')),
    (I18n.t('内存条'), Icons.view_week_rounded, I18n.t('每条内存的厂商、容量、频率'), I18n.t('硬件检测')),
    (I18n.t('显卡详情'), Icons.videogame_asset_rounded, I18n.t('独显/核显、驱动、显存'), I18n.t('硬件检测')),
    (I18n.t('硬盘健康'), Icons.storage_rounded, I18n.t('健康度、温度、通电时间、磨损'), I18n.t('硬件检测')),
    (I18n.t('显示器信息'), Icons.monitor_rounded, I18n.t('面板型号、分辨率、刷新率'), I18n.t('硬件检测')),
    (I18n.t('传感器曲线'), Icons.show_chart_rounded, I18n.t('采样 20 秒导出 CSV，看温度/占用走势'), I18n.t('硬件检测')),
    (I18n.t('显存带宽'), Icons.sd_card_rounded, I18n.t('显存位宽、带宽、显存频率'), I18n.t('硬件检测')),
    (I18n.t('驱动备份'), Icons.save_alt_rounded, I18n.t('整机第三方驱动导出到本地目录'), I18n.t('系统优化')),
    (I18n.t('驱动还原'), Icons.restore_rounded, I18n.t('把备份目录里的驱动逐个装回'), I18n.t('系统优化')),
    (I18n.t('CPU 指令集'), Icons.developer_mode_rounded, I18n.t('厂商、家族型号、AVX2/AVX-512/FMA 支持'), I18n.t('硬件检测')),
    (I18n.t('CPU 跑分'), Icons.speed_rounded, I18n.t('单核/多核固定负载基准，看并行效率'), I18n.t('硬件检测')),
    (I18n.t('PCIe 链路'), Icons.cable_rounded, I18n.t('显卡/硬盘实际宽度与速率，查插槽降速'), I18n.t('硬件检测')),
    (I18n.t('SMART 原始值'), Icons.health_and_safety_rounded, I18n.t('通电次数、写入量、温度、磨损'), I18n.t('硬件检测')),
    (I18n.t('屏幕坏点测试'), Icons.grid_on_rounded, I18n.t('纯色轮播，找坏点/亮点/漏光'), I18n.t('硬件检测')),
    (I18n.t('驱动列表'), Icons.system_update_alt_rounded, I18n.t('已安装驱动版本与签名状态'), I18n.t('硬件检测')),
    (I18n.t('安全体检'), Icons.health_and_safety_rounded, I18n.t('Defender/防火墙/UAC/自动播放，跨平台'), I18n.t('系统优化')),
    (I18n.t('驱动检测'), Icons.memory_rounded, I18n.t('是否官方驱动、签名状态、风险分档'), I18n.t('硬件检测')),
    (I18n.t('内存安全'), Icons.developer_board_rounded, I18n.t('内存条信息、HVCI、双通道与频率一致性'), I18n.t('硬件检测')),
    (I18n.t('AI 搜索'), Icons.travel_explore_rounded, I18n.t('输入文件路径，查哈希/规则/启发式证据'), I18n.t('系统优化')),
    (I18n.t('实时防护'), Icons.radar_rounded, I18n.t('新进程起来就按规则打分，默认开启'), I18n.t('系统优化')),
    (I18n.t('资源压缩'), Icons.compress_rounded, I18n.t('动态压内存/清临时/绑全核（主程序保持高优先级）'), I18n.t('系统优化')),
    (I18n.t('多核调度'), Icons.hub_rounded, I18n.t('把调度绑到全部逻辑处理器'), I18n.t('系统优化')),
    (I18n.t('进程优先级'), Icons.low_priority_rounded, I18n.t('Windows 6 档优先级，主程序默认高（第 2 档）'), I18n.t('系统优化')),
    (I18n.t('内核防护'), Icons.security_rounded, I18n.t('内核态进程回调、拦截名单与安装进度'), I18n.t('系统优化')),
    (I18n.t('GPU 降耗'), Icons.battery_saver_rounded, I18n.t('按程序设省电显卡偏好并测 GPU 占用'), I18n.t('系统优化')),
    (I18n.t('多 GPU 调度'), Icons.memory_rounded, I18n.t('多显卡（不限张数）枚举、逐卡监控与并行分工'), I18n.t('系统优化')),
    (I18n.t('GPU 能力探测'), Icons.grain_rounded, I18n.t('全部后端、多显卡（不限张数）、计算特性与上限'), I18n.t('硬件检测')),
    (I18n.t('音量/亮度条'), Icons.tune_rounded, I18n.t('鸿蒙式光粒跟随音量条与亮度条'), I18n.t('系统优化')),
    (I18n.t('GPU 加速查杀'), Icons.bolt_rounded, I18n.t('多显卡并行计算预筛高熵/加壳，再深度复核'), I18n.t('系统优化')),
    (I18n.t('烤机压力测试'), Icons.local_fire_department_rounded, I18n.t('CPU+内存+GPU 满载压测，看算力与温度'), I18n.t('硬件检测')),
    (I18n.t('内存 SPD'), Icons.view_week_rounded, I18n.t('插槽/容量/频率/厂商/型号/电压/序列号'), I18n.t('硬件检测')),
    (I18n.t('硬件报告导出'), Icons.description_rounded, I18n.t('HWiNFO 级 HTML 报告一键导出'), I18n.t('硬件检测')),
    (I18n.t('启动项管理'), Icons.toggle_on_rounded, I18n.t('查看和管理开机启动的程序'), I18n.t('系统优化')),
    (I18n.t('进程管理'), Icons.bar_chart_rounded, I18n.t('看谁在吃 CPU 和内存'), I18n.t('系统优化')),
    (I18n.t('环境自检'), Icons.verified_rounded, I18n.t('检查本机环境是否完整'), I18n.t('系统优化')),
    (I18n.t('磁盘分析'), Icons.pie_chart_rounded, I18n.t('哪些目录最占地方'), I18n.t('磁盘与文件')),
    (I18n.t('文件粉碎机'), Icons.delete_forever_rounded, I18n.t('先解除占用，再随机多遍覆写'), I18n.t('磁盘与文件')),
    (I18n.t('弹窗拦截'), Icons.block_rounded, I18n.t('识别广告弹窗，一键关闭'), I18n.t('网络与安全')),
    (I18n.t('断网修复'), Icons.wifi_off_rounded, I18n.t('重置 Winsock / TCP-IP / DNS / 代理'), I18n.t('网络与安全')),
    (I18n.t('漏洞扫描'), Icons.bug_report_rounded, I18n.t('检查补丁 / 防火墙 / 加密 / 权限等风险'), I18n.t('网络与安全')),
    (I18n.t('感染型病毒专杀'), Icons.healing_rounded, I18n.t('检测 PE 附加覆盖层并备份修复'), I18n.t('网络与安全')),
    (I18n.t('DNS 优化'), Icons.dns_rounded, I18n.t('切换自动 / 阿里 / DNSPod / 114 DNS，刷新缓存'), I18n.t('网络与安全')),
    (I18n.t('自动垃圾清理'), Icons.auto_delete_rounded, I18n.t('一键统计并清理临时文件、缓存和错误报告'), I18n.t('磁盘与文件')),
    (I18n.t('MBR 备份/修复'), Icons.save_rounded, I18n.t('备份主引导记录，bootrec 修复 MBR 引导代码'), I18n.t('系统优化')),
    (I18n.t('文件关联修复'), Icons.link_rounded, I18n.t('恢复 .exe/.lnk/.txt/.zip/.bat 等系统默认关联'), I18n.t('系统优化')),
    (I18n.t('图标与壁纸修复'), Icons.wallpaper_rounded, I18n.t('清理异常 Shell Icons 与壁纸路径，刷新桌面'), I18n.t('外观与维护')),
    (I18n.t('反注入扫描'), Icons.shield_rounded, I18n.t('检查进程临时目录模块与 AppCertDlls 注入点'), I18n.t('网络与安全')),
    (I18n.t('文档防勒索备份'), Icons.backup_rounded, I18n.t('一键备份桌面/文档/图片中的办公文档，防勒索加密'), I18n.t('磁盘与文件')),
    (I18n.t('文档快照恢复'), Icons.restore_rounded, I18n.t('从最新一次文档防勒索备份还原到原路径'), I18n.t('磁盘与文件')),
    (I18n.t('U 盘 autorun 清理'), Icons.usb_rounded, I18n.t('扫描/清理可移动盘 autorun.inf，清理前备份内容'), I18n.t('网络与安全')),
    (I18n.t('网络访问拦截（WFP）'), Icons.security_rounded, I18n.t('用 Windows 防火墙/WFP 拦截指定程序或 IP 的出站访问'), I18n.t('网络与安全')),
    (I18n.t('文件保护（内核 HIPS）'), Icons.folder_special_rounded, I18n.t('Minifilter 驱动拦截文档目录的写入/删除/重命名'), I18n.t('网络与安全')),
    (I18n.t('内核 WFP 拦截驱动'), Icons.lan_rounded, I18n.t('内核 WFP 呼出驱动按 IPv4 黑名单拦截出站连接'), I18n.t('网络与安全')),
    (I18n.t('ELAM 早期启动防护'), Icons.verified_user_rounded, I18n.t('boot 阶段回调分类启动驱动，标记临时目录镜像'), I18n.t('网络与安全')),
    (I18n.t('HVM 内核能力探测（阶段三十三）'), Icons.memory_rounded, I18n.t('预构建 VMXON/VMCS 与 EPT 恒等映射；支持单核 VMCS 状态自检、受控 VMLAUNCH、VM-exit 分发、持久根模式循环、GPR 保存/恢复、CPUID 仿真、EPT 4KB 写保护守卫与 MSR/I/O 位图拦截、CR0/CR4 guest/host mask 写保护拦截、异常位图 #UD 拦截、VM-entry 事件注入自检、MTF 单步执行自检、HLT 退出拦截自检（主控 bit7，每轮 HLT/HLT/VMCALL，原因 12，16 轮自动清理），并新增 RDTSC 退出拦截与仿真自检（主控 bit12，每轮 RDTSC 被拦截并仿真写入 RAX/RDX，VMCALL 校验 15 个 GPR，16 轮自动清理），并新增 VMX 抢占定时器退出自检（Pin 主控 bit5 启用抢占定时器，客户机 jmp \$ 循环连续 16 次触发原因 52 退出并重装计数值后清理），并新增 WBINVD 退出拦截自检（二级控制 bit6 拦截逐条 WBINVD，每轮 WBINVD/WBINVD/VMCALL，原因 54，16 轮自动清理），并新增 XSETBV 退出拦截自检（主控 bit18 拦截逐条 XSETBV，每轮 XSETBV/XSETBV/VMCALL，原因 55，16 轮自动清理），并新增 RDSEED 退出拦截自检（二级控制 bit16 拦截逐条 RDSEED，每轮 RDSEED/RDSEED/VMCALL，原因 61，16 轮自动清理），并新增 RDRAND 退出拦截自检（二级控制 bit11 拦截逐条 RDRAND，每轮 RDRAND/RDRAND/VMCALL，原因 57，16 轮自动清理），并新增 RDTSCP 退出拦截自检（二级控制 bit3 拦截逐条 RDTSCP，每轮 RDTSCP/RDTSCP/VMCALL，原因 51，16 轮自动清理），并新增 INVPCID 退出拦截自检（二级控制 bit12 拦截逐条 INVPCID，每轮先清零 EAX、RBX 指向 0x402000 描述符后 INVPCID/INVPCID/VMCALL，原因 58，16 轮自动清理），并新增 RDPMC 退出拦截自检（主控 bit11 拦截逐条 RDPMC，每轮 RDPMC/RDPMC/VMCALL，原因 15，16 轮自动清理），并新增 MONITOR 退出拦截自检（主控 bit29 拦截逐条 MONITOR，每轮先装载 EAX=0x402000、清零 ECX/EDX 后 MONITOR/MONITOR/VMCALL，原因 39，16 轮自动清理），并新增 INVLPG 退出拦截自检（主控 bit9 拦截逐条 INVLPG，每轮先 mov eax,0x400000 后 INVLPG/INVLPG/VMCALL，原因 14，16 轮自动清理），并新增 SGDT 描述符表退出拦截自检（二级控制 bit2 拦截逐条 SGDT，每轮先 mov eax,0x402000 后 SGDT/SGDT/VMCALL，原因 46，16 轮自动清理），并新增 MOV-DR 退出拦截自检（主控 bit23 拦截逐条 MOV DR，每轮 mov rax,dr0 两次并 VMCALL，原因 29，16 轮自动清理）'), I18n.t('网络与安全')),
    (I18n.t('注册表清理'), Icons.settings_rounded, I18n.t('清无效项，动手前先备份'), I18n.t('磁盘与文件')),
    (I18n.t('网络连接详情'), Icons.lan_rounded, I18n.t('查看本机 TCP/UDP 端口占用与对应进程'), I18n.t('网络与安全')),
    (I18n.t('网络诊断'), Icons.wifi_rounded, I18n.t('测连通性、看端口占用'), I18n.t('网络与安全')),
    (I18n.t('去除快捷方式小箭头'), Icons.shortcut_rounded, I18n.t('可逆，再点一次恢复'), I18n.t('外观与维护')),
    (I18n.t('显示文件后缀'), Icons.text_fields_rounded, I18n.t('可逆，再点一次隐藏'), I18n.t('外观与维护')),
    (I18n.t('运行库补全'), Icons.build_circle_rounded, I18n.t('查 VC++ / DirectX 缺什么，一键补齐'), I18n.t('外观与维护')),
  ];

  @override
  void dispose() {
    _search.dispose();
    super.dispose();
  }

  List<(String, IconData, String, String)> get _filtered {
    if (_kw.trim().isEmpty) return _tools;
    final hits = AiSearch.rank(
      _tools
          .map(
            (t) => AiDoc<(String, IconData, String, String)>(
              value: t,
              title: t.$1,
              subtitle: t.$3,
              keywords: [t.$4],
            ),
          )
          .toList(),
      _kw,
    );
    return hits.map((d) => d.value).toList();
  }

  void _toast(BuildContext context, String msg) {
    if (msg.isEmpty) return;
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(msg)));
  }

  Future<void> _run(BuildContext context, String name) async {
    switch (name) {
      case final _c when _c == I18n.t('去除快捷方式小箭头'):
        final on = await showDialog<bool>(
          context: context,
          builder: (ctx) => AlertDialog(
            title: Text(I18n.t('QW 安全电脑管家 · 快捷方式小箭头')),
            content: Text(I18n.t('去掉桌面快捷方式左下角的小箭头，随时可以恢复系统默认。')),
            actions: [
              TextButton(
                onPressed: () => Navigator.pop(ctx, false),
                child: Text(I18n.t('恢复默认')),
              ),
              FilledButton(
                onPressed: () => Navigator.pop(ctx, true),
                child: Text(I18n.t('去掉箭头')),
              ),
            ],
          ),
        );
        if (on == null || !context.mounted) return;
        // 密码框放在选择之后、真正写入之前，避免用户犹豫超过授权窗口
        if (!await strictAuth(context, I18n.t('使用去除快捷方式小箭头'))) return;
        final r = Api.shortcutArrow(on);
        _toast(context, r['message']?.toString() ?? '');
        break;
      case final _c when _c == I18n.t('显示文件后缀'):
        final show = await showDialog<bool>(
          context: context,
          builder: (ctx) => AlertDialog(
            title: Text(I18n.t('QW 安全电脑管家 · 文件后缀显示')),
            content: Text(I18n.t('让资源管理器把所有文件的扩展名都显示出来，随时可以恢复隐藏。')),
            actions: [
              TextButton(
                onPressed: () => Navigator.pop(ctx, false),
                child: Text(I18n.t('恢复隐藏')),
              ),
              FilledButton(
                onPressed: () => Navigator.pop(ctx, true),
                child: Text(I18n.t('显示全部')),
              ),
            ],
          ),
        );
        if (show == null || !context.mounted) return;
        if (!await strictAuth(context, I18n.t('使用显示文件后缀'))) return;
        final r = Api.fileExtShow(show);
        _toast(context, r['message']?.toString() ?? '');
        break;
      case final _c when _c == I18n.t('文件粉碎机'):
        await _shredder(context);
        break;
      case final _c when _c == I18n.t('弹窗拦截'):
        await _popupBlocker(context);
        break;
      case final _c when _c == I18n.t('断网修复'):
        await _netRepair(context);
        break;
      case final _c when _c == I18n.t('漏洞扫描'):
        await _vulnScan(context);
        break;
      case final _c when _c == I18n.t('感染型病毒专杀'):
        await _infectionRepair(context);
        break;
      case final _c when _c == I18n.t('DNS 优化'):
        await _dnsOptimize(context);
        break;
      case final _c when _c == I18n.t('自动垃圾清理'):
        await _autoJunk(context);
        break;
      case final _c when _c == I18n.t('MBR 备份/修复'):
        await _mbrPanel(context);
        break;
      case final _c when _c == I18n.t('文件关联修复'):
        await _fileAssocRepair(context);
        break;
      case final _c when _c == I18n.t('图标与壁纸修复'):
        await _visualRepair(context);
        break;
      case final _c when _c == I18n.t('反注入扫描'):
        await _injectionScan(context);
        break;
      case final _c when _c == I18n.t('文档防勒索备份'):
        await _docBackup(context);
        break;
      case final _c when _c == I18n.t('文档快照恢复'):
        await _docRestore(context);
        break;
      case final _c when _c == I18n.t('U 盘 autorun 清理'):
        await _usbGuard(context);
        break;
      case final _c when _c == I18n.t('网络访问拦截（WFP）'):
        await _netBlock(context);
        break;
      case final _c when _c == I18n.t('文件保护（内核 HIPS）'):
        await _fsHipsPanel(context);
        break;
      case final _c when _c == I18n.t('内核 WFP 拦截驱动'):
        await _wfpPanel(context);
        break;
      case final _c when _c == I18n.t('ELAM 早期启动防护'):
        await _elamPanel(context);
        break;
      case final _c when _c == I18n.t('HVM 内核能力探测（阶段二十七）'):
        await _hvmProbePanel(context);
        break;
      case final _c when _c == I18n.t('环境自检'):
        final r = Api.envCheck();
        _toast(
          context,
          r['success'] == true
              ? (r['data']['ok'] == true
                  ? I18n.t('环境正常')
                  : I18n.ts('环境异常：{issues}', {'issues': '${(r['data']['issues'] as List?)?.join(I18n.t('、')) ?? ''}'}))
              : (r['message']?.toString() ?? I18n.t('自检失败')),
        );
        break;
      case final _c when _c == I18n.t('运行库补全'):
        await _runtime(context);
        break;
      case final _c when _c == I18n.t('整机信息总览'):
        await _psInfo(context, name, r'''
$cs=Get-CimInstance Win32_ComputerSystem
$os=Get-CimInstance Win32_OperatingSystem
$cpu=Get-CimInstance Win32_Processor
$bb=Get-CimInstance Win32_BaseBoard
$bios=Get-CimInstance Win32_BIOS
"电脑: $($cs.Manufacturer) $($cs.Model)"
"系统: $($os.Caption) $($os.Version) build $($os.BuildNumber)"
"主板: $($bb.Manufacturer) $($bb.Product)"
"BIOS: $($bios.Manufacturer) $($bios.SMBIOSBIOSVersion) $($bios.ReleaseDate)"
"CPU: $($cpu.Name) / $($cpu.NumberOfCores) 核 $($cpu.NumberOfLogicalProcessors) 线程 / $($cpu.MaxClockSpeed) MHz"
"内存: $([math]::Round($cs.TotalPhysicalMemory/1GB,1)) GB"
""
Get-CimInstance Win32_VideoController | Select-Object Name,AdapterRAM,DriverVersion | Format-Table -AutoSize
Get-PhysicalDisk | Select-Object FriendlyName,MediaType,HealthStatus,Size | Format-Table -AutoSize
''');
        break;
      case final _c when _c == I18n.t('CPU 信息'):
        await _psInfo(context, name,
            "Get-CimInstance Win32_Processor | Select-Object Name,NumberOfCores,NumberOfLogicalProcessors,MaxClockSpeed,L2CacheSize,L3CacheSize,Manufacturer,ProcessorId | Format-List");
        break;
      case final _c when _c == I18n.t('主板与 BIOS'):
        await _psInfo(context, name, r'''
$b=Get-CimInstance Win32_BaseBoard; $s=Get-CimInstance Win32_BIOS
"主板: $($b.Manufacturer) $($b.Product)"
"BIOS: $($s.Manufacturer) $($s.SMBIOSBIOSVersion)"
"发布日期: $($s.ReleaseDate)"
''');
        break;
      case final _c when _c == I18n.t('内存条'):
        await _psInfo(context, name,
            "Get-CimInstance Win32_PhysicalMemory | Select-Object BankLabel,DeviceLocator,Manufacturer,PartNumber,Capacity,Speed,ConfiguredClockSpeed | Format-List");
        break;
      case final _c when _c == I18n.t('显卡详情'):
        await _psInfo(context, name,
            "Get-CimInstance Win32_VideoController | Select-Object Name,AdapterRAM,DriverVersion,DriverDate,VideoModeDescription,Status | Format-List");
        break;
      case final _c when _c == I18n.t('硬盘健康'):
        await _psInfo(context, name,
            "Get-PhysicalDisk | Select-Object FriendlyName,MediaType,HealthStatus,OperationalStatus,Size,SerialNumber | Format-List; Get-PhysicalDisk | Get-StorageReliabilityCounter | Select-Object DeviceId,Temperature,PowerOnHours,Wear | Format-List");
        break;
      case final _c when _c == I18n.t('显示器信息'):
        await _psInfo(context, name, r'''
Get-CimInstance -Namespace root\wmi -ClassName WmiMonitorID | ForEach-Object {
  [PSCustomObject]@{
    厂商=($_.ManufacturerName | ForEach-Object {[char]$_}) -join ''
    型号=($_.UserFriendlyName | ForEach-Object {[char]$_}) -join ''
    序列号=($_.SerialNumberID | ForEach-Object {[char]$_}) -join ''
  }
} | Format-List
Get-CimInstance Win32_VideoController | Select-Object Name,CurrentHorizontalResolution,CurrentVerticalResolution,CurrentRefreshRate | Format-List
''');
        break;
      case final _c when _c == I18n.t('CPU 指令集'):
        await _cpuFeatures(context);
        break;
      case final _c when _c == I18n.t('显存带宽'):
        await _nativeInfo(context, name, Native.gpuMemAsync);
        break;
      case final _c when _c == I18n.t('传感器曲线'):
        await _sensorLog(context);
        break;
      case final _c when _c == I18n.t('驱动备份'):
        await _driverBackup(context, restore: false);
        break;
      case final _c when _c == I18n.t('驱动还原'):
        await _driverBackup(context, restore: true);
        break;
      case final _c when _c == I18n.t('CPU 跑分'):
        await _cpuBench(context);
        break;
      case final _c when _c == I18n.t('PCIe 链路'):
        await _nativeInfo(context, name, Native.pcieAsync);
        break;
      case final _c when _c == I18n.t('SMART 原始值'):
        await _nativeInfo(context, name, Native.smartAsync);
        break;
      case final _c when _c == I18n.t('屏幕坏点测试'):
        await Navigator.of(context).push(MaterialPageRoute<void>(
          builder: (_) => const _DeadPixelTestPage(),
        ));
        break;
      case final _c when _c == I18n.t('安全体检'):
        await _securityPosture(context);
        break;
      case final _c when _c == I18n.t('驱动检测'):
        await _driverCheck(context);
        break;
      case final _c when _c == I18n.t('内存安全'):
        await _memCheck(context);
        break;
      case final _c when _c == I18n.t('AI 搜索'):
        await _aiSearch(context);
        break;
      case final _c when _c == I18n.t('实时防护'):
        await _realtimePanel(context);
        break;
      case final _c when _c == I18n.t('资源压缩'):
        await _resourceOptimize(context);
        break;
      case final _c when _c == I18n.t('多核调度'):
        await _multiCpu(context);
        break;
      case final _c when _c == I18n.t('进程优先级'):
        await _priorityPanel(context);
        break;
      case final _c when _c == I18n.t('GPU 能力探测'):
        await _gpuCapsPanel(context);
        break;
      case final _c when _c == I18n.t('内核防护'):
        await _kernelPanel(context);
        break;
      case final _c when _c == I18n.t('GPU 降耗'):
        await _gpuLower(context);
        break;
      case final _c when _c == I18n.t('多 GPU 调度'):
        await _multiGpu(context);
        break;
      case final _c when _c == I18n.t('音量/亮度条'):
        await _avPanel(context);
        break;
      case final _c when _c == I18n.t('GPU 加速查杀'):
        await _gpuScanPanel(context);
        break;
      case final _c when _c == I18n.t('烤机压力测试'):
        await _burnInPanel(context);
        break;
      case final _c when _c == I18n.t('内存 SPD'):
        await _spdPanel(context);
        break;
      case final _c when _c == I18n.t('硬件报告导出'):
        await _hwExportPanel(context);
        break;
      case final _c when _c == I18n.t('驱动列表'):
        await _psInfo(context, name, r'''
Get-CimInstance Win32_PnPSignedDriver | Where-Object {$_.DeviceName} |
  Select-Object DeviceName,DriverVersion,DriverDate,Manufacturer,IsSigned |
  Sort-Object DeviceName | Format-Table -AutoSize
''');
        break;
      case final _c when _c == I18n.t('网络连接详情'):
        await _netConnections(context);
        break;
      case final _c when _c == I18n.t('启动项管理'):
        await _startupManager(context);
        break;
      case final _c when _c == I18n.t('进程管理'):
        await _processManager(context);
        break;
      case final _c when _c == I18n.t('磁盘分析'):
        await _diskAnalyzer(context);
        break;
      case final _c when _c == I18n.t('注册表清理'):
        await _registryCleaner(context);
        break;
      case final _c when _c == I18n.t('网络诊断'):
        await _networkDiagnose(context);
        break;
      default:
        _toast(context, I18n.ts('QW 安全电脑管家 · {name} 正在接入', {'name': name}));
    }
  }

  /// PowerShell 输出里的固定中文标签按当前界面语言替换（只改展示，不动命令）。
  String _localizePsOutput(String s) {
    if (I18n.lang == 'zh') return s;
    var r = s;
    for (final k in const ['电脑', '系统', '主板', '发布日期']) {
      r = r.replaceAll('$k:', '${I18n.t(k)}:');
    }
    for (final k in const ['厂商', '型号', '序列号']) {
      r = r.replaceAll('$k=', '${I18n.t(k)}=');
    }
    r = r.replaceAll('内存:', '${I18n.t('内存')}:');
    r = r.replaceAllMapped(
      RegExp(r'(\d+) 核 (\d+) 线程'),
      (m) => '${m[1]} ${I18n.t('核')} ${m[2]} ${I18n.t('线程')}',
    );
    return r;
  }

  /// 跑只读 PowerShell，把结果放进 Q 弹窗；命令在后台 isolate，UI 不卡。
  Future<void> _psInfo(BuildContext context, String title, String script) async {
    final loading = showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (_) => Dialog(
        backgroundColor: Colors.transparent,
        elevation: 0,
        child: LiquidGlass(
          radius: 24,
          padding: EdgeInsets.all(24),
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              SizedBox(
                width: 18,
                height: 18,
                child: CircularProgressIndicator(strokeWidth: 2),
              ),
              SizedBox(width: 12),
              Text(I18n.t('正在读取…'), style: TextStyle(fontSize: 12.5)),
            ],
          ),
        ),
      ),
    );
    Map<String, dynamic> r;
    try {
      r = await Isolate.run(() async {
        final o = await Process.run('powershell', [
          '-NoLogo',
          '-NoProfile',
          '-NonInteractive',
          '-ExecutionPolicy',
          'Bypass',
          '-Command',
          script,
        ]);
        return <String, dynamic>{
          'code': o.exitCode,
          'out': o.stdout.toString(),
          'err': o.stderr.toString(),
        };
      });
    } catch (e) {
      r = <String, dynamic>{'code': -1, 'out': '', 'err': '$e'};
    }
    if (!context.mounted) return;
    Navigator.of(context, rootNavigator: true).pop();
    await loading;
    if (!context.mounted) return;
    final out = _localizePsOutput((r['out'] as String).trim());
    final err = (r['err'] as String).trim();
    final body = out.isNotEmpty ? out : (err.isNotEmpty ? err : I18n.t('没有返回内容。'));
    await showDialog<void>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.monitor_heart_rounded,
        title: I18n.ts('QW 安全电脑管家 · {title}', {'title': title}),
        body: I18n.t('只读检测，不会修改系统。'),
        okText: I18n.t('知道了'),
        child: Container(
          width: double.infinity,
          constraints: const BoxConstraints(maxHeight: 420),
          padding: const EdgeInsets.all(10),
          decoration: BoxDecoration(
            borderRadius: BorderRadius.circular(12),
            color: Theme.of(context).brightness == Brightness.dark
                ? Colors.white.withOpacity(0.05)
                : Colors.black.withOpacity(0.04),
          ),
          child: SingleChildScrollView(
            child: SelectableText(
              body.length > 30000 ? '${body.substring(0, 30000)}\n…' : body,
              style: const TextStyle(
                fontSize: 11,
                height: 1.5,
                fontFamily: 'Consolas',
              ),
            ),
          ),
        ),
      ),
    );
  }

  /// 安全体检：跨平台读系统自带防护状态
  Future<void> _securityPosture(BuildContext context) async {
    final r = await Native.securityPostureAsync();
    if (!context.mounted) return;
    final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? <String, dynamic>{};
    final issues = (d['issues'] as List?)?.map((e) => '· $e').join('\n') ?? '';
    final okFlag = r['success'] == true;
    final body = StringBuffer();
    if (!okFlag) {
      body.writeln(r['message'] ?? I18n.t('体检失败'));
    } else {
      final p = d['platform'] ?? '';
      if (p == 'windows') {
        body
          ..writeln(I18n.ts('Defender 防病毒：{v}', {'v': d['av_on'] == true ? I18n.t('已启用') : I18n.t('未启用')}))
          ..writeln(I18n.ts('实时保护：{v}', {'v': d['realtime_on'] == true ? I18n.t('已开启') : I18n.t('未开启')}))
          ..writeln(I18n.ts('病毒库：{days} 天前', {'days': '${d['signature_age_days']}'}))
          ..writeln(I18n.ts('防火墙：{v}', {'v': d['firewall_all_on'] == true ? I18n.t('全部开启') : I18n.t('有档位未开')}))
          ..writeln(I18n.ts('UAC：{u}　SmartScreen：{s}', {'u': d['uac'] == true ? I18n.t('开启') : I18n.t('关闭'), 's': d['smartscreen'] == true ? I18n.t('开启') : I18n.t('关闭')}))
          ..writeln(I18n.ts('自动播放：{v}', {'v': d['autoplay_disabled'] == true ? I18n.t('已关闭') : I18n.t('未关闭')}))
          ..writeln(I18n.ts('启动方式：{fw}　Secure Boot：{sb}', {'fw': '${d['firmware'] ?? '-'}', 'sb': d['secure_boot'] == 1 ? I18n.t('开启') : (d['secure_boot'] == 0 ? I18n.t('关闭') : I18n.t('不支持'))}))
          ..writeln(I18n.ts('TPM：{v}', {'v': d['tpm_present'] == true ? (d['tpm_ready'] == true ? I18n.t('已就绪') : I18n.t('存在但未启用')) : I18n.t('未检测到')}));
      } else if (p == 'linux') {
        body
          ..writeln(I18n.ts('ufw：{u}　firewalld：{f}', {'u': d['ufw'] == true ? 'active' : I18n.t('未启用'), 'f': d['firewalld'] == true ? 'active' : I18n.t('未启用')}))
          ..writeln(I18n.ts('SELinux：{s}　AppArmor：{a}', {'s': '${d['selinux'] ?? '-'}', 'a': d['apparmor'] == true ? I18n.t('启用') : I18n.t('未启用')}))
          ..writeln(I18n.ts('自动挂载：{v}', {'v': d['automount'] == true ? I18n.t('开启') : I18n.t('关闭')}));
      } else {
        body
          ..writeln(I18n.ts('应用防火墙：{v}', {'v': d['firewall'] == true ? I18n.t('开启') : I18n.t('关闭')}))
          ..writeln(I18n.ts('Gatekeeper：{g}　SIP：{s}', {'g': d['gatekeeper'] == true ? I18n.t('开启') : I18n.t('关闭'), 's': d['sip'] == true ? I18n.t('开启') : I18n.t('关闭')}))
          ..writeln(I18n.ts('FileVault：{v}', {'v': d['filevault'] == true ? I18n.t('开启') : I18n.t('关闭')}));
      }
      body
        ..writeln()
        ..writeln(issues.isEmpty ? I18n.t('没有发现问题。') : I18n.ts('发现 {n} 项：\n{issues}', {'n': '${issues.split('\n').length}', 'issues': issues}));
    }
    await showDialog<void>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.health_and_safety_rounded,
        title: I18n.t('QW 安全电脑管家 · 安全体检'),
        body: I18n.t('只读取系统状态，不改配置'),
        okText: I18n.t('知道了'),
        child: SelectableText(
          body.toString(),
          style: const TextStyle(fontSize: 12, height: 1.6),
        ),
      ),
    );
  }

  /// 驱动检测：列出高风险/非官方驱动
  Future<void> _driverCheck(BuildContext context) async {
    final r = await Native.driverCheckAsync();
    if (!context.mounted) return;
    final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? <String, dynamic>{};
    final items = (d['items'] as List?) ?? const [];
    final risky = items.where((e) {
      final m = (e as Map).cast<String, dynamic>();
      return m['risk'] == I18n.t('高') || m['risk'] == I18n.t('中');
    }).toList();
    final body = StringBuffer();
    if (r['success'] != true) {
      body.writeln(r['message'] ?? I18n.t('检测失败'));
    } else {
      body
        ..writeln(I18n.ts('共 {n} 个驱动：高风险 {hi}，中风险 {mid}，正常 {lo}', {'n': '${d['total']}', 'hi': '${d['high']}', 'mid': '${d['mid']}', 'lo': '${d['low']}'}))
        ..writeln();
      if (risky.isEmpty) {
        body.writeln(I18n.t('没有非官方或未签名驱动。'));
      } else {
        for (final e in risky.take(25)) {
          final m = (e as Map).cast<String, dynamic>();
          final rs = (m['reasons'] as List?)?.join('；') ?? '';
          body.writeln('· [${m['risk']}] ${m['name']}（${m['provider']}）$rs');
        }
      }
      body
        ..writeln()
        ..writeln('${d['note'] ?? ''}');
    }
    await showDialog<void>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.memory_rounded,
        title: I18n.t('QW 安全电脑管家 · 驱动检测'),
        body: I18n.t('只读枚举，不装不卸'),
        okText: I18n.t('知道了'),
        child: SelectableText(
          body.toString(),
          style: const TextStyle(fontSize: 12, height: 1.6),
        ),
      ),
    );
  }

  /// 内存安全：内存条、HVCI、双通道
  Future<void> _memCheck(BuildContext context) async {
    final r = await Native.memCheckAsync();
    if (!context.mounted) return;
    final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? <String, dynamic>{};
    final mods = (d['modules'] as List?) ?? const [];
    final risks = (d['risks'] as List?) ?? const [];
    final body = StringBuffer();
    if (r['success'] != true) {
      body.writeln(r['message'] ?? I18n.t('检测失败'));
    } else {
      body
        ..writeln(I18n.ts('内存总量：{total} GB（{count} 条），已用 {used} GB', {'total': '${d['total_gb']}', 'count': '${d['module_count']}', 'used': '${d['used_gb']}'}))
        ..writeln(I18n.ts('内存完整性(HVCI)：{v}', {'v': d['hvci'] == true ? I18n.t('运行中') : I18n.t('未运行')}))
        ..writeln();
      for (final m in mods) {
        final x = (m as Map).cast<String, dynamic>();
        body.writeln('· ${x['slot']}：${x['size_gb']}GB ${x['speed']}MHz ${x['maker']} ${x['part']}');
      }
      body
        ..writeln()
        ..writeln(risks.isEmpty ? I18n.t('没有发现风险项。') : I18n.ts('风险：\n{v}', {'v': risks.map((e) => '· $e').join('\n')}));
    }
    await showDialog<void>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.developer_board_rounded,
        title: I18n.t('QW 安全电脑管家 · 内存安全'),
        body: I18n.t('读 SPD 与系统状态，不跑压力测试'),
        okText: I18n.t('知道了'),
        child: SelectableText(
          body.toString(),
          style: const TextStyle(fontSize: 12, height: 1.6),
        ),
      ),
    );
  }

  /// AI 搜索：输入文件路径，本地算哈希 + 规则 + 启发式，给结论和证据
  Future<void> _aiSearch(BuildContext context) async {
    final ctrl = TextEditingController();
    final path = await showDialog<String>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.travel_explore_rounded,
        title: I18n.t('AI 搜索（入侵排查）'),
        body: I18n.t('填一个文件或程序的完整路径，本地查哈希黑名单、文件名规则、启发式特征和启动项。不上传任何东西。'),
        okText: I18n.t('开始排查'),
        cancelText: I18n.t('取消'),
        child: TextField(
          controller: ctrl,
          decoration: InputDecoration(
            hintText: I18n.t('例如 C:\\Users\\你\\Downloads\\setup.exe'),
            isDense: true,
          ),
        ),
      ),
    );
    final p = (path ?? '').trim();
    ctrl.dispose();
    if (p.isEmpty || !context.mounted) return;

    final r = await Native.aiSearchAsync(p);
    if (!context.mounted) return;
    final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? <String, dynamic>{};
    final ev = (d['evidence'] as List?)?.map((e) => '· $e').join('\n') ?? '';
    final okFlag = r['success'] == true;
    final body = okFlag
        ? I18n.ts('结论：{verdict}（{score} 分）\n\n{ev}\n\n建议：{advice}', {
            'verdict': '${d['verdict']}',
            'score': '${d['score']}',
            'ev': ev.isEmpty ? I18n.t('· 没有命中任何规则或特征') : ev,
            'advice': '${d['advice']}',
          })
        : '${r['message'] ?? I18n.t('排查失败')}';
    final sha = (d['sha256'] ?? '').toString();
    await showDialog<void>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.travel_explore_rounded,
        title: I18n.t('QW 安全电脑管家 · AI 搜索'),
        body: I18n.t('本地计算，路径与哈希不会上传'),
        okText: I18n.t('知道了'),
        child: SelectableText(
          I18n.ts('{body}\n\n路径：{path}{sha}', {'body': body, 'path': p, 'sha': sha.isEmpty ? '' : I18n.ts('\nSHA-256：{sha}', {'sha': sha})}),
          style: const TextStyle(fontSize: 12, height: 1.6),
        ),
      ),
    );
  }

  /// 实时防护面板：状态 + 最近事件 + 开关
  Future<void> _realtimePanel(BuildContext context) async {
    var r = await Native.realtimeStatusAsync();
    if (!context.mounted) return;
    await showDialog<void>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setS) {
          final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? <String, dynamic>{};
          final on = d['enabled'] == true;
          final events = (d['events'] as List?) ?? const [];
          final body = StringBuffer()
            ..writeln(I18n.ts('状态：{v}', {'v': on ? I18n.t('已开启') : I18n.t('已关闭')}))
            ..writeln(I18n.ts('轮询次数：{checks}　监控进程：{watched}', {'checks': '${d['checks'] ?? 0}', 'watched': '${d['watched'] ?? 0}'}))
            ..writeln();
          if (events.isEmpty) {
            body.writeln(I18n.t('暂无命中事件。'));
          } else {
            body.writeln(I18n.ts('最近 {n} 条：', {'n': '${events.length}'}));
            for (final e in events.take(15)) {
              final m = (e as Map).cast<String, dynamic>();
              body.writeln('· [${m['score']}] ${m['name']} → ${m['path']}');
            }
          }
          return QDialog(
            icon: Icons.radar_rounded,
            title: I18n.t('QW 安全电脑管家 · 实时防护'),
            body: I18n.t('只在本机按规则打分并记录，不主动结束进程'),
            okText: on ? I18n.t('关闭防护') : I18n.t('开启防护'),
            cancelText: I18n.t('刷新'),
            child: SelectableText(
              body.toString(),
              style: const TextStyle(fontSize: 12, height: 1.6),
            ),
            onOk: () async {
              if (on) {
                Native.realtimeStop();
              } else {
                Native.realtimeStart();
              }
              final sp = await SharedPreferences.getInstance();
              await sp.setBool('realtime_on', !on);
              final nr = await Native.realtimeStatusAsync();
              if (ctx.mounted) setS(() => r = nr);
            },
          );
        },
      ),
    );
  }

  /// 传感器曲线：20 秒每秒采一条，导成 CSV（UTF-8 BOM，Excel 双击不乱码）
  Future<void> _sensorLog(BuildContext context) async {
    final ctrl = TextEditingController(text: r'C:\QWGuard-Sensors.csv');
    final path = await showDialog<String>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.show_chart_rounded,
        title: I18n.t('传感器曲线导出'),
        body: I18n.t('连续采样 20 秒，每秒一条，记录 CPU 占用/温度、GPU 占用/温度、内存占用。采样期间别关窗口。'),
        okText: I18n.t('开始采样'),
        cancelText: I18n.t('取消'),
        child: TextField(
          controller: ctrl,
          decoration: InputDecoration(hintText: I18n.t('保存路径'), isDense: true),
        ),
      ),
    );
    final p = (path ?? '').trim();
    ctrl.dispose();
    if (p.isEmpty || !context.mounted) return;

    final done = ValueNotifier<int>(0);
    const total = 20;
    if (!context.mounted) return;
    // 进度弹窗：不阻塞采样循环，用 ValueListenableBuilder 刷新
    showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (_) => QDialog(
        icon: Icons.hourglass_bottom_rounded,
        title: I18n.t('正在采样'),
        body: I18n.t('保持窗口别关'),
        okText: '',
        child: ValueListenableBuilder<int>(
          valueListenable: done,
          builder: (_, v, __) => Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              LinearProgressIndicator(value: v / total),
              const SizedBox(height: 8),
              Text(I18n.ts('{v} / {total} 秒', {'v': '$v', 'total': '$total'})),
            ],
          ),
        ),
      ),
    );

    final rows = <String>[
      I18n.t('时间,CPU占用(%),CPU温度(℃),GPU占用(%),GPU温度(℃),内存已用(GB)')
    ];
    final t0 = DateTime.now();
    for (var i = 0; i < total; i++) {
      final m = await Native.hardwareMetricsAsync();
      final d = (m['data'] as Map?)?.cast<String, dynamic>() ?? <String, dynamic>{};
      final ts = DateTime.now().toIso8601String().substring(11, 19);
      rows.add([
        ts,
        d['cpu_load'] ?? '',
        d['cpu_temp'] ?? '',
        d['gpu_load'] ?? '',
        d['gpu_temp'] ?? '',
        d['memory_used_gb'] ?? d['mem_used_gb'] ?? '',
      ].join(','));
      done.value = i + 1;
      await Future<void>.delayed(const Duration(milliseconds: 1000));
    }
    done.dispose();
    if (!context.mounted) return;
    Navigator.of(context).pop();

    final r = await Native.saveTextAsync(p, rows.join('\r\n'));
    if (!context.mounted) return;
    final took = DateTime.now().difference(t0).inSeconds;
    await showDialog<void>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.show_chart_rounded,
        title: I18n.t('QW 安全电脑管家 · 传感器曲线'),
        body: r['success'] == true ? I18n.ts('采样 {sec} 秒，已写入 {rows} 条。', {'sec': '$took', 'rows': '${rows.length - 1}'}) : '${r['message'] ?? '保存失败'}',
        okText: I18n.t('知道了'),
        child: SelectableText(
          I18n.ts('文件：{path}', {'path': p}),
          style: const TextStyle(fontSize: 12, height: 1.6),
        ),
      ),
    );
  }

  /// 驱动备份 / 还原：pnputil 导出整机第三方驱动，装回时逐个 add-driver
  Future<void> _driverBackup(BuildContext context, {required bool restore}) async {
    final ctrl = TextEditingController(text: r'C:\QWGuard-DriverBackup');
    final dir = await showDialog<String>(
      context: context,
      builder: (ctx) => QDialog(
        icon: restore ? Icons.restore_rounded : Icons.save_alt_rounded,
        title: restore ? I18n.t('驱动还原') : I18n.t('驱动备份'),
        body: restore
            ? I18n.t('会把目录里每个驱动包的 inf 逐个装回，可能弹出系统驱动安装确认。')
            : I18n.t('会把第三方驱动整包导出到下面的目录，通常几十到几百 MB，别放 C 盘根目录以外的地方也行。'),
        okText: restore ? I18n.t('开始还原') : I18n.t('开始备份'),
        cancelText: I18n.t('取消'),
        child: TextField(
          controller: ctrl,
          decoration: InputDecoration(hintText: I18n.t('目录路径'), isDense: true),
        ),
      ),
    );
    final path = (dir ?? '').trim();
    ctrl.dispose();
    if (path.isEmpty || !context.mounted) return;

    final r = restore
        ? await Native.driverRestoreAsync(path)
        : await Native.driverBackupAsync(path);
    if (!context.mounted) return;
    final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? <String, dynamic>{};
    final okFlag = r['success'] == true;
    final head = restore
        ? (okFlag ? I18n.ts('装回 {n} 个，失败 {f} 个。', {'n': '${d['installed']}', 'f': '${d['failed']}'}) : '${r['message'] ?? I18n.t('还原失败')}')
        : (okFlag ? I18n.ts('已导出 {n} 个驱动包。', {'n': '${d['folders']}'}) : '${r['message'] ?? I18n.t('备份失败')}');
    await showDialog<void>(
      context: context,
      builder: (_) => QDialog(
        icon: restore ? Icons.restore_rounded : Icons.save_alt_rounded,
        title: restore ? I18n.t('QW 安全电脑管家 · 驱动还原') : I18n.t('QW 安全电脑管家 · 驱动备份'),
        body: head,
        okText: I18n.t('知道了'),
        child: SelectableText(
          I18n.ts('目录：{path}\n\n{body}', {'path': path, 'body': restore ? ((d['errors'] as List?)?.join('\n') ?? '') : (d['log'] ?? '').toString()}),
          style: const TextStyle(fontSize: 12, height: 1.6),
        ),
      ),
    );
  }

  /// GPU 加速查杀：wgpu 计算着色器预筛 + CPU 深度复核
  Future<void> _gpuScanPanel(BuildContext context) async {
    final home = Platform.environment['USERPROFILE'] ??
        Platform.environment['HOME'] ??
        '';
    final ctl = TextEditingController(text: home);
    final okGo = await showDialog<bool>(
      context: context,
      builder: (ctx) => QDialog(
        icon: Icons.bolt_rounded,
        title: I18n.t('QW 安全电脑管家 · GPU 加速查杀'),
        body: I18n.t('GPU 计算着色器先算字节直方图与指纹，高熵/加壳候选再交 CPU 哈希库/YARA 深度复核；无显卡自动回退 CPU。'),
        okText: I18n.t('开始扫描'),
        cancelText: I18n.t('取消'),
        child: TextField(
          controller: ctl,
          decoration: InputDecoration(labelText: I18n.t('扫描目录或文件')),
        ),
      ),
    );
    if (okGo != true || !context.mounted) return;
    final r = await Native.gpuScanAccelAsync(ctl.text.trim());
    if (!context.mounted) return;
    final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? <String, dynamic>{};
    final threats = ((d['threats'] as List?) ?? const []).cast<dynamic>();
    final b = StringBuffer();
    b
      ..writeln(I18n.ts('引擎：{v}', {'v': '${d['backend'] ?? '-'}'}))
      ..writeln(I18n.ts('扫描文件：{files} 个，{mb} MB，耗时 {ms} ms（{mbs} MB/s）', {'files': '${d['scanned_files'] ?? 0}', 'mb': '${d['scanned_mb'] ?? 0}', 'ms': '${d['elapsed_ms'] ?? 0}', 'mbs': '${d['throughput_mbs'] ?? 0}'}))
      ..writeln(I18n.ts('GPU 预筛：{v}，深度复核 {n} 个', {'v': d['gpu_prefilter'] == true ? I18n.t('开启') : I18n.t('未启用（CPU 回退）'), 'n': '${d['deep_verified'] ?? 0}'}))
      ..writeln(I18n.ts('候选 {n} 个，确认威胁 {t} 个', {'n': '${d['candidates'] ?? 0}', 't': '${d['confirmed_threats'] ?? 0}'}));
    if (threats.isEmpty && r['success'] != true) b.writeln(I18n.ts('结果：{v}', {'v': '${r['message'] ?? '-'}'}));
    for (final t in threats) {
      final m = (t as Map).cast<String, dynamic>();
      final rs = ((m['reasons'] as List?) ?? const []).join('；');
      b.writeln(I18n.ts('  · {path}（熵 {ent}）→ {res}', {'path': '${m['path']}', 'ent': '${m['entropy']}', 'res': rs}));
    }
    await showDialog<void>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.bolt_rounded,
        title: I18n.t('QW 安全电脑管家 · GPU 查杀结果'),
        body: '${r['message'] ?? ''}',
        okText: I18n.t('知道了'),
        child: SelectableText(b.toString(), style: const TextStyle(fontSize: 12, height: 1.6)),
      ),
    );
  }

  /// 烤机压力测试：CPU + 内存 + GPU 满载
  Future<void> _burnInPanel(BuildContext context) async {
    final ctl = TextEditingController(text: '20');
    final okGo = await showDialog<bool>(
      context: context,
      builder: (ctx) => QDialog(
        icon: Icons.local_fire_department_rounded,
        title: I18n.t('QW 安全电脑管家 · 烤机压力测试'),
        body: I18n.t('CPU 多线程 FMA + 内存带宽 + GPU 计算着色器同时满载，完成后给出算力/带宽/温度。'),
        okText: I18n.t('开始压测'),
        cancelText: I18n.t('取消'),
        child: TextField(
          controller: ctl,
          keyboardType: TextInputType.number,
          decoration: InputDecoration(labelText: I18n.t('压测秒数（5~60）')),
        ),
      ),
    );
    if (okGo != true || !context.mounted) return;
    final secs = (int.tryParse(ctl.text.trim()) ?? 20).clamp(5, 60);
    final r = await Native.burnInTestAsync(secs);
    if (!context.mounted) return;
    final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? <String, dynamic>{};
    final cpu = (d['cpu'] as Map?)?.cast<String, dynamic>() ?? {};
    final mem = (d['memory'] as Map?)?.cast<String, dynamic>() ?? {};
    final gpu = (d['gpu'] as Map?)?.cast<String, dynamic>() ?? {};
    final b = StringBuffer();
    b
      ..writeln(I18n.ts('时长：{v} 秒', {'v': '${d['duration_s'] ?? '-'}'}))
      ..writeln(I18n.ts('CPU：{threads} 线程，{gflops} GFLOPS，频率 {mhz} MHz', {'threads': '${cpu['threads'] ?? '-'}', 'gflops': '${cpu['gflops'] ?? '-'}', 'mhz': '${cpu['clock_mhz'] ?? I18n.t('未知')}'}))
      ..writeln(I18n.ts('内存：{v} GB/s', {'v': '${mem['bandwidth_gbs'] ?? '-'}'}))
      ..writeln(gpu['available'] == true
          ? I18n.ts('GPU：{adapter}，{gflops} GFLOPS（{n} 次 dispatch）', {'adapter': '${gpu['adapter']}', 'gflops': '${gpu['gflops'] ?? '-'}', 'n': '${gpu['dispatches'] ?? 0}'})
          : I18n.ts('GPU：未压测（{reason}）', {'reason': gpu['reason'] ?? I18n.t('无可用适配器')}))
      ..writeln(I18n.ts('温度：{v}', {'v': d['temp_c'] != null ? '${d['temp_c']} ℃' : I18n.t('WMI 未提供温区读数')}))
      ..writeln(I18n.ts('结论：{v}', {'v': '${d['verdict'] ?? '-'}'}));
    await showDialog<void>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.local_fire_department_rounded,
        title: I18n.t('QW 安全电脑管家 · 烤机结果'),
        body: '${r['message'] ?? ''}',
        okText: I18n.t('知道了'),
        child: SelectableText(b.toString(), style: const TextStyle(fontSize: 12, height: 1.6)),
      ),
    );
  }

  /// 内存 SPD：插槽、容量、频率、厂商、型号、电压、序列号
  Future<void> _spdPanel(BuildContext context) async {
    final r = await Native.memorySpdAsync();
    if (!context.mounted) return;
    final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? <String, dynamic>{};
    final slots = ((d['slots'] as List?) ?? const []).cast<dynamic>();
    final b = StringBuffer();
    b
      ..writeln(I18n.ts('总容量：{total} GB，已插 {slots} 条，最大插槽 {maxSlots}，最大支持 {maxCap} GB', {'total': '${d['total_gb'] ?? '-'}', 'slots': '${d['slot_count'] ?? slots.length}', 'maxSlots': '${d['max_slots'] ?? '-'}', 'maxCap': '${d['max_capacity_gb'] ?? '-'}'}));
    for (final s in slots) {
      final m = (s as Map).cast<String, dynamic>();
      b.writeln('  · ${m['slot'] ?? '-'}：${m['capacity_gb'] ?? '-'} GB ${m['memory_type_name'] ?? ''} ${m['form_factor_name'] ?? ''}');
      b.writeln(I18n.ts('      标称 {speed} MT/s / 运行 {conf} MT/s，{mv} mV', {'speed': '${m['speed_mts'] ?? '-'}', 'conf': '${m['configured_mts'] ?? '-'}', 'mv': '${m['voltage_mv'] ?? '-'}'}));
      b.writeln(I18n.ts('      厂商 {maker}，型号 {part}，序列号 {sn}', {'maker': '${m['manufacturer'] ?? '-'}', 'part': '${m['part'] ?? '-'}', 'sn': '${m['serial'] ?? '-'}'}));
    }
    if (d['note'] != null) b.writeln(I18n.ts('说明：{v}', {'v': '${d['note']}'}));
    if (d['error'] != null) b.writeln(I18n.ts('错误：{v}', {'v': '${d['error']}'}));
    await showDialog<void>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.view_week_rounded,
        title: I18n.t('QW 安全电脑管家 · 内存 SPD'),
        body: '${r['message'] ?? ''}',
        okText: I18n.t('知道了'),
        child: SelectableText(b.toString(), style: const TextStyle(fontSize: 12, height: 1.6)),
      ),
    );
  }

  /// 硬件报告导出（HWiNFO 级 HTML）
  Future<void> _hwExportPanel(BuildContext context) async {
    final ctl = TextEditingController(text: '');
    final okGo = await showDialog<bool>(
      context: context,
      builder: (ctx) => QDialog(
        icon: Icons.description_rounded,
        title: I18n.t('QW 安全电脑管家 · 硬件报告导出'),
        body: I18n.t('导出 HWiNFO 级分节 HTML：系统 / BIOS / 主板 / CPU / 内存 / 显卡 / 存储 / 网络 / 电池 / 温度。'),
        okText: I18n.t('导出报告'),
        cancelText: I18n.t('取消'),
        child: TextField(
          controller: ctl,
          decoration: InputDecoration(labelText: I18n.t('保存路径（留空=桌面）')),
        ),
      ),
    );
    if (okGo != true || !context.mounted) return;
    final r = await Native.hwExportAsync(ctl.text.trim());
    if (!context.mounted) return;
    final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? <String, dynamic>{};
    final b = StringBuffer();
    b
      ..writeln(I18n.ts('文件：{v}', {'v': '${d['path'] ?? '-'}'}))
      ..writeln(I18n.ts('大小：{v} KB', {'v': '${((d['bytes'] ?? 0) as num) / 1024}'}))
      ..writeln(I18n.ts('章节：{v}', {'v': '${((d['sections'] as List?) ?? const []).join(' / ')}'}));
    await showDialog<void>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.description_rounded,
        title: I18n.t('QW 安全电脑管家 · 报告导出'),
        body: '${r['message'] ?? ''}',
        okText: I18n.t('知道了'),
        child: SelectableText(b.toString(), style: const TextStyle(fontSize: 12, height: 1.6)),
      ),
    );
  }

  /// 音量/亮度条：鸿蒙式拖动光粒跟随即时反馈，松手写入系统
  Future<void> _avPanel(BuildContext context) async {
    final r = await Native.avStatusAsync();
    if (!context.mounted) return;
    final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? <String, dynamic>{};
    var vol = (d['volume'] as num?)?.toDouble() ?? 50;
    var bri = (d['brightness'] as num?)?.toDouble() ?? 50;
    if (vol < 0) vol = 50;
    if (bri < 0) bri = 50;
    String msg = '';
    await showDialog<void>(
      context: context,
      builder: (ctx) => StatefulBuilder(builder: (ctx, setS) {
        return QDialog(
          icon: Icons.tune_rounded,
          title: I18n.t('QW 安全电脑管家 · 音量/亮度条'),
          body: I18n.t('鸿蒙式粒子跟随：拖动时拇指迸发光粒拖尾并惯性消散，松手后写入系统。'),
          okText: I18n.t('关闭'),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              HarmonySlider(
                value: vol,
                label: I18n.t('音量'),
                icon: Icons.volume_up_rounded,
                accent: const Color(0xFF4DA3FF),
                onChanged: (v) => setS(() => vol = v),
                onChangeEnd: (v) async {
                  final x = await Native.volumeSetAsync(v.round());
                  if (ctx.mounted) {
                    setS(() => msg = (x['success'] == true)
                        ? I18n.ts('音量已写入系统：{v}%', {'v': '${v.round()}'})
                        : I18n.ts('音量写入失败：{msg}', {'msg': '${x['message'] ?? ''}'}));
                  }
                },
              ),
              HarmonySlider(
                value: bri,
                label: I18n.t('亮度'),
                icon: Icons.brightness_6_rounded,
                accent: const Color(0xFFFFB347),
                onChanged: (v) => setS(() => bri = v),
                onChangeEnd: (v) async {
                  final x = await Native.brightnessSetAsync(v.round());
                  if (ctx.mounted) {
                    setS(() => msg = (x['success'] == true)
                        ? I18n.ts('亮度已写入系统：{v}%', {'v': '${v.round()}'})
                        : I18n.ts('亮度写入失败：{msg}', {'msg': '${x['message'] ?? ''}'}));
                  }
                },
              ),
              if (msg.isNotEmpty)
                Padding(
                  padding: const EdgeInsets.only(top: 8),
                  child: Align(
                    alignment: Alignment.centerLeft,
                    child: Text(msg,
                        style: TextStyle(
                            fontSize: 11,
                            color: Theme.of(ctx).colorScheme.primary)),
                  ),
                ),
              Padding(
                padding: const EdgeInsets.only(top: 6),
                child: Align(
                  alignment: Alignment.centerLeft,
                  child: Text(I18n.t('说明：外接显示器/部分虚拟机不支持 WMI 亮度；非 Windows 平台尝试 amixer/backlight。'),
                      style: TextStyle(fontSize: 10.5, color: Colors.grey)),
                ),
              ),
            ],
          ),
        );
      }),
    );
  }

  /// GPU 降低占用：显卡枚举 + 省电偏好 + 前后利用率
  Future<void> _gpuLower(BuildContext context) async {
    final r = await Native.gpuLowerUsageAsync();
    if (!context.mounted) return;
    final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? <String, dynamic>{};
    final gpus = ((d['gpus'] as List?) ?? const []).cast<dynamic>();
    final b = StringBuffer();
    b.writeln(I18n.ts('显卡数量：{n}', {'n': '${d['gpu_count'] ?? gpus.length}'}));
    for (final g in gpus) {
      final m = (g as Map).cast<String, dynamic>();
      b.writeln(I18n.ts('  · {name}（{brand}，{vram} MB，驱动 {driver}）', {'name': '${m['name'] ?? '-'}', 'brand': '${m['brand'] ?? m['vendor'] ?? '-'}', 'vram': '${m['vram_mb'] ?? 0}', 'driver': '${m['driver'] ?? '-'}'}));
    }
    b.writeln(I18n.ts('降耗前 GPU 合计占用：{v}%', {'v': '${d['util_total_before'] ?? '-'}'}));
    b.writeln(I18n.ts('降耗后 GPU 合计占用：{v}%', {'v': '${d['util_total_after'] ?? '-'}'}));
    b.writeln(I18n.ts('省电显卡偏好已写入：{v}', {'v': d['pref_set'] == true ? I18n.t('是') : I18n.t('否（可能为只读/非 Windows）')}));
    if (d['hags'] != null) {
      final h = d['hags'];
      b.writeln(I18n.ts('硬件加速 GPU 计划：{v}', {'v': h == 2 ? I18n.t('已开启') : (h == 1 ? I18n.t('已关闭') : I18n.ts('未知({h})', {'h': '$h'}))}));
    }
    if (d['note'] != null) b.writeln(I18n.ts('说明：{v}', {'v': '${d['note']}'}));
    await showDialog<void>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.battery_saver_rounded,
        title: I18n.t('QW 安全电脑管家 · GPU 降耗'),
        body: I18n.t('把 QWGuard 写入省电显卡偏好并实测 GPU Engine 占用变化。'),
        okText: I18n.t('知道了'),
        child: SelectableText(b.toString(), style: const TextStyle(fontSize: 12, height: 1.6)),
      ),
    );
  }

  /// 多 GPU 同时调度：逐卡信息与分工方案
  Future<void> _multiGpu(BuildContext context) async {
    final r = await Native.multiGpuAsync();
    if (!context.mounted) return;
    final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? <String, dynamic>{};
    final gpus = ((d['gpus'] as List?) ?? const []).cast<dynamic>();
    final nv = ((d['nvidia'] as List?) ?? const []).cast<dynamic>();
    final plan = ((d['plan'] as List?) ?? const []).cast<dynamic>();
    final b = StringBuffer();
    b.writeln(I18n.ts('检测到 GPU 数：{n}（多卡同时调度：{v}）', {'n': '${d['gpu_count'] ?? 0}', 'v': d['multi_gpu'] == true ? I18n.t('已就绪') : I18n.t('单卡')}));
    for (final g in gpus) {
      final m = (g as Map).cast<String, dynamic>();
      b.writeln(I18n.ts('  · {name}（{brand}，{vram} MB）', {'name': '${m['name'] ?? '-'}', 'brand': '${m['brand'] ?? m['vendor'] ?? '-'}', 'vram': '${m['vram_mb'] ?? 0}'}));
    }
    for (final g in nv) {
      final m = (g as Map).cast<String, dynamic>();
      b.writeln(I18n.ts('  NVIDIA#{i} {name}：占用 {util}%，显存 {used}/{total} MB，温度 {temp}°C', {'i': '${m['index']}', 'name': '${m['name'] ?? ''}', 'util': '${m['util'] ?? '-'}', 'used': '${m['mem_used_mb'] ?? '-'}', 'total': '${m['mem_total_mb'] ?? '-'}', 'temp': '${m['temp_c'] ?? '-'}'}));
    }
    b.writeln();
    b.writeln(I18n.t('调度分工方案：'));
    for (final p in plan) {
      final m = (p as Map).cast<String, dynamic>();
      b.writeln(I18n.ts('  · {gpu} → {role}（权重 {weight}%）', {'gpu': '${m['gpu'] ?? m['gpu']}', 'role': '${m['role'] ?? '-'}', 'weight': '${m['weight'] ?? '-'}'}));
    }
    if (d['plan_file'] != null) b.writeln(I18n.ts('方案已保存：{path}', {'path': '${d['plan_file']}'}));
    await showDialog<void>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.memory_rounded,
        title: I18n.t('QW 安全电脑管家 · 多 GPU 调度'),
        body: I18n.t('枚举全部显卡（不限张数）与逐卡负载，生成主渲染 + 多卡并行计算/查杀的分工方案。'),
        okText: I18n.t('知道了'),
        child: SelectableText(b.toString(), style: const TextStyle(fontSize: 12, height: 1.6)),
      ),
    );
  }

  /// 进程优先级：Windows 原生 6 档，主程序默认「高」（第 2 档），选完立即生效并保存
  Future<void> _priorityPanel(BuildContext context) async {
    final r = await Native.processPrioritySetAsync('');
    if (!context.mounted) return;
    var d = (r['data'] as Map?)?.cast<String, dynamic>() ?? <String, dynamic>{};
    final sp = await SharedPreferences.getInstance();
    var cur = (d['priority'] ?? 'high').toString();
    var msg = I18n.ts('当前：{level}（{hex}） · 主程序默认：高（第 2 档）', {'level': '${d['priority_cn'] ?? cur}', 'hex': '${d['class_hex'] ?? '-'}'});
    await showDialog<void>(
      context: context,
      builder: (ctx) => StatefulBuilder(builder: (ctx, setS) {
        final levels = ((d['levels'] as List?) ?? const []).cast<dynamic>();
        return QDialog(
          icon: Icons.low_priority_rounded,
          title: I18n.t('QW 安全电脑管家 · 进程优先级'),
          body: I18n.t('Windows 原生 6 档进程优先级，主程序默认「高」（第 2 档）；改动会保存并立即生效。'),
          okText: I18n.t('关闭'),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(msg, style: const TextStyle(fontSize: 12.5)),
              const SizedBox(height: 8),
              if (levels.isEmpty)
                SelectableText('${d['note'] ?? I18n.t('当前平台不支持进程优先级设置')}',
                    style: const TextStyle(fontSize: 12)),
              for (final e in levels)
                Builder(builder: (_) {
                  final m = (e as Map).cast<String, dynamic>();
                  final id = m['id'].toString();
                  return InkWell(
                    onTap: () async {
                      final res = await Native.processPrioritySetAsync(id);
                      final rd = (res['data'] as Map?)?.cast<String, dynamic>() ?? <String, dynamic>{};
                      if (rd['applied'] == true) {
                        await sp.setString('proc_priority', id);
                        if (!ctx.mounted) return;
                        setS(() {
                          cur = (rd['priority'] ?? id).toString();
                          d = rd;
                          msg = I18n.ts('当前：{level}（{hex}） · 已保存为默认', {'level': '${rd['priority_cn'] ?? cur}', 'hex': '${rd['class_hex'] ?? '-'}'});
                        });
                      } else {
                        if (!ctx.mounted) return;
                        setS(() => msg = I18n.ts('设置失败：{msg}', {'msg': '${res['message'] ?? rd['note'] ?? '-'}'}));
                      }
                    },
                    child: Padding(
                      padding: const EdgeInsets.symmetric(vertical: 7, horizontal: 2),
                      child: Row(
                        children: [
                          Icon(
                            cur == id
                                ? Icons.radio_button_checked_rounded
                                : Icons.radio_button_off_rounded,
                            size: 18,
                            color: const Color(0xFF2F7BFF),
                          ),
                          const SizedBox(width: 10),
                          Expanded(
                            child: Text(
                              '${m['index']}. ${m['name']}（$id）',
                              style: const TextStyle(fontSize: 13),
                            ),
                          ),
                          Text('${m['value']}',
                              style: const TextStyle(fontSize: 11, color: Colors.grey)),
                        ],
                      ),
                    ),
                  );
                }),
            ],
          ),
        );
      }),
    );
  }

  /// GPU 能力探测：全部图形后端、独显+核显/双显卡、计算特性（指令集能力）与上限
  Future<void> _gpuCapsPanel(BuildContext context) async {
    final r = await Native.gpuCapabilitiesAsync();
    if (!context.mounted) return;
    final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? <String, dynamic>{};
    final adapters = ((d['adapters'] as List?) ?? const []).cast<dynamic>();
    final backends = ((d['backends'] as List?) ?? const []).map((e) => e.toString()).join(' / ');
    final b = StringBuffer()
      ..writeln(I18n.ts('适配器：{n} 张（独显 {d} / 核显 {i}）', {'n': '${d['adapter_count'] ?? 0}', 'd': '${d['discrete_count'] ?? 0}', 'i': '${d['integrated_count'] ?? 0}'}))
      ..writeln(I18n.ts('双显卡就绪：{a} · 多卡并行：{b}', {'a': d['dual_graphics'] == true ? I18n.t('是') : I18n.t('否'), 'b': d['multi_gpu'] == true ? I18n.t('是') : I18n.t('否')}))
      ..writeln(I18n.ts('图形后端：{v}', {'v': backends.isEmpty ? '-' : backends}))
      ..writeln(I18n.ts('GPU 加速：{v}', {'v': d['compute_shader'] == true ? I18n.ts('可用（{lang} 计算着色器）', {'lang': '${d['shader_lang'] ?? 'WGSL'}'}) : I18n.t('不可用（回退 CPU 并行）')}));
    for (var i = 0; i < adapters.length; i++) {
      final m = (adapters[i] as Map).cast<String, dynamic>();
      final feats = ((m['features'] as List?) ?? const []).map((e) => e.toString()).toList();
      b
        ..writeln()
        ..writeln('#${i + 1} ${m['name'] ?? '-'} · ${m['device_type'] ?? '-'} · ${m['backend'] ?? '-'}')
        ..writeln(I18n.ts('   驱动：{driver} {info} · 厂商 {vendor} / 设备 {device}', {'driver': '${m['driver'] ?? '-'}', 'info': '${m['driver_info'] ?? ''}', 'vendor': '${m['vendor_id'] ?? '-'}', 'device': '${m['device_id'] ?? '-'}'}))
        ..writeln(I18n.ts('   计算上限：每工作组 {inv} 线程 · X 维 {x} · 存储缓冲 {sb} · 维度 {dim}', {'inv': '${m['max_invocations_per_workgroup'] ?? '-'}', 'x': '${m['max_workgroup_size_x'] ?? '-'}', 'sb': '${m['max_storage_buffers_per_shader_stage'] ?? '-'}', 'dim': '${m['max_compute_workgroups_per_dimension'] ?? '-'}'}))
        ..writeln(I18n.ts('   计算特性（{n} 项）：{list}', {'n': '${feats.length}', 'list': feats.isEmpty ? I18n.t('基础 WGSL') : feats.join(' · ')}));
    }
    await showDialog<void>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.grain_rounded,
        title: I18n.t('QW 安全电脑管家 · GPU 能力与指令集'),
        body: I18n.t('跨 DX12 / Vulkan / Metal / GLES 枚举全部显卡（不限张数），列出计算特性与上限；GPU 加速查杀与清理加速会按全部显卡并行。'),
        okText: I18n.t('知道了'),
        child: SelectableText(b.toString(), style: const TextStyle(fontSize: 12, height: 1.6)),
      ),
    );
  }

  /// 内核防护面板：状态、开启/关闭入口、事件回调与拦截名单
  Future<void> _kernelPanel(BuildContext context) async {
    final r = await Native.kernelStatusAsync();
    if (!context.mounted) return;
    final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? <String, dynamic>{};
    final available = d['available'] == true;
    final b = StringBuffer();
    if (available) {
      b
        ..writeln(I18n.t('状态：内核驱动在线（已开启）'))
        ..writeln(I18n.ts('版本：{v}', {'v': '${d['version'] ?? '-'}'}))
        ..writeln(I18n.ts('累计新建进程：{v}', {'v': '${d['total_created'] ?? 0}'}))
        ..writeln(I18n.ts('内核拦截次数：{v}', {'v': '${d['total_blocked'] ?? 0}'}))
        ..writeln(I18n.ts('待读事件：{v}', {'v': '${d['queue_count'] ?? 0}'}))
        ..writeln(I18n.ts('拦截规则数：{v}', {'v': '${d['block_rule_count'] ?? 0}'}))
        ..writeln(I18n.ts('自我保护回调：{v}', {'v': d['self_protect_ready'] == true ? I18n.t('已就绪') : I18n.t('不可用')}))
        ..writeln(I18n.ts('受保护进程 PID：{v}', {'v': '${d['protected_pid'] ?? 0}'}))
        ..writeln(I18n.ts('驱动文件：{v}', {'v': '${d['driver_file'] ?? '-'}'}));
    } else {
      b
        ..writeln(I18n.t('状态：内核驱动未加载（已关闭）'))
        ..writeln(I18n.ts('驱动文件存在：{v}', {'v': d['file_exists'] == true ? I18n.t('是') : I18n.t('否')}))
        ..writeln(I18n.ts('说明：{v}', {'v': '${d['detail'] ?? '-'}'}));
    }
    final act = await showDialog<String>(
      context: context,
      builder: (ctx) => SimpleDialog(
        title: Text(I18n.t('QW 安全电脑管家 · 内核防护'), style: TextStyle(fontSize: 16)),
        children: [
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 4),
            child: SelectableText('${b.toString()}\n${I18n.t('基于 WDM 内核驱动的进程创建回调（PsSetCreateProcessNotifyRoutineEx2）。')}',
                style: const TextStyle(fontSize: 12, height: 1.5)),
          ),
          if (!available)
            SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'install'), child: Text(I18n.t('开启：安装并启动内核防护')))
          else ...[
            SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'events'), child: Text(I18n.t('查看内核事件'))),
            SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'rules'), child: Text(I18n.t('设置拦截名单'))),
            SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'uninstall'), child: Text(I18n.t('关闭：停止并卸载内核驱动'))),
          ],
          SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'cancel'), child: Text(I18n.t('取消'))),
        ],
      ),
    );
    if (act == null || act == 'cancel' || !context.mounted) return;
    if (act == 'install') {
      final ins = await Native.kernelInstallAsync();
      if (!context.mounted) return;
      final dd = (ins['data'] as Map?)?.cast<String, dynamic>() ?? <String, dynamic>{};
      final steps = ((dd['steps'] as List?) ?? const []).cast<dynamic>();
      final sb = StringBuffer();
      for (final s in steps) {
        final m = (s as Map).cast<String, dynamic>();
        sb.writeln('${m['ok'] == true ? '✓' : '✗'} ${m['name']}  ${m['detail'] ?? ''}');
      }
      _toolsAlert(context, Icons.security_rounded, I18n.t('内核驱动安装结果'),
          I18n.ts('{head}\n\n{steps}', {'head': dd['installed'] == true ? (dd['self_protected'] == true ? I18n.t('安装成功，内核防护与进程自我保护已上线。') : I18n.t('驱动已上线，但自我保护回调未启用。')) : I18n.t('未能加载，请查看每一步结果。'), 'steps': sb.toString()}));
    } else if (act == 'events') {
      final ev = await Native.kernelEventsAsync();
      if (!context.mounted) return;
      final ed = (ev['data'] as Map?)?.cast<String, dynamic>() ?? <String, dynamic>{};
      final list = ((ed['events'] as List?) ?? const []).cast<dynamic>();
      final sb = StringBuffer();
      if (list.isEmpty) {
        sb.writeln(I18n.t('暂无新进程事件'));
      } else {
        for (final e in list.take(30)) {
          final m = (e as Map).cast<String, dynamic>();
          sb.writeln(I18n.ts('{tag} pid={pid} ppid={ppid} {image}', {'tag': m['blocked'] == true ? I18n.t('[拦截]') : I18n.t('[放行]'), 'pid': '${m['pid']}', 'ppid': '${m['parent_pid']}', 'image': '${m['image'] ?? ''}'}));
        }
      }
      _toolsAlert(context, Icons.security_rounded, I18n.t('内核进程事件'), sb.toString());
    } else if (act == 'rules') {
      final ctrl = TextEditingController();
      final ok = await showDialog<bool>(
        context: context,
        builder: (ctx) => QDialog(
          icon: Icons.rule_rounded,
          title: I18n.t('设置内核拦截名单'),
          body: I18n.t('输入要拦截的进程名（如 bad.exe），每行一个或逗号分隔；清空则取消全部拦截。'),
          okText: I18n.t('保存'),
          cancelText: I18n.t('取消'),
          child: Padding(
            padding: const EdgeInsets.only(top: 10),
            child: TextField(controller: ctrl, maxLines: 3, decoration: const InputDecoration(hintText: 'bad.exe\nmalware.exe', isDense: true)),
          ),
          onOk: () => Navigator.of(ctx).pop(true),
        ),
      );
      if (ok == true && context.mounted) {
        final sr = await Native.kernelSetRulesAsync(ctrl.text.trim());
        if (context.mounted) {
          _toolsAlert(context, Icons.rule_rounded, I18n.t('内核拦截名单'), sr['message']?.toString() ?? (sr['success'] == true ? I18n.t('已保存') : I18n.t('保存失败')));
        }
      }
      ctrl.dispose();
    } else if (act == 'uninstall') {
      final yes = await showDialog<bool>(
        context: context,
        builder: (ctx) => QDialog(
          icon: Icons.gpp_bad_rounded,
          title: I18n.t('关闭内核防护？'),
          body: I18n.t('将停止并卸载 QWGuardKernel 驱动；实时防护和用户态查杀不受影响，但进程创建拦截与自我保护会停止。'),
          okText: I18n.t('确认关闭并卸载'),
          cancelText: I18n.t('取消'),
        ),
      );
      if (yes != true || !context.mounted) return;
      final ur = await Native.kernelUninstallAsync();
      if (!context.mounted) return;
      _toolsAlert(context, Icons.gpp_bad_rounded, I18n.t('关闭内核防护'), ur['message']?.toString() ?? (ur['success'] == true ? I18n.t('已停止并卸载内核驱动') : I18n.t('卸载失败')));
    }
  }

  Future<void> _mbrPanel(BuildContext context) async {
    final act = await showDialog<String>(
      context: context,
      builder: (ctx) => SimpleDialog(
        title: Text(I18n.t('MBR 备份 / 修复'), style: TextStyle(fontSize: 16)),
        children: [
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 4),
            child: Text(I18n.t('备份只读物理磁盘 0 的前 512 字节；修复会先自动备份，再执行 bootrec /fixmbr（只重写引导代码，不碰分区表）。'),
                style: TextStyle(fontSize: 12, color: Theme.of(ctx).hintColor)),
          ),
          SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'backup'), child: Text(I18n.t('仅备份 MBR'))),
          SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'repair'), child: Text(I18n.t('备份并修复 MBR（bootrec /fixmbr）'))),
          SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'cancel'), child: Text(I18n.t('取消'))),
        ],
      ),
    );
    if (act == null || act == 'cancel' || !context.mounted) return;
    if (act == 'backup') {
      final r = await Native.mbrBackupAsync();
      if (!context.mounted) return;
      if (r['success'] != true) {
        _toolsAlert(context, Icons.save_rounded, I18n.t('MBR 备份'), r['message']?.toString() ?? I18n.t('备份失败'));
        return;
      }
      final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? {};
      _toolsAlert(
        context,
        Icons.save_rounded,
        I18n.t('MBR 备份完成'),
        I18n.ts('已备份到：{path}\n512 字节 SHA-256：{sha}\n引导签名 0x55AA：{v}', {'path': '${d['backup'] ?? '-'}', 'sha': '${d['sha256'] ?? '-'}', 'v': d['boot_signature_valid'] == true ? I18n.t('正常') : I18n.t('异常（可能不是标准 MBR）')}),
      );
      return;
    }
    final rr = await Native.mbrRepairAsync();
    if (!context.mounted) return;
    final rd = (rr['data'] as Map?)?.cast<String, dynamic>() ?? {};
    final bk = (rd['backup'] as Map?)?.cast<String, dynamic>() ?? {};
    _toolsAlert(
      context,
      Icons.save_rounded,
      I18n.t('MBR 修复结果'),
      rr['success'] == true
          ? I18n.ts('修复：{v}\n修复前备份：{path}\n{detail}\n{note}', {'v': rd['repaired'] == true ? I18n.t('成功') : I18n.t('失败'), 'path': '${bk['backup'] ?? '-'}', 'detail': '${rd['detail'] ?? ''}', 'note': '${rd['note'] ?? ''}'})
          : (rr['message']?.toString() ?? I18n.t('修复失败')),
    );
  }

  Future<void> _fileAssocRepair(BuildContext context) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.link_rounded,
        title: I18n.t('修复文件关联'),
        body: I18n.t('将 .exe/.lnk/.txt/.zip/.bat/.cmd/.reg 等关联恢复为 Windows 默认，并把原注册表项导出备份到配置目录。'),
        okText: I18n.t('开始修复'),
        cancelText: I18n.t('取消'),
      ),
    );
    if (ok != true || !context.mounted) return;
    final r = await Native.fileAssocRepairAsync();
    if (!context.mounted) return;
    final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? {};
    _toolsAlert(
      context,
      Icons.link_rounded,
      I18n.t('文件关联修复'),
      r['success'] == true
          ? I18n.ts('成功 {ok}/{total} 项\n备份目录：{dir}', {'ok': '${d['ok_count'] ?? 0}', 'total': '${d['total'] ?? 0}', 'dir': '${d['backup'] ?? '-'}'})
          : (r['message']?.toString() ?? I18n.t('修复失败')),
    );
  }

  Future<void> _visualRepair(BuildContext context) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.wallpaper_rounded,
        title: I18n.t('图标与壁纸修复'),
        body: I18n.t('将备份并清除 Shell Icons 覆盖项、重置异常壁纸路径，然后刷新资源管理器。'),
        okText: I18n.t('开始修复'),
        cancelText: I18n.t('取消'),
      ),
    );
    if (ok != true || !context.mounted) return;
    final r = await Native.visualRepairAsync();
    if (!context.mounted) return;
    final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? {};
    _toolsAlert(
      context,
      Icons.wallpaper_rounded,
      I18n.t('图标与壁纸修复'),
      r['success'] == true
          ? I18n.ts('已移除 {n} 个图标覆盖项\n壁纸已重置：{v}\n备份：{path}', {'n': '${d['removed_icon_values'] ?? 0}', 'v': d['wallpaper_reset'] == true ? I18n.t('是') : I18n.t('否'), 'path': '${d['backup'] ?? '-'}'})
          : (r['message']?.toString() ?? I18n.t('修复失败')),
    );
  }

  Future<void> _autoJunk(BuildContext context) async {
    final sr = await Native.autoJunkCleanAsync('scan');
    if (!context.mounted) return;
    if (sr['success'] != true) {
      _toast(context, sr['message']?.toString() ?? I18n.t('扫描失败'));
      return;
    }
    final sd = (sr['data'] as Map?)?.cast<String, dynamic>() ?? {};
    final items = ((sd['items'] as List?) ?? const []).map((e) => (e as Map).cast<String, dynamic>()).toList();
    final lines = items.take(8).map((e) => '· ${e['category']}  ${_size((e['bytes'] as num?) ?? 0)}').join('\n');
    final ok = await showDialog<bool>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.auto_delete_rounded,
        title: I18n.t('自动垃圾清理'),
        body: I18n.ts('发现 {n} 个可清理文件，共 {size}。\n\n{lines}\n\n将清理临时文件、错误报告、缩略图、浏览器与着色器缓存（不碰最近使用记录和 Prefetch）。', {'n': '${sd['total_files'] ?? 0}', 'size': _size((sd['total_bytes'] as num?) ?? 0), 'lines': lines}),
        okText: I18n.t('确认清理'),
        cancelText: I18n.t('取消'),
      ),
    );
    if (ok != true || !context.mounted) return;
    final cr = await Native.autoJunkCleanAsync('clean');
    if (!context.mounted) return;
    final cd = (cr['data'] as Map?)?.cast<String, dynamic>() ?? {};
    _toolsAlert(
      context,
      Icons.auto_delete_rounded,
      I18n.t('自动垃圾清理完成'),
      cr['success'] == true
          ? I18n.ts('删除 {n} 个文件，释放 {size}\n跳过/失败 {f} 项', {'n': '${cd['deleted_files'] ?? 0}', 'size': _size((cd['freed_bytes'] as num?) ?? 0), 'f': '${cd['failed_count'] ?? 0}'})
          : (cr['message']?.toString() ?? I18n.t('清理失败')),
    );
  }

  Future<void> _dnsOptimize(BuildContext context) async {
    final choice = await showDialog<String>(
      context: context,
      builder: (ctx) => SimpleDialog(
        title: Text(I18n.t('DNS 优化'), style: TextStyle(fontSize: 16)),
        children: [
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 4),
            child: Text(I18n.t('修改前会备份当前 DNS。选择要切换的 DNS 服务器：'), style: TextStyle(fontSize: 12, color: Theme.of(ctx).hintColor)),
          ),
          SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'auto'), child: Text(I18n.t('自动获取（运营商/DHCP）'))),
          SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'ali'), child: Text(I18n.t('阿里 DNS  223.5.5.5 / 223.6.6.6'))),
          SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'dnspod'), child: Text(I18n.t('腾讯 DNSPod  119.29.29.29 / 182.254.116.116'))),
          SimpleDialogOption(onPressed: () => Navigator.pop(ctx, '114'), child: const Text('114 DNS  114.114.114.114 / 114.114.115.115')),
        ],
      ),
    );
    if (choice == null || !context.mounted) return;
    final r = await Native.dnsOptimizeAsync(choice);
    if (!context.mounted) return;
    final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? {};
    final applied = ((d['applied_interfaces'] as List?) ?? const []).join('、');
    _toolsAlert(
      context,
      Icons.dns_rounded,
      I18n.t('DNS 优化结果'),
      r['success'] == true
          ? I18n.ts('已应用网卡：{nics}\nDNS：{dns}\n已刷新 DNS 缓存\n备份：{path}', {'nics': applied.isEmpty ? I18n.t('无') : applied, 'dns': d['auto'] == true ? I18n.t('自动获取') : '${d['servers'] ?? ''}', 'path': '${d['backup'] ?? '-'}'})
          : (r['message']?.toString() ?? I18n.t('DNS 优化失败')),
    );
  }

  Future<void> _infectionRepair(BuildContext context) async {
    final ctrl = TextEditingController();
    final go = await showDialog<bool>(
      context: context,
      builder: (ctx) => QDialog(
        icon: Icons.healing_rounded,
        title: I18n.t('感染型病毒专杀'),
        body: I18n.t('输入要检查的文件或目录（一行一个），检测 PE 文件末尾是否被追加了隐藏可执行体。\n先扫描，确认后再备份原文件并截断异常覆盖层。'),
        okText: I18n.t('开始扫描'),
        cancelText: I18n.t('取消'),
        child: Padding(
          padding: const EdgeInsets.only(top: 12),
          child: TextField(
            controller: ctrl,
            maxLines: 4,
            decoration: InputDecoration(hintText: I18n.t('例如 C:\\Users\\Public\\Downloads'), isDense: true),
          ),
        ),
        onOk: () => Navigator.of(ctx).pop(true),
      ),
    );
    final paths = ctrl.text.split('\n').map((e) => e.trim()).where((e) => e.isNotEmpty).toList();
    ctrl.dispose();
    if (go != true || paths.isEmpty || !context.mounted) return;
    final req = jsonEncode({'paths': paths, 'apply': false});
    final sr = await Native.infectionRepairAsync(req);
    if (!context.mounted) return;
    if (sr['success'] != true) {
      _toast(context, sr['message']?.toString() ?? I18n.t('扫描失败'));
      return;
    }
    final sd = (sr['data'] as Map?)?.cast<String, dynamic>() ?? {};
    final items = ((sd['items'] as List?) ?? const []).map((e) => (e as Map).cast<String, dynamic>()).toList();
    if (items.isEmpty) {
      _toolsAlert(context, Icons.healing_rounded, I18n.t('感染型病毒专杀'), I18n.ts('扫描 {n} 个 PE 文件，未发现 PE 附加覆盖层感染。', {'n': '${sd['scanned'] ?? 0}'}));
      return;
    }
    final lines = items.take(10).map((e) => I18n.ts('· {path}\n  覆盖层 {size} 字节，含嵌入 PE', {'path': '${e['path']}', 'size': '${e['overlay_size']}'})).join('\n');
    final ok = await showDialog<bool>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.warning_amber_rounded,
        title: I18n.ts('发现 {n} 个疑似文件', {'n': '${items.length}'}),
        body: I18n.ts('{lines}\n\n修复会先把原文件完整备份到配置目录，再截断附加覆盖层；原始节区被改写型感染无法靠此修复。', {'lines': lines}),
        okText: I18n.t('备份并修复'),
        cancelText: I18n.t('暂不修复'),
      ),
    );
    if (ok != true || !context.mounted) return;
    final ar = await Native.infectionRepairAsync(jsonEncode({'paths': paths, 'apply': true}));
    if (!context.mounted) return;
    final ad = (ar['data'] as Map?)?.cast<String, dynamic>() ?? {};
    _toolsAlert(
      context,
      Icons.healing_rounded,
      I18n.t('感染型病毒修复结果'),
      ar['success'] == true
          ? I18n.ts('发现 {n} 个，已修复 {n2} 个\n备份目录：{dir}\n{note}', {'n': '${ad['findings'] ?? 0}', 'n2': '${ad['repaired'] ?? 0}', 'dir': '${ad['backup_dir'] ?? '-'}', 'note': '${ad['note'] ?? ''}'})
          : (ar['message']?.toString() ?? I18n.t('修复失败')),
    );
  }

  Future<void> _injectionScan(BuildContext context) async {
    _toast(context, I18n.t('正在扫描进程模块与注入点…'));
    final r = await Native.injectionScanAsync();
    if (!context.mounted) return;
    if (r['success'] != true) {
      _toolsAlert(context, Icons.shield_rounded, I18n.t('反注入扫描'), r['message']?.toString() ?? I18n.t('扫描失败'));
      return;
    }
    final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? {};
    final sus = ((d['suspicious_modules'] as List?) ?? const []).cast<dynamic>();
    final appcert = ((d['appcert_dlls'] as List?) ?? const []).cast<dynamic>();
    final buf = StringBuffer()
      ..writeln(I18n.ts('扫描进程：{v}', {'v': '${d['scanned_processes'] ?? 0}'}))
      ..writeln(I18n.ts('可疑临时目录模块：{v}', {'v': '${sus.length}'}))
      ..writeln(I18n.ts('AppCertDlls 注入项：{v}', {'v': '${appcert.length}'}))
      ..writeln(I18n.ts('用户级 AppInit_DLLs：{v}', {'v': (d['user_appinit']?.toString() ?? '').isEmpty ? I18n.t('无') : '${d['user_appinit']}'}));
    for (final e in sus.take(12)) {
      final m = (e as Map?)?.cast<String, dynamic>() ?? {};
      buf.writeln('· [${m['pid']}] ${m['process']} → ${m['module']}');
    }
    for (final e in appcert.take(8)) {
      buf.writeln('· AppCertDlls：$e');
    }
    buf.writeln('\n${d['note'] ?? ''}');
    final pids = <int>{};
    for (final e in sus) {
      final m = (e as Map?)?.cast<String, dynamic>() ?? {};
      final pid = (m['pid'] as num?)?.toInt() ?? 0;
      if (pid > 4) pids.add(pid);
    }
    if (pids.isEmpty) {
      _toolsAlert(context, Icons.shield_rounded, I18n.t('反注入扫描'), buf.toString());
      return;
    }
    final go = await showDialog<bool>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.warning_amber_rounded,
        title: I18n.ts('发现 {n} 个可疑注入进程', {'n': '${pids.length}'}),
        body: I18n.ts('{buf}\n将强制结束 PID：{pids}。\n可能误伤正常便携软件，未保存的工作会丢失，继续吗？', {'buf': buf.toString(), 'pids': pids.join(I18n.t('、'))}),
        okText: I18n.t('结束可疑进程'),
        cancelText: I18n.t('暂不处理'),
      ),
    );
    if (go != true || !context.mounted) return;
    final kr = await Native.injectionKillAsync(jsonEncode({'pids': pids.toList()}));
    if (!context.mounted) return;
    final kd = (kr['data'] as Map?)?.cast<String, dynamic>() ?? {};
    _toolsAlert(context, Icons.shield_rounded, I18n.t('反注入处置结果'),
        kr['success'] == true ? '${kr['message'] ?? ''}\n${kd['note'] ?? ''}' : (kr['message']?.toString() ?? I18n.t('处置失败')));
  }

  Future<void> _docBackup(BuildContext context) async {
    final go = await showDialog<bool>(
      context: context,
      builder: (ctx) => QDialog(
        icon: Icons.backup_rounded,
        title: I18n.t('文档防勒索备份'),
        body: I18n.t('将把桌面、文档、图片中的常见办公文档和照片复制到配置目录的快照分区，单个文件≤20MB、总量≤512MB。\n\n只复制不删除原文件，适合在查杀或怀疑勒索时先留一份干净备份。继续吗？'),
        okText: I18n.t('开始备份'),
        cancelText: I18n.t('取消'),
        onOk: () => Navigator.of(ctx).pop(true),
      ),
    );
    if (go != true || !context.mounted) return;
    _toast(context, I18n.t('正在备份文档…'));
    final r = await Native.docBackupAsync();
    if (!context.mounted) return;
    final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? {};
    final mb = ((d['bytes'] as num?)?.toDouble() ?? 0) / 1048576;
    _toolsAlert(
      context,
      Icons.backup_rounded,
      I18n.t('文档防勒索备份'),
      r['success'] == true
          ? I18n.ts('已备份 {files} 个文件（{mb} MB），跳过 {skipped} 个\n备份目录：{dir}\n{note}', {'files': '${d['files'] ?? 0}', 'mb': mb.toStringAsFixed(2), 'skipped': '${d['skipped'] ?? 0}', 'dir': '${d['backup_dir'] ?? '-'}', 'note': '${d['note'] ?? ''}'})
          : (r['message']?.toString() ?? I18n.t('备份失败')),
    );
  }

  Future<void> _docRestore(BuildContext context) async {
    final yes = await showDialog<bool>(
      context: context,
      builder: (ctx) => QDialog(
        icon: Icons.restore_rounded,
        title: I18n.t('从最新文档快照恢复？'),
        body: I18n.t('将读取最新一次文档防勒索备份的 manifest.json，把文件覆盖还原到原路径；如果备份之后你正常编辑过文件，这些修改会被备份版本覆盖，请先确认最新备份时间。'),
        okText: I18n.t('确认还原'),
        cancelText: I18n.t('取消'),
      ),
    );
    if (yes != true || !context.mounted) return;
    final r = await Native.docRestoreAsync();
    if (!context.mounted) return;
    final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? {};
    _toolsAlert(
      context,
      Icons.restore_rounded,
      I18n.t('文档快照恢复'),
      r['success'] == true
          ? I18n.ts('成功还原 {ok} 个，失败 {fail} 个\n备份目录：{dir}\n{note}', {'ok': '${d['restored'] ?? 0}', 'fail': '${d['failed'] ?? 0}', 'dir': '${d['backup_dir'] ?? '-'}', 'note': '${d['note'] ?? ''}'})
          : (r['message']?.toString() ?? I18n.t('恢复失败')),
    );
  }

  Future<void> _usbGuard(BuildContext context) async {
    final act = await showDialog<String>(
      context: context,
      builder: (ctx) => SimpleDialog(
        title: Text(I18n.t('U 盘 autorun 防护'), style: TextStyle(fontSize: 16)),
        children: [
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 4),
            child: Text(I18n.t('扫描所有可移动磁盘的 autorun.inf；清理前会把内容备份到配置目录 usb_backup/。'),
                style: TextStyle(fontSize: 12, color: Theme.of(ctx).hintColor)),
          ),
          SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'scan'), child: Text(I18n.t('仅扫描 autorun.inf'))),
          SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'clean'), child: Text(I18n.t('扫描并清理 autorun.inf（先备份）'))),
          SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'autoscan'), child: Text(I18n.t('U 盘快速查杀（扫描可执行/脚本文件）'))),
          SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'cancel'), child: Text(I18n.t('取消'))),
        ],
      ),
    );
    if (act == null || act == 'cancel' || !context.mounted) return;
    if (act == 'autoscan') {
      final r = await Native.usbAutoscanAsync();
      if (!context.mounted) return;
      final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? {};
      final hits = ((d['hits'] as List?) ?? const []).cast<dynamic>();
      final b = StringBuffer()
        ..writeln(I18n.ts('可移动磁盘：{drives}', {'drives': '${((d['drives'] as List?) ?? const []).join(I18n.t('、'))}'}))
        ..writeln(I18n.ts('已扫描 {scanned} 个文件，发现 {found} 个可疑文件', {'scanned': '${d['scanned'] ?? 0}', 'found': '${hits.length}'}));
      for (final h in hits.take(10)) {
        final m = (h as Map?)?.cast<String, dynamic>() ?? {};
        b.writeln('· ${m['file']}  ${((m['threats'] as List?) ?? const []).join('; ')}');
      }
      b.writeln(d['note'] ?? '');
      _toolsAlert(context, Icons.usb_rounded, I18n.t('U 盘快速查杀'), b.toString());
      return;
    }
    final r = await Native.usbGuardAsync(act);
    if (!context.mounted) return;
    final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? {};
    final hits = ((d['hits'] as List?) ?? const []).cast<dynamic>();
    final b = StringBuffer()
      ..writeln(I18n.ts('可移动磁盘：{drives}', {'drives': '${((d['drives'] as List?) ?? const []).join(I18n.t('、'))}'}));
    if (hits.isEmpty) {
      b.writeln(I18n.t('未发现 autorun.inf'));
    } else {
      for (final h in hits.take(10)) {
        final m = (h as Map?)?.cast<String, dynamic>() ?? {};
        b.writeln('· ${m['file']}');
      }
      b.writeln(I18n.ts('已清理 {cleaned} 个，失败 {failed} 个', {'cleaned': '${d['cleaned'] ?? 0}', 'failed': '${d['failed'] ?? 0}'}));
    }
    b.writeln(d['note'] ?? '');
    _toolsAlert(context, Icons.usb_rounded, I18n.t('U 盘 autorun 防护'), b.toString());
  }

  /// 编辑文件级 HIPS 受保护目录（最多 32 条，需为盘符开头的绝对路径）
  Future<List<String>?> _fsHipsRulesDialogTools(BuildContext context, List<String> initial) async {
    final ctrl = TextEditingController();
    final items = List<String>.from(initial);
    String err = '';
    return showDialog<List<String>>(
      context: context,
      builder: (ctx) => StatefulBuilder(builder: (ctx, setS) {
        void add() {
          var t = ctrl.text.trim();
          while (t.endsWith('\\')) { t = t.substring(0, t.length - 1); }
          if (t.length < 4 || !RegExp(r'^[A-Za-z]:\\').hasMatch(t) || t.contains('*') || t.contains('?') || t.contains('"')) {
            setS(() => err = I18n.t('请输入盘符开头的绝对目录，例如 D:\\Work，不支持通配符'));
            return;
          }
          if (items.contains(t)) { setS(() => err = I18n.t('该目录已在列表中')); return; }
          if (items.length >= 32) { setS(() => err = I18n.t('最多 32 个受保护目录')); return; }
          setS(() { items.add(t); ctrl.clear(); err = ''; });
        }
        return AlertDialog(
          title: Text(I18n.t('自定义受保护目录'), style: TextStyle(fontSize: 16)),
          content: SizedBox(
            width: 480,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(I18n.t('这些目录下的写入、删除、重命名、覆盖会被文件级 HIPS 拦截，只读打开不受影响。'), style: TextStyle(fontSize: 12)),
                const SizedBox(height: 8),
                Row(children: [
                  Expanded(child: TextField(controller: ctrl, decoration: const InputDecoration(hintText: r'D:\Work', isDense: true))),
                  const SizedBox(width: 8),
                  FilledButton(onPressed: add, child: Text(I18n.t('添加'))),
                ]),
                if (err.isNotEmpty) Padding(padding: const EdgeInsets.only(top: 6), child: Text(err, style: const TextStyle(fontSize: 11, color: Colors.orange))),
                const SizedBox(height: 8),
                ConstrainedBox(
                  constraints: const BoxConstraints(maxHeight: 200),
                  child: items.isEmpty
                      ? Text(I18n.t('（暂无自定义目录）'), style: TextStyle(fontSize: 12))
                      : ListView(shrinkWrap: true, children: [
                          for (final p in items)
                            ListTile(
                              dense: true, contentPadding: EdgeInsets.zero,
                              title: Text(p, style: const TextStyle(fontSize: 12)),
                              trailing: IconButton(icon: const Icon(Icons.delete_outline_rounded, size: 18), tooltip: I18n.t('移除'), onPressed: () => setS(() { items.remove(p); err = ''; })),
                            ),
                        ]),
                ),
              ],
            ),
          ),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx), child: Text(I18n.t('取消'))),
            FilledButton(onPressed: () => Navigator.pop(ctx, List<String>.from(items)), child: Text(I18n.t('保存'))),
          ],
        );
      }),
    ).whenComplete(ctrl.dispose);
  }

  Future<void> _fsHipsPanel(BuildContext context) async {
    final st = await Native.fsHipsStatusAsync();
    if (!context.mounted) return;
    final d = (st['data'] as Map?)?.cast<String, dynamic>() ?? {};
    final rules = ((d['rules'] as List?) ?? const []).map((e) => e.toString()).toList();
    final online = d['available'] == true;
    final act = await showDialog<String>(
      context: context,
      builder: (ctx) => SimpleDialog(
        title: Text(I18n.t('文件保护（内核 HIPS）'), style: TextStyle(fontSize: 16)),
        children: [
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 4),
            child: Text(online
                ? I18n.ts('驱动在线｜规则{state}｜已拦截 {n} 次\n受保护目录：{rules}', {'state': d['enabled'] == true ? I18n.t('已启用') : I18n.t('已停用'), 'n': '${d['total_blocked'] ?? 0}', 'rules': rules.isEmpty ? I18n.t('（空）') : rules.join(I18n.t('；'))})
                : I18n.t('驱动未加载。安装为测试自签名微过滤驱动，需管理员权限与测试签名模式；默认保护 文档/桌面/图片/公共文档（只读打开不受影响）。'),
                style: TextStyle(fontSize: 12, color: Theme.of(ctx).hintColor)),
          ),
          SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'rules'), child: Text(I18n.t('编辑自定义受保护目录'))),
          SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'install'), child: Text(I18n.t('安装并启用（默认文档目录）'))),
          SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'enable'), child: Text(I18n.t('启用已保存规则'))),
          SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'disable'), child: Text(I18n.t('关闭规则（驱动保持加载）'))),
          SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'uninstall'), child: Text(I18n.t('卸载驱动'))),
          SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'cancel'), child: Text(I18n.t('取消'))),
        ],
      ),
    );
    if (act == null || act == 'cancel' || !context.mounted) return;
    Map<String, dynamic> r;
    if (act == 'rules') {
      final edited = await _fsHipsRulesDialogTools(context, rules);
      if (edited == null || !context.mounted) return;
      r = await Native.fsHipsConfigAsync(jsonEncode({'rules': edited, 'enabled': d['enabled'] == true}));
    } else if (act == 'install') {
      r = await Native.fsHipsDriverAsync('install');
    } else if (act == 'uninstall') {
      r = await Native.fsHipsDriverAsync('uninstall');
    } else if (act == 'enable') {
      r = await Native.fsHipsConfigAsync(jsonEncode({'rules': rules, 'defaults': rules.isEmpty, 'enabled': true}));
    } else {
      r = await Native.fsHipsConfigAsync(jsonEncode({'rules': rules, 'enabled': false}));
    }
    if (!context.mounted) return;
    _toolsAlert(context, Icons.folder_special_rounded, I18n.t('文件保护（内核 HIPS）'), r['message']?.toString() ?? I18n.t('操作完成'));
  }

  bool _isIpv4(String s) {
    final parts = s.split('.');
    if (parts.length != 4) return false;
    for (final p in parts) {
      final n = int.tryParse(p);
      if (n == null || n < 0 || n > 255 || (p.length > 1 && p.startsWith('0'))) return false;
    }
    return true;
  }

  Future<List<String>?> _wfpIpsDialog(BuildContext context, List<String> initial) async {
    final ctrl = TextEditingController();
    final items = List<String>.from(initial);
    String err = '';
    return showDialog<List<String>>(
      context: context,
      builder: (ctx) => StatefulBuilder(builder: (ctx, setS) {
        void add() {
          final t = ctrl.text.trim();
          if (!_isIpv4(t)) { setS(() => err = I18n.t('请输入 IPv4 地址，例如 1.2.3.4')); return; }
          if (items.contains(t)) { setS(() => err = I18n.t('该 IP 已在列表中')); return; }
          if (items.length >= 64) { setS(() => err = I18n.t('最多 64 个拦截 IP')); return; }
          setS(() { items.add(t); ctrl.clear(); err = ''; });
        }
        return AlertDialog(
          title: Text(I18n.t('内核 WFP 拦截 IP 列表'), style: TextStyle(fontSize: 16)),
          content: SizedBox(
            width: 440,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(I18n.t('命中列表的 IPv4 出站连接会在内核 ALE_AUTH_CONNECT 层被直接阻止。'), style: TextStyle(fontSize: 12)),
                const SizedBox(height: 8),
                Row(children: [
                  Expanded(child: TextField(controller: ctrl, decoration: const InputDecoration(hintText: '1.2.3.4', isDense: true))),
                  const SizedBox(width: 8),
                  FilledButton(onPressed: add, child: Text(I18n.t('添加'))),
                ]),
                if (err.isNotEmpty) Padding(padding: const EdgeInsets.only(top: 6), child: Text(err, style: const TextStyle(fontSize: 11, color: Colors.orange))),
                const SizedBox(height: 8),
                ConstrainedBox(
                  constraints: const BoxConstraints(maxHeight: 200),
                  child: items.isEmpty
                      ? Text(I18n.t('（暂无拦截 IP）'), style: TextStyle(fontSize: 12))
                      : ListView(shrinkWrap: true, children: [
                          for (final ip in items)
                            ListTile(
                              dense: true, contentPadding: EdgeInsets.zero,
                              title: Text(ip, style: const TextStyle(fontSize: 12)),
                              trailing: IconButton(icon: const Icon(Icons.delete_outline_rounded, size: 18), tooltip: I18n.t('移除'), onPressed: () => setS(() { items.remove(ip); err = ''; })),
                            ),
                        ]),
                ),
              ],
            ),
          ),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx), child: Text(I18n.t('取消'))),
            FilledButton(onPressed: () => Navigator.pop(ctx, List<String>.from(items)), child: Text(I18n.t('保存'))),
          ],
        );
      }),
    ).whenComplete(ctrl.dispose);
  }

  Future<void> _wfpPanel(BuildContext context) async {
    final st = await Native.wfpStatusAsync();
    if (!context.mounted) return;
    final d = (st['data'] as Map?)?.cast<String, dynamic>() ?? {};
    final online = d['available'] == true;
    final ips = ((d['ips'] as List?) ?? const []).map((e) => e.toString()).toList();
    final act = await showDialog<String>(
      context: context,
      builder: (ctx) => SimpleDialog(
        title: Text(I18n.t('内核 WFP 网络拦截驱动'), style: TextStyle(fontSize: 16)),
        children: [
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 4),
            child: Text(
              online
                  ? I18n.ts('驱动在线 {ver}｜已拦截 {n} 次｜黑名单 {count} 个\nIP：{ips}', {'ver': '${d['driver_version'] ?? ''}', 'n': '${d['total_blocked'] ?? 0}', 'count': '${d['ip_count'] ?? ips.length}', 'ips': ips.isEmpty ? I18n.t('（空）') : ips.join(I18n.t('、'))})
                  : I18n.t('驱动未加载。安装为测试自签名 WFP 内核驱动，需管理员权限与测试签名模式；未加载时也可先保存 IP 黑名单。'),
              style: TextStyle(fontSize: 12, color: Theme.of(ctx).hintColor),
            ),
          ),
          SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'rules'), child: Text(I18n.t('编辑拦截 IP 黑名单'))),
          SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'install'), child: Text(I18n.t('安装并加载内核 WFP 驱动'))),
          SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'uninstall'), child: Text(I18n.t('卸载内核 WFP 驱动'))),
          SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'cancel'), child: Text(I18n.t('取消'))),
        ],
      ),
    );
    if (act == null || act == 'cancel' || !context.mounted) return;
    Map<String, dynamic> r;
    if (act == 'rules') {
      final edited = await _wfpIpsDialog(context, ips);
      if (edited == null || !context.mounted) return;
      r = await Native.wfpSetBlockAsync(jsonEncode({'action': 'set', 'ips': edited}));
    } else if (act == 'install') {
      r = await Native.wfpDriverAsync('install');
    } else {
      r = await Native.wfpDriverAsync('uninstall');
    }
    if (!context.mounted) return;
    _toolsAlert(context, Icons.lan_rounded, I18n.t('内核 WFP 网络拦截'), r['message']?.toString() ?? I18n.t('操作完成'));
  }

  Future<void> _elamPanel(BuildContext context) async {
    final st = await Native.elamStatusAsync();
    if (!context.mounted) return;
    final d = (st['data'] as Map?)?.cast<String, dynamic>() ?? {};
    final online = d['available'] == true;
    final installed = d['file_installed'] == true;
    final act = await showDialog<String>(
      context: context,
      builder: (ctx) => SimpleDialog(
        title: Text(I18n.t('ELAM 早期启动防护'), style: TextStyle(fontSize: 16)),
        children: [
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 4),
            child: Text(
              online
                  ? I18n.ts('ELAM 驱动在线 {ver}｜已检查 {images} 个启动镜像｜标恶意 {susp} 个', {'ver': '${d['driver_version'] ?? ''}', 'images': '${d['total_images'] ?? 0}', 'susp': '${d['suspicious'] ?? 0}'})
                  : '${installed ? I18n.t('ELAM 驱动文件已登记，等待下次启动加载。') : I18n.t('ELAM 驱动未安装。')}\n${d['note'] ?? ''}',
              style: TextStyle(fontSize: 12, color: Theme.of(ctx).hintColor),
            ),
          ),
          SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'install'), child: Text(I18n.t('安装为 boot 启动驱动（重启生效）'))),
          SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'uninstall'), child: Text(I18n.t('卸载 ELAM 驱动'))),
          SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'cancel'), child: Text(I18n.t('取消'))),
        ],
      ),
    );
    if (act == null || act == 'cancel' || !context.mounted) return;
    final r = await Native.elamDriverAsync(act);
    if (!context.mounted) return;
    _toolsAlert(context, Icons.verified_user_rounded, I18n.t('ELAM 早期启动防护'), r['message']?.toString() ?? I18n.t('操作完成'));
  }

  Future<void> _hvmProbePanel(BuildContext context) async {
    final st = await Native.hvmKernelStatusAsync();
    if (!context.mounted) return;
    final d = (st['data'] as Map?)?.cast<String, dynamic>() ?? {};
    final online = d['available'] == true;
    final installed = d['file_installed'] == true;
    final planReady = d['plan_available'] == true;
    String hx(dynamic v, [int width = 8]) => ((v as num?)?.toInt() ?? 0).toRadixString(16).padLeft(width, '0');
    final eptGb = (((d['ept_identity_map_bytes'] as num?)?.toInt() ?? 0) ~/ (1024 * 1024 * 1024));
    final rootState = d['root_not_entered'] == true ? I18n.t('未进入（仅预构建）') : '-';
    final planLine = planReady
        ? I18n.ts('启动规划：VMXON 0x{on}｜VMCS 0x{cs}｜EPT 0x{ept}｜恒等映射 {gb}GB/{pages} 页｜根模式：{root}', {
            'on': hx(d['vmxon_region_pa'], 12),
            'cs': hx(d['vmcs_region_pa'], 12),
            'ept': hx(d['ept_pml4_pa'], 12),
            'gb': '$eptGb',
            'pages': '${(d['ept_page_count'] as num?)?.toInt() ?? 0}',
            'root': rootState,
          }) +
          '\n' +
          I18n.ts('VMX 控制：Pin 0x{pin}｜Proc 0x{proc}｜Exit 0x{exit}｜Entry 0x{entry}｜Secondary 0x{sec}', {
            'pin': hx(d['pin_based_ctls']),
            'proc': hx(d['proc_based_ctls']),
            'exit': hx(d['exit_ctls']),
            'entry': hx(d['entry_ctls']),
            'sec': hx(d['secondary_proc_ctls']),
          })
        : '';
    final selftestAvailable = d['selftest_available'] == true;
    final stAttempted = d['selftest_attempted'] == true;
    final stOk = d['selftest_success'] == true;
    final stState = stOk ? I18n.t('成功') : (stAttempted ? I18n.t('失败') : I18n.t('尚未运行'));
    final stLine = selftestAvailable
        ? I18n.ts('VMX 自检：{state}｜步骤 {step}｜字段 {verified}/{written}｜VMXON {on}｜VMCLEAR {cl}｜VMPTRLD {ld}｜VMWRITE {wr}｜VMREAD {rd}｜CR4 已恢复 {cr4}', {
            'state': stState,
            'step': '${(d['selftest_last_step'] as num?)?.toInt() ?? 0}',
            'verified': '${(d['selftest_fields_verified'] as num?)?.toInt() ?? 0}',
            'written': '${(d['selftest_fields_written'] as num?)?.toInt() ?? 0}',
            'on': '${(d['selftest_vmxon_rc'] as num?)?.toInt() ?? 0}',
            'cl': '${(d['selftest_vmclear_rc'] as num?)?.toInt() ?? 0}',
            'ld': '${(d['selftest_vmptrld_rc'] as num?)?.toInt() ?? 0}',
            'wr': '${(d['selftest_vmwrite_rc'] as num?)?.toInt() ?? 0}',
            'rd': '${(d['selftest_vmread_rc'] as num?)?.toInt() ?? 0}',
            'cr4': d['selftest_cr4_restored'] == true ? I18n.t('是') : I18n.t('否'),
          })
        : '';
    final launchAvailable = d['launch_available'] == true;
    final lnAttempted = d['launch_attempted'] == true;
    final lnOk = d['launch_success'] == true;
    final lnState = lnOk ? I18n.t('成功') : (lnAttempted ? I18n.t('失败') : I18n.t('尚未运行'));
    final lnLine = launchAvailable
        ? I18n.ts('VMLAUNCH 自检：{state}｜步骤 {step}｜退出原因 {reason}｜客户机 RIP 0x{rip}｜退出次数 {cnt}｜清理 {cleanup}', {
            'state': lnState,
            'step': '${(d['launch_last_step'] as num?)?.toInt() ?? 0}',
            'reason': '${(d['launch_vm_exit_reason'] as num?)?.toInt() ?? 0}',
            'rip': hx(d['launch_guest_rip_at_exit'], 8),
            'cnt': '${(d['launch_exit_count'] as num?)?.toInt() ?? 0}',
            'cleanup': d['launch_cleanup_ok'] == true ? I18n.t('是') : I18n.t('否'),
          })
        : '';
    final dispatchAvailable = d['dispatch_available'] == true;
    final dpAttempted = d['dispatch_attempted'] == true;
    final dpOk = d['dispatch_success'] == true;
    final dpState = dpOk ? I18n.t('成功') : (dpAttempted ? I18n.t('失败') : I18n.t('尚未运行'));
    final dpLine = dispatchAvailable
        ? I18n.ts('退出分发自检：{state}｜步骤 {step}｜退出 {cnt}/{handled}｜首因 {first}｜末因 {last}｜清理 {cleanup}', {
            'state': dpState,
            'step': '${(d['dispatch_last_step'] as num?)?.toInt() ?? 0}',
            'cnt': '${(d['dispatch_exit_count'] as num?)?.toInt() ?? 0}',
            'handled': '${(d['dispatch_exits_handled'] as num?)?.toInt() ?? 0}',
            'first': '${(d['dispatch_first_exit_reason'] as num?)?.toInt() ?? 0}',
            'last': '${(d['dispatch_last_exit_reason'] as num?)?.toInt() ?? 0}',
            'cleanup': d['dispatch_cleanup_ok'] == true ? I18n.t('是') : I18n.t('否'),
          })
        : '';
    final persistAvailable = d['persist_available'] == true;
    final psAttempted = d['persist_attempted'] == true;
    final psOk = d['persist_success'] == true;
    final psState = psOk ? I18n.t('成功') : (psAttempted ? I18n.t('失败') : I18n.t('尚未运行'));
    final psLine = persistAvailable
        ? I18n.ts('持久根模式自检：{state}｜轮次 {iter}/{target}｜退出 {cnt}/{handled}｜CPUID {cpuid}｜VMCALL {vmcall}｜HLT {hlt}｜清理 {cleanup}', {
            'state': psState,
            'iter': '${(d['persist_iterations'] as num?)?.toInt() ?? 0}',
            'target': '${(d['persist_target_iterations'] as num?)?.toInt() ?? 0}',
            'cnt': '${(d['persist_exit_count'] as num?)?.toInt() ?? 0}',
            'handled': '${(d['persist_exits_handled'] as num?)?.toInt() ?? 0}',
            'cpuid': '${(d['persist_cpuid_exits'] as num?)?.toInt() ?? 0}',
            'vmcall': '${(d['persist_vmcall_exits'] as num?)?.toInt() ?? 0}',
            'hlt': '${(d['persist_hlt_exits'] as num?)?.toInt() ?? 0}',
            'cleanup': d['persist_cleanup_ok'] == true ? I18n.t('是') : I18n.t('否'),
          })
        : '';
    final protectAvailable = d['protect_available'] == true;
    final prAttempted = d['protect_attempted'] == true;
    final prOk = d['protect_success'] == true;
    final prState = prOk ? I18n.t('成功') : (prAttempted ? I18n.t('失败') : I18n.t('尚未运行'));
    final prLine = protectAvailable
        ? I18n.ts('保护策略自检：{state}｜轮次 {iter}/{target}｜退出 {cnt}/{handled}｜CPUID {cpuid}｜VMCALL {vmcall}｜HLT {hlt}｜隐藏 {hidden}｜GPR {gpr}｜清理 {cleanup}', {
            'state': prState,
            'iter': '${(d['protect_iterations'] as num?)?.toInt() ?? 0}',
            'target': '${(d['protect_target_iterations'] as num?)?.toInt() ?? 0}',
            'cnt': '${(d['protect_exit_count'] as num?)?.toInt() ?? 0}',
            'handled': '${(d['protect_exits_handled'] as num?)?.toInt() ?? 0}',
            'cpuid': '${(d['protect_cpuid_exits'] as num?)?.toInt() ?? 0}',
            'vmcall': '${(d['protect_vmcall_exits'] as num?)?.toInt() ?? 0}',
            'hlt': '${(d['protect_hlt_exits'] as num?)?.toInt() ?? 0}',
            'hidden': d['protect_hypervisor_hidden'] == true ? I18n.t('是') : I18n.t('否'),
            'gpr': '${(d['protect_gpr_checks'] as num?)?.toInt() ?? 0}',
            'cleanup': d['protect_cleanup_ok'] == true ? I18n.t('是') : I18n.t('否'),
          })
        : '';
    final guardAvailable = d['guard_available'] == true;
    final gdAttempted = d['guard_attempted'] == true;
    final gdOk = d['guard_success'] == true;
    final gdState = gdOk ? I18n.t('成功') : (gdAttempted ? I18n.t('失败') : I18n.t('尚未运行'));
    final gdLine = guardAvailable
        ? I18n.ts('EPT 守卫自检：{state}｜轮次 {iter}/{target}｜EPT 违规 {ept}｜VMCALL {vmcall}｜写拦截 {blocked}｜数据完整 {intact}｜EPT 已恢复 {restored}｜清理 {cleanup}', {
            'state': gdState,
            'iter': '${(d['guard_iterations'] as num?)?.toInt() ?? 0}',
            'target': '${(d['guard_target_iterations'] as num?)?.toInt() ?? 0}',
            'ept': '${(d['guard_ept_violations'] as num?)?.toInt() ?? 0}',
            'vmcall': '${(d['guard_vmcall_exits'] as num?)?.toInt() ?? 0}',
            'blocked': d['guard_write_blocked'] == true ? I18n.t('是') : I18n.t('否'),
            'intact': d['guard_guard_intact'] == true ? I18n.t('是') : I18n.t('否'),
            'restored': d['guard_ept_restored'] == true ? I18n.t('是') : I18n.t('否'),
            'cleanup': d['guard_cleanup_ok'] == true ? I18n.t('是') : I18n.t('否'),
          })
        : '';
    final msrAvailable = d['msr_available'] == true;
    final msrAttempted = d['msr_attempted'] == true;
    final msrOk = d['msr_success'] == true;
    final msrState = msrOk ? I18n.t('成功') : (msrAttempted ? I18n.t('失败') : I18n.t('尚未运行'));
    final msrLine = msrAvailable
        ? I18n.ts('MSR 拦截自检：{state}｜轮次 {iter}/{target}｜RDMSR {rd}｜WRMSR {wr}｜VMCALL {vmcall}｜读仿真 {emu}｜写拦截 {blocked}｜MSR 未变 {unchanged}｜清理 {cleanup}', {
            'state': msrState,
            'iter': '${(d['msr_iterations'] as num?)?.toInt() ?? 0}',
            'target': '${(d['msr_target_iterations'] as num?)?.toInt() ?? 0}',
            'rd': '${(d['msr_read_exits'] as num?)?.toInt() ?? 0}',
            'wr': '${(d['msr_write_exits'] as num?)?.toInt() ?? 0}',
            'vmcall': '${(d['msr_vmcall_exits'] as num?)?.toInt() ?? 0}',
            'emu': d['msr_read_emulated'] == true ? I18n.t('是') : I18n.t('否'),
            'blocked': d['msr_write_blocked'] == true ? I18n.t('是') : I18n.t('否'),
            'unchanged': d['msr_msr_unchanged'] == true ? I18n.t('是') : I18n.t('否'),
            'cleanup': d['msr_cleanup_ok'] == true ? I18n.t('是') : I18n.t('否'),
          })
        : '';
    final ioAvailable = d['io_available'] == true;
    final ioAttempted = d['io_attempted'] == true;
    final ioOk = d['io_success'] == true;
    final ioState = ioOk ? I18n.t('成功') : (ioAttempted ? I18n.t('失败') : I18n.t('尚未运行'));
    final ioLine = ioAvailable
        ? I18n.ts('I/O 拦截自检：{state}｜轮次 {iter}/{target}｜IN {rd}｜OUT {wr}｜VMCALL {vmcall}｜IN 仿真 {emu}｜OUT 跳过 {blocked}｜端口匹配 {port}｜GPR 保持 {gpr}｜清理 {cleanup}', {
            'state': ioState,
            'iter': '${(d['io_iterations'] as num?)?.toInt() ?? 0}',
            'target': '${(d['io_target_iterations'] as num?)?.toInt() ?? 0}',
            'rd': '${(d['io_read_exits'] as num?)?.toInt() ?? 0}',
            'wr': '${(d['io_write_exits'] as num?)?.toInt() ?? 0}',
            'vmcall': '${(d['io_vmcall_exits'] as num?)?.toInt() ?? 0}',
            'emu': d['io_read_emulated'] == true ? I18n.t('是') : I18n.t('否'),
            'blocked': d['io_write_skipped'] == true ? I18n.t('是') : I18n.t('否'),
            'port': d['io_port_match'] == true ? I18n.t('是') : I18n.t('否'),
            'gpr': d['io_gpr_preserved'] == true ? I18n.t('是') : I18n.t('否'),
            'cleanup': d['io_cleanup_ok'] == true ? I18n.t('是') : I18n.t('否'),
          })
        : '';
    final crAvailable = d['cr_available'] == true;
    final crAttempted = d['cr_attempted'] == true;
    final crOk = d['cr_success'] == true;
    final crState = crOk ? I18n.t('成功') : (crAttempted ? I18n.t('失败') : I18n.t('尚未运行'));
    final crLine = crAvailable
        ? I18n.ts('CR 拦截自检：{state}｜轮次 {iter}/{target}｜CR0 {cr0}｜CR4 {cr4}｜VMCALL {vmcall}｜CR 保持 {unchanged}｜GPR 保持 {gpr}｜清理 {cleanup}', {
            'state': crState,
            'iter': '${(d['cr_iterations'] as num?)?.toInt() ?? 0}',
            'target': '${(d['cr_target_iterations'] as num?)?.toInt() ?? 0}',
            'cr0': '${(d['cr_cr0_exits'] as num?)?.toInt() ?? 0}',
            'cr4': '${(d['cr_cr4_exits'] as num?)?.toInt() ?? 0}',
            'vmcall': '${(d['cr_vmcall_exits'] as num?)?.toInt() ?? 0}',
            'unchanged': d['cr_cr_unchanged'] == true ? I18n.t('是') : I18n.t('否'),
            'gpr': d['cr_gpr_preserved'] == true ? I18n.t('是') : I18n.t('否'),
            'cleanup': d['cr_cleanup_ok'] == true ? I18n.t('是') : I18n.t('否'),
          })
        : '';
    final exAvailable = d['ex_available'] == true;
    final exAttempted = d['ex_attempted'] == true;
    final exOk = d['ex_success'] == true;
    final exState = exOk ? I18n.t('成功') : (exAttempted ? I18n.t('失败') : I18n.t('尚未运行'));
    final exLine = exAvailable
        ? I18n.ts('异常拦截自检：{state}｜轮次 {iter}/{target}｜异常 {exception}｜UD2-1 {first}｜UD2-2 {second}｜VMCALL {vmcall}｜位图 0x{bitmap}｜GPR 保持 {gpr}｜清理 {cleanup}', {
            'state': exState,
            'iter': '${(d['ex_iterations'] as num?)?.toInt() ?? 0}',
            'target': '${(d['ex_target_iterations'] as num?)?.toInt() ?? 0}',
            'exception': '${(d['ex_exception_exits'] as num?)?.toInt() ?? 0}',
            'first': '${(d['ex_ud2_first_exits'] as num?)?.toInt() ?? 0}',
            'second': '${(d['ex_ud2_second_exits'] as num?)?.toInt() ?? 0}',
            'vmcall': '${(d['ex_vmcall_exits'] as num?)?.toInt() ?? 0}',
            'bitmap': hx(d['ex_exception_bitmap'], 2),
            'gpr': d['ex_gpr_preserved'] == true ? I18n.t('是') : I18n.t('否'),
            'cleanup': d['ex_cleanup_ok'] == true ? I18n.t('是') : I18n.t('否'),
          })
        : '';
    final injAvailable = d['inj_available'] == true;
    final injAttempted = d['inj_attempted'] == true;
    final injOk = d['inj_success'] == true;
    final injState = injOk ? I18n.t('成功') : (injAttempted ? I18n.t('失败') : I18n.t('尚未运行'));
    final injLine = injAvailable
        ? I18n.ts('事件注入自检：{state}｜轮次 {iter}/{target}｜VMCALL {vmcall}｜处理桩命中 {deliveries}｜计数 {counter}｜事件信息 0x{info}｜IDT 基址 0x{idt}｜清理 {cleanup}', {
            'state': injState,
            'iter': '${(d['inj_iterations'] as num?)?.toInt() ?? 0}',
            'target': '${(d['inj_target_iterations'] as num?)?.toInt() ?? 0}',
            'vmcall': '${(d['inj_vmcall_exits'] as num?)?.toInt() ?? 0}',
            'deliveries': '${(d['inj_handler_deliveries'] as num?)?.toInt() ?? 0}',
            'counter': '${(d['inj_handler_counter'] as num?)?.toInt() ?? 0}',
            'info': hx(d['inj_event_intr_info'], 8),
            'idt': hx(d['inj_idt_base'], 6),
            'cleanup': d['inj_cleanup_ok'] == true ? I18n.t('是') : I18n.t('否'),
          })
        : '';
    final mtfAvailable = d['mtf_available'] == true;
    final mtfAttempted = d['mtf_attempted'] == true;
    final mtfOk = d['mtf_success'] == true;
    final mtfState = mtfOk ? I18n.t('成功') : (mtfAttempted ? I18n.t('失败') : I18n.t('尚未运行'));
    final mtfLine = mtfAvailable
        ? I18n.ts('MTF 单步自检：{state}｜轮次 {iter}/{target}｜MTF 退出 {mtf}｜VMCALL {vmcall}｜步进 {step}｜计数 {counter}｜控制 0x{ctl}｜清理 {cleanup}', {
            'state': mtfState,
            'iter': '${(d['mtf_iterations'] as num?)?.toInt() ?? 0}',
            'target': '${(d['mtf_target_iterations'] as num?)?.toInt() ?? 0}',
            'mtf': '${(d['mtf_exits'] as num?)?.toInt() ?? 0}',
            'vmcall': '${(d['mtf_vmcall_exits'] as num?)?.toInt() ?? 0}',
            'step': '${(d['mtf_step_in_round'] as num?)?.toInt() ?? 0}',
            'counter': '${(d['mtf_counter_last'] as num?)?.toInt() ?? 0}',
            'ctl': hx(d['mtf_control_mtf']),
            'cleanup': d['mtf_cleanup_ok'] == true ? I18n.t('是') : I18n.t('否'),
          })
        : '';
    final pauseAvailable = d['pause_available'] == true;
    final pauseAttempted = d['pause_attempted'] == true;
    final pauseOk = d['pause_success'] == true;
    final pauseState = pauseOk ? I18n.t('成功') : (pauseAttempted ? I18n.t('失败') : I18n.t('尚未运行'));
    final pauseLine = pauseAvailable
        ? I18n.ts('PAUSE 退出自检：{state}｜轮次 {iter}/{target}｜PAUSE 退出 {pause}｜VMCALL {vmcall}｜步进 {step}｜PAUSE1 0x{r1}｜PAUSE2 0x{r2}｜二级控制 0x{ctl}｜清理 {cleanup}', {
            'state': pauseState,
            'iter': '${(d['pause_iterations'] as num?)?.toInt() ?? 0}',
            'target': '${(d['pause_target_iterations'] as num?)?.toInt() ?? 0}',
            'pause': '${(d['pause_pause_exits'] as num?)?.toInt() ?? 0}',
            'vmcall': '${(d['pause_vmcall_exits'] as num?)?.toInt() ?? 0}',
            'step': '${(d['pause_step_in_round'] as num?)?.toInt() ?? 0}',
            'r1': hx(d['pause_pause1_rip'], 6),
            'r2': hx(d['pause_pause2_rip'], 6),
            'ctl': hx(d['pause_control_pause']),
            'cleanup': d['pause_cleanup_ok'] == true ? I18n.t('是') : I18n.t('否'),
          })
        : '';
    final mwaitAvailable = d['mwait_available'] == true;
    final mwaitAttempted = d['mwait_attempted'] == true;
    final mwaitOk = d['mwait_success'] == true;
    final mwaitState = mwaitOk ? I18n.t('成功') : (mwaitAttempted ? I18n.t('失败') : I18n.t('尚未运行'));
    final mwaitLine = mwaitAvailable
        ? I18n.ts('MWAIT 退出自检：{state}｜轮次 {iter}/{target}｜MWAIT 退出 {mwait}｜VMCALL {vmcall}｜步进 {step}｜MWAIT1 0x{r1}｜MWAIT2 0x{r2}｜控制 0x{ctl}｜清理 {cleanup}', {
            'state': mwaitState,
            'iter': '${(d['mwait_iterations'] as num?)?.toInt() ?? 0}',
            'target': '${(d['mwait_target_iterations'] as num?)?.toInt() ?? 0}',
            'mwait': '${(d['mwait_mwait_exits'] as num?)?.toInt() ?? 0}',
            'vmcall': '${(d['mwait_vmcall_exits'] as num?)?.toInt() ?? 0}',
            'step': '${(d['mwait_step_in_round'] as num?)?.toInt() ?? 0}',
            'r1': hx(d['mwait_mwait1_rip'], 6),
            'r2': hx(d['mwait_mwait2_rip'], 6),
            'ctl': hx(d['mwait_control_mwait']),
            'cleanup': d['mwait_cleanup_ok'] == true ? I18n.t('是') : I18n.t('否'),
          })
        : '';
    final hltAvailable = d['hlt_available'] == true;
    final hltAttempted = d['hlt_attempted'] == true;
    final hltOk = d['hlt_success'] == true;
    final hltState = hltOk ? I18n.t('成功') : (hltAttempted ? I18n.t('失败') : I18n.t('尚未运行'));
    final hltLine = hltAvailable
        ? I18n.ts('HLT 退出自检：{state}｜轮次 {iter}/{target}｜HLT 退出 {hlt}｜VMCALL {vmcall}｜步进 {step}｜HLT1 0x{r1}｜HLT2 0x{r2}｜控制 0x{ctl}｜清理 {cleanup}', {
            'state': hltState,
            'iter': '${(d['hlt_iterations'] as num?)?.toInt() ?? 0}',
            'target': '${(d['hlt_target_iterations'] as num?)?.toInt() ?? 0}',
            'hlt': '${(d['hlt_hlt_exits'] as num?)?.toInt() ?? 0}',
            'vmcall': '${(d['hlt_vmcall_exits'] as num?)?.toInt() ?? 0}',
            'step': '${(d['hlt_step_in_round'] as num?)?.toInt() ?? 0}',
            'r1': hx(d['hlt_hlt1_rip'], 6),
            'r2': hx(d['hlt_hlt2_rip'], 6),
            'ctl': hx(d['hlt_control_hlt']),
            'cleanup': d['hlt_cleanup_ok'] == true ? I18n.t('是') : I18n.t('否'),
          })
        : '';
    final rdtscAvailable = d['rdtsc_available'] == true;
    final rdtscAttempted = d['rdtsc_attempted'] == true;
    final rdtscOk = d['rdtsc_success'] == true;
    final rdtscState = rdtscOk ? I18n.t('成功') : (rdtscAttempted ? I18n.t('失败') : I18n.t('尚未运行'));
    final rdtscLine = rdtscAvailable
        ? I18n.ts('RDTSC 退出自检：{state}｜轮次 {iter}/{target}｜RDTSC 退出 {rdtsc}｜VMCALL {vmcall}｜RIP 0x{rip}｜仿真 RAX 0x{rax}｜RDX 0x{rdx}｜控制 0x{ctl}｜清理 {cleanup}', {
            'state': rdtscState,
            'iter': '${(d['rdtsc_iterations'] as num?)?.toInt() ?? 0}',
            'target': '${(d['rdtsc_target_iterations'] as num?)?.toInt() ?? 0}',
            'rdtsc': '${(d['rdtsc_rdtsc_exits'] as num?)?.toInt() ?? 0}',
            'vmcall': '${(d['rdtsc_vmcall_exits'] as num?)?.toInt() ?? 0}',
            'rip': hx(d['rdtsc_rdtsc_rip'], 6),
            'rax': hx(d['rdtsc_emulated_rax']),
            'rdx': hx(d['rdtsc_emulated_rdx']),
            'ctl': hx(d['rdtsc_control_rdtsc']),
            'cleanup': d['rdtsc_cleanup_ok'] == true ? I18n.t('是') : I18n.t('否'),
          })
        : '';
    final timerAvailable = d['timer_available'] == true;
    final timerAttempted = d['timer_attempted'] == true;
    final timerOk = d['timer_success'] == true;
    final timerState = timerOk ? I18n.t('成功') : (timerAttempted ? I18n.t('失败') : I18n.t('尚未运行'));
    final timerLine = timerAvailable
        ? I18n.ts('抢占定时器自检：{state}｜轮次 {iter}/{target}｜定时器退出 {exits}｜入口 {entries}｜计数值 0x{val}｜控制 0x{ctl}｜清理 {cleanup}', {
            'state': timerState,
            'iter': '${(d['timer_iterations'] as num?)?.toInt() ?? 0}',
            'target': '${(d['timer_target_iterations'] as num?)?.toInt() ?? 0}',
            'exits': '${(d['timer_timer_exits'] as num?)?.toInt() ?? 0}',
            'entries': '${(d['timer_entries'] as num?)?.toInt() ?? 0}',
            'val': hx(d['timer_timer_value_initial']),
            'ctl': hx(d['timer_control_timer']),
            'cleanup': d['timer_cleanup_ok'] == true ? I18n.t('是') : I18n.t('否'),
          })
        : '';
    final wbinvdAvailable = d['wbinvd_available'] == true;
    final wbinvdAttempted = d['wbinvd_attempted'] == true;
    final wbinvdOk = d['wbinvd_success'] == true;
    final wbinvdState = wbinvdOk ? I18n.t('成功') : (wbinvdAttempted ? I18n.t('失败') : I18n.t('尚未运行'));
    final wbinvdLine = wbinvdAvailable
        ? I18n.ts('WBINVD 退出自检：{state}｜轮次 {iter}/{target}｜WBINVD 退出 {wbinvd}｜VMCALL {vmcall}｜步进 {step}｜WBINVD1 0x{r1}｜WBINVD2 0x{r2}｜控制 0x{ctl}｜清理 {cleanup}', {
            'state': wbinvdState,
            'iter': '${(d['wbinvd_iterations'] as num?)?.toInt() ?? 0}',
            'target': '${(d['wbinvd_target_iterations'] as num?)?.toInt() ?? 0}',
            'wbinvd': '${(d['wbinvd_wbinvd_exits'] as num?)?.toInt() ?? 0}',
            'vmcall': '${(d['wbinvd_vmcall_exits'] as num?)?.toInt() ?? 0}',
            'step': '${(d['wbinvd_step_in_round'] as num?)?.toInt() ?? 0}',
            'r1': hx(d['wbinvd_wbinvd1_rip'], 6),
            'r2': hx(d['wbinvd_wbinvd2_rip'], 6),
            'ctl': hx(d['wbinvd_control_wbinvd']),
            'cleanup': d['wbinvd_cleanup_ok'] == true ? I18n.t('是') : I18n.t('否'),
          })
        : '';
    final xsetbvAvailable = d['xsetbv_available'] == true;
    final xsetbvAttempted = d['xsetbv_attempted'] == true;
    final xsetbvOk = d['xsetbv_success'] == true;
    final xsetbvState = xsetbvOk ? I18n.t('成功') : (xsetbvAttempted ? I18n.t('失败') : I18n.t('尚未运行'));
    final xsetbvLine = xsetbvAvailable
        ? I18n.ts('XSETBV 退出自检：{state}｜轮次 {iter}/{target}｜XSETBV 退出 {xsetbv}｜VMCALL {vmcall}｜步进 {step}｜XSETBV1 0x{r1}｜XSETBV2 0x{r2}｜控制 0x{ctl}｜清理 {cleanup}', {
            'state': xsetbvState,
            'iter': '${(d['xsetbv_iterations'] as num?)?.toInt() ?? 0}',
            'target': '${(d['xsetbv_target_iterations'] as num?)?.toInt() ?? 0}',
            'xsetbv': '${(d['xsetbv_xsetbv_exits'] as num?)?.toInt() ?? 0}',
            'vmcall': '${(d['xsetbv_vmcall_exits'] as num?)?.toInt() ?? 0}',
            'step': '${(d['xsetbv_step_in_round'] as num?)?.toInt() ?? 0}',
            'r1': hx(d['xsetbv_xsetbv1_rip'], 6),
            'r2': hx(d['xsetbv_xsetbv2_rip'], 6),
            'ctl': hx(d['xsetbv_control_xsetbv']),
            'cleanup': d['xsetbv_cleanup_ok'] == true ? I18n.t('是') : I18n.t('否'),
          })
        : '';
    final rdseedAvailable = d['rdseed_available'] == true;
    final rdseedAttempted = d['rdseed_attempted'] == true;
    final rdseedOk = d['rdseed_success'] == true;
    final rdseedState = rdseedOk ? I18n.t('成功') : (rdseedAttempted ? I18n.t('失败') : I18n.t('尚未运行'));
    final rdseedLine = rdseedAvailable
        ? I18n.ts('RDSEED 退出自检：{state}｜轮次 {iter}/{target}｜RDSEED 退出 {rdseed}｜VMCALL {vmcall}｜步进 {step}｜RDSEED1 0x{r1}｜RDSEED2 0x{r2}｜控制 0x{ctl}｜清理 {cleanup}', {
            'state': rdseedState,
            'iter': '${(d['rdseed_iterations'] as num?)?.toInt() ?? 0}',
            'target': '${(d['rdseed_target_iterations'] as num?)?.toInt() ?? 0}',
            'rdseed': '${(d['rdseed_rdseed_exits'] as num?)?.toInt() ?? 0}',
            'vmcall': '${(d['rdseed_vmcall_exits'] as num?)?.toInt() ?? 0}',
            'step': '${(d['rdseed_step_in_round'] as num?)?.toInt() ?? 0}',
            'r1': hx(d['rdseed_rdseed1_rip'], 6),
            'r2': hx(d['rdseed_rdseed2_rip'], 6),
            'ctl': hx(d['rdseed_control_rdseed']),
            'cleanup': d['rdseed_cleanup_ok'] == true ? I18n.t('是') : I18n.t('否'),
          })
        : '';
    final rdrandAvailable = d['rdrand_available'] == true;
    final rdrandAttempted = d['rdrand_attempted'] == true;
    final rdrandOk = d['rdrand_success'] == true;
    final rdrandState = rdrandOk ? I18n.t('成功') : (rdrandAttempted ? I18n.t('失败') : I18n.t('尚未运行'));
    final rdrandLine = rdrandAvailable
        ? I18n.ts('RDRAND 退出自检：{state}｜轮次 {iter}/{target}｜RDRAND 退出 {rdrand}｜VMCALL {vmcall}｜步进 {step}｜RDRAND1 0x{r1}｜RDRAND2 0x{r2}｜控制 0x{ctl}｜清理 {cleanup}', {
            'state': rdrandState,
            'iter': '${(d['rdrand_iterations'] as num?)?.toInt() ?? 0}',
            'target': '${(d['rdrand_target_iterations'] as num?)?.toInt() ?? 0}',
            'rdrand': '${(d['rdrand_rdrand_exits'] as num?)?.toInt() ?? 0}',
            'vmcall': '${(d['rdrand_vmcall_exits'] as num?)?.toInt() ?? 0}',
            'step': '${(d['rdrand_step_in_round'] as num?)?.toInt() ?? 0}',
            'r1': hx(d['rdrand_rdrand1_rip'], 6),
            'r2': hx(d['rdrand_rdrand2_rip'], 6),
            'ctl': hx(d['rdrand_control_rdrand']),
            'cleanup': d['rdrand_cleanup_ok'] == true ? I18n.t('是') : I18n.t('否'),
          })
        : '';
    final rdtscpAvailable = d['rdtscp_available'] == true;
    final rdtscpAttempted = d['rdtscp_attempted'] == true;
    final rdtscpOk = d['rdtscp_success'] == true;
    final rdtscpState = rdtscpOk ? I18n.t('成功') : (rdtscpAttempted ? I18n.t('失败') : I18n.t('尚未运行'));
    final rdtscpLine = rdtscpAvailable
        ? I18n.ts('RDTSCP 退出自检：{state}｜轮次 {iter}/{target}｜RDTSCP 退出 {rdtscp}｜VMCALL {vmcall}｜步进 {step}｜RDTSCP1 0x{r1}｜RDTSCP2 0x{r2}｜控制 0x{ctl}｜清理 {cleanup}', {
            'state': rdtscpState,
            'iter': '${(d['rdtscp_iterations'] as num?)?.toInt() ?? 0}',
            'target': '${(d['rdtscp_target_iterations'] as num?)?.toInt() ?? 0}',
            'rdtscp': '${(d['rdtscp_rdtscp_exits'] as num?)?.toInt() ?? 0}',
            'vmcall': '${(d['rdtscp_vmcall_exits'] as num?)?.toInt() ?? 0}',
            'step': '${(d['rdtscp_step_in_round'] as num?)?.toInt() ?? 0}',
            'r1': hx(d['rdtscp_rdtscp1_rip'], 6),
            'r2': hx(d['rdtscp_rdtscp2_rip'], 6),
            'ctl': hx(d['rdtscp_control_rdtscp']),
            'cleanup': d['rdtscp_cleanup_ok'] == true ? I18n.t('是') : I18n.t('否'),
          })
        : '';
    final invpcidAvailable = d['invpcid_available'] == true;
    final invpcidAttempted = d['invpcid_attempted'] == true;
    final invpcidOk = d['invpcid_success'] == true;
    final invpcidState = invpcidOk ? I18n.t('成功') : (invpcidAttempted ? I18n.t('失败') : I18n.t('尚未运行'));
    final invpcidLine = invpcidAvailable
        ? I18n.ts('INVPCID 退出自检：{state}｜轮次 {iter}/{target}｜INVPCID 退出 {invpcid}｜VMCALL {vmcall}｜步进 {step}｜INVPCID1 0x{r1}｜INVPCID2 0x{r2}｜控制 0x{ctl}｜清理 {cleanup}', {
            'state': invpcidState,
            'iter': '${(d['invpcid_iterations'] as num?)?.toInt() ?? 0}',
            'target': '${(d['invpcid_target_iterations'] as num?)?.toInt() ?? 0}',
            'invpcid': '${(d['invpcid_invpcid_exits'] as num?)?.toInt() ?? 0}',
            'vmcall': '${(d['invpcid_vmcall_exits'] as num?)?.toInt() ?? 0}',
            'step': '${(d['invpcid_step_in_round'] as num?)?.toInt() ?? 0}',
            'r1': hx(d['invpcid_invpcid1_rip'], 6),
            'r2': hx(d['invpcid_invpcid2_rip'], 6),
            'ctl': hx(d['invpcid_control_invpcid']),
            'cleanup': d['invpcid_cleanup_ok'] == true ? I18n.t('是') : I18n.t('否'),
          })
        : '';
    final rdpmcAvailable = d['rdpmc_available'] == true;
    final rdpmcAttempted = d['rdpmc_attempted'] == true;
    final rdpmcOk = d['rdpmc_success'] == true;
    final rdpmcState = rdpmcOk ? I18n.t('成功') : (rdpmcAttempted ? I18n.t('失败') : I18n.t('尚未运行'));
    final rdpmcLine = rdpmcAvailable
        ? I18n.ts('RDPMC 退出自检：{state}｜轮次 {iter}/{target}｜RDPMC 退出 {rdpmc}｜VMCALL {vmcall}｜步进 {step}｜RDPMC1 0x{r1}｜RDPMC2 0x{r2}｜控制 0x{ctl}｜清理 {cleanup}', {
            'state': rdpmcState,
            'iter': '${(d['rdpmc_iterations'] as num?)?.toInt() ?? 0}',
            'target': '${(d['rdpmc_target_iterations'] as num?)?.toInt() ?? 0}',
            'rdpmc': '${(d['rdpmc_rdpmc_exits'] as num?)?.toInt() ?? 0}',
            'vmcall': '${(d['rdpmc_vmcall_exits'] as num?)?.toInt() ?? 0}',
            'step': '${(d['rdpmc_step_in_round'] as num?)?.toInt() ?? 0}',
            'r1': hx(d['rdpmc_rdpmc1_rip'], 6),
            'r2': hx(d['rdpmc_rdpmc2_rip'], 6),
            'ctl': hx(d['rdpmc_control_rdpmc']),
            'cleanup': d['rdpmc_cleanup_ok'] == true ? I18n.t('是') : I18n.t('否'),
          })
        : '';
    final monitorAvailable = d['monitor_available'] == true;
    final monitorAttempted = d['monitor_attempted'] == true;
    final monitorOk = d['monitor_success'] == true;
    final monitorState = monitorOk ? I18n.t('成功') : (monitorAttempted ? I18n.t('失败') : I18n.t('尚未运行'));
    final monitorLine = monitorAvailable
        ? I18n.ts('MONITOR 退出自检：{state}｜轮次 {iter}/{target}｜MONITOR 退出 {monitor}｜VMCALL {vmcall}｜步进 {step}｜MONITOR1 0x{r1}｜MONITOR2 0x{r2}｜控制 0x{ctl}｜清理 {cleanup}', {
            'state': monitorState,
            'iter': '${(d['monitor_iterations'] as num?)?.toInt() ?? 0}',
            'target': '${(d['monitor_target_iterations'] as num?)?.toInt() ?? 0}',
            'monitor': '${(d['monitor_monitor_exits'] as num?)?.toInt() ?? 0}',
            'vmcall': '${(d['monitor_vmcall_exits'] as num?)?.toInt() ?? 0}',
            'step': '${(d['monitor_step_in_round'] as num?)?.toInt() ?? 0}',
            'r1': hx(d['monitor_monitor1_rip'], 6),
            'r2': hx(d['monitor_monitor2_rip'], 6),
            'ctl': hx(d['monitor_control_monitor']),
            'cleanup': d['monitor_cleanup_ok'] == true ? I18n.t('是') : I18n.t('否'),
          })
        : '';
    final invlpgAvailable = d['invlpg_available'] == true;
    final invlpgAttempted = d['invlpg_attempted'] == true;
    final invlpgOk = d['invlpg_success'] == true;
    final invlpgState = invlpgOk ? I18n.t('成功') : (invlpgAttempted ? I18n.t('失败') : I18n.t('尚未运行'));
    final invlpgLine = invlpgAvailable
        ? I18n.ts('INVLPG 退出自检：{state}｜轮次 {iter}/{target}｜INVLPG 退出 {invlpg}｜VMCALL {vmcall}｜步进 {step}｜INVLPG1 0x{r1}｜INVLPG2 0x{r2}｜控制 0x{ctl}｜清理 {cleanup}', {
            'state': invlpgState,
            'iter': '${(d['invlpg_iterations'] as num?)?.toInt() ?? 0}',
            'target': '${(d['invlpg_target_iterations'] as num?)?.toInt() ?? 0}',
            'invlpg': '${(d['invlpg_invlpg_exits'] as num?)?.toInt() ?? 0}',
            'vmcall': '${(d['invlpg_vmcall_exits'] as num?)?.toInt() ?? 0}',
            'step': '${(d['invlpg_step_in_round'] as num?)?.toInt() ?? 0}',
            'r1': hx(d['invlpg_invlpg1_rip'], 6),
            'r2': hx(d['invlpg_invlpg2_rip'], 6),
            'ctl': hx(d['invlpg_control_invlpg']),
            'cleanup': d['invlpg_cleanup_ok'] == true ? I18n.t('是') : I18n.t('否'),
          })
        : '';
    final sgdtAvailable = d['sgdt_available'] == true;
    final sgdtAttempted = d['sgdt_attempted'] == true;
    final sgdtOk = d['sgdt_success'] == true;
    final sgdtState = sgdtOk ? I18n.t('成功') : (sgdtAttempted ? I18n.t('失败') : I18n.t('尚未运行'));
    final sgdtLine = sgdtAvailable
        ? I18n.ts('SGDT 退出自检：{state}｜轮次 {iter}/{target}｜SGDT 退出 {sgdt}｜VMCALL {vmcall}｜步进 {step}｜SGDT1 0x{r1}｜SGDT2 0x{r2}｜控制 0x{ctl}｜清理 {cleanup}', {
            'state': sgdtState,
            'iter': '${(d['sgdt_iterations'] as num?)?.toInt() ?? 0}',
            'target': '${(d['sgdt_target_iterations'] as num?)?.toInt() ?? 0}',
            'sgdt': '${(d['sgdt_sgdt_exits'] as num?)?.toInt() ?? 0}',
            'vmcall': '${(d['sgdt_vmcall_exits'] as num?)?.toInt() ?? 0}',
            'step': '${(d['sgdt_step_in_round'] as num?)?.toInt() ?? 0}',
            'r1': hx(d['sgdt_sgdt1_rip'], 6),
            'r2': hx(d['sgdt_sgdt2_rip'], 6),
            'ctl': hx(d['sgdt_control_sgdt']),
            'cleanup': d['sgdt_cleanup_ok'] == true ? I18n.t('是') : I18n.t('否'),
          })
        : '';
    final movdrAvailable = d['movdr_available'] == true;
    final movdrAttempted = d['movdr_attempted'] == true;
    final movdrOk = d['movdr_success'] == true;
    final movdrState = movdrOk ? I18n.t('成功') : (movdrAttempted ? I18n.t('失败') : I18n.t('尚未运行'));
    final movdrLine = movdrAvailable
        ? I18n.ts('MOV-DR 退出自检：{state}｜轮次 {iter}/{target}｜MOV-DR 退出 {movdr}｜VMCALL {vmcall}｜步进 {step}｜MOVDR1 0x{r1}｜MOVDR2 0x{r2}｜控制 0x{ctl}｜清理 {cleanup}', {
            'state': movdrState,
            'iter': '${(d['movdr_iterations'] as num?)?.toInt() ?? 0}',
            'target': '${(d['movdr_target_iterations'] as num?)?.toInt() ?? 0}',
            'movdr': '${(d['movdr_movdr_exits'] as num?)?.toInt() ?? 0}',
            'vmcall': '${(d['movdr_vmcall_exits'] as num?)?.toInt() ?? 0}',
            'step': '${(d['movdr_step_in_round'] as num?)?.toInt() ?? 0}',
            'r1': hx(d['movdr_movdr1_rip'], 6),
            'r2': hx(d['movdr_movdr2_rip'], 6),
            'ctl': hx(d['movdr_control_movdr']),
            'cleanup': d['movdr_cleanup_ok'] == true ? I18n.t('是') : I18n.t('否'),
          })
        : '';
    final act = await showDialog<String>(
      context: context,
      builder: (ctx) => SimpleDialog(
        title: Text(I18n.t('HVM 内核能力探测（阶段三十三）'), style: TextStyle(fontSize: 16)),
        children: [
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 4),
            child: Text(
              online
                  ? I18n.ts('HVM 驱动在线：{vendor}｜VMX {vmx}｜SVM {svm}｜EPT {ept}｜NPT {npt}', {
                      'vendor': '${d['vendor_name'] ?? ''}',
                      'vmx': '${d['vmx_supported'] == true ? I18n.t('支持') : I18n.t('不支持')}',
                      'svm': '${d['svm_supported'] == true ? I18n.t('支持') : I18n.t('不支持')}',
                      'ept': '${d['ept_supported'] == true ? I18n.t('支持') : I18n.t('不支持')}',
                      'npt': '${d['npt_supported'] == true ? I18n.t('支持') : I18n.t('不支持')}',
                    }) + '\n' + I18n.ts('VMCS rev {rev}｜{size}B｜无限制客户机 {ug}｜VPID {vpid}｜EPT 2MB 页 {mb}｜EPT 1GB 页 {gb}', {
                      'rev': '${d['vmcs_revision'] ?? 0}',
                      'size': '${d['vmcs_size'] ?? 0}',
                      'ug': '${d['unrestricted_guest'] == true ? I18n.t('支持') : I18n.t('不支持')}',
                      'vpid': '${d['vpid_allowed'] == true ? I18n.t('支持') : I18n.t('不支持')}',
                      'mb': '${d['ept_2mb'] == true ? I18n.t('支持') : I18n.t('不支持')}',
                      'gb': '${d['ept_1gb'] == true ? I18n.t('支持') : I18n.t('不支持')}',
                    }) + (planLine.isEmpty ? '' : '\n$planLine') + (stLine.isEmpty ? '' : '\n$stLine') + (lnLine.isEmpty ? '' : '\n$lnLine') + (dpLine.isEmpty ? '' : '\n$dpLine') + (psLine.isEmpty ? '' : '\n$psLine') + (prLine.isEmpty ? '' : '\n$prLine') + (gdLine.isEmpty ? '' : '\n$gdLine') + (msrLine.isEmpty ? '' : '\n$msrLine') + (ioLine.isEmpty ? '' : '\n$ioLine') + (crLine.isEmpty ? '' : '\n$crLine') + (exLine.isEmpty ? '' : '\n$exLine') + (injLine.isEmpty ? '' : '\n$injLine') + (mtfLine.isEmpty ? '' : '\n$mtfLine') + (pauseLine.isEmpty ? '' : '\n$pauseLine') + (mwaitLine.isEmpty ? '' : '\n$mwaitLine') + (hltLine.isEmpty ? '' : '\n$hltLine') + (rdtscLine.isEmpty ? '' : '\n$rdtscLine') + (timerLine.isEmpty ? '' : '\n$timerLine') + (wbinvdLine.isEmpty ? '' : '\n$wbinvdLine') + (xsetbvLine.isEmpty ? '' : '\n$xsetbvLine') + (rdseedLine.isEmpty ? '' : '\n$rdseedLine') + (rdrandLine.isEmpty ? '' : '\n$rdrandLine') + (rdtscpLine.isEmpty ? '' : '\n$rdtscpLine') + (invpcidLine.isEmpty ? '' : '\n$invpcidLine') + (rdpmcLine.isEmpty ? '' : '\n$rdpmcLine') + (monitorLine.isEmpty ? '' : '\n$monitorLine') + (invlpgLine.isEmpty ? '' : '\n$invlpgLine') + (sgdtLine.isEmpty ? '' : '\n$sgdtLine') + (movdrLine.isEmpty ? '' : '\n$movdrLine')
                  : '${installed ? I18n.t('HVM 能力探测驱动文件已安装，等待加载。') : I18n.t('HVM 能力探测驱动未安装。')}\n${d['note'] ?? ''}',
              style: TextStyle(fontSize: 12, color: Theme.of(ctx).hintColor),
            ),
          ),
          if (selftestAvailable)
            SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'selftest'), child: Text(I18n.t('运行 VMX 根模式自检（单核）'))),
          if (launchAvailable)
            SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'launch'), child: Text(I18n.t('运行受控 VMLAUNCH 自检（单核，客户机仅 VMCALL）'))),
          if (dispatchAvailable)
            SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'dispatch'), child: Text(I18n.t('运行受控 VM-exit 分发自检（单核，CPUID 后 VMRESUME，再 VMCALL）'))),
          if (persistAvailable)
            SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'persist'), child: Text(I18n.t('运行持久 VMX 根模式自检（单核，循环 CPUID/VMCALL/HLT 并 VMRESUME）'))),
          if (protectAvailable)
            SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'protect'), child: Text(I18n.t('运行保护策略与 CPUID 仿真自检（隐藏 hypervisor 位、校验全部 GPR 跨退出保持）'))),
          if (guardAvailable)
            SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'guard'), child: Text(I18n.t('运行 EPT 写保护守卫自检（拆 2MB 大页并清 W 位，验证写被拦截、数据未变、GPR 保持）'))),
          if (msrAvailable)
            SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'msr'), child: Text(I18n.t('运行 MSR 位图拦截自检（拦截 IA32_FEATURE_CONTROL 的 RDMSR/WRMSR，仿真隐藏 VMX 能力并阻断写入）'))),
          if (ioAvailable)
            SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'io'), child: Text(I18n.t('运行 I/O 位图拦截自检（拦截端口 0x80 的 IN/OUT，仿真 IN 返回值、跳过 OUT 写入）'))),
          if (crAvailable)
            SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'cr'), child: Text(I18n.t('运行 CR0/CR4 写保护拦截自检（通过 guest/host mask 阻止清除 CR0.WP 与 CR4.PGE）'))),
          if (exAvailable)
            SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'ex'), child: Text(I18n.t('运行异常位图 #UD 拦截自检（仅拦截向量 6，客户机执行 UD2 后跳过并校验 GPR 保持）'))),
          if (injAvailable)
            SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'inj'), child: Text(I18n.t('运行 VM-entry 事件注入自检（向客户机注入 #BP 触发 IDT 处理桩并校验计数与返回栈帧）'))),
          if (mtfAvailable)
            SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'mtf'), child: Text(I18n.t('运行 MTF 单步执行自检（逐条执行 NOP/INC/NOP/NOP/VMCALL，校验每步 RIP 与内存计数）'))),
          if (pauseAvailable)
            SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'pause'), child: Text(I18n.t('运行 PAUSE 退出拦截自检（二级控制 bit10 拦截逐条 PAUSE，校验每步 RIP，16 轮后清理）'))),
          if (mwaitAvailable)
            SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'mwait'), child: Text(I18n.t('运行 MWAIT 退出拦截自检（主控 bit10 拦截逐条 MWAIT，校验每步 RIP，16 轮后清理）'))),
          if (hltAvailable)
            SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'hlt'), child: Text(I18n.t('运行 HLT 退出拦截自检（主控 bit7 拦截逐条 HLT，校验每步 RIP，16 轮后清理）'))),
          if (rdtscAvailable)
            SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'rdtsc'), child: Text(I18n.t('运行 RDTSC 退出拦截与仿真自检（主控 bit12 拦截 RDTSC 并仿真 RAX/RDX，VMCALL 校验 15 个 GPR，16 轮后清理）'))),
          if (timerAvailable)
            SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'timer'), child: Text(I18n.t('运行 VMX 抢占定时器退出自检（Pin 主控 bit5 启用抢占定时器，客户机循环 16 次触发原因 52 退出并重装计数值）'))),
          if (wbinvdAvailable)
            SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'wbinvd'), child: Text(I18n.t('运行 WBINVD 退出拦截自检（二级控制 bit6 拦截逐条 WBINVD，校验每步 RIP，16 轮后清理）'))),
          if (xsetbvAvailable)
            SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'xsetbv'), child: Text(I18n.t('运行 XSETBV 退出拦截自检（主控 bit18 拦截逐条 XSETBV，校验每步 RIP，16 轮后清理）'))),
          if (rdseedAvailable)
            SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'rdseed'), child: Text(I18n.t('运行 RDSEED 退出拦截自检（二级控制 bit16 拦截逐条 RDSEED，校验每步 RIP，16 轮后清理）'))),
          if (rdrandAvailable)
            SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'rdrand'), child: Text(I18n.t('运行 RDRAND 退出拦截自检（二级控制 bit11 拦截逐条 RDRAND，校验每步 RIP，16 轮后清理）'))),
          if (rdtscpAvailable)
            SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'rdtscp'), child: Text(I18n.t('运行 RDTSCP 退出拦截自检（二级控制 bit3 拦截逐条 RDTSCP，校验每步 RIP，16 轮后清理）'))),
          if (invpcidAvailable)
            SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'invpcid'), child: Text(I18n.t('运行 INVPCID 退出拦截自检（二级控制 bit12 拦截逐条 INVPCID，校验每步 RIP，16 轮后清理）'))),
          if (rdpmcAvailable)
            SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'rdpmc'), child: Text(I18n.t('运行 RDPMC 退出拦截自检（主控 bit11 拦截逐条 RDPMC，校验每步 RIP，16 轮后清理）'))),
          if (monitorAvailable)
            SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'monitor'), child: Text(I18n.t('运行 MONITOR 退出拦截自检（主控 bit29 拦截逐条 MONITOR，校验每步 RIP，16 轮后清理）'))),
          if (invlpgAvailable)
            SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'invlpg'), child: Text(I18n.t('运行 INVLPG 退出拦截自检（主控 bit9 拦截逐条 INVLPG，校验每步 RIP，16 轮后清理）'))),
          if (movdrAvailable)
            SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'movdr'), child: Text(I18n.t('运行 MOV-DR 退出拦截自检（主控 bit23 拦截逐条 MOV DR，校验每步 RIP，16 轮后清理）'))),
          if (sgdtAvailable)
            SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'sgdt'), child: Text(I18n.t('运行 SGDT 描述符表退出拦截自检（二级控制 bit2 拦截逐条 SGDT，校验每步 RIP，16 轮后清理）'))),
          SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'install'), child: Text(I18n.t('安装/加载 HVM 能力探测驱动'))),
          SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'uninstall'), child: Text(I18n.t('卸载 HVM 能力探测驱动'))),
          SimpleDialogOption(onPressed: () => Navigator.pop(ctx, 'cancel'), child: Text(I18n.t('取消'))),
        ],
      ),
    );
    if (act == null || act == 'cancel' || !context.mounted) return;
    if (act == 'selftest') {
      final confirm = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(I18n.t('确认运行 VMX 根模式自检'), style: TextStyle(fontSize: 16)),
          content: Text(I18n.t('将在当前 CPU 短暂执行 VMXON/VMCLEAR/VMPTRLD，写入并回读完整 VMCS 控制字段与客户机/宿主机状态（含段寄存器、TR、CR3/EFER/PAT、栈与 RIP 桩），再 VMCLEAR/VMXOFF 并恢复 CR4，仍不 VMLAUNCH；仅建议在支持 VT-x 的真机由管理员执行。'), style: TextStyle(fontSize: 12)),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(I18n.t('取消'))),
            FilledButton(onPressed: () => Navigator.pop(ctx, true), child: Text(I18n.t('确定'))),
          ],
        ),
      );
      if (confirm != true || !context.mounted) return;
    }
    if (act == 'launch') {
      final confirm = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(I18n.t('确认运行受控 VMLAUNCH 自检'), style: TextStyle(fontSize: 16)),
          content: Text(I18n.t('将在当前 CPU 真实执行 VMXON/VMPTRLD/VMLAUNCH，客户机页表与代码均限制在 4GB 内，客户机只执行一条 VMCALL 触发真实 VM-exit，由退出桩记录原因后 VMCLEAR/VMXOFF 并恢复 CR4；不会持久驻留根模式，仅建议在支持 VT-x 的真机由管理员执行。'), style: TextStyle(fontSize: 12)),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(I18n.t('取消'))),
            FilledButton(onPressed: () => Navigator.pop(ctx, true), child: Text(I18n.t('确定'))),
          ],
        ),
      );
      if (confirm != true || !context.mounted) return;
    }
    if (act == 'dispatch') {
      final confirm = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(I18n.t('确认运行受控 VM-exit 分发自检'), style: TextStyle(fontSize: 16)),
          content: Text(I18n.t('将在当前 CPU 真实执行 VMXON/VMPTRLD/VMLAUNCH，客户机先执行 CPUID 触发 VM-exit，分发处理函数记录并推进客户机 RIP 后 VMRESUME 返回客户机，再执行 VMCALL 触发退出并 VMCLEAR/VMXOFF、恢复 CR4；不会持久驻留根模式，仅建议在支持 VT-x 的真机由管理员执行。'), style: TextStyle(fontSize: 12)),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(I18n.t('取消'))),
            FilledButton(onPressed: () => Navigator.pop(ctx, true), child: Text(I18n.t('确定'))),
          ],
        ),
      );
      if (confirm != true || !context.mounted) return;
    }
    if (act == 'persist') {
      final confirm = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(I18n.t('确认运行持久 VMX 根模式自检'), style: TextStyle(fontSize: 16)),
          content: Text(I18n.t('将在当前 CPU 真实执行 VMXON/VMPTRLD/VMLAUNCH，并在 VMX 根模式下循环执行 CPUID、VMCALL、HLT 触发多轮 VM-exit：分发表按退出原因推进客户机 RIP 并 VMRESUME 返回，完成 64 轮后自动停止并 VMCLEAR/VMXOFF、恢复 CR4；仅在该专用线程内短暂驻留根模式，不拦截系统进程，仅建议在支持 VT-x 的真机由管理员执行。'), style: TextStyle(fontSize: 12)),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(I18n.t('取消'))),
            FilledButton(onPressed: () => Navigator.pop(ctx, true), child: Text(I18n.t('确定'))),
          ],
        ),
      );
      if (confirm != true || !context.mounted) return;
    }
    if (act == 'protect') {
      final confirm = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(I18n.t('确认运行保护策略与 CPUID 仿真自检'), style: TextStyle(fontSize: 16)),
          content: Text(I18n.t('将在当前 CPU 真实执行 VMXON/VMPTRLD/VMLAUNCH，并在 VMX 根模式下循环执行 CPUID 探针、VMCALL 与 HLT 触发多轮 VM-exit：退出桩保存全部 15 个客户机 GPR，处理函数仿真 CPUID（清除 leaf1 hypervisor 位、返回自有 0x40000000/0x40000001 签名并阻断未知 hypervisor leaf）后恢复 GPR 并 VMRESUME，VMCALL 校验 GPR 保持，完成 16 轮后自动停止并 VMCLEAR/VMXOFF、恢复 CR4；仅在该专用线程内短暂驻留根模式，不拦截系统进程，仅建议在支持 VT-x 的真机由管理员执行。'), style: TextStyle(fontSize: 12)),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(I18n.t('取消'))),
            FilledButton(onPressed: () => Navigator.pop(ctx, true), child: Text(I18n.t('确定'))),
          ],
        ),
      );
      if (confirm != true || !context.mounted) return;
    }
    if (act == 'guard') {
      final confirm = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(I18n.t('确认运行 EPT 写保护守卫自检'), style: TextStyle(fontSize: 16)),
          content: Text(I18n.t('将在当前 CPU 真实执行 VMXON/VMPTRLD/VMLAUNCH，并把客户机数据页所在 2MB EPT 大页拆为 4KB 页表、清除目标页写位后经 INVEPT 刷新；客户机每轮尝试写入该页触发 EPT violation，处理函数核验写访问与地址后跳过写指令，再以 VMCALL 校验全部 15 个客户机 GPR 及哨兵数据未变，完成 16 轮后恢复 EPT 大页项并再次 INVEPT，最后 VMCLEAR/VMXOFF、恢复 CR4；仅在该专用线程内短暂驻留根模式，不拦截系统进程，仅建议在支持 VT-x 且在 BIOS 开启 VT-x/EPT 的真机由管理员执行。'), style: TextStyle(fontSize: 12)),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(I18n.t('取消'))),
            FilledButton(onPressed: () => Navigator.pop(ctx, true), child: Text(I18n.t('确定'))),
          ],
        ),
      );
      if (confirm != true || !context.mounted) return;
    }
    if (act == 'msr') {
      final confirm = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(I18n.t('确认运行 MSR 位图拦截自检'), style: TextStyle(fontSize: 16)),
          content: Text(I18n.t('将在当前 CPU 真实执行 VMXON/VMPTRLD/VMLAUNCH，并在 VMCS 中启用 MSR 位图、置位 0x3A 的读写拦截位；客户机每轮执行 RDMSR(0x3A) 读取 IA32_FEATURE_CONTROL 并由处理函数仿真返回 0 隐藏 VMX，再执行 WRMSR(0x3A) 尝试写入被拦截跳过并校验宿主机 MSR 未变，随后 VMCALL 校验全部 15 个客户机 GPR 与仿真返回值，完成 16 轮后清空位图并 VMCLEAR/VMXOFF、恢复 CR4；仅在该专用线程内短暂驻留根模式，不拦截系统进程，仅建议在支持 VT-x 且在 BIOS 开启 VT-x 的真机由管理员执行。'), style: TextStyle(fontSize: 12)),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(I18n.t('取消'))),
            FilledButton(onPressed: () => Navigator.pop(ctx, true), child: Text(I18n.t('确定'))),
          ],
        ),
      );
      if (confirm != true || !context.mounted) return;
    }
    if (act == 'io') {
      final confirm = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(I18n.t('确认运行 I/O 位图拦截自检'), style: TextStyle(fontSize: 16)),
          content: Text(I18n.t('将在当前 CPU 真实执行 VMXON/VMPTRLD/VMLAUNCH，并在 VMCS 中启用 I/O 位图（Use I/O Bitmaps）、置位端口 0x80 在位图 A 字节 16 的拦截位；客户机每轮执行 IN AL,DX 读取端口 0x80 并由处理函数仿真返回 0x5A，再执行 OUT DX,AL 写 0xA5 被拦截跳过，随后 VMCALL 校验全部 15 个客户机 GPR 与仿真返回值，完成 16 轮后清空位图位并 VMCLEAR/VMXOFF、恢复 CR4；仅在该专用线程内短暂驻留根模式，不拦截系统进程，仅建议在支持 VT-x 且在 BIOS 开启 VT-x 的真机由管理员执行。'), style: TextStyle(fontSize: 12)),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(I18n.t('取消'))),
            FilledButton(onPressed: () => Navigator.pop(ctx, true), child: Text(I18n.t('确定'))),
          ],
        ),
      );
      if (confirm != true || !context.mounted) return;
    }
    if (act == 'cr') {
      final confirm = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(I18n.t('确认运行 CR0/CR4 写保护拦截自检'), style: TextStyle(fontSize: 16)),
          content: Text(I18n.t('将在当前 CPU 真实执行 VMXON/VMPTRLD/VMLAUNCH，并在 VMCS 中配置 CR0/CR4 guest/host mask 与 read shadow，把 CR0.WP 与 CR4.PGE 交由宿主机所有；客户机每轮尝试清除 CR0.WP 与 CR4.PGE 触发 CR access 退出（原因 28），处理函数校验退出资格并阻止修改、推进 RIP，随后 VMCALL 校验全部 15 个客户机 GPR 与 CR0/CR4 未变，完成 16 轮后 VMCLEAR/VMXOFF、恢复 CR4；仅在该专用线程内短暂驻留根模式，不拦截系统进程，仅建议在支持 VT-x 且在 BIOS 开启 VT-x 的真机由管理员执行。'), style: TextStyle(fontSize: 12)),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(I18n.t('取消'))),
            FilledButton(onPressed: () => Navigator.pop(ctx, true), child: Text(I18n.t('确定'))),
          ],
        ),
      );
      if (confirm != true || !context.mounted) return;
    }
    if (act == 'ex') {
      final confirm = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(I18n.t('确认运行异常位图 #UD 拦截自检'), style: TextStyle(fontSize: 16)),
          content: Text(I18n.t('将在当前 CPU 真实执行 VMXON/VMPTRLD/VMLAUNCH，并把 VMCS 异常位图改写为仅拦截 #UD（向量 6，bit6）；客户机每轮按序装载 15 个 GPR 标记后执行两条 UD2 指令触发异常退出（原因 0、类型硬件异常、向量 6），处理函数校验中断信息与客户机 RIP、跳过 2 字节 UD2 并 VMRESUME 返回，再执行 mov rax 标记与 VMCALL 校验全部 15 个 GPR，完成 16 轮后 VMCLEAR/VMXOFF、恢复 CR4；仅在该专用线程内短暂驻留根模式，不拦截系统进程，仅建议在支持 VT-x 且在 BIOS 开启 VT-x 的真机由管理员执行。'), style: TextStyle(fontSize: 12)),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(I18n.t('取消'))),
            FilledButton(onPressed: () => Navigator.pop(ctx, true), child: Text(I18n.t('确定'))),
          ],
        ),
      );
      if (confirm != true || !context.mounted) return;
    }
    if (act == 'inj') {
      final confirm = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(I18n.t('确认运行 VM-entry 事件注入自检'), style: TextStyle(fontSize: 16)),
          content: Text(I18n.t('将在当前 CPU 真实执行 VMXON/VMPTRLD/VMLAUNCH，把 VMCS 异常位图保持为仅拦截 #UD，并把 Guest IDTR 指向客户机数据页 0x402000（limit 0xFFF）；启动前向 VM-entry 中断信息字段写入 #BP（向量 3、硬件异常类型、有效位 1，值 0x80000303），客户机进入 IDT 处理桩后执行 inc qword ptr [0x402800] 与 VMCALL，处理函数校验处理桩计数、返回栈帧 RIP=0x400000、CS=0x10，并重置 GuestRIP/RSP 与事件字段进行 16 轮，结束后 VMCLEAR/VMXOFF、恢复 CR4；仅在该专用线程内短暂驻留根模式，不拦截系统进程，仅建议在支持 VT-x 且在 BIOS 开启 VT-x 的真机由管理员执行。'), style: TextStyle(fontSize: 12)),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(I18n.t('取消'))),
            FilledButton(onPressed: () => Navigator.pop(ctx, true), child: Text(I18n.t('确定'))),
          ],
        ),
      );
      if (confirm != true || !context.mounted) return;
    }
    if (act == 'pause') {
      final confirm = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(I18n.t('确认运行 PAUSE 退出拦截自检'), style: TextStyle(fontSize: 16)),
          content: Text(I18n.t('将在当前 CPU 真实执行 VMXON/VMPTRLD/VMLAUNCH，并在二级控制中启用 PAUSE exiting（二级控制 bit10）；客户机每轮顺序执行 PAUSE、PAUSE、VMCALL，每次 PAUSE 执行后触发 VM-exit（原因 40），处理函数校验客户机 RIP 并推进到下一指令、累计退出次数后 VMRESUME，VMCALL（原因 18）时校验每轮 2 次 PAUSE 退出并重置 GuestRIP/RSP，完成 16 轮共 32 次 PAUSE 退出后 VMCLEAR/VMXOFF、恢复 CR4；仅在该专用线程内短暂驻留根模式，不拦截系统进程，仅建议在支持 VT-x 且在 BIOS 开启 VT-x 的真机由管理员执行。'), style: TextStyle(fontSize: 12)),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(I18n.t('取消'))),
            FilledButton(onPressed: () => Navigator.pop(ctx, true), child: Text(I18n.t('确定'))),
          ],
        ),
      );
      if (confirm != true || !context.mounted) return;
    }
    if (act == 'mwait') {
      final confirm = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(I18n.t('确认运行 MWAIT 退出拦截自检'), style: TextStyle(fontSize: 16)),
          content: Text(I18n.t('将在当前 CPU 真实执行 VMXON/VMPTRLD/VMLAUNCH，并在主控中启用 MWAIT exiting（主控 bit10）；客户机每轮顺序执行 MWAIT、MWAIT、VMCALL，每次 MWAIT 执行后触发 VM-exit（原因 36），处理函数校验客户机 RIP 并推进到下一指令、累计退出次数后 VMRESUME，VMCALL（原因 18）时校验每轮 2 次 MWAIT 退出并重置 GuestRIP/RSP，完成 16 轮共 32 次 MWAIT 退出后 VMCLEAR/VMXOFF、恢复 CR4；仅在该专用线程内短暂驻留根模式，不拦截系统进程，仅建议在支持 VT-x 且在 BIOS 开启 VT-x 的真机由管理员执行。'), style: TextStyle(fontSize: 12)),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(I18n.t('取消'))),
            FilledButton(onPressed: () => Navigator.pop(ctx, true), child: Text(I18n.t('确定'))),
          ],
        ),
      );
      if (confirm != true || !context.mounted) return;
    }
    if (act == 'hlt') {
      final confirm = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(I18n.t('确认运行 HLT 退出拦截自检'), style: TextStyle(fontSize: 16)),
          content: Text(I18n.t('将在当前 CPU 真实执行 VMXON/VMPTRLD/VMLAUNCH，并在主控中启用 HLT exiting（主控 bit7）；客户机每轮顺序执行 HLT、HLT、VMCALL，每次 HLT 执行后触发 VM-exit（原因 12），处理函数校验客户机 RIP 并推进到下一指令、累计退出次数后 VMRESUME，VMCALL（原因 18）时校验每轮 2 次 HLT 退出并重置 GuestRIP/RSP，完成 16 轮共 32 次 HLT 退出后 VMCLEAR/VMXOFF、恢复 CR4；仅在该专用线程内短暂驻留根模式，不拦截系统进程，仅建议在支持 VT-x 且在 BIOS 开启 VT-x 的真机由管理员执行。'), style: TextStyle(fontSize: 12)),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(I18n.t('取消'))),
            FilledButton(onPressed: () => Navigator.pop(ctx, true), child: Text(I18n.t('确定'))),
          ],
        ),
      );
      if (confirm != true || !context.mounted) return;
    }
    if (act == 'rdtsc') {
      final confirm = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(I18n.t('确认运行 RDTSC 退出拦截与仿真自检'), style: TextStyle(fontSize: 16)),
          content: Text(I18n.t('将在当前 CPU 真实执行 VMXON/VMPTRLD/VMLAUNCH，并在主控中启用 RDTSC exiting（主控 bit12）；客户机每轮装载 RAX/RDX 初值后执行 RDTSC 触发 VM-exit（原因 16），处理函数校验客户机 RIP 与初值、将 EAX/EDX 仿真为 0x9ABCDEF0/0x12345678（RAX/RDX 高 32 位清零）并推进 RIP 后 VMRESUME；客户机把仿真值复制到 RBX/RSI、装载其余 13 个 GPR 标记后执行 VMCALL（原因 18），处理函数校验全部 15 个 GPR，完成 16 轮共 16 次 RDTSC 退出后 VMCLEAR/VMXOFF、恢复 CR4；仅在该专用线程内短暂驻留根模式，不拦截系统进程，仅建议在支持 VT-x 且在 BIOS 开启 VT-x 的真机由管理员执行。'), style: TextStyle(fontSize: 12)),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(I18n.t('取消'))),
            FilledButton(onPressed: () => Navigator.pop(ctx, true), child: Text(I18n.t('确定'))),
          ],
        ),
      );
      if (confirm != true || !context.mounted) return;
    }
    if (act == 'timer') {
      final confirm = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(I18n.t('确认运行 VMX 抢占定时器退出自检'), style: TextStyle(fontSize: 16)),
          content: Text(I18n.t('将在当前 CPU 真实执行 VMXON/VMPTRLD/VMLAUNCH，并在 Pin 主控中启用 VMX 抢占定时器（bit5）、向 VMCS 写入计数值 0x2000；客户机执行 jmp \$ 循环，每次抢占定时器到期触发 VM-exit（原因 52），处理函数校验退出 RIP 与 Pin 主控回读、重装计数值后 VMRESUME，累计 16 次退出后停止并 VMCLEAR/VMXOFF、恢复 CR4；仅在该专用线程内短暂驻留根模式，不拦截系统进程，仅建议在支持 VT-x 且在 BIOS 开启 VT-x 的真机由管理员执行。'), style: TextStyle(fontSize: 12)),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(I18n.t('取消'))),
            FilledButton(onPressed: () => Navigator.pop(ctx, true), child: Text(I18n.t('确定'))),
          ],
        ),
      );
      if (confirm != true || !context.mounted) return;
    }
    if (act == 'wbinvd') {
      final confirm = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(I18n.t('确认运行 WBINVD 退出拦截自检'), style: TextStyle(fontSize: 16)),
          content: Text(I18n.t('将在当前 CPU 真实执行 VMXON/VMPTRLD/VMLAUNCH，并在二级控制中启用 WBINVD exiting（bit6）；客户机每轮顺序执行 WBINVD、WBINVD、VMCALL，每条 WBINVD 触发 VM-exit（原因 54），处理函数校验退出 RIP 与二级控制回读并推进 RIP 后 VMRESUME，VMCALL（原因 18）校验轮次并重置 GuestRIP/GuestRSP，完成 16 轮共 32 次 WBINVD 退出后 VMCLEAR/VMXOFF、恢复 CR4；仅在该专用线程内短暂驻留根模式，不拦截系统进程，仅建议在支持 VT-x 且在 BIOS 开启 VT-x 的真机由管理员执行。'), style: TextStyle(fontSize: 12)),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(I18n.t('取消'))),
            FilledButton(onPressed: () => Navigator.pop(ctx, true), child: Text(I18n.t('确定'))),
          ],
        ),
      );
      if (confirm != true || !context.mounted) return;
    }
    if (act == 'xsetbv') {
      final confirm = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(I18n.t('确认运行 XSETBV 退出拦截自检'), style: TextStyle(fontSize: 16)),
          content: Text(I18n.t('将在当前 CPU 真实执行 VMXON/VMPTRLD/VMLAUNCH，并在主控中启用 XSETBV exiting（bit18）；客户机每轮顺序执行 XSETBV、XSETBV、VMCALL，每条 XSETBV 触发 VM-exit（原因 55），处理函数校验退出 RIP 与主控回读并推进 RIP 后 VMRESUME，VMCALL（原因 18）校验轮次并重置 GuestRIP/GuestRSP，完成 16 轮共 32 次 XSETBV 退出后 VMCLEAR/VMXOFF、恢复 CR4；仅在该专用线程内短暂驻留根模式，不拦截系统进程，仅建议在支持 VT-x 且在 BIOS 开启 VT-x 的真机由管理员执行。'), style: TextStyle(fontSize: 12)),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(I18n.t('取消'))),
            FilledButton(onPressed: () => Navigator.pop(ctx, true), child: Text(I18n.t('确定'))),
          ],
        ),
      );
      if (confirm != true || !context.mounted) return;
    }
    if (act == 'rdseed') {
      final confirm = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(I18n.t('确认运行 RDSEED 退出拦截自检'), style: TextStyle(fontSize: 16)),
          content: Text(I18n.t('将在当前 CPU 真实执行 VMXON/VMPTRLD/VMLAUNCH，并在二级控制中启用 RDSEED exiting（bit16）；客户机每轮顺序执行 RDSEED、RDSEED、VMCALL，每条 RDSEED 触发 VM-exit（原因 61），处理函数校验退出 RIP 与二级控制回读并推进 RIP 后 VMRESUME，VMCALL（原因 18）校验轮次并重置 GuestRIP/GuestRSP，完成 16 轮共 32 次 RDSEED 退出后 VMCLEAR/VMXOFF、恢复 CR4；仅在该专用线程内短暂驻留根模式，不拦截系统进程，仅建议在支持 VT-x 且在 BIOS 开启 VT-x 的真机由管理员执行。'), style: TextStyle(fontSize: 12)),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(I18n.t('取消'))),
            FilledButton(onPressed: () => Navigator.pop(ctx, true), child: Text(I18n.t('确定'))),
          ],
        ),
      );
      if (confirm != true || !context.mounted) return;
    }
    if (act == 'rdrand') {
      final confirm = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(I18n.t('确认运行 RDRAND 退出拦截自检'), style: TextStyle(fontSize: 16)),
          content: Text(I18n.t('将在当前 CPU 真实执行 VMXON/VMPTRLD/VMLAUNCH，并在二级控制中启用 RDRAND exiting（bit11）；客户机每轮顺序执行 RDRAND、RDRAND、VMCALL，每条 RDRAND 触发 VM-exit（原因 57），处理函数校验退出 RIP 与二级控制回读并推进 RIP 后 VMRESUME，VMCALL（原因 18）校验轮次并重置 GuestRIP/GuestRSP，完成 16 轮共 32 次 RDRAND 退出后 VMCLEAR/VMXOFF、恢复 CR4；仅在该专用线程内短暂驻留根模式，不拦截系统进程，仅建议在支持 VT-x 且在 BIOS 开启 VT-x 的真机由管理员执行。'), style: TextStyle(fontSize: 12)),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(I18n.t('取消'))),
            FilledButton(onPressed: () => Navigator.pop(ctx, true), child: Text(I18n.t('确定'))),
          ],
        ),
      );
      if (confirm != true || !context.mounted) return;
    }
    if (act == 'rdtscp') {
      final confirm = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(I18n.t('确认运行 RDTSCP 退出拦截自检'), style: TextStyle(fontSize: 16)),
          content: Text(I18n.t('将在当前 CPU 真实执行 VMXON/VMPTRLD/VMLAUNCH，并在二级控制中启用 RDTSCP exiting（bit3）；客户机每轮顺序执行 RDTSCP、RDTSCP、VMCALL，每条 RDTSCP 触发 VM-exit（原因 51），处理函数校验退出 RIP 与二级控制回读并推进 RIP 后 VMRESUME，VMCALL（原因 18）校验轮次并重置 GuestRIP/GuestRSP，完成 16 轮共 32 次 RDTSCP 退出后 VMCLEAR/VMXOFF、恢复 CR4；仅在该专用线程内短暂驻留根模式，不拦截系统进程，仅建议在支持 VT-x 且在 BIOS 开启 VT-x 的真机由管理员执行。'), style: TextStyle(fontSize: 12)),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(I18n.t('取消'))),
            FilledButton(onPressed: () => Navigator.pop(ctx, true), child: Text(I18n.t('确定'))),
          ],
        ),
      );
      if (confirm != true || !context.mounted) return;
    }
    if (act == 'invpcid') {
      final confirm = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(I18n.t('确认运行 INVPCID 退出拦截自检'), style: TextStyle(fontSize: 16)),
          content: Text(I18n.t('将在当前 CPU 真实执行 VMXON/VMPTRLD/VMLAUNCH，并在二级控制中启用 INVPCID exiting（bit12）；客户机每轮先清零 EAX 并把 RBX 指向 0x402000 描述符，再顺序执行 INVPCID、INVPCID、VMCALL，每条 INVPCID 触发 VM-exit（原因 58），处理函数校验退出 RIP 与二级控制回读并推进 RIP 后 VMRESUME，VMCALL（原因 18）校验轮次并重置 GuestRIP/GuestRSP，完成 16 轮共 32 次 INVPCID 退出后 VMCLEAR/VMXOFF、恢复 CR4；仅在该专用线程内短暂驻留根模式，不拦截系统进程，仅建议在支持 VT-x 且在 BIOS 开启 VT-x 的真机由管理员执行。'), style: TextStyle(fontSize: 12)),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(I18n.t('取消'))),
            FilledButton(onPressed: () => Navigator.pop(ctx, true), child: Text(I18n.t('确定'))),
          ],
        ),
      );
      if (confirm != true || !context.mounted) return;
    }
    if (act == 'rdpmc') {
      final confirm = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(I18n.t('确认运行 RDPMC 退出拦截自检'), style: TextStyle(fontSize: 16)),
          content: Text(I18n.t('将在当前 CPU 真实执行 VMXON/VMPTRLD/VMLAUNCH，并在主控中启用 RDPMC exiting（bit11）；客户机每轮顺序执行 RDPMC、RDPMC、VMCALL，每条 RDPMC 触发 VM-exit（原因 15），处理函数校验退出 RIP 与主控回读并推进 RIP 后 VMRESUME，VMCALL（原因 18）校验轮次并重置 GuestRIP/GuestRSP，完成 16 轮共 32 次 RDPMC 退出后 VMCLEAR/VMXOFF、恢复 CR4；仅在该专用线程内短暂驻留根模式，不拦截系统进程，仅建议在支持 VT-x 且在 BIOS 开启 VT-x 的真机由管理员执行。'), style: TextStyle(fontSize: 12)),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(I18n.t('取消'))),
            FilledButton(onPressed: () => Navigator.pop(ctx, true), child: Text(I18n.t('确定'))),
          ],
        ),
      );
      if (confirm != true || !context.mounted) return;
    }
    if (act == 'monitor') {
      final confirm = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(I18n.t('确认运行 MONITOR 退出拦截自检'), style: TextStyle(fontSize: 16)),
          content: Text(I18n.t('将在当前 CPU 真实执行 VMXON/VMPTRLD/VMLAUNCH，并在主控中启用 MONITOR exiting（bit29）；客户机每轮先装载 EAX=0x402000、清零 ECX 与 EDX，再顺序执行 MONITOR、MONITOR、VMCALL，每条 MONITOR 触发 VM-exit（原因 39），处理函数校验退出 RIP 与主控回读并推进 RIP 后 VMRESUME，VMCALL（原因 18）校验轮次并重置 GuestRIP/GuestRSP，完成 16 轮共 32 次 MONITOR 退出后 VMCLEAR/VMXOFF、恢复 CR4；仅在该专用线程内短暂驻留根模式，不拦截系统进程，仅建议在支持 VT-x 且在 BIOS 开启 VT-x 的真机由管理员执行。'), style: TextStyle(fontSize: 12)),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(I18n.t('取消'))),
            FilledButton(onPressed: () => Navigator.pop(ctx, true), child: Text(I18n.t('确定'))),
          ],
        ),
      );
      if (confirm != true || !context.mounted) return;
    }
    if (act == 'invlpg') {
      final confirm = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(I18n.t('确认运行 INVLPG 退出拦截自检'), style: TextStyle(fontSize: 16)),
          content: Text(I18n.t('将在当前 CPU 真实执行 VMXON/VMPTRLD/VMLAUNCH，并在主控中启用 INVLPG exiting（bit9）；客户机每轮先执行 mov eax,0x400000，再顺序执行 INVLPG、INVLPG、VMCALL，每条 INVLPG 触发 VM-exit（原因 14），处理函数校验退出 RIP 与主控回读并推进 RIP 后 VMRESUME，VMCALL（原因 18）校验轮次并重置 GuestRIP/GuestRSP，完成 16 轮共 32 次 INVLPG 退出后 VMCLEAR/VMXOFF、恢复 CR4；仅在该专用线程内短暂驻留根模式，不拦截系统进程，仅建议在支持 VT-x 且在 BIOS 开启 VT-x 的真机由管理员执行。'), style: TextStyle(fontSize: 12)),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(I18n.t('取消'))),
            FilledButton(onPressed: () => Navigator.pop(ctx, true), child: Text(I18n.t('确定'))),
          ],
        ),
      );
      if (confirm != true || !context.mounted) return;
    }
    if (act == 'sgdt') {
      final confirm = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(I18n.t('确认运行 SGDT 退出拦截自检'), style: TextStyle(fontSize: 16)),
          content: Text(I18n.t('将在当前 CPU 真实执行 VMXON/VMPTRLD/VMLAUNCH，并在二级控制中启用描述符表退出（bit2）；客户机每轮先执行 mov eax,0x402000，再顺序执行 SGDT [rax]、SGDT [rax]、VMCALL，每条 SGDT 触发 VM-exit（原因 46），处理函数校验退出 RIP 与二级控制回读并推进 RIP 后 VMRESUME，VMCALL（原因 18）校验轮次并重置 GuestRIP/GuestRSP，完成 16 轮共 32 次 SGDT 退出后 VMCLEAR/VMXOFF、恢复 CR4；仅在该专用线程内短暂驻留根模式，不拦截系统进程，仅建议在支持 VT-x 且在 BIOS 开启 VT-x 的真机由管理员执行。'), style: TextStyle(fontSize: 12)),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(I18n.t('取消'))),
            FilledButton(onPressed: () => Navigator.pop(ctx, true), child: Text(I18n.t('确定'))),
          ],
        ),
      );
      if (confirm != true || !context.mounted) return;
    }
    if (act == 'movdr') {
      final confirm = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(I18n.t('确认运行 MOV-DR 退出拦截自检'), style: TextStyle(fontSize: 16)),
          content: Text(I18n.t('将在当前 CPU 真实执行 VMXON/VMPTRLD/VMLAUNCH，并在主控中启用 MOV DR exiting（bit23）；客户机每轮执行 mov rax,dr0（0F 21 C0）两次并 VMCALL，每条 MOV DR 触发 VM-exit（原因 29），处理函数校验退出 RIP 与主控回读并推进 RIP 后 VMRESUME，VMCALL（原因 18）校验轮次并重置 GuestRIP/GuestRSP，完成 16 轮共 32 次 MOVDR 退出后 VMCLEAR/VMXOFF、恢复 CR4；仅在该专用线程内短暂驻留根模式，不拦截系统进程，仅建议在支持 VT-x 且在 BIOS 开启 VT-x 的真机由管理员执行。'), style: TextStyle(fontSize: 12)),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(I18n.t('取消'))),
            FilledButton(onPressed: () => Navigator.pop(ctx, true), child: Text(I18n.t('确定'))),
          ],
        ),
      );
      if (confirm != true || !context.mounted) return;
    }
    if (act == 'mtf') {
      final confirm = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(I18n.t('确认运行 MTF 单步执行自检'), style: TextStyle(fontSize: 16)),
          content: Text(I18n.t('将在当前 CPU 真实执行 VMXON/VMPTRLD/VMLAUNCH，并在主控中启用监控陷阱标志（MTF，主控 bit27）；客户机每轮顺序执行 NOP、inc qword ptr [0x402800]、NOP、NOP、VMCALL，每条指令后由 MTF 触发 VM-exit（原因 37），处理函数校验退出的客户机 RIP 与内存计数、清除并回读 MTF 位后重新启用 VMRESUME，VMCALL（原因 18）时校验计数并进入下一轮，完成 16 轮后 VMCLEAR/VMXOFF、恢复 CR4；仅在该专用线程内短暂驻留根模式，不拦截系统进程，仅建议在支持 VT-x 且在 BIOS 开启 VT-x 的真机由管理员执行。'), style: TextStyle(fontSize: 12)),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(I18n.t('取消'))),
            FilledButton(onPressed: () => Navigator.pop(ctx, true), child: Text(I18n.t('确定'))),
          ],
        ),
      );
      if (confirm != true || !context.mounted) return;
    }
    final r = await Native.hvmDriverAsync(act);
    if (!context.mounted) return;
    _toolsAlert(context, Icons.memory_rounded, I18n.t('HVM 内核能力探测（阶段二十七）'), r['message']?.toString() ?? I18n.t('操作完成'));
  }

  Future<void> _netBlock(BuildContext context) async {
    final ctrl = TextEditingController();
    final act = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(I18n.t('网络访问拦截（WFP / Windows 防火墙）'), style: TextStyle(fontSize: 16)),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(I18n.t('输入要拦截的 exe 完整路径或远程 IP 地址；规则为出站阻止、全部网络配置文件生效。'), style: TextStyle(fontSize: 12)),
            const SizedBox(height: 8),
            TextField(controller: ctrl, decoration: InputDecoration(hintText: I18n.t('C:\\Program Files\\App\\app.exe 或 1.2.3.4'), isDense: true),
            ),
          ],
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, 'cancel'), child: Text(I18n.t('取消'))),
          TextButton(onPressed: () => Navigator.pop(ctx, 'unblock'), child: Text(I18n.t('解除拦截'))),
          FilledButton(onPressed: () => Navigator.pop(ctx, 'block'), child: Text(I18n.t('添加拦截'))),
        ],
      ),
    );
    final target = ctrl.text.trim();
    ctrl.dispose();
    if (act == null || act == 'cancel' || target.isEmpty || !context.mounted) return;
    final r = await Native.netBlockAsync(jsonEncode({'action': act, 'target': target}));
    if (!context.mounted) return;
    final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? {};
    _toolsAlert(context, Icons.security_rounded, I18n.t('网络访问拦截'),
        r['success'] == true ? I18n.ts('{msg}\n规则名：{name}\n类型：{kind}', {'msg': '${r['message'] ?? ''}', 'name': '${d['name'] ?? '-'}', 'kind': d['kind'] == 'ip' ? I18n.t('IP 地址') : I18n.t('程序路径')}) : (r['message']?.toString() ?? I18n.t('操作失败')));
  }

  /// 动态资源最大级压缩
  Future<void> _resourceOptimize(BuildContext context) async {
    final r = await Native.resourceOptimizeAsync();
    if (!context.mounted) return;
    final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? <String, dynamic>{};
    final body = StringBuffer()
      ..writeln(I18n.ts('可用内存：{before} MB → {after} MB', {'before': '${d['free_mb_before'] ?? '-'}', 'after': '${d['free_mb_after'] ?? '-'}'}))
      ..writeln(I18n.ts('释放内存：{v} MB', {'v': '${d['mem_freed_mb'] ?? '-'}'}))
      ..writeln(I18n.ts('压缩工作集进程：{v}', {'v': '${d['trimmed_processes'] ?? '-'}'}))
      ..writeln(I18n.ts('清理临时文件：{v} MB', {'v': '${((d['temp_freed_bytes'] as num?)?.toDouble() ?? 0) / 1048576}'}))
      ..writeln(I18n.ts('逻辑处理器：{cpus} · 亲和性：{aff}', {'cpus': '${d['logical_cpus'] ?? '-'}', 'aff': '${d['affinity'] ?? '-'}'}))
      ..writeln(I18n.ts('后台优先级：{v}', {'v': '${d['priority'] ?? '-'}'}));
    await showDialog<void>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.compress_rounded,
        title: I18n.t('QW 安全电脑管家 · 资源压缩'),
        body: I18n.t('一次性压工作集、清临时文件、降低优先级并绑全核。'),
        okText: I18n.t('知道了'),
        child: SelectableText(body.toString(), style: const TextStyle(fontSize: 12, height: 1.6)),
      ),
    );
  }

  /// 多 CPU 调度
  Future<void> _multiCpu(BuildContext context) async {
    final r = await Native.multiCpuAsync();
    if (!context.mounted) return;
    final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? <String, dynamic>{};
    final body = I18n.ts('逻辑处理器：{cpus}\n亲和性已应用：{applied}\n模式：{mode}', {'cpus': '${d['logical_cpus'] ?? '-'}', 'applied': d['affinity_set'] == true ? I18n.t('是') : I18n.t('否'), 'mode': '${d['mode'] ?? '-'}'});
    await showDialog<void>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.hub_rounded,
        title: I18n.t('QW 安全电脑管家 · 多核调度'),
        body: I18n.t('把当前进程调度绑到全部逻辑处理器，扫描引擎按逻辑核数并行。'),
        okText: I18n.t('知道了'),
        child: SelectableText(body, style: const TextStyle(fontSize: 12, height: 1.6)),
      ),
    );
  }

  /// CPU 指令集：厂商、家族/型号/步进、当前主频、支持哪些扩展指令
  Future<void> _cpuFeatures(BuildContext context) async {
    final r = await Native.cpuFeaturesAsync();
    if (!context.mounted) return;
    final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? <String, dynamic>{};
    final flags = (d['flags'] as List?)?.map((e) => e.toString()).toList() ?? <String>[];
    final body = StringBuffer()
      ..writeln(I18n.ts('厂商：{v}', {'v': '${d['vendor'] ?? '-'}'}))
      ..writeln(I18n.ts('型号：{v}', {'v': '${d['brand'] ?? '-'}'}))
      ..writeln(I18n.ts('家族 / 型号 / 步进：{family} / {model} / {stepping}', {'family': '${d['family'] ?? '-'}', 'model': '${d['model'] ?? '-'}', 'stepping': '${d['stepping'] ?? '-'}'}))
      ..writeln(I18n.ts('当前主频：{v} MHz', {'v': '${d['mhz_now'] ?? 0}'}))
      ..writeln(I18n.ts('CPUID 最大叶：{v}', {'v': '${d['max_leaf'] ?? '-'}'}))
      ..writeln()
      ..writeln(I18n.ts('指令集（共 {n} 项）', {'n': '${flags.length}'}))
      ..writeln(flags.isEmpty ? '  ${I18n.t('未读到')}' : '  ${flags.join(' · ')}');
    await showDialog<void>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.developer_mode_rounded,
        title: I18n.t('QW 安全电脑管家 · CPU 指令集'),
        body: I18n.t('直接读 CPUID，不改系统、不装驱动。'),
        okText: I18n.t('知道了'),
        child: SelectableText(
          body.toString(),
          style: const TextStyle(fontSize: 12, height: 1.6),
        ),
      ),
    );
  }

  /// CPU 跑分：单核 / 多核跑一遍，把分数和并行加速比摆出来
  Future<void> _cpuBench(BuildContext context) async {
    final r = await Native.cpuBenchAsync();
    if (!context.mounted) return;
    final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? <String, dynamic>{};
    final threads = d['threads'] ?? '?';
    final single = d['single_score'] ?? '-';
    final multi = d['multi_score'] ?? '-';
    final scaling = d['scaling'] ?? '-';
    final body = StringBuffer()
      ..writeln(I18n.ts('逻辑处理器：{v}', {'v': '$threads'}))
      ..writeln(I18n.ts('单核分数：{v}', {'v': '$single'}))
      ..writeln(I18n.ts('多核分数：{v}', {'v': '$multi'}))
      ..writeln(I18n.ts('并行加速比：{scaling}（越接近 {threads} 越说明多核没被限死）', {'scaling': '$scaling', 'threads': '$threads'}))
      ..writeln(I18n.ts('单核耗时：{v} ms', {'v': '${d['single_ms']}'}))
      ..writeln(I18n.ts('多核耗时：{v} ms', {'v': '${d['multi_ms']}'}))
      ..writeln()
      ..writeln(I18n.t('跑的是固定整数负载，同一台机器重复跑误差很小。'));
    await showDialog<void>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.speed_rounded,
        title: I18n.t('QW 安全电脑管家 · CPU 跑分'),
        body: I18n.t('固定整数负载基准，只跑一次性计算，不改系统。'),
        okText: I18n.t('知道了'),
        child: SelectableText(
          body.toString(),
          style: const TextStyle(fontSize: 12, height: 1.6),
        ),
      ),
    );
  }

  /// 网络连接详情：只读展示 TCP/UDP 监听与已建立连接及所属进程。
  Future<void> _netConnections(BuildContext context) async {
    final r = await Native.networkConnectionsAsync();
    if (!context.mounted) return;
    if (r['success'] != true || r['data'] is! Map) {
      _toolsAlert(
        context,
        Icons.lan_rounded,
        I18n.t('网络连接详情'),
        r['message']?.toString() ?? I18n.t('读取失败'),
      );
      return;
    }
    final d = (r['data'] as Map).cast<String, dynamic>();
    final items = ((d['items'] as List?) ?? const [])
        .map((e) => (e as Map).cast<String, dynamic>())
        .toList();
    final sb = StringBuffer();
    sb.writeln(I18n.ts('共 {total} 个连接：监听 {listen}，已建立 {est}', {
      'total': '${d['total'] ?? items.length}',
      'listen': '${d['listening'] ?? 0}',
      'est': '${d['established'] ?? 0}',
    }));
    if (items.isEmpty) {
      sb.writeln(I18n.t('未发现网络连接'));
    }
    for (final c in items.take(200)) {
      final pid = c['pid'];
      final proc = (c['process'] ?? '').toString();
      final owner = (pid is num && pid > 0)
          ? 'PID $pid${proc.isNotEmpty ? ' · $proc' : ''}'
          : (proc.isNotEmpty ? proc : 'PID -');
      sb.writeln(
          '${c['proto']}  ${c['local']}  →  ${c['remote']}  [${c['state']}]  $owner');
    }
    final total = (d['total'] as num?)?.toInt() ?? items.length;
    if (d['truncated'] == true || total > 200) {
      sb.writeln(I18n.ts('仅显示前 {n} 条', {'n': '200'}));
    }
    await showDialog<void>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.lan_rounded,
        title: I18n.ts('QW 安全电脑管家 · {title}', {'title': I18n.t('网络连接详情')}),
        body: I18n.t('只读检测，不会修改系统。'),
        okText: I18n.t('知道了'),
        child: Container(
          width: double.infinity,
          constraints: const BoxConstraints(maxHeight: 420),
          padding: const EdgeInsets.all(10),
          decoration: BoxDecoration(
            borderRadius: BorderRadius.circular(12),
            color: Theme.of(context).brightness == Brightness.dark
                ? Colors.white.withOpacity(0.05)
                : Colors.black.withOpacity(0.04),
          ),
          child: SingleChildScrollView(
            child: SelectableText(
              sb.toString(),
              style: const TextStyle(
                fontSize: 11,
                height: 1.5,
                fontFamily: 'Consolas',
              ),
            ),
          ),
        ),
      ),
    );
  }


  /// 启动项管理：列出全部启动项；当前用户可控项支持可逆禁用/启用。
  Future<void> _startupManager(BuildContext context) async {
    final r = await Native.persistenceScanAsync();
    if (!context.mounted) return;
    if (r['success'] != true || r['data'] is! Map) {
      _toolsAlert(context, Icons.toggle_on_rounded, I18n.t('启动项管理'),
          r['message']?.toString() ?? I18n.t('读取失败'));
      return;
    }
    var data = (r['data'] as Map).cast<String, dynamic>();
    var busy = false;
    var hint = '';
    await showDialog<void>(
      context: context,
      builder: (ctx) => StatefulBuilder(builder: (ctx, setS) {
        final items = ((data['items'] as List?) ?? const [])
            .map((e) => (e as Map).cast<String, dynamic>())
            .toList();
        Color riskColor(String risk) => risk == 'high'
            ? const Color(0xFFFF453A)
            : risk == 'medium'
                ? const Color(0xFFFF9F0A)
                : const Color(0xFF30D158);
        String riskText(String risk) => risk == 'high'
            ? I18n.t('高风险')
            : risk == 'medium'
                ? I18n.t('中风险')
                : I18n.t('低风险');
        Future<void> toggleOne(Map<String, dynamic> it) async {
          final id = it['id']?.toString() ?? '';
          final enable = it['enabled'] != true;
          if (id.isEmpty || busy) return;
          setS(() {
            busy = true;
            hint = '';
          });
          final res = await Native.persistenceToggleAsync(id, enable);
          if (!ctx.mounted) return;
          if (res['success'] == true && res['data'] is Map) {
            data = (res['data'] as Map).cast<String, dynamic>();
            hint = res['message']?.toString() ?? '';
          } else {
            hint = res['message']?.toString() ?? I18n.t('操作失败');
          }
          if (ctx.mounted) setS(() => busy = false);
        }

        return QDialog(
          icon: Icons.toggle_on_rounded,
          title: I18n.ts('QW 安全电脑管家 · {title}', {'title': I18n.t('启动项管理')}),
          body: I18n.t('只读扫描；仅当前用户可控项支持可逆禁用/启用，系统级项只展示。'),
          okText: I18n.t('关闭'),
          child: SizedBox(
            width: 350,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  I18n.ts('共 {total} 项：高风险 {high}，中风险 {medium}，已禁用 {disabled}，可管理 {manageable}', {
                    'total': '${data['total'] ?? items.length}',
                    'high': '${data['high'] ?? 0}',
                    'medium': '${data['medium'] ?? 0}',
                    'disabled': '${data['disabled'] ?? 0}',
                    'manageable': '${data['manageable'] ?? 0}',
                  }),
                  style: const TextStyle(fontSize: 11.5),
                ),
                if (busy) const Padding(
                  padding: EdgeInsets.only(top: 6),
                  child: LinearProgressIndicator(minHeight: 2),
                ),
                if (hint.isNotEmpty)
                  Padding(
                    padding: const EdgeInsets.only(top: 4),
                    child: Text(hint, style: const TextStyle(fontSize: 11, color: Color(0xFF2F7BFF))),
                  ),
                const SizedBox(height: 6),
                SizedBox(
                  height: 350,
                  child: items.isEmpty
                      ? Center(child: Text(I18n.t('没有发现启动项')))
                      : ListView.separated(
                          itemCount: items.length,
                          separatorBuilder: (_, __) => Divider(height: 10, color: Colors.black.withOpacity(0.06)),
                          itemBuilder: (_, i) {
                            final it = items[i];
                            final risk = it['risk']?.toString() ?? 'low';
                            final rc = riskColor(risk);
                            final reasons = ((it['reasons'] as List?) ?? const [])
                                .map((e) => e.toString())
                                .join('；');
                            final target = (it['path'] ?? it['command'] ?? '').toString();
                            return Row(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Expanded(
                                  child: Column(
                                    crossAxisAlignment: CrossAxisAlignment.start,
                                    children: [
                                      Wrap(
                                        spacing: 6,
                                        runSpacing: 4,
                                        crossAxisAlignment: WrapCrossAlignment.center,
                                        children: [
                                          Text(
                                            it['name']?.toString() ?? '',
                                            style: const TextStyle(fontSize: 12.5, fontWeight: FontWeight.w600),
                                          ),
                                          Container(
                                            padding: const EdgeInsets.symmetric(horizontal: 5, vertical: 1),
                                            decoration: BoxDecoration(
                                              color: rc.withOpacity(0.14),
                                              borderRadius: BorderRadius.circular(5),
                                            ),
                                            child: Text(riskText(risk), style: TextStyle(fontSize: 9.5, color: rc)),
                                          ),
                                          if (it['enabled'] != true)
                                            Container(
                                              padding: const EdgeInsets.symmetric(horizontal: 5, vertical: 1),
                                              decoration: BoxDecoration(
                                                color: Colors.grey.withOpacity(0.16),
                                                borderRadius: BorderRadius.circular(5),
                                              ),
                                              child: Text(I18n.t('已禁用'), style: const TextStyle(fontSize: 9.5)),
                                            ),
                                          Text(
                                            I18n.ts('来源：{source}', {'source': it['source']?.toString() ?? '-'}),
                                            style: TextStyle(fontSize: 10, color: Colors.grey.shade600),
                                          ),
                                        ],
                                      ),
                                      const SizedBox(height: 2),
                                      Text(
                                        target,
                                        maxLines: 2,
                                        overflow: TextOverflow.ellipsis,
                                        style: TextStyle(fontSize: 10.5, color: Colors.grey.shade700),
                                      ),
                                      if (reasons.isNotEmpty)
                                        Text(
                                          reasons,
                                          maxLines: 2,
                                          overflow: TextOverflow.ellipsis,
                                          style: const TextStyle(fontSize: 10, color: Color(0xFFFF9F0A)),
                                        ),
                                    ],
                                  ),
                                ),
                                if (it['manageable'] == true)
                                  Switch.adaptive(
                                    value: it['enabled'] == true,
                                    onChanged: busy ? null : (_) => toggleOne(it),
                                  )
                                else
                                  Padding(
                                    padding: const EdgeInsets.only(top: 8, left: 6),
                                    child: Text(I18n.t('只读'),
                                        style: TextStyle(fontSize: 10, color: Colors.grey.shade500)),
                                  ),
                              ],
                            );
                          },
                        ),
                ),
              ],
            ),
          ),
        );
      }),
    );
  }

  /// 进程管理：列表 + 搜索 + 刷新 + 结束进程。
  Future<void> _processManager(BuildContext context) async {
    final r = await Native.processListAsync();
    if (!context.mounted) return;
    if (r['success'] != true || r['data'] is! Map) {
      _toolsAlert(context, Icons.bar_chart_rounded, I18n.t('进程管理'),
          r['message']?.toString() ?? I18n.t('读取失败'));
      return;
    }
    var data = (r['data'] as Map).cast<String, dynamic>();
    var loading = false;
    var hint = '';
    final kw = TextEditingController();
    await showDialog<void>(
      context: context,
      builder: (ctx) => StatefulBuilder(builder: (ctx, setS) {
        Future<void> reload() async {
          setS(() {
            loading = true;
            hint = '';
          });
          final res = await Native.processListAsync();
          if (!ctx.mounted) return;
          if (res['success'] == true && res['data'] is Map) {
            data = (res['data'] as Map).cast<String, dynamic>();
          } else {
            hint = res['message']?.toString() ?? I18n.t('读取失败');
          }
          if (ctx.mounted) setS(() => loading = false);
        }

        Future<void> killOne(Map<String, dynamic> it) async {
          final pid = (it['pid'] as num?)?.toInt() ?? 0;
          final name = it['name']?.toString() ?? '';
          if (pid <= 0 || loading) return;
          final sure = await showDialog<bool>(
            context: ctx,
            builder: (_) => QDialog(
              icon: Icons.warning_amber_rounded,
              title: I18n.ts('结束进程：{name}？', {'name': name}),
              body: I18n.ts('PID {pid}。结束进程可能丢失未保存的数据，确认继续吗？', {'pid': '$pid'}),
              okText: I18n.t('结束进程'),
              cancelText: I18n.t('取消'),
            ),
          );
          if (sure != true || !ctx.mounted) return;
          setS(() => loading = true);
          final res = await Native.processKillAsync(pid);
          if (!ctx.mounted) return;
          if (res['success'] != true) {
            hint = res['message']?.toString() ?? I18n.t('操作失败');
            setS(() => loading = false);
            return;
          }
          await reload();
        }

        final query = kw.text.trim().toLowerCase();
        final all = ((data['items'] as List?) ?? const [])
            .map((e) => (e as Map).cast<String, dynamic>())
            .toList();
        final items = query.isEmpty
            ? all
            : all.where((it) {
                final hay = '${it['name']} ${it['exe']} ${it['command']} ${it['pid']}'.toLowerCase();
                return hay.contains(query);
              }).toList();
        return QDialog(
          icon: Icons.bar_chart_rounded,
          title: I18n.ts('QW 安全电脑管家 · {title}', {'title': I18n.t('进程管理')}),
          body: I18n.ts('共 {total} 个进程，CPU {cpu} 核，内存 {used}/{totalMem} MB（点击刷新重新采样）。', {
            'total': '${data['total'] ?? all.length}',
            'cpu': '${data['cpu_count'] ?? '-'}',
            'used': '${data['memory_used_mb'] ?? '-'}',
            'totalMem': '${data['memory_total_mb'] ?? '-'}',
          }),
          okText: I18n.t('关闭'),
          child: SizedBox(
            width: 360,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: kw,
                        onChanged: (_) => setS(() {}),
                        decoration: InputDecoration(
                          hintText: I18n.t('搜索进程名、PID 或路径'),
                          isDense: true,
                          prefixIcon: const Icon(Icons.search_rounded, size: 18),
                        ),
                      ),
                    ),
                    const SizedBox(width: 6),
                    IconButton(
                      tooltip: I18n.t('刷新'),
                      onPressed: loading ? null : reload,
                      icon: const Icon(Icons.refresh_rounded, size: 19),
                    ),
                  ],
                ),
                if (loading) const Padding(
                  padding: EdgeInsets.only(top: 6),
                  child: LinearProgressIndicator(minHeight: 2),
                ),
                if (hint.isNotEmpty)
                  Padding(
                    padding: const EdgeInsets.only(top: 4),
                    child: Text(hint, style: const TextStyle(fontSize: 11, color: Color(0xFFFF453A))),
                  ),
                const SizedBox(height: 4),
                SizedBox(
                  height: 360,
                  child: items.isEmpty
                      ? Center(child: Text(I18n.t('没有匹配的进程')))
                      : ListView.separated(
                          itemCount: items.length,
                          separatorBuilder: (_, __) => Divider(height: 8, color: Colors.black.withOpacity(0.06)),
                          itemBuilder: (_, i) {
                            final it = items[i];
                            final protected = it['protected'] == true;
                            final cmd = (it['command'] ?? '').toString();
                            return Row(
                              children: [
                                Expanded(
                                  child: Column(
                                    crossAxisAlignment: CrossAxisAlignment.start,
                                    children: [
                                      Text('${it['name']}  ·  PID ${it['pid']}',
                                          maxLines: 1,
                                          overflow: TextOverflow.ellipsis,
                                          style: const TextStyle(fontSize: 12.5, fontWeight: FontWeight.w600)),
                                      Text(
                                        'CPU ${it['cpu']}% · ${it['memory_mb']} MB${cmd.isNotEmpty ? ' · $cmd' : ''}',
                                        maxLines: 2,
                                        overflow: TextOverflow.ellipsis,
                                        style: TextStyle(fontSize: 10.5, color: Colors.grey.shade700),
                                      ),
                                    ],
                                  ),
                                ),
                                if (protected)
                                  Padding(
                                    padding: const EdgeInsets.only(left: 6),
                                    child: Text(I18n.t('受保护'),
                                        style: TextStyle(fontSize: 10, color: Colors.grey.shade500)),
                                  )
                                else
                                  TextButton(
                                    onPressed: loading ? null : () => killOne(it),
                                    style: TextButton.styleFrom(
                                      visualDensity: VisualDensity.compact,
                                      foregroundColor: const Color(0xFFFF453A),
                                    ),
                                    child: Text(I18n.t('结束进程'), style: const TextStyle(fontSize: 11)),
                                  ),
                              ],
                            );
                          },
                        ),
                ),
              ],
            ),
          ),
        );
      }),
    );
    kw.dispose();
  }

  /// 磁盘分析：卷容量 + 顶层目录占用（可下钻）+ 大文件。
  Future<void> _diskAnalyzer(BuildContext context) async {
    final home = Platform.environment['HOME'] ??
        Platform.environment['USERPROFILE'] ??
        '';
    final ctl = TextEditingController(text: home);
    Map<String, dynamic>? data;
    var loading = false;
    var hint = '';
    await showDialog<void>(
      context: context,
      builder: (ctx) => StatefulBuilder(builder: (ctx, setS) {
        Future<void> run() async {
          if (loading) return;
          final path = ctl.text.trim();
          if (path.isEmpty) {
            setS(() => hint = I18n.t('请输入目录路径'));
            return;
          }
          setS(() {
            loading = true;
            hint = '';
          });
          final res = await Native.diskAnalyzeAsync(path);
          if (!ctx.mounted) return;
          if (res['success'] == true && res['data'] is Map) {
            data = (res['data'] as Map).cast<String, dynamic>();
          } else {
            hint = res['message']?.toString() ?? I18n.t('读取失败');
          }
          if (ctx.mounted) setS(() => loading = false);
        }

        final d = data;
        final volumes = ((d?['volumes'] as List?) ?? const [])
            .map((e) => (e as Map).cast<String, dynamic>())
            .toList();
        final entries = ((d?['entries'] as List?) ?? const [])
            .map((e) => (e as Map).cast<String, dynamic>())
            .toList();
        final large = ((d?['large_files'] as List?) ?? const [])
            .map((e) => (e as Map).cast<String, dynamic>())
            .toList();
        return QDialog(
          icon: Icons.pie_chart_rounded,
          title: I18n.ts('QW 安全电脑管家 · {title}', {'title': I18n.t('磁盘分析')}),
          body: I18n.t('选择目录查看一级条目占用（点击目录可下钻）；大文件仅展示不删除。'),
          okText: I18n.t('关闭'),
          child: SizedBox(
            width: 360,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: ctl,
                        decoration: InputDecoration(
                          hintText: I18n.t('目录路径，例如 /home 或 C:\\Users'),
                          isDense: true,
                        ),
                      ),
                    ),
                    const SizedBox(width: 6),
                    FilledButton(
                      onPressed: loading ? null : run,
                      child: Text(I18n.t('分析'), style: const TextStyle(fontSize: 12)),
                    ),
                  ],
                ),
                if (loading) const Padding(
                  padding: EdgeInsets.only(top: 6),
                  child: LinearProgressIndicator(minHeight: 2),
                ),
                if (hint.isNotEmpty)
                  Padding(
                    padding: const EdgeInsets.only(top: 4),
                    child: Text(hint, style: const TextStyle(fontSize: 11, color: Color(0xFFFF453A))),
                  ),
                const SizedBox(height: 6),
                SizedBox(
                  height: 360,
                  child: d == null
                      ? Center(child: Text(I18n.t('选择目录后开始分析')))
                      : SingleChildScrollView(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(I18n.ts('总计：{size} · {files} 个文件', {
                                'size': _size((d['total_bytes'] as num?) ?? 0),
                                'files': '${d['total_files'] ?? 0}',
                              }), style: const TextStyle(fontSize: 11.5, fontWeight: FontWeight.w600)),
                              if (volumes.isNotEmpty) ...[
                                const SizedBox(height: 6),
                                Text(I18n.t('磁盘卷'), style: const TextStyle(fontSize: 11, fontWeight: FontWeight.w600)),
                                for (final v in volumes.take(6))
                                  Text(
                                    '· ${v['mount']}  ${_size((v['used_bytes'] as num?) ?? 0)} / ${_size((v['total_bytes'] as num?) ?? 0)}（${v['percent']}%）',
                                    style: TextStyle(fontSize: 10.5, color: Colors.grey.shade700),
                                  ),
                              ],
                              const SizedBox(height: 8),
                              Text(I18n.t('占用排行'), style: const TextStyle(fontSize: 11, fontWeight: FontWeight.w600)),
                              if (entries.isEmpty)
                                Text(I18n.t('没有可统计的条目'), style: TextStyle(fontSize: 10.5, color: Colors.grey.shade600)),
                              for (final e in entries) ...[
                                InkWell(
                                  onTap: e['is_dir'] == true && !loading
                                      ? () {
                                          ctl.text = e['path']?.toString() ?? '';
                                          run();
                                        }
                                      : null,
                                  child: Padding(
                                    padding: const EdgeInsets.symmetric(vertical: 4),
                                    child: Row(
                                      children: [
                                        Icon(e['is_dir'] == true ? Icons.folder_rounded : Icons.insert_drive_file_rounded,
                                            size: 15, color: Colors.grey.shade600),
                                        const SizedBox(width: 6),
                                        Expanded(
                                          child: Text(
                                            e['name']?.toString() ?? '',
                                            maxLines: 1,
                                            overflow: TextOverflow.ellipsis,
                                            style: const TextStyle(fontSize: 11.5),
                                          ),
                                        ),
                                        Text(
                                          '${_size((e['size_bytes'] as num?) ?? 0)} · ${e['percent']}%',
                                          style: TextStyle(fontSize: 10.5, color: Colors.grey.shade700),
                                        ),
                                      ],
                                    ),
                                  ),
                                ),
                              ],
                              if (large.isNotEmpty) ...[
                                const SizedBox(height: 8),
                                Text(I18n.t('最大文件（仅展示）'), style: const TextStyle(fontSize: 11, fontWeight: FontWeight.w600)),
                                for (final f in large.take(10))
                                  Text(
                                    '· ${f['path']}  (${_size((f['size_bytes'] as num?) ?? 0)})',
                                    maxLines: 2,
                                    overflow: TextOverflow.ellipsis,
                                    style: TextStyle(fontSize: 10.2, color: Colors.grey.shade700),
                                  ),
                              ],
                            ],
                          ),
                        ),
                ),
              ],
            ),
          ),
        );
      }),
    );
    ctl.dispose();
  }

  /// 注册表清理：只扫启动项/App Paths 指向缺失路径的无效项；先备份再删除。
  Future<void> _registryCleaner(BuildContext context) async {
    if (!Platform.isWindows) {
      _toolsAlert(context, Icons.settings_rounded, I18n.t('注册表清理'), I18n.t('仅支持 Windows'));
      return;
    }
    final r = await Native.registryScanAsync();
    if (!context.mounted) return;
    if (r['success'] != true || r['data'] is! Map) {
      _toolsAlert(context, Icons.settings_rounded, I18n.t('注册表清理'),
          r['message']?.toString() ?? I18n.t('读取失败'));
      return;
    }
    final d = (r['data'] as Map).cast<String, dynamic>();
    final items = ((d['items'] as List?) ?? const [])
        .map((e) => (e as Map).cast<String, dynamic>())
        .toList();
    if (items.isEmpty) {
      _toolsAlert(context, Icons.settings_rounded, I18n.t('注册表清理'), I18n.t('没有发现无效的注册表项'));
      return;
    }
    final selected = <String>{
      for (final it in items)
        if ((it['id']?.toString() ?? '').isNotEmpty) it['id'].toString(),
    };
    final go = await showDialog<bool>(
      context: context,
      builder: (ctx) => StatefulBuilder(builder: (ctx, setS) {
        return QDialog(
          icon: Icons.settings_rounded,
          title: I18n.ts('QW 安全电脑管家 · {title}', {'title': I18n.t('注册表清理')}),
          body: I18n.ts('发现 {n} 个无效项；清理前会先导出 .reg 备份，取消勾选的项不会动。', {'n': '${items.length}'}),
          okText: I18n.t('备份并清理'),
          cancelText: I18n.t('取消'),
          child: SizedBox(
            width: 350,
            height: 320,
            child: ListView.builder(
              itemCount: items.length,
              itemBuilder: (_, i) {
                final it = items[i];
                final id = it['id']?.toString() ?? '';
                return CheckboxListTile(
                  dense: true,
                  contentPadding: EdgeInsets.zero,
                  value: selected.contains(id),
                  onChanged: (v) => setS(() {
                    if (v == true) {
                      selected.add(id);
                    } else {
                      selected.remove(id);
                    }
                  }),
                  title: Text('${it['category']} · ${it['name']}', style: const TextStyle(fontSize: 12)),
                  subtitle: Text(
                    '${it['key']}\n${it['value']}\n${it['reason']}',
                    maxLines: 4,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(fontSize: 10, color: Colors.grey.shade700),
                  ),
                );
              },
            ),
          ),
        );
      }),
    );
    if (go != true || !context.mounted) return;
    if (selected.isEmpty) {
      _toast(context, I18n.t('请选择要清理的项目'));
      return;
    }
    final sure = await showDialog<bool>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.warning_amber_rounded,
        title: I18n.t('确认清理注册表无效项'),
        body: I18n.ts('将导出 .reg 备份到用户数据目录，然后删除选中的 {n} 项。', {'n': '${selected.length}'}),
        okText: I18n.t('确认清理'),
        cancelText: I18n.t('取消'),
      ),
    );
    if (sure != true || !context.mounted) return;
    if (!await strictAuth(context, I18n.t('清理注册表无效项'))) return;
    final res = await Native.registryCleanAsync(selected.toList());
    if (!context.mounted) return;
    if (res['success'] != true || res['data'] is! Map) {
      _toolsAlert(context, Icons.settings_rounded, I18n.t('注册表清理'),
          res['message']?.toString() ?? I18n.t('操作失败'));
      return;
    }
    final cd = (res['data'] as Map).cast<String, dynamic>();
    final failed = ((cd['failed'] as List?) ?? const [])
        .map((e) => (e as Map).cast<String, dynamic>())
        .toList();
    final sb = StringBuffer();
    sb.writeln(I18n.ts('已删除 {n} 项', {'n': '${cd['deleted'] ?? 0}'}));
    if (failed.isNotEmpty) {
      sb.writeln(I18n.ts('失败 {n} 项：', {'n': '${failed.length}'}));
      for (final f in failed.take(5)) {
        sb.writeln('· ${f['name']}: ${f['error']}');
      }
    }
    if (cd['backup_dir'] != null) {
      sb.writeln(I18n.ts('备份目录：{dir}', {'dir': '${cd['backup_dir']}'}));
    }
    _toolsAlert(context, Icons.settings_rounded, I18n.t('注册表清理完成'), sb.toString().trim());
  }

  /// 网络诊断：本机接口/网关/DNS + 目标解析与 TCP 连通性 + 本地端口占用。
  Future<void> _networkDiagnose(BuildContext context) async {
    final hostCtl = TextEditingController(text: 'www.baidu.com');
    final portCtl = TextEditingController(text: '443');
    final localCtl = TextEditingController();
    Map<String, dynamic>? data;
    var loading = false;
    var hint = '';
    await showDialog<void>(
      context: context,
      builder: (ctx) => StatefulBuilder(builder: (ctx, setS) {
        Future<void> run() async {
          if (loading) return;
          final host = hostCtl.text.trim();
          final port = int.tryParse(portCtl.text.trim());
          final lpText = localCtl.text.trim();
          final lp = lpText.isEmpty ? 0 : int.tryParse(lpText);
          if (host.isEmpty || port == null || port < 1 || port > 65535) {
            setS(() => hint = I18n.t('请输入有效的主机和端口'));
            return;
          }
          if (lp == null || lp < 0 || lp > 65535) {
            setS(() => hint = I18n.t('本地端口必须在 0-65535 之间'));
            return;
          }
          setS(() {
            loading = true;
            hint = '';
          });
          final res = await Native.networkDiagnoseAsync(host, port, localPort: lp);
          if (!ctx.mounted) return;
          if (res['success'] == true && res['data'] is Map) {
            data = (res['data'] as Map).cast<String, dynamic>();
          } else {
            hint = res['message']?.toString() ?? I18n.t('读取失败');
          }
          if (ctx.mounted) setS(() => loading = false);
        }

        final sb = StringBuffer();
        final d = data;
        if (d != null) {
          final target = (d['target'] as Map?)?.cast<String, dynamic>() ?? {};
          sb.writeln(I18n.ts('本机：{host} · 平台：{platform}', {
            'host': '${d['hostname'] ?? '-'}',
            'platform': '${d['platform'] ?? '-'}',
          }));
          final gw = (d['gateway'] ?? '').toString();
          final gp = (d['gateway_ping'] as Map?)?.cast<String, dynamic>() ?? {};
          if (gw.isEmpty) {
            sb.writeln(I18n.t('默认网关：未获取到'));
          } else if (gp['ok'] == true) {
            sb.writeln(I18n.ts('默认网关：{gw} · 可达（{ms} ms）', {
              'gw': gw,
              'ms': '${gp['latency_ms'] ?? gp['elapsed_ms'] ?? '-'}',
            }));
          } else {
            sb.writeln(I18n.ts('默认网关：{gw} · 不可达', {'gw': gw}));
          }
          final dns = ((d['dns'] as List?) ?? const []).map((e) => e.toString()).join('、');
          final dl = (d['dns_lookup'] as Map?)?.cast<String, dynamic>() ?? {};
          if (dl['ok'] == true) {
            sb.writeln(I18n.ts('DNS：{servers} · 解析成功（{ms} ms）', {
              'servers': dns.isEmpty ? '-' : dns,
              'ms': '${dl['ms'] ?? '-'}',
            }));
            final addrs = ((dl['addresses'] as List?) ?? const []).map((e) => e.toString()).join('、');
            if (addrs.isNotEmpty) sb.writeln('  $addrs');
          } else {
            sb.writeln(I18n.ts('DNS：{servers} · 解析失败：{err}', {
              'servers': dns.isEmpty ? '-' : dns,
              'err': '${dl['error'] ?? '-'}',
            }));
          }
          final tcp = (d['tcp'] as Map?)?.cast<String, dynamic>() ?? {};
          if (tcp['ok'] == true) {
            sb.writeln(I18n.ts('TCP {addr}:{port}：连通（{ms} ms）', {
              'addr': '${tcp['address'] ?? '-'}',
              'port': '${tcp['port'] ?? target['port'] ?? '-'}',
              'ms': '${tcp['ms'] ?? '-'}',
            }));
          } else {
            sb.writeln(I18n.ts('TCP {addr}:{port}：连接失败（{err}）', {
              'addr': '${tcp['address'] ?? '-'}',
              'port': '${tcp['port'] ?? target['port'] ?? '-'}',
              'err': '${tcp['error'] ?? '-'}',
            }));
          }
          final ifaces = ((d['interfaces'] as List?) ?? const [])
              .map((e) => (e as Map).cast<String, dynamic>())
              .toList();
          if (ifaces.isNotEmpty) {
            sb.writeln(I18n.t('本机地址：'));
            for (final i in ifaces.take(8)) {
              sb.writeln('· ${i['name']}  ${i['family']}  ${i['address']}');
            }
          }
          final lp = d['local_port'];
          if (lp is Map) {
            final lm = lp.cast<String, dynamic>();
            sb.writeln(I18n.ts('本地端口 {port}：{count} 条记录，监听 {listeners}', {
              'port': '${lm['port']}',
              'count': '${lm['count']}',
              'listeners': '${lm['listeners']}',
            }));
            final lps = ((lm['items'] as List?) ?? const [])
                .map((e) => (e as Map).cast<String, dynamic>())
                .toList();
            for (final x in lps.take(10)) {
              final proc = x['process']?.toString() ?? '';
              final pid = x['pid'] ?? 0;
              sb.writeln('  ${x['proto']} ${x['local']} → ${x['remote']} [${x['state']}] PID $pid${proc.isNotEmpty ? ' · $proc' : ''}');
            }
          }
        }
        return QDialog(
          icon: Icons.wifi_rounded,
          title: I18n.ts('QW 安全电脑管家 · {title}', {'title': I18n.t('网络诊断')}),
          body: I18n.t('检测网关、DNS、目标 TCP 连通性，并可查指定本地端口占用（只读）。'),
          okText: I18n.t('关闭'),
          child: SizedBox(
            width: 360,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Expanded(
                      flex: 3,
                      child: TextField(
                        controller: hostCtl,
                        decoration: InputDecoration(
                          labelText: I18n.t('目标主机'),
                          isDense: true,
                        ),
                      ),
                    ),
                    const SizedBox(width: 6),
                    Expanded(
                      flex: 1,
                      child: TextField(
                        controller: portCtl,
                        keyboardType: TextInputType.number,
                        decoration: InputDecoration(labelText: I18n.t('端口'), isDense: true),
                      ),
                    ),
                    const SizedBox(width: 6),
                    Expanded(
                      flex: 2,
                      child: TextField(
                        controller: localCtl,
                        keyboardType: TextInputType.number,
                        decoration: InputDecoration(
                          labelText: I18n.t('本地端口'),
                          hintText: I18n.t('可选'),
                          isDense: true,
                        ),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                Row(
                  children: [
                    FilledButton.icon(
                      onPressed: loading ? null : run,
                      icon: const Icon(Icons.play_arrow_rounded, size: 16),
                      label: Text(I18n.t('开始诊断'), style: const TextStyle(fontSize: 12)),
                    ),
                    if (loading) const Padding(
                      padding: EdgeInsets.only(left: 10),
                      child: SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2)),
                    ),
                  ],
                ),
                if (hint.isNotEmpty)
                  Padding(
                    padding: const EdgeInsets.only(top: 4),
                    child: Text(hint, style: const TextStyle(fontSize: 11, color: Color(0xFFFF453A))),
                  ),
                const SizedBox(height: 6),
                Container(
                  width: double.infinity,
                  constraints: const BoxConstraints(maxHeight: 330),
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    borderRadius: BorderRadius.circular(12),
                    color: Theme.of(ctx).brightness == Brightness.dark
                        ? Colors.white.withOpacity(0.05)
                        : Colors.black.withOpacity(0.04),
                  ),
                  child: SingleChildScrollView(
                    child: SelectableText(
                      sb.toString().trim().isEmpty ? I18n.t('点击开始诊断查看结果') : sb.toString().trim(),
                      style: const TextStyle(fontSize: 11, height: 1.5, fontFamily: 'Consolas'),
                    ),
                  ),
                ),
              ],
            ),
          ),
        );
      }),
    );
    hostCtl.dispose();
    portCtl.dispose();
    localCtl.dispose();
  }

  /// 调原生接口并把 JSON 摆成可读文本（PCIe / SMART 共用）
  Future<void> _nativeInfo(
    BuildContext context,
    String title,
    Future<Map<String, dynamic>> Function() fn,
  ) async {
    final r = await fn();
    if (!context.mounted) return;
    final data = r['data'];
    final ok = r['success'] == true;
    final body = ok
        ? const JsonEncoder.withIndent('  ').convert(data)
        : '${r['message'] ?? I18n.t('读取失败')}';
    await showDialog<void>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.memory_rounded,
        title: I18n.ts('QW 安全电脑管家 · {title}', {'title': title}),
        body: I18n.t('只读检测，不会修改系统。'),
        okText: I18n.t('知道了'),
        child: Container(
          width: double.infinity,
          constraints: const BoxConstraints(maxHeight: 420),
          padding: const EdgeInsets.all(10),
          decoration: BoxDecoration(
            borderRadius: BorderRadius.circular(12),
            color: Theme.of(context).brightness == Brightness.dark
                ? Colors.white.withOpacity(0.05)
                : Colors.black.withOpacity(0.04),
          ),
          child: SingleChildScrollView(
            child: SelectableText(
              body.length > 30000 ? '${body.substring(0, 30000)}\n…' : body,
              style: const TextStyle(
                fontSize: 11,
                height: 1.5,
                fontFamily: 'Consolas',
              ),
            ),
          ),
        ),
      ),
    );
  }

  Future<void> _shredder(BuildContext context) async {
    final ctrl = TextEditingController();
    final go = await showDialog<bool>(
      context: context,
      builder: (ctx) => QDialog(
        icon: Icons.delete_forever_rounded,
        title: I18n.t('QW 安全电脑管家 · 文件粉碎机'),
        body: '${I18n.t('把要粉碎的文件或文件夹路径粘进来，一行一个。')}\n${I18n.t('会先清只读属性并解除占用，再随机多遍覆写（随机 / 0xFF / 0x00），最后改名截断并删除。')}',
        okText: I18n.t('下一步'),
        cancelText: I18n.t('取消'),
        child: Padding(
          padding: const EdgeInsets.only(top: 12),
          child: DropTarget(
            onDrop: (detail) {
              final ps = <String>[];
              for (final it in detail.items) {
                final p = switch (it) {
                  DropFileItem() => it.localPath,
                  DropDirectoryItem() => it.localPath,
                  _ => null,
                };
                if (p != null && p.isNotEmpty) ps.add(p);
              }
              if (ps.isNotEmpty) ctrl.text = ps.join('\n');
            },
            child: TextField(
              controller: ctrl,
              maxLines: 4,
              decoration: InputDecoration(
                hintText: I18n.t('一行一个路径，也可以直接把文件 / 文件夹拖进来'),
                isDense: true,
              ),
            ),
          ),
        ),
        onOk: () => Navigator.of(ctx).pop(true),
      ),
    );
    if (go != true) {
      ctrl.dispose();
      return;
    }
    final paths = ctrl.text
        .split('\n')
        .map((e) => e.trim())
        .where((e) => e.isNotEmpty)
        .toList();
    ctrl.dispose();
    if (paths.isEmpty || !context.mounted) return;

    final sure = await showDialog<bool>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.warning_amber_rounded,
        title: I18n.t('粉碎后很难恢复'),
        body: I18n.ts('粉碎会覆写文件内容。即便拿专业的数据恢复工具来，也很难把它捞回来。\n\n确定要粉碎这 {n} 项吗？', {'n': '${paths.length}'}),
        okText: I18n.t('确定'),
        cancelText: I18n.t('取消'),
      ),
    );
    if (sure != true || !context.mounted) return;
    if (!await strictAuth(context, I18n.t('使用文件粉碎机'))) return;

    final r = Api.shredderRun(paths);
    _toast(
      context,
      r['success'] == true
          ? I18n.ts('已粉碎 {files} 个文件，释放 {size}', {'files': '${r['data']['files']}', 'size': _size((r['data']['bytes'] as num?) ?? 0)})
          : (r['message']?.toString() ?? I18n.t('粉碎失败')),
    );
  }

  void _toolsAlert(
    BuildContext context,
    IconData icon,
    String title,
    String body,
  ) {
    showDialog<void>(
      context: context,
      builder: (_) => QDialog(icon: icon, title: title, body: body, okText: I18n.t('知道了')),
    );
  }

  Future<void> _popupBlocker(BuildContext context) async {
    final scan = Api.popupBlocker(false);
    if (scan['success'] != true) {
      _toast(context, scan['message']?.toString() ?? I18n.t('扫描失败'));
      return;
    }
    final data = (scan['data'] as Map?)?.cast<String, dynamic>() ?? {};
    final wins = ((data['windows'] as List?) ?? const [])
        .map((e) => (e as Map).cast<String, dynamic>())
        .toList();
    if (wins.isEmpty) {
      _toast(context, I18n.t('未发现可疑广告弹窗'));
      return;
    }
    final ok = await showDialog<bool>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.block_rounded,
        title: I18n.ts('发现 {n} 个可疑弹窗', {'n': '${wins.length}'}),
        body: wins.map((w) => '· ${w['title']}').take(8).join('\n'),
        okText: I18n.t('全部关闭'),
        cancelText: I18n.t('取消'),
      ),
    );
    if (ok != true || !context.mounted) return;
    final r = Api.popupBlocker(true);
    _toast(
      context,
      r['success'] == true
          ? I18n.ts('已关闭 {n} 个弹窗', {'n': '${r['data']['closed']}'})
          : (r['message']?.toString() ?? I18n.t('关闭失败')),
    );
  }

  Future<void> _netRepair(BuildContext context) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.wifi_off_rounded,
        title: I18n.t('断网修复'),
        body: '${I18n.t('将刷新 DNS、清空 ARP、重置 WinHTTP 代理、Winsock 与 TCP/IP 栈，并重新获取 IP。')}\n${I18n.t('部分改动重启后完全生效。')}',
        okText: I18n.t('开始修复'),
        cancelText: I18n.t('取消'),
      ),
    );
    if (ok != true || !context.mounted) return;
    final r = await Api.netRepair();
    if (!context.mounted) return;
    final acts = ((r['data']?['actions'] as List?) ?? const [])
        .map((e) => (e as Map).cast<String, dynamic>())
        .toList();
    _toolsAlert(
      context,
      Icons.wifi_off_rounded,
      I18n.t('断网修复结果'),
      r['success'] == true
          ? acts
              .map((a) => '${a['ok'] == true ? '✓' : '✗'} ${a['id']}${(a['note'] ?? '') == '' ? '' : '（${a['note']}）'}')
              .join('\n')
          : (r['message']?.toString() ?? I18n.t('修复失败')),
    );
  }

  Future<void> _vulnScan(BuildContext context) async {
    final r = await Api.vulnScan();
    if (!context.mounted) return;
    if (r['success'] != true) {
      _toast(context, r['message']?.toString() ?? I18n.t('扫描失败'));
      return;
    }
    final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? {};
    final items = ((d['items'] as List?) ?? const [])
        .map((e) => (e as Map).cast<String, dynamic>())
        .toList();
    final risky = items.where((e) => e['status'] != 'pass').toList();
    final lines = risky.isEmpty
        ? [I18n.t('未发现明显漏洞或可加固项。')]
        : risky
            .take(10)
            .map((e) => '· [${e['severity']}] ${e['name']}：${e['detail']}')
            .toList();
    _toolsAlert(
      context,
      Icons.bug_report_rounded,
      I18n.ts('漏洞扫描（{score} 分）', {'score': '${d['score'] ?? 0}'}),
      I18n.ts('通过 {pass} · 警告 {warn} · 高危 {fail}\n\n{lines}', {'pass': '${d['pass'] ?? 0}', 'warn': '${d['warn'] ?? 0}', 'fail': '${d['fail'] ?? 0}', 'lines': lines.join('\n')}),
    );
  }

  /// 运行库补全：先扫、再确认、再后台修，进度靠定时轮询
  Future<void> _runtime(BuildContext context) async {
    // 先亮扫描动效（扫描是同步 FFI，丢后台跑），扫完再弹结果
    final overlay = showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (_) => Dialog(
        backgroundColor: Colors.transparent,
        elevation: 0,
        child: LiquidGlass(
          radius: 28,
          padding: const EdgeInsets.all(26),
          child: ScanFx(
            stage: I18n.t('正在扫描运行库'),
            detail: I18n.t('核对 VC++ 运行时可再发行包 / DirectX 组件'),
            size: 168,
          ),
        ),
      ),
    );
    final scan = await Isolate.run(() => Api.runtimeScan());
    if (context.mounted) Navigator.of(context, rootNavigator: true).pop();
    await overlay;
    if (scan['success'] != true) {
      _toast(context, scan['message']?.toString() ?? I18n.t('扫描失败'));
      return;
    }
    final data =
        (scan['data'] as Map?)?.cast<String, dynamic>() ?? <String, dynamic>{};
    final items = ((data['items'] as List?) ?? const [])
        .map((e) => (e as Map).cast<String, dynamic>())
        .toList();
    final missing = ((data['missing'] as List?) ?? const [])
        .map((e) => e.toString())
        .toList();

    final tr = Api.runtimeTools();
    final tdata =
        (tr['data'] as Map?)?.cast<String, dynamic>() ?? <String, dynamic>{};
    final vcInfo = (tdata['vcredist'] as Map?)?.cast<String, dynamic>();
    final dxInfo = (tdata['dxrepair'] as Map?)?.cast<String, dynamic>();

    final buf = StringBuffer();
    for (final it in items) {
      buf.writeln('${it['ok'] == true ? I18n.t('[有]') : I18n.t('[缺]')}  ${it['name']}');
    }

    // 第二重：DirectX Repair 自带清单的比对结果
    final dx32 = ((data['dx_data_32'] as List?) ?? const [])
        .map((e) => e.toString())
        .toList();
    final dx64 = ((data['dx_data_64'] as List?) ?? const [])
        .map((e) => e.toString())
        .toList();
    final dxCnt = (data['dx_data_missing'] as num?)?.toInt() ?? 0;
    final dxReady = data['dx_data_ready'] == true;
    final dxLine = !dxReady
        ? I18n.t('DirectX Repair 清单比对：数据包不在，跳过这一重')
        : (dxCnt == 0
            ? I18n.t('DirectX Repair 清单比对：组件齐全')
            : I18n.ts('DirectX Repair 清单比对：缺 {n} 个（32 位 {x32} / 64 位 {x64}）', {'n': '$dxCnt', 'x32': '${dx32.length}', 'x64': '${dx64.length}'}));

    final body = I18n.ts('本机情况：\n{buf}\n{missing}\n\n{dx}\n\n{components}', {
      'buf': buf.toString(),
      'missing': missing.isEmpty ? I18n.t('一项都不缺。') : I18n.ts('缺 {n} 项：{list}', {'n': '${missing.length}', 'list': missing.join(I18n.t('、'))}),
      'dx': dxLine,
      'components': I18n.ts('内置修复组件：随包自带，{verify}，', {'verify': (vcInfo?['verified'] == true && dxInfo?['verified'] == true) ? I18n.t('校验通过') : I18n.t('校验中')}) + I18n.t('缺什么补什么，不重复安装。'),
    });

    final go = await showDialog<bool>(
      context: context,
      builder: (ctx) => QDialog(
        icon: Icons.build_circle_rounded,
        title: I18n.t('QW 安全电脑管家 · 运行库补全'),
        body: body,
        okText: I18n.t('开始修复'),
        cancelText: I18n.t('先不修'),
        onOk: () => Navigator.of(ctx).pop(true),
      ),
    );
    if (go != true || !context.mounted) return;
    if (!await strictAuth(context, I18n.t('使用运行库补全'))) return;

    const dxKeys = ['dx9', 'xinput', 'd3dcompiler'];
    final needDx = items.any(
      (i) => i['ok'] != true && dxKeys.contains(i['key']),
    );
    final needVc = items.any(
      (i) => i['ok'] != true && !dxKeys.contains(i['key']),
    );
    final mode = (needVc && needDx) ? 'all' : (needDx ? 'dx' : 'vc');

    final started = Api.runtimeFix(mode);
    if (started['success'] != true) {
      if (context.mounted) {
        _toast(context, started['message']?.toString() ?? I18n.t('启动失败'));
      }
      return;
    }
    if (!context.mounted) return;

    await showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (ctx) {
        Timer? timer;
        var stage = I18n.t('正在准备…');
        var tail = '';
        var done = false;
        var good = false;

        return StatefulBuilder(
          builder: (ctx2, setSt) {
            void poll() {
              final s = Api.runtimeStatus();
              if (s['success'] != true) return;
              final d = (s['data'] as Map?)?.cast<String, dynamic>() ??
                  <String, dynamic>{};
              final running = d['running'] == true;
              final finished = d['finished'] == true;
              final okRun = d['success'] == true;
              final tool = d['tool']?.toString() ?? '';
              final code = d['exit_code'];
              if (!ctx2.mounted) return;
              setSt(() {
                if (running) {
                  stage = tool.isEmpty ? I18n.t('正在准备…') : I18n.ts('正在跑 {tool}', {'tool': tool});
                } else if (finished) {
                  stage = okRun ? I18n.t('修复完成') : I18n.ts('跑完了，退出码 {code}', {'code': '$code'});
                }
                tail = d['log_tail']?.toString() ?? tail;
                done = finished;
                good = okRun;
              });
              if (finished) {
                timer?.cancel();
                timer = null;
              }
            }

            timer ??= Timer.periodic(const Duration(seconds: 1), (_) => poll());

            return QDialog(
              icon: done
                  ? (good ? Icons.check_circle_rounded : Icons.info_rounded)
                  : Icons.hourglass_bottom_rounded,
              title: I18n.t('QW 安全电脑管家 · 运行库补全'),
              body: done
                  ? (good
                      ? I18n.t('补全流程跑完了，建议重启一次让新装上的运行库生效。')
                      : I18n.t('流程跑完了但退出码不是 0，多半是没给管理员权限，或者被别的安全软件拦了。'))
                  : I18n.ts('{stage}\n\n这一步交给内置工具自己做，不用管它。', {'stage': stage}),
              child: tail.trim().isEmpty
                  ? const SizedBox.shrink()
                  : Container(
                      width: double.infinity,
                      constraints: const BoxConstraints(maxHeight: 120),
                      padding: const EdgeInsets.all(10),
                      decoration: BoxDecoration(
                        borderRadius: BorderRadius.circular(10),
                        color: Theme.of(ctx2).brightness == Brightness.dark
                            ? Colors.white.withOpacity(0.05)
                            : Colors.black.withOpacity(0.04),
                      ),
                      child: SingleChildScrollView(
                        child: Text(
                          tail,
                          style: const TextStyle(
                            fontSize: 10.5,
                            fontFamily: 'Consolas',
                            height: 1.4,
                          ),
                        ),
                      ),
                    ),
              okText: done ? I18n.t('知道了') : I18n.t('收起'),
              cancelText: done ? I18n.t('关闭') : null,
              onOk: () {
                timer?.cancel();
                Navigator.of(ctx2).pop();
              },
            );
          },
        );
      },
    );
  }

  Widget _toolCard(
    BuildContext context,
    (String, IconData, String, String) t,
    bool isDark,
  ) {
    return LiquidGlass(
      onTap: () => _run(context, t.$1),
      child: Column(
        mainAxisAlignment: MainAxisAlignment.center,
        children: [
          Container(
            width: 48,
            height: 48,
            decoration: BoxDecoration(
              shape: BoxShape.circle,
              gradient: const LinearGradient(
                colors: [Color(0xFF4B96FF), Color(0xFF2F7BFF)],
              ),
              boxShadow: [
                BoxShadow(
                  color: const Color(0xFF2F7BFF).withOpacity(0.32),
                  blurRadius: 15,
                  offset: const Offset(0, 7),
                ),
              ],
            ),
            child: Icon(t.$2, color: Colors.white, size: 22),
          ),
          const SizedBox(height: 10),
          Text(
            I18n.ts('QW 安全电脑管家 · {name}', {'name': t.$1}),
            textAlign: TextAlign.center,
            maxLines: 2,
            overflow: TextOverflow.ellipsis,
            style: const TextStyle(
              fontSize: 12,
              fontWeight: FontWeight.w600,
              height: 1.35,
            ),
          ),
          const SizedBox(height: 4),
          Text(
            t.$3,
            textAlign: TextAlign.center,
            maxLines: 2,
            overflow: TextOverflow.ellipsis,
            style: TextStyle(
              fontSize: 10,
              height: 1.3,
              color: isDark ? Colors.white38 : Colors.black45,
            ),
          ),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final list = _filtered;
    return Padding(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          PageTitle(
            title: I18n.t('tools'),
            subtitle: I18n.t('系统小工具按需接入，全部带 QW 前缀'),
            trailing: Padding(
              padding: const EdgeInsets.only(left: 12),
              child: LiquidGlass(
                radius: 18,
                forceGlass: true,
                blur: false,
                padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 9),
                onTap: () => showPluginCenter(context),
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    const Icon(
                      Icons.extension_rounded,
                      size: 16,
                      color: Color(0xFF2F7BFF),
                    ),
                    const SizedBox(width: 6),
                    Text(
                      I18n.t('pluginBtn'),
                      style: const TextStyle(
                        fontSize: 12.5,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ),
          const SizedBox(height: 14),
          Container(
            height: 40,
            padding: const EdgeInsets.symmetric(horizontal: 12),
            decoration: BoxDecoration(
              borderRadius: BorderRadius.circular(12),
              color: isDark
                  ? Colors.white.withOpacity(0.06)
                  : Colors.black.withOpacity(0.04),
            ),
            child: Row(
              children: [
                Icon(
                  Icons.search_rounded,
                  size: 18,
                  color: isDark ? Colors.white38 : Colors.black38,
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: TextField(
                    controller: _search,
                    decoration: InputDecoration(
                      hintText: I18n.t('搜工具名或用途'),
                      border: InputBorder.none,
                      isDense: true,
                    ),
                    style: const TextStyle(fontSize: 12.5),
                    onChanged: (v) => setState(() => _kw = v),
                  ),
                ),
                if (_kw.isNotEmpty)
                  InkWell(
                    onTap: () {
                      _search.clear();
                      setState(() => _kw = '');
                    },
                    child: const Icon(Icons.close_rounded, size: 16),
                  ),
              ],
            ),
          ),
          const SizedBox(height: 14),
          Expanded(
            child: list.isEmpty
                ? Center(
                    child: Text(
                      I18n.t('没找到这个工具'),
                      style: TextStyle(
                        fontSize: 12.5,
                        color: isDark ? Colors.white38 : Colors.black45,
                      ),
                    ),
                  )
                : ListView(
                    padding: EdgeInsets.zero,
                    children: [
                      for (final cat in _cats)
                        if (list.any((t) => t.$4 == cat)) ...[
                          Padding(
                            padding: const EdgeInsets.only(
                              left: 4,
                              top: 4,
                              bottom: 9,
                            ),
                            child: Row(
                              children: [
                                Container(
                                  width: 4,
                                  height: 15,
                                  decoration: BoxDecoration(
                                    color: const Color(0xFF2F7BFF),
                                    borderRadius: BorderRadius.circular(2),
                                  ),
                                ),
                                const SizedBox(width: 8),
                                Text(
                                  cat,
                                  style: const TextStyle(
                                    fontSize: 13,
                                    fontWeight: FontWeight.w700,
                                  ),
                                ),
                              ],
                            ),
                          ),
                          GridView.count(
                            shrinkWrap: true,
                            physics: const NeverScrollableScrollPhysics(),
                            crossAxisCount:
                                MediaQuery.of(context).size.width > 1180
                                    ? 4
                                    : 3,
                            mainAxisSpacing: 13,
                            crossAxisSpacing: 13,
                            childAspectRatio: 1.12,
                            children: [
                              for (final t in list.where((t) => t.$4 == cat))
                                _toolCard(context, t, isDark),
                            ],
                          ),
                          const SizedBox(height: 16),
                        ],
                    ],
                  ),
          ),
          const SizedBox(height: 10),
          Center(
            child: Text(
              I18n.t('新功能陆续推送，敬请期待'),
              style: TextStyle(
                fontSize: 11,
                color: isDark ? Colors.white30 : Colors.black.withOpacity(0.3),
              ),
            ),
          ),
        ],
      ),
    );
  }
}

// ======================= 新手引导弹窗 =======================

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
    final hits = AiSearch.rank(
      _items
          .map(
            (i) => AiDoc<Map<String, dynamic>>(
              value: i,
              title: i['name']?.toString() ?? '',
              subtitle: i['origin']?.toString() ?? '',
              keywords: [i['reason']?.toString() ?? ''],
            ),
          )
          .toList(),
      _kw,
    );
    return hits.map((d) => d.value).toList();
  }

  void _toast(String msg) {
    if (msg.isEmpty) return;
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(msg)));
  }

  Future<void> _restore(String id) async {
    if (!await strictAuth(context, I18n.t('pQAuthRestore'))) return;
    final r = Api.quarantineRestore(id);
    await _load();
    if (mounted) {
      _toast(
        r['success'] == true
            ? I18n.ts('pQRestored', {'path': '${r['data']['restored_to'] ?? ''}'})
            : (r['message']?.toString() ?? I18n.t('pQRestoreFail')),
      );
    }
  }

  Future<void> _delete(String id) async {
    if (!await strictAuth(context, I18n.t('pQAuthDelete'))) return;
    final r = Api.quarantineDelete(id);
    await _load();
    if (mounted)
      _toast(
        r['success'] == true ? I18n.t('pQDeleted') : (r['message']?.toString() ?? I18n.t('pQDeleteFail')),
      );
  }

  Future<void> _clear() async {
    if (_items.isEmpty) return;
    final ok = await showDialog<bool>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.delete_sweep_rounded,
        title: I18n.t('pQClearTitle'),
        body: I18n.ts('pQClearBody', {'n': '${_items.length}', 'size': _size(_total)}),
        okText: I18n.t('pQClearOk'),
        cancelText: I18n.t('mCancel'),
      ),
    );
    if (ok != true) return;
    if (!await strictAuth(context, I18n.t('pQClearTitle'))) return;
    final r = Api.quarantineClear();
    await _load();
    if (mounted) _toast(r['success'] == true ? I18n.t('pQCleared') : I18n.t('pQClearFail'));
  }

  int get _total =>
      _items.fold(0, (a, b) => a + ((b['size'] as num?)?.toInt() ?? 0));

  Future<void> _openSandbox(Map<String, dynamic> it) async {
    final id = it['id'].toString();
    await showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (_) => _SandboxDialog(item: it, itemId: id),
    );
    if (mounted) _load();
  }

  String _time(num? t) {
    if (t == null || t == 0) return '';
    final d = DateTime.fromMillisecondsSinceEpoch(t.toInt() * 1000);
    String two(int v) => v.toString().padLeft(2, '0');
    return '${d.year}-${two(d.month)}-${two(d.day)} ${two(d.hour)}:${two(d.minute)}';
  }

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final list = _filtered;

    return Padding(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          PageTitle(title: I18n.t('quarantineTab'), subtitle: I18n.t('pQSub')),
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
                        ? Colors.white.withOpacity(0.06)
                        : Colors.black.withOpacity(0.04),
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
                          decoration: InputDecoration(
                            hintText: I18n.t('pQSearchHint'),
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
                I18n.ts('pQCount', {'n': '${_items.length}', 'size': _size(_total)}),
                style: TextStyle(
                  fontSize: 11.5,
                  color: isDark ? Colors.white54 : Colors.black54,
                ),
              ),
              const SizedBox(width: 8),
              IconButton(
                tooltip: I18n.t('refresh'),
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
                child: Text(_sel.isEmpty ? I18n.t('pQSelectAll') : I18n.t('pQInvert')),
              ),
              TextButton(
                onPressed: _sel.isEmpty
                    ? null
                    : () async {
                        if (!await strictAuth(context, I18n.t('pQAuthDeleteSel'))) return;
                        for (final id in _sel.toList()) {
                          Api.quarantineDelete(id);
                        }
                        await _load();
                        if (mounted) _toast(I18n.ts('pQDeletedSel', {'n': '${_sel.length}'}));
                      },
                child: Text(I18n.t('pQDeleteSel')),
              ),
              const Spacer(),
              TextButton(
                onPressed: _items.isEmpty ? null : _clear,
                child: Text(
                  I18n.t('pQClearAll'),
                  style: const TextStyle(color: Colors.redAccent),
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
                          I18n.t('pQEmpty'),
                          style: TextStyle(
                            fontSize: 12.5,
                            color: isDark ? Colors.white38 : Colors.black45,
                          ),
                        ),
                        const SizedBox(height: 4),
                        Text(
                          I18n.t('pQEmptyNote'),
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
                                    '${_size((it['size'] as num?)?.toInt() ?? 0)} · ${_time(it['time'] as num?)} · ${it['engine'] ?? ''}${it['sandbox_ready'] == true ? ' · ${I18n.t('sandboxListBadge')}' : ''}',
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
                              onPressed: () => _openSandbox(it),
                              child: Text(
                                I18n.t('sandboxAction'),
                                style: const TextStyle(fontSize: 12),
                              ),
                            ),
                            TextButton(
                              onPressed: () => _restore(id),
                              child: Text(
                                I18n.t('pQRestore'),
                                style: const TextStyle(fontSize: 12),
                              ),
                            ),
                            TextButton(
                              onPressed: () => _delete(id),
                              child: Text(
                                I18n.t('pQDelete'),
                                style: const TextStyle(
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
      ),
    );
  }
}

/// 隔离沙盒面板：按需解密隔离样本到独立沙盒目录，限时运行并记录输出。
class _SandboxDialog extends StatefulWidget {
  final Map<String, dynamic> item;
  final String itemId;
  const _SandboxDialog({required this.item, required this.itemId});

  @override
  State<_SandboxDialog> createState() => _SandboxDialogState();
}

class _SandboxDialogState extends State<_SandboxDialog> {
  Map<String, dynamic>? _manifest;
  Map<String, dynamic>? _lastRun;
  bool _busy = false;
  String _status = '';

  String get _id => widget.itemId;
  String get _name => (_manifest?['name'] ?? widget.item['name'] ?? '').toString();
  String get _origin => (_manifest?['origin'] ?? widget.item['origin'] ?? '').toString();

  @override
  void initState() {
    super.initState();
    _loadStatus();
  }

  Future<void> _loadStatus() async {
    setState(() {
      _busy = true;
      _status = I18n.t('sandboxPreparing');
    });
    Map<String, dynamic> r = const {};
    try {
      final id = _id;
      r = await Isolate.run(() => Api.quarantineSandboxStatus(id));
    } catch (_) {}
    if (!mounted) return;
    final d = (r['success'] == true && r['data'] is Map)
        ? (r['data'] as Map).cast<String, dynamic>()
        : null;
    setState(() {
      _busy = false;
      _status = '';
      if (d != null && d['prepared'] == true && d['manifest'] is Map) {
        _manifest = (d['manifest'] as Map).cast<String, dynamic>();
      } else if (d != null && d['item_exists'] == false) {
        _status = I18n.t('sandboxItemGone');
      }
    });
  }

  Future<bool> _auth(String action) async {
    if (!mounted) return false;
    return strictAuth(context, action);
  }

  Future<void> _prepare() async {
    if (_busy) return;
    if (!await _auth(I18n.t('sandboxAuthPrepare'))) return;
    if (!mounted) return;
    setState(() {
      _busy = true;
      _status = I18n.t('sandboxPreparing');
      _lastRun = null;
    });
    Map<String, dynamic> r = const {};
    try {
      final id = _id;
      r = await Isolate.run(() => Api.quarantineSandboxPrepare(id));
    } catch (_) {}
    if (!mounted) return;
    final ok = r['success'] == true && r['data'] is Map;
    setState(() {
      _busy = false;
      if (ok) {
        _manifest = (r['data'] as Map).cast<String, dynamic>();
        _status = '';
      } else {
        _status = r['message']?.toString() ?? I18n.t('sandboxPrepareFail');
      }
    });
  }

  Future<void> _run() async {
    if (_busy || _manifest == null) return;
    final confirm = await showDialog<bool>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.warning_amber_rounded,
        title: I18n.t('sandboxRunTitle'),
        body: I18n.t('sandboxRunWarn'),
        okText: I18n.t('sandboxRun'),
        cancelText: I18n.t('mCancel'),
      ),
    );
    if (confirm != true) return;
    if (!await _auth(I18n.t('sandboxRunAuth'))) return;
    if (!mounted) return;
    setState(() {
      _busy = true;
      _status = I18n.t('sandboxPreparing');
    });
    Map<String, dynamic> r = const {};
    try {
      final id = _id;
      r = await Isolate.run(() => Api.quarantineSandboxRun(id));
    } catch (_) {}
    if (!mounted) return;
    final ok = r['success'] == true && r['data'] is Map;
    final data = ok ? (r['data'] as Map).cast<String, dynamic>() : const <String, dynamic>{};
    setState(() {
      _busy = false;
      if (ok && data['run'] is Map) {
        _lastRun = (data['run'] as Map).cast<String, dynamic>();
        _status = r['message']?.toString() ?? I18n.t('sandboxRunOk');
      } else {
        _status = r['message']?.toString() ?? I18n.t('sandboxRunFail');
      }
    });
    await _loadStatusAfterRun();
  }

  Future<void> _loadStatusAfterRun() async {
    Map<String, dynamic> r = const {};
    try {
      final id = _id;
      r = await Isolate.run(() => Api.quarantineSandboxStatus(id));
    } catch (_) {}
    if (!mounted) return;
    final d = (r['success'] == true && r['data'] is Map)
        ? (r['data'] as Map).cast<String, dynamic>()
        : null;
    if (d != null && d['prepared'] == true && d['manifest'] is Map) {
      setState(() => _manifest = (d['manifest'] as Map).cast<String, dynamic>());
    }
  }

  Future<void> _clean() async {
    if (_busy) return;
    final ok = await showDialog<bool>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.delete_forever_rounded,
        title: I18n.t('sandboxClean'),
        body: I18n.t('sandboxSub'),
        okText: I18n.t('sandboxClean'),
        cancelText: I18n.t('mCancel'),
      ),
    );
    if (ok != true) return;
    if (!await _auth(I18n.t('sandboxCleanAuth'))) return;
    if (!mounted) return;
    setState(() {
      _busy = true;
      _status = '';
    });
    Map<String, dynamic> r = const {};
    try {
      final id = _id;
      r = await Isolate.run(() => Api.quarantineSandboxClean(id));
    } catch (_) {}
    if (!mounted) return;
    final good = r['success'] == true;
    setState(() {
      _busy = false;
      if (good) {
        _manifest = null;
        _lastRun = null;
        _status = I18n.t('sandboxCleaned');
      } else {
        _status = r['message']?.toString() ?? I18n.t('sandboxPrepareFail');
      }
    });
  }

  String _fmtTime(num? t) {
    if (t == null || t == 0) return '';
    final d = DateTime.fromMillisecondsSinceEpoch(t.toInt() * 1000);
    String two(int v) => v.toString().padLeft(2, '0');
    return '${d.year}-${two(d.month)}-${two(d.day)} ${two(d.hour)}:${two(d.minute)}:${two(d.second)}';
  }

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final primary = Theme.of(context).colorScheme.primary;
    final m = _manifest;
    final runs = ((m?['runs'] as List?) ?? const [])
        .map((e) => (e as Map).cast<String, dynamic>())
        .toList();
    return Dialog(
      backgroundColor: Colors.transparent,
      insetPadding: const EdgeInsets.symmetric(horizontal: 28, vertical: 24),
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 660, maxHeight: 640),
        child: LiquidGlass(
          radius: 26,
          padding: const EdgeInsets.fromLTRB(20, 16, 20, 16),
          forceGlass: true,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Row(
                children: [
                  Icon(Icons.science_rounded, size: 22, color: primary),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          I18n.t('sandbox'),
                          style: const TextStyle(fontSize: 17, fontWeight: FontWeight.w700),
                        ),
                        Text(
                          '$_name · $_origin',
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(
                            fontSize: 10.5,
                            color: isDark ? Colors.white54 : Colors.black54,
                          ),
                        ),
                      ],
                    ),
                  ),
                  IconButton(
                    tooltip: I18n.t('关闭'),
                    onPressed: () => Navigator.of(context).pop(),
                    icon: const Icon(Icons.close_rounded, size: 19),
                  ),
                ],
              ),
              const SizedBox(height: 10),
              Container(
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: const Color(0xFFFFB300).withValues(alpha: isDark ? 0.12 : 0.14),
                  borderRadius: BorderRadius.circular(12),
                  border: Border.all(
                    color: const Color(0xFFFFB300).withValues(alpha: 0.35),
                  ),
                ),
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Icon(Icons.info_outline_rounded, size: 16, color: Color(0xFFB26A00)),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        I18n.t('sandboxSub'),
                        style: TextStyle(
                          fontSize: 11,
                          height: 1.5,
                          color: isDark ? Colors.white70 : Colors.black87,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 10),
              if (_status.isNotEmpty)
                Padding(
                  padding: const EdgeInsets.only(bottom: 8),
                  child: Text(
                    _status,
                    style: TextStyle(
                      fontSize: 11.5,
                      color: isDark ? Colors.white70 : Colors.black54,
                    ),
                  ),
                ),
              Flexible(
                child: m == null
                    ? Center(
                        child: Padding(
                          padding: const EdgeInsets.symmetric(vertical: 18),
                          child: Column(
                            mainAxisSize: MainAxisSize.min,
                            children: [
                              Icon(
                                Icons.shield_outlined,
                                size: 40,
                                color: primary.withValues(alpha: 0.7),
                              ),
                              const SizedBox(height: 10),
                              Text(
                                I18n.t('sandbox'),
                                style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w600),
                              ),
                              const SizedBox(height: 12),
                              LiquidButton(
                                text: _busy ? I18n.t('sandboxPreparing') : I18n.t('sandboxAuthPrepare'),
                                icon: Icons.science_rounded,
                                onTap: _busy ? null : _prepare,
                              ),
                            ],
                          ),
                        ),
                      )
                    : SingleChildScrollView(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.stretch,
                          children: [
                            _kv(I18n.t('sandboxSample'), m['sample']?.toString() ?? ''),
                            _kv(I18n.t('sandboxDir'), m['dir']?.toString() ?? ''),
                            _kv(
                              I18n.t('sandboxTimeoutLabel'),
                              I18n.t('sandboxTimeout').replaceAll('{ms}', '${m['timeout_ms'] ?? 12000}'),
                            ),
                            _kv(
                              I18n.t('sandboxPreparedAt'),
                              _fmtTime((m['prepared_at'] as num?)),
                            ),
                            const SizedBox(height: 4),
                            Row(
                              children: [
                                Icon(
                                  Icons.verified_rounded,
                                  size: 15,
                                  color: const Color(0xFF18A058),
                                ),
                                const SizedBox(width: 5),
                                Text(
                                  I18n.t('sandboxHashOk'),
                                  style: const TextStyle(
                                    fontSize: 11,
                                    fontWeight: FontWeight.w600,
                                    color: Color(0xFF18A058),
                                  ),
                                ),
                              ],
                            ),
                            const SizedBox(height: 12),
                            Row(
                              children: [
                                Expanded(
                                  child: LiquidButton(
                                    text: _busy ? I18n.t('sandboxPreparing') : I18n.t('sandboxRun'),
                                    icon: Icons.play_arrow_rounded,
                                    onTap: _busy ? null : _run,
                                  ),
                                ),
                                const SizedBox(width: 8),
                                TextButton(
                                  onPressed: _busy ? null : _prepare,
                                  child: Text(I18n.t('sandboxRebuild'), style: const TextStyle(fontSize: 11.5)),
                                ),
                                TextButton(
                                  onPressed: _busy ? null : _clean,
                                  child: Text(
                                    I18n.t('sandboxClean'),
                                    style: const TextStyle(fontSize: 11.5, color: Colors.redAccent),
                                  ),
                                ),
                              ],
                            ),
                            if (_lastRun != null) ...[
                              const SizedBox(height: 6),
                              _runCard(_lastRun!),
                            ],
                            const SizedBox(height: 10),
                            Text(
                              I18n.t('sandboxRuns'),
                              style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w700),
                            ),
                            const SizedBox(height: 4),
                            if (runs.isEmpty)
                              Text(
                                I18n.t('sandboxNoRuns'),
                                style: TextStyle(
                                  fontSize: 11,
                                  color: isDark ? Colors.white38 : Colors.black45,
                                ),
                              )
                            else
                              for (final r in runs.reversed.take(5)) _runCard(r),
                          ],
                        ),
                      ),
              ),
            ],
          ),
        ),
      ),
    );
  }

  Widget _kv(String k, String v) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    return Padding(
      padding: const EdgeInsets.only(bottom: 3),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: 74,
            child: Text(
              k,
              style: TextStyle(
                fontSize: 10.5,
                color: isDark ? Colors.white38 : Colors.black45,
              ),
            ),
          ),
          Expanded(
            child: SelectableText(
              v,
              style: const TextStyle(fontSize: 11),
            ),
          ),
        ],
      ),
    );
  }

  Widget _runCard(Map<String, dynamic> r) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final timedOut = r['timed_out'] == true;
    final code = r['exit_code'];
    final ms = (r['elapsed_ms'] as num?)?.toInt() ?? 0;
    final out = (r['stdout_tail'] ?? '').toString().trim();
    final err = (r['stderr_tail'] ?? '').toString().trim();
    final badgeColor = timedOut ? const Color(0xFFFFB300) : const Color(0xFF18A058);
    return Container(
      margin: const EdgeInsets.only(top: 6),
      padding: const EdgeInsets.all(9),
      decoration: BoxDecoration(
        color: isDark ? Colors.white.withValues(alpha: 0.05) : Colors.black.withValues(alpha: 0.035),
        borderRadius: BorderRadius.circular(12),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Expanded(
                child: Text(
                  _fmtTime(r['time'] as num?),
                  style: TextStyle(
                    fontSize: 10,
                    color: isDark ? Colors.white54 : Colors.black54,
                  ),
                ),
              ),
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 1),
                decoration: BoxDecoration(
                  color: badgeColor.withValues(alpha: 0.14),
                  borderRadius: BorderRadius.circular(999),
                ),
                child: Text(
                  timedOut
                      ? I18n.t('sandboxTimedOut')
                      : (code != null
                          ? I18n.ts('sandboxExit', {'code': '$code'})
                          : I18n.t('sandboxRunOk')),
                  style: TextStyle(fontSize: 9.5, color: badgeColor, fontWeight: FontWeight.w600),
                ),
              ),
              const SizedBox(width: 6),
              Text(
                I18n.ts('sandboxElapsed', {'ms': '$ms'}),
                style: TextStyle(fontSize: 9.5, color: isDark ? Colors.white38 : Colors.black45),
              ),
            ],
          ),
          if (out.isNotEmpty) ...[
            const SizedBox(height: 4),
            Text(
              I18n.t('sandboxStdout'),
              style: TextStyle(fontSize: 9.5, color: isDark ? Colors.white38 : Colors.black45),
            ),
            SelectableText(
              out,
              style: const TextStyle(fontSize: 10, height: 1.35),
            ),
          ],
          if (err.isNotEmpty) ...[
            const SizedBox(height: 4),
            Text(
              I18n.t('sandboxStderr'),
              style: TextStyle(fontSize: 9.5, color: isDark ? Colors.white38 : Colors.black45),
            ),
            SelectableText(
              err,
              style: const TextStyle(fontSize: 10, height: 1.35),
            ),
          ],
          if (out.isEmpty && err.isEmpty)
            Padding(
              padding: const EdgeInsets.only(top: 3),
              child: Text(
                I18n.t('sandboxNoOutput'),
                style: TextStyle(fontSize: 10, color: isDark ? Colors.white38 : Colors.black45),
              ),
            ),
        ],
      ),
    );
  }
}

class WelcomeSheet extends StatefulWidget {
  final ThemeOption initial;
  final String initialLang;

  const WelcomeSheet({
    super.key,
    required this.initial,
    this.initialLang = 'zh',
  });

  @override
  State<WelcomeSheet> createState() => _WelcomeSheetState();
}

class _WelcomeSheetState extends State<WelcomeSheet> {
  late ThemeOption _theme = widget.initial;
  late String _lang = widget.initialLang;
  late String _material = Ui.material.value;
  late final Map<String, bool> _anim = {
    for (final a in Ui.anims) a.key: Ui.isOn(a.key),
  };

  final PageController _pc = PageController();
  int _page = 0;

  /// 材质顺序按用户要求：QM 玻璃默认第一，液态玻璃第二，Aero Win7 第三。
  static List<(String, String, String, IconData)> get _materials => [
    (
      'glass',
      I18n.t('wMatGlass'),
      I18n.t('wMatGlassDesc'),
      Icons.water_drop_rounded
    ),
    (
      'auto',
      I18n.t('wMatLiquid'),
      I18n.t('wMatLiquidDesc'),
      Icons.auto_awesome_rounded
    ),
    (
      'aero',
      I18n.t('wMatAero'),
      I18n.t('wMatAeroDesc'),
      Icons.wb_sunny_rounded,
    ),
    (
      'mica',
      I18n.t('wMatMica'),
      I18n.t('wMatMicaDesc'),
      Icons.blur_on_rounded
    ),
    (
      'solid',
      I18n.t('wMatSolid'),
      I18n.t('wMatSolidDesc'),
      Icons.square_rounded
    ),
  ];

  @override
  void dispose() {
    _pc.dispose();
    super.dispose();
  }

  void _go(int delta) {
    final next = (_page + delta).clamp(0, 2);
    _pc.animateToPage(
      next,
      duration: const Duration(milliseconds: 420),
      curve: Ui.spring,
    );
    setState(() => _page = next);
  }

  Future<void> _finish() async {
    Ui.material.value = _material;
    for (final e in _anim.entries) {
      Ui.on(e.key).value = e.value;
    }
    final sp = await SharedPreferences.getInstance();
    await sp.setString('ui_material', _material);
    for (final e in _anim.entries) {
      await sp.setBool('anim_${e.key}', e.value);
    }
    await AppSettings.saveTheme(_theme);
    await AppSettings.saveLang(_lang);
    await AppSettings.markFirstRunDone();
    if (mounted) Navigator.of(context).pop([_theme, _lang]);
  }

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    return Center(
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 480),
        child: LiquidGlass(
          radius: 34,
          padding: const EdgeInsets.fromLTRB(26, 22, 26, 16),
          child: SizedBox(
            height: 560,
            child: Column(
              children: [
                Row(
                  children: [
                    Expanded(
                      child: Text(
                        I18n.t('welcome'),
                        style: const TextStyle(
                          fontSize: 19,
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                    ),
                    Text(
                      '${_page + 1}/3',
                      style: TextStyle(
                        fontSize: 11.5,
                        color: isDark ? Colors.white38 : Colors.black38,
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 10),
                // 三段式进度条，切换时也跟着动
                Row(
                  children: [
                    for (var i = 0; i < 3; i++) ...[
                      Expanded(
                        child: AnimatedContainer(
                          duration: const Duration(milliseconds: 260),
                          height: 3.5,
                          decoration: BoxDecoration(
                            borderRadius: BorderRadius.circular(99),
                            color: i <= _page
                                ? const Color(0xFF2F7BFF)
                                : (isDark ? Colors.white12 : Colors.black12),
                          ),
                        ),
                      ),
                      if (i < 2) const SizedBox(width: 5),
                    ],
                  ],
                ),
                const SizedBox(height: 16),
                Expanded(
                  child: PageView(
                    controller: _pc,
                    physics: const NeverScrollableScrollPhysics(),
                    onPageChanged: (i) => setState(() => _page = i),
                    children: [
                      _matPage(isDark),
                      _animPage(isDark),
                      _themePage(isDark),
                    ],
                  ),
                ),
                const SizedBox(height: 10),
                Row(
                  children: [
                    if (_page > 0)
                      TextButton(
                        onPressed: () => _go(-1),
                        child: Text(I18n.t('wBack')),
                      )
                    else
                      const SizedBox(width: 64),
                    const Spacer(),
                    LiquidButton(
                      text: _page == 2
                          ? I18n.t('confirm')
                          : I18n.t('wNext'),
                      icon: _page == 2
                          ? Icons.check_rounded
                          : Icons.arrow_forward_rounded,
                      onTap: _page == 2 ? _finish : () => _go(1),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }

  Widget _matPage(bool isDark) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          I18n.t('wMatTitle'),
          style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w600),
        ),
        const SizedBox(height: 5),
        Text(
          I18n.t('wMatDesc'),
          style: TextStyle(
            fontSize: 11.5,
            color: isDark ? Colors.white38 : Colors.black45,
          ),
        ),
        const SizedBox(height: 12),
        for (final m in _materials)
          Padding(
            padding: const EdgeInsets.only(bottom: 9),
            child: LiquidGlass(
              radius: 22,
              padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
              onTap: () => setState(() => _material = m.$1),
              child: Row(
                children: [
                  Icon(
                    m.$4,
                    size: 19,
                    color: _material == m.$1 ? const Color(0xFF2F7BFF) : null,
                  ),
                  const SizedBox(width: 11),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          m.$2,
                          style: const TextStyle(
                            fontSize: 13,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                        const SizedBox(height: 2),
                        Text(
                          m.$3,
                          style: TextStyle(
                            fontSize: 10.5,
                            color: isDark ? Colors.white38 : Colors.black45,
                          ),
                        ),
                      ],
                    ),
                  ),
                  Icon(
                    _material == m.$1
                        ? Icons.radio_button_checked_rounded
                        : Icons.radio_button_off_rounded,
                    size: 18,
                    color: const Color(0xFF2F7BFF),
                  ),
                ],
              ),
            ),
          ),
      ],
    );
  }

  Widget _animPage(bool isDark) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          I18n.t('wAnimTitle'),
          style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w600),
        ),
        const SizedBox(height: 5),
        Text(
          I18n.t('wAnimDesc'),
          style: TextStyle(
            fontSize: 11.5,
            color: isDark ? Colors.white38 : Colors.black45,
          ),
        ),
        const SizedBox(height: 6),
        Expanded(
          child: ListView(
            padding: EdgeInsets.zero,
            children: [
              for (final a in Ui.anims)
                SwitchListTile(
                  contentPadding: EdgeInsets.zero,
                  dense: true,
                  title: Text(
                    I18n.t('animName_${a.key}'),
                    style: const TextStyle(fontSize: 12.5),
                  ),
                  value: _anim[a.key] ?? a.defaultOn,
                  onChanged: (v) => setState(() => _anim[a.key] = v),
                ),
            ],
          ),
        ),
      ],
    );
  }

  Widget _themePage(bool isDark) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          I18n.t('pickTheme'),
          style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w600),
        ),
        const SizedBox(height: 12),
        // 顺序：智能 → 跟随系统 → 浅色 → 深色。
        // 「智能」按本地时间调度：06:00–18:00 浅色，18:00–06:00 深色。
        _opt(I18n.t('smart'), ThemeOption.smart),
        const SizedBox(height: 9),
        _opt(I18n.t('system'), ThemeOption.system),
        const SizedBox(height: 9),
        _opt(I18n.t('light'), ThemeOption.light),
        const SizedBox(height: 9),
        _opt(I18n.t('dark'), ThemeOption.dark),
        const SizedBox(height: 16),
        // 写全称，不用「简 / 繁 / EN」这种缩写 —— 用户第一眼要能看懂是什么语言
        Text('${I18n.t('language')}:', style: const TextStyle(fontSize: 12.5)),
        const SizedBox(height: 8),
        Wrap(
          spacing: 6,
          runSpacing: 6,
          children: [
            ChoiceChip(
              label: const Text('简体中文'),
              selected: _lang == 'zh',
              onSelected: (_) => setState(() => _lang = 'zh'),
            ),
            ChoiceChip(
              label: const Text('繁體中文'),
              selected: _lang == 'hant',
              onSelected: (_) => setState(() => _lang = 'hant'),
            ),
            ChoiceChip(
              label: const Text('English'),
              selected: _lang == 'en',
              onSelected: (_) => setState(() => _lang = 'en'),
            ),
            ChoiceChip(
              label: const Text('日本語'),
              selected: _lang == 'ja',
              onSelected: (_) => setState(() => _lang = 'ja'),
            ),
            ChoiceChip(
              label: const Text('한국어'),
              selected: _lang == 'ko',
              onSelected: (_) => setState(() => _lang = 'ko'),
            ),
          ],
        ),
      ],
    );
  }

  Widget _opt(String text, ThemeOption v) {
    final on = _theme == v;
    return LiquidGlass(
      radius: 22,
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 11),
      onTap: () => setState(() => _theme = v),
      child: Row(
        children: [
          Text(text, style: const TextStyle(fontSize: 14)),
          const Spacer(),
          Icon(
            on
                ? Icons.radio_button_checked_rounded
                : Icons.radio_button_off_rounded,
            size: 19,
            color: const Color(0xFF2F7BFF),
          ),
        ],
      ),
    );
  }
}

// ======================= 设置 =======================

class SettingsPage extends StatefulWidget {
  const SettingsPage({super.key});
  @override
  State<SettingsPage> createState() => _SettingsPageState();
}

class _SettingsPageState extends State<SettingsPage> {
  String _gpuMode = 'auto';
  bool _autoStart = true;
  String _repo = '';
  String _current = '1.4.0';
  String _updateMsg = '';
  List<String> _wl = [];
  String _installMsg = '';
  String _usbMsg = '';
  String _cpuMsg = '';
  bool _desktopFloat = false;
  bool _usbGuard = true;
  bool _autoplayOff = false;
  String _renderMsg = '';
  List<Map<String, dynamic>> _gpus = [];
  String _virusAction = 'ask';
  int _cleanInterval = 60;
  int _scanInterval = 60;
  bool _idleOnly = true;
  bool _scanFullSpeed = true;
  bool _pwdEnabled = false;
  bool _strictMode = true;
  bool _silentUpdate = true;
  bool _startupSound = false;

  /// 设置页内的 AI 搜索：锚点登记 + 关键词表 + 查询词
  final Map<String, GlobalKey> _anchors = <String, GlobalKey>{};
  final TextEditingController _skw = TextEditingController();
  String _sq = '';

  static const Map<String, List<String>> _settingKeywords =
      <String, List<String>>{
    '外观与动画': ['主题', '深色', '浅色', '语言', '动画', '帧率', '透明度', '玻璃'],
    '悬浮监控': ['悬浮窗', '桌面挂件', '监控条', '置顶'],
    '后台任务': ['定时', '扫描频率', '清理频率', '空闲', '计划', '自动扫描'],
    '安全': ['密码', '严格模式', '静默更新', '自动更新', '升级', '防护'],
    'AI 代理': ['mcp', 'ai', '助手', '接口', '协议'],
    '作者与项目': ['作者', '捐赠', '打赏', 'github', '酷安', '关于', '版本'],
    '垃圾清理频率': ['定时清理', '清理间隔'],
    '病毒查杀频率': ['定时扫描', '扫描间隔', '查毒'],
    '只在系统空闲时运行': ['空闲', '不打扰'],
    '查杀性能模式': ['全速', '省电', '扫描速度'],
    '立即执行一轮': ['马上清理', '立刻扫描'],
    '密码保护': ['密码', '锁', '验证'],
    '严格模式': ['严格', '拦截'],
    '发现新版本时静默安装': ['自动更新', '升级', '静默'],
    '隔离库': ['病毒', '隔离区', '恢复'],
  };

  static const Map<String, List<String>> _settingKeywordsEn =
      <String, List<String>>{
    '外观与动画': ['theme', 'dark', 'light', 'language', 'animation', 'fps', 'opacity', 'glass', 'appearance'],
    '悬浮监控': ['floating', 'widget', 'monitor', 'always on top', 'overlay'],
    '后台任务': ['schedule', 'frequency', 'idle', 'plan', 'auto scan', 'background'],
    '安全': ['password', 'strict', 'silent update', 'auto update', 'upgrade', 'protection'],
    'AI 代理': ['mcp', 'ai', 'assistant', 'api', 'protocol'],
    '作者与项目': ['author', 'donate', 'sponsor', 'github', 'about', 'version'],
    '垃圾清理频率': ['clean schedule', 'cleanup interval', 'clean interval'],
    '病毒查杀频率': ['scan schedule', 'scan interval', 'virus scan'],
    '只在系统空闲时运行': ['idle', 'do not disturb'],
    '查杀性能模式': ['full speed', 'power saving', 'scan speed', 'performance'],
    '立即执行一轮': ['clean now', 'scan now', 'run now'],
    '密码保护': ['password', 'lock', 'verify'],
    '严格模式': ['strict', 'block'],
    '发现新版本时静默安装': ['auto update', 'upgrade', 'silent'],
    '隔离库': ['virus', 'quarantine', 'restore'],
  };

  static const Map<String, List<String>> _settingKeywordsJa =
      <String, List<String>>{
    '外观与动画': ['テーマ', 'ダーク', 'ライト', '言語', 'アニメーション', 'フレームレート', '透明度', 'ガラス', '外観'],
    '悬浮监控': ['フローティング', 'ウィジェット', 'モニター', '常に最前面', 'オーバーレイ'],
    '后台任务': ['スケジュール', '頻度', 'アイドル', '計画', '自動スキャン', 'バックグラウンド'],
    '安全': ['パスワード', '厳格モード', 'サイレント更新', '自動更新', 'アップグレード', '保護'],
    'AI 代理': ['mcp', 'ai', 'アシスタント', 'api', 'プロトコル'],
    '作者与项目': ['作者', '寄付', '支援', 'github', 'について', 'バージョン'],
    '垃圾清理频率': ['定期クリーン', 'クリーン間隔', '掃除'],
    '病毒查杀频率': ['定期スキャン', 'スキャン間隔', 'ウイルス'],
    '只在系统空闲时运行': ['アイドル', '邪魔しない'],
    '查杀性能模式': ['フルスピード', '省電力', 'スキャン速度', 'パフォーマンス'],
    '立即执行一轮': ['今すぐクリーン', '今すぐスキャン', '実行'],
    '密码保护': ['パスワード', 'ロック', '認証'],
    '严格模式': ['厳格', 'ブロック'],
    '发现新版本时静默安装': ['自動更新', 'アップグレード', 'サイレント'],
    '隔离库': ['ウイルス', '隔離', '復元'],
  };

  static const Map<String, List<String>> _settingKeywordsKo =
      <String, List<String>>{
    '外观与动画': ['테마', '다크', '라이트', '언어', '애니메이션', '프레임', '투명도', '유리', '외관'],
    '悬浮监控': ['플로팅', '위젯', '모니터', '항상 위', '오버레이'],
    '后台任务': ['예약', '주기', '유휴', '계획', '자동 스캔', '백그라운드'],
    '安全': ['비밀번호', '엄격 모드', '조용한 업데이트', '자동 업데이트', '업그레이드', '보호'],
    'AI 代理': ['mcp', 'ai', '어시스턴트', 'api', '프로토콜'],
    '作者与项目': ['작성자', '기부', '후원', 'github', '정보', '버전'],
    '垃圾清理频率': ['정기 정리', '정리 간격', '청소'],
    '病毒查杀频率': ['정기 검사', '검사 간격', '바이러스'],
    '只在系统空闲时运行': ['유휴', '방해 금지'],
    '查杀性能模式': ['최고 속도', '절전', '검사 속도', '성능'],
    '立即执行一轮': ['지금 정리', '지금 검사', '실행'],
    '密码保护': ['비밀번호', '잠금', '인증'],
    '严格模式': ['엄격', '차단'],
    '发现新版本时静默安装': ['자동 업데이트', '업그레이드', '자동 설치'],
    '隔离库': ['바이러스', '격리', '복원'],
  };

  String _canonicalSettingLabel(String key) {
    final raw = key.startsWith('§') ? key.substring(1) : key;
    if (_settingKeywords.containsKey(raw)) return raw;
    for (final zh in _settingKeywords.keys) {
      if (I18n.t(zh) == raw) return zh;
    }
    return raw;
  }

  List<String> _keywordsForSetting(String key) {
    final canonical = _canonicalSettingLabel(key);
    final base = _settingKeywords[canonical] ?? const <String>[];
    switch (I18n.lang) {
      case 'zh':
        return base;
      case 'hant':
        return base.map(I18n.t).toSet().toList();
      case 'en':
        return <String>{
          ...?_settingKeywordsEn[canonical],
          ...base.map(I18n.t),
        }.toList();
      case 'ja':
        return <String>{
          ...?_settingKeywordsJa[canonical],
          ...base.map(I18n.t),
        }.toList();
      case 'ko':
        return <String>{
          ...?_settingKeywordsKo[canonical],
          ...base.map(I18n.t),
        }.toList();
    }
    return base;
  }

  GlobalKey _keyOf(String label) =>
      _anchors.putIfAbsent(label, () => GlobalKey(debugLabel: label));

  Widget _anchored(String label, Widget child) =>
      KeyedSubtree(key: _keyOf(label), child: child);

  void _jumpTo(String label) {
    final c = _anchors[label]?.currentContext;
    setState(() {
      _sq = '';
      _skw.clear();
    });
    if (c == null) return;
    Scrollable.ensureVisible(
      c,
      duration: const Duration(milliseconds: 320),
      curve: Curves.easeOutCubic,
      alignment: 0.04,
    );
  }

  @override
  void dispose() {
    _skw.dispose();
    super.dispose();
  }

  Widget _settingSearch() {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final q = _sq.trim();
    final hits = q.isEmpty
        ? const <AiDoc<String>>[]
        : AiSearch.rank(
            <AiDoc<String>>[
              for (final k in _anchors.keys)
                if (k.isNotEmpty)
                  AiDoc<String>(
                    value: k,
                    title: I18n.t(k.startsWith('§') ? k.substring(1) : k),
                    keywords: _keywordsForSetting(k),
                  ),
            ],
            q,
            limit: 6,
          );
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        TextField(
          controller: _skw,
          onChanged: (v) => setState(() => _sq = v),
          decoration: InputDecoration(
            hintText: I18n.t('在设置里找：说人话也行，如「定时扫描」「自启动」'),
            prefixIcon: const Icon(Icons.search_rounded, size: 18),
            isDense: true,
            border: OutlineInputBorder(borderRadius: BorderRadius.circular(12)),
          ),
        ),
        if (q.isNotEmpty)
          Padding(
            padding: const EdgeInsets.only(top: 8),
            child: hits.isEmpty
                ? Text(
                    I18n.t('没找到，换个说法试试'),
                    style: TextStyle(
                      fontSize: 12,
                      color: isDark ? Colors.white54 : Colors.black45,
                    ),
                  )
                : Wrap(
                    spacing: 8,
                    runSpacing: 6,
                    children: [
                      for (final h in hits)
                        ActionChip(
                          label: Text(h.title),
                          onPressed: () => _jumpTo(h.value),
                        ),
                    ],
                  ),
          ),
      ],
    );
  }

  @override
  void initState() {
    SharedPreferences.getInstance().then((sp) {
      if (!mounted) return;
      setState(() {
        _usbGuard = sp.getBool('usb_guard') ?? true;
        _autoplayOff = sp.getBool('autoplay_off') ?? false;
      });
    });
    super.initState();
    _loadAll();
  }

  Future<void> _loadAll() async {
    final sp = await SharedPreferences.getInstance();
    // 先在后台 isolate 把五组原生配置读回来，UI isolate 只做 setState。
    Map<String, dynamic> bundle = const {};
    try {
      bundle = await Isolate.run(_settingsBundleTask);
    } catch (_) {}
    if (!mounted) return;
    final cfg = (bundle['cfg'] as Map?)?.cast<String, dynamic>() ?? const {};
    final wl = (bundle['wl'] as Map?)?.cast<String, dynamic>() ?? const {};
    final cpu = (bundle['cpu'] as Map?)?.cast<String, dynamic>() ?? const {};
    final sec = (bundle['sec'] as Map?)?.cast<String, dynamic>() ?? const {};
    final g = (bundle['gpu'] as Map?)?.cast<String, dynamic>() ?? const {};
    // 默认开启：首次启动/老配置没有这个键时，主动把 HKCU Run 项登记上，
    // 而不是只把开关画成「开」、注册表里其实没有。
    if (!sp.containsKey('autostart') && Platform.isWindows) {
      Api.autostartSet('QW安全电脑管家', Platform.resolvedExecutable, true);
      await sp.setBool('autostart', true);
    }
    setState(() {
      _autoStart = sp.getBool('autostart') ?? true;
      _startupSound = sp.getBool('startup_sound') ?? false;
      _repo = sp.getString('github_repo') ?? '';
      _current = sp.getString('app_version') ?? '1.4.0';
      final pending = sp.getString('pending_update') ?? '';
      _updateMsg = pending.isEmpty ? '' : I18n.ts('发现新版本 {ver}，点这里更新', {'ver': pending});
      _desktopFloat = sp.getBool('ui_desktop_float') ?? false;
      if (g['success'] == true && g['data'] is Map) {
        _gpus = ((g['data']['gpus'] as List?) ?? const [])
            .map((e) => (e as Map).cast<String, dynamic>())
            .toList();
      }
      if (cfg['success'] == true && cfg['data'] is Map) {
        _gpuMode = (cfg['data']['gpu_mode']?.toString() ?? 'auto');
      }
      if (wl['success'] == true && wl['data'] is Map) {
        _wl = ((wl['data']['items'] as List?) ?? const [])
            .map((e) => e.toString())
            .toList();
      }
      if (cpu['success'] == true && cpu['data'] is Map) {
        _cpuMsg = I18n.ts('{n} 核 · {note}', {'n': '${cpu['data']['cores']}', 'note': '${cpu['data']['note'] ?? ''}'});
      }
      if (sec['success'] == true && sec['data'] is Map) {
        final d = sec['data'];
        _virusAction = d['virus_action']?.toString() ?? 'ask';
        _cleanInterval = (d['clean_interval_min'] as num?)?.toInt() ?? 60;
        _scanInterval = (d['scan_interval_min'] as num?)?.toInt() ?? 60;
        _idleOnly = d['idle_only'] == true;
        _scanFullSpeed = d['scan_full_speed'] != false;
        _pwdEnabled = d['pwd_enabled'] == true;
        _strictMode = d['strict_mode'] != false;
        _silentUpdate = d['silent_update'] != false;
      }
    });
  }

  Future<void> _saveBool(String key, bool v) async {
    final sp = await SharedPreferences.getInstance();
    await sp.setBool(key, v);
  }

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    return Padding(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          PageTitle(
            title: I18n.t('settings'),
            subtitle: I18n.t('界面材质、性能、更新与安全项'),
          ),
          const SizedBox(height: 14),
          Expanded(
            child: ListView(
              children: [
                _settingSearch(),
                _section(I18n.t('外观与动画')),
                _anchored('实时帧耗时', _perfRow()),
                _anchored('低占用模式', _switchRow(
                  Icons.energy_savings_leaf_rounded,
                  I18n.t('低占用模式（关模糊/光效，GPU 明显下降）'),
                  Ui.lowGpu.value,
                  (v) async {
                    setState(() => Ui.lowGpu.value = v);
                    _saveBool('ui_lowgpu', v);
                  },
                )),
                _anchored('U 盘防护', _switchRow(
                  Icons.usb_rounded,
                  I18n.t('插入 U 盘自动查杀（默认开）'),
                  _usbGuard,
                  (v) async {
                    setState(() => _usbGuard = v);
                    final sp = await SharedPreferences.getInstance();
                    await sp.setBool('usb_guard', v);
                  },
                )),
                _anchored('自定义字体', _switchRow(
                  Icons.font_download_rounded,
                  Ui.fontPath.value.isEmpty
                      ? I18n.t('自定义字体（当前：系统/内置）')
                      : I18n.ts('自定义字体（当前：{name}）', {'name': Ui.fontPath.value.split(Platform.pathSeparator).last}),
                  Ui.fontPath.value.isNotEmpty,
                  (v) async {
                    if (!v) {
                      Ui.fontPath.value = '';
                      final sp = await SharedPreferences.getInstance();
                      await sp.remove('font_path');
                      if (mounted) setState(() {});
                      return;
                    }
                    final ctrl = TextEditingController(text: Ui.fontPath.value);
                    final path = await showDialog<String>(
                      context: context,
                      builder: (_) => QDialog(
                        icon: Icons.font_download_rounded,
                        title: I18n.t('导入字体'),
                        body: I18n.t('填一个 .ttf/.otf 的完整路径（例如 C:\\Windows\\Fonts\\msyh.ttc）。导入后界面立刻换字体。'),
                        okText: I18n.t('应用'),
                        cancelText: I18n.t('取消'),
                        child: TextField(
                          controller: ctrl,
                          decoration: InputDecoration(
                            hintText: r'C:\Windows\Fonts\simhei.ttf',
                            isDense: true,
                          ),
                        ),
                      ),
                    );
                    final fp = (path ?? '').trim();
                    ctrl.dispose();
                    if (fp.isEmpty) return;
                    try {
                      final bytes = await File(fp).readAsBytes();
                      final loader = FontLoader('QwCustomFont')
                        ..addFont(Future.value(ByteData.view(bytes.buffer)));
                      await loader.load();
                      Ui.fontPath.value = fp;
                      final sp = await SharedPreferences.getInstance();
                      await sp.setString('font_path', fp);
                      if (mounted) setState(() {});
                    } catch (e) {
                      if (mounted) {
                        ScaffoldMessenger.of(context).showSnackBar(
                            SnackBar(content: Text(I18n.ts('字体加载失败：{e}', {'e': '$e'}))));
                      }
                    }
                  },
                )),
                _anchored('自动播放', _switchRow(
                  Icons.play_circle_outline_rounded,
                  I18n.t('关闭自动播放（插盘不自动运行）'),
                  _autoplayOff,
                  (v) async {
                    setState(() => _autoplayOff = v);
                    await Native.autoplaySetAsync(v);
                  },
                )),
                _anchored('界面主题', _themeRow()),
                _anchored('材质与玻璃', _materialRow()),
                for (final a in Ui.anims) _anchored('${I18n.t('wAnimTitle')} · ${I18n.t('animName_${a.key}')}', _animRow(a)),
                _anchored('界面语言', _langRow()),
                _section(I18n.t('悬浮监控')),
                _switchRow(
                  Icons.picture_in_picture_alt_rounded,
                  I18n.t('floatingWindow'),
                  Ui.floating.value,
                  (v) {
                    setState(() => Ui.floating.value = v);
                    _saveBool('ui_floating', v);
                  },
                ),
                _metricRow(),
                _switchRow(
                  Icons.open_in_new_rounded,
                  I18n.t('桌面级悬浮窗（独立置顶窗口）'),
                  _desktopFloat,
                  (v) async {
                    setState(() => _desktopFloat = v);
                    _saveBool('ui_desktop_float', v);
                    if (v) {
                      final ok = await openDesktopMonitor();
                      if (!ok && context.mounted) {
                        _alert(context, I18n.t('无法创建独立窗口'), I18n.t('当前环境不支持多窗口引擎，已退回应用内浮层。'));
                      }
                    } else {
                      await closeDesktopMonitor();
                    }
                  },
                ),
                _section(I18n.t('graphicsMode')),
                _gpuInfoRow(),
                _choiceRow(['auto', 'discrete', 'integrated']),
                if (_renderMsg.isNotEmpty)
                  Padding(
                    padding: const EdgeInsets.only(top: 6, left: 4),
                    child: Text(
                      _renderMsg,
                      style: const TextStyle(
                        fontSize: 11,
                        color: Color(0xFF2F7BFF),
                      ),
                    ),
                  ),
                _actionRow(
                  Icons.bolt_rounded,
                  I18n.t('cpuSchedule'),
                  _cpuMsg,
                  () async {
                    final r = Api.cpuProfile();
                    setState(
                      () => _cpuMsg = r['success'] == true
                          ? I18n.ts('{n} 核 · {note}', {'n': '${r['data']['cores']}', 'note': '${r['data']['note']}'})
                          : I18n.t('不可用'),
                    );
                  },
                ),
                _section(I18n.t('scan')),
                _virusActionRow(),
                _actionRow(
                  Icons.inventory_2_rounded,
                  I18n.t('隔离库'),
                  I18n.t('病毒收在这里，可恢复可清除'),
                  () async {
                    final r = Api.quarantineList();
                    final items = r['success'] == true && r['data'] is Map
                        ? ((r['data']['items'] as List?) ?? const [])
                        : const [];
                    if (!context.mounted) return;
                    _alert(
                      context,
                      I18n.t('隔离库'),
                      items.isEmpty
                          ? I18n.t('还没关进去过东西。')
                          : I18n.ts('共 {n} 项。到左侧「隔离库」页可以看详情、恢复或清除。', {'n': '${items.length}'}),
                    );
                  },
                ),
                _actionRow(
                  Icons.playlist_add_check_rounded,
                  I18n.t('whitelist'),
                  I18n.ts('共 {n} 项', {'n': '${_wl.length}'}),
                  () async {
                    final r = Api.whitelist();
                    if (r['success'] == true) {
                      setState(
                        () => _wl = ((r['data']['items'] as List?) ?? const [])
                            .map((e) => e.toString())
                            .toList(),
                      );
                    }
                    if (context.mounted)
                      _showList(context, I18n.t('whitelist'), _wl, (p) async {
                        if (!await strictAuth(context, I18n.t('移除信任文件'))) return;
                        Api.whitelistRemove(p);
                        final rr = Api.whitelist();
                        setState(
                          () => _wl =
                              ((rr['data']['items'] as List?) ?? const [])
                                  .map((e) => e.toString())
                                  .toList(),
                        );
                      });
                  },
                ),
                _actionRow(
                  Icons.usb_rounded,
                  I18n.t('usbCheck'),
                  _usbMsg,
                  () async {
                    final r = Api.usb();
                    if (r['success'] == true) {
                      final d = r['data'];
                      final risky = d['risky_count'] ?? 0;
                      final drives = (d['drives'] as List?) ?? const [];
                      setState(
                        () => _usbMsg = drives.isEmpty
                            ? I18n.t('未发现 U 盘')
                            : I18n.ts('{n} 个设备 · 风险 {risky}', {'n': '${drives.length}', 'risky': '$risky'}),
                      );
                      if (context.mounted && risky > 0) {
                        _alert(context, I18n.t('U 盘风险'), I18n.t('检测到 autorun.inf，建议先扫描再打开。'));
                      }
                    }
                  },
                ),
                _section(I18n.t('tools')),
                // 运行库补全已经从设置页移走：工具页里本来就有一整张卡片
                // （带扫描 → 确认 → 后台补齐的完整流程）。设置页这里只留一条
                // 「点一下看缺什么」的残废版，同一功能两个入口，用户反而找不到。
                _actionRow(
                  Icons.storage_rounded,
                  I18n.t('installRec'),
                  _installMsg,
                  () async {
                    final r = Api.recommendDir();
                    setState(
                      () => _installMsg = r['success'] == true
                          ? '${r['data']['reason']}'
                          : '${r['message']}',
                    );
                  },
                ),
                _section(I18n.t('update')),
                _repoRow(),
                _actionRow(
                  Icons.system_update_rounded,
                  I18n.t('update'),
                  _updateMsg,
                  _checkUpdate,
                ),
                _section(I18n.t('后台任务')),
                _actionRow(
                  Icons.cleaning_services_rounded,
                  I18n.t('垃圾清理频率'),
                  _intervalText(_cleanInterval),
                  () async {
                    await _pickInterval(
                      I18n.t('垃圾清理频率'),
                      _cleanInterval,
                      'clean_interval_min',
                      (v) => setState(() => _cleanInterval = v),
                    );
                  },
                  guard: false,
                ),
                _actionRow(
                  Icons.shield_rounded,
                  I18n.t('病毒查杀频率'),
                  _intervalText(_scanInterval),
                  () async {
                    await _pickInterval(
                      I18n.t('病毒查杀频率'),
                      _scanInterval,
                      'scan_interval_min',
                      (v) => setState(() => _scanInterval = v),
                    );
                  },
                  guard: false,
                ),
                _switchRow(
                  Icons.hourglass_bottom_rounded,
                  I18n.t('只在系统空闲时运行'),
                  _idleOnly,
                  (v) async {
                    setState(() => _idleOnly = v);
                    Api.securitySet('idle_only', v);
                  },
                ),
                _switchRow(Icons.speed_rounded, I18n.t('查杀性能模式'), _scanFullSpeed, (
                  v,
                ) async {
                  setState(() => _scanFullSpeed = v);
                  Api.securitySet('scan_full_speed', v);
                }),
                _actionRow(Icons.play_circle_rounded, I18n.t('立即执行一轮'), I18n.t('不等时间，马上扫一遍'),
                    () async {
                  final r = Api.bgRunOnce();
                  if (context.mounted) {
                    _alert(
                      context,
                      I18n.t('执行完成'),
                      r['success'] == true
                          ? I18n.ts('释放 {size}，删除 {n} 个文件，命中 {h} 项', {'size': _size((r['data']['freed'] as num?) ?? 0), 'n': '${r['data']['deleted'] ?? 0}', 'h': '${r['data']['found'] ?? 0}'})
                          : '${r['message']}',
                    );
                  }
                }),
                _section(I18n.t('安全')),
                _switchRow(
                  Icons.system_update_alt_rounded,
                  I18n.t('发现新版本时静默安装'),
                  _silentUpdate,
                  (v) async {
                    if (!v) {
                      final ok = await showDialog<bool>(
                        context: context,
                        builder: (_) => QDialog(
                          icon: Icons.system_update_alt_rounded,
                          title: I18n.t('关闭静默更新'),
                          body: I18n.t('关闭后将无法体验新功能，也不会自动修补漏洞。确定要关闭吗？'),
                          okText: I18n.t('确定关闭'),
                          cancelText: I18n.t('保持开启'),
                        ),
                      );
                      if (ok != true) return;
                    }
                    if (!await strictAuth(context, I18n.t('修改静默更新'))) return;
                    setState(() => _silentUpdate = v);
                    Api.securitySet('silent_update', v);
                  },
                  guard: false,
                ),
                _switchRow(Icons.lock_rounded, I18n.t('密码保护'), _pwdEnabled, (v) async {
                  if (v) {
                    final pwd = await _askNewPassword();
                    if (pwd == null) return;
                    final r = Api.passwordSet(pwd);
                    if (r['success'] != true) {
                      if (context.mounted)
                        _alert(context, I18n.t('设置失败'), '${r['message']}');
                      return;
                    }
                    setState(() => _pwdEnabled = true);
                  } else {
                    final ok = await showDialog<bool>(
                      context: context,
                      builder: (_) => QDialog(
                        icon: Icons.lock_open_rounded,
                        title: I18n.t('关闭密码保护'),
                        body: I18n.t('关掉之后，退出后台、关闭自启动、关闭软件都不再需要验证身份。确定吗？'),
                        okText: I18n.t('确定关闭'),
                        cancelText: I18n.t('取消'),
                      ),
                    );
                    if (ok != true) return;
                    final pass = await _askPasswordFor(I18n.t('关闭密码保护'));
                    if (!pass) return;
                    final r = Api.passwordClear();
                    if (r['success'] != true) {
                      if (context.mounted)
                        _alert(context, I18n.t('关闭失败'), '${r['message']}');
                      return;
                    }
                    setState(() => _pwdEnabled = false);
                  }
                }, guard: false),
                _switchRow(
                  Icons.verified_user_rounded,
                  I18n.t('严格模式'),
                  _pwdEnabled && _strictMode,
                  (v) async {
                    if (!_pwdEnabled) return;
                    if (!await askPasswordFor(context, I18n.t('修改严格模式'))) return;
                    final r = Api.securitySet('strict_mode', v);
                    if (!mounted) return;
                    if (r['success'] != true) {
                      _alert(context, I18n.t('修改失败'), '${r['message']}');
                      return;
                    }
                    setState(() => _strictMode = v);
                  },
                  enabled: _pwdEnabled,
                  guard: false,
                ),
                _section(I18n.t('AI 代理')),
                _actionRow(
                  Icons.smart_toy_rounded,
                  I18n.t('AI 代理 · MCP 助手'),
                  I18n.t('只读接入 Claude / Cursor 等 AI 客户端'),
                  _showMcpInfo,
                  guard: false,
                ),
                _section(I18n.t('autostart')),
                SwitchListTile(
                  contentPadding: EdgeInsets.zero,
                  title: Text(I18n.t('autostart')),
                  subtitle: Text(
                    Platform.isWindows
                        ? I18n.t('开机登录后自动拉起后台防护：在注册表 HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run 下登记 QWGuard。关闭后该项会被删除，开机不再自动防护。')
                        : I18n.t('开机登录后自动拉起后台防护：在 ~/.config/autostart 写一个 QWGuard 启动项。'),
                    style: const TextStyle(fontSize: 11),
                  ),
                  value: _autoStart,
                  onChanged: (v) async {
                    if (!v) {
                      final ok = await showDialog<bool>(
                        context: context,
                        builder: (_) => QDialog(
                          icon: Icons.power_off_rounded,
                          title: I18n.t('不建议关闭自启动'),
                          body:
                              I18n.t('关掉之后，开机不会自动进入防护状态，这段时间电脑是不设防的，安全性会下降。\n\n确定要关闭吗？'),
                          okText: I18n.t('仍然关闭'),
                          cancelText: I18n.t('保持开启'),
                        ),
                      );
                      if (ok != true) return;
                    }
                    if (!await strictAuth(context, I18n.t('修改开机自启动'))) return;
                    if (_pwdEnabled && !_strictMode) {
                      final pass = await _askPasswordFor(I18n.t('关闭自启动'));
                      if (!pass) return;
                    }
                    if (v) {
                      // 老版本登记的是英文名 QWGuard。先删掉它，否则同一个程序
                      // 在注册表里会挂两条，任务管理器的启动项里会出现两个同名项。
                      Api.autostartSet(
                        'QWGuard',
                        Platform.resolvedExecutable,
                        false,
                      );
                    }
                    final r = Api.autostartSet(
                      'QW安全电脑管家',
                      Platform.resolvedExecutable,
                      v,
                    );
                    setState(() => _autoStart = v);
                    _saveBool('autostart', v);
                    if (context.mounted) {
                      ScaffoldMessenger.of(context).showSnackBar(
                        SnackBar(content: Text(r['message']?.toString() ?? '')),
                      );
                    }
                  },
                ),
                _switchRow(Icons.volume_up_rounded, I18n.t('启动音效'), _startupSound, (v) {
                  setState(() => _startupSound = v);
                  _saveBool('startup_sound', v);
                }),
                Padding(
                  padding: const EdgeInsets.only(top: 10),
                  child: Text(
                    I18n.t('卸载时会清理安装目录与 HKCU 注册表项，避免残留。'),
                    style: TextStyle(
                      fontSize: 11,
                      color: isDark ? Colors.white38 : Colors.black38,
                    ),
                  ),
                ),
                _section(I18n.t('configDataSection')),
                _actionRow(
                  Icons.enhanced_encryption_rounded,
                  I18n.t('configExportTitle'),
                  I18n.t('configExportSub'),
                  _exportConfigDialog,
                ),
                _actionRow(
                  Icons.settings_backup_restore_rounded,
                  I18n.t('configImportTitle'),
                  I18n.t('configImportSub'),
                  _importConfigDialog,
                ),
                _section(I18n.t('作者与项目')),
                _authorRow(),
                const SizedBox(height: 30),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Future<void> _exportConfigDialog() async {
    final r = await showDialog<Map<String, dynamic>>(
      context: context,
      builder: (_) => const _ConfigExportDialog(),
    );
    if (r == null || !mounted) return;
    final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? {};
    _alert(
      context,
      I18n.t('导出成功'),
      '${I18n.t('configExportOkPrefix')}${d['path'] ?? ''}\n'
      '${I18n.ts('configExportOkSummary', {
        'n': '${d['file_count'] ?? 0}',
        'b': _prettyBytes((d['bytes'] as num?) ?? 0),
      })}',
    );
  }

  Future<void> _importConfigDialog() async {
    final r = await showDialog<Map<String, dynamic>>(
      context: context,
      builder: (_) => const _ConfigImportDialog(),
    );
    if (r == null || !mounted) return;
    final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? {};
    _alert(
      context,
      I18n.t('configImportDoneTitle'),
      I18n.ts('configImportDoneBody', {
        'n': '${d['restored'] ?? 0}',
        'b': _prettyBytes((d['bytes'] as num?) ?? 0),
      }),
    );
  }

  String _intervalText(int m) {
    if (m <= 0) return I18n.t('关闭');
    if (m < 1440) return I18n.ts('{n} 小时', {'n': '${m ~/ 60}'});
    return I18n.ts('{n} 天', {'n': '${m ~/ 1440}'});
  }

  /// 发现病毒时的处理方式：自动 / 询问 / 仅记录
  Widget _virusActionRow() {
    final opts = [
      ('auto', I18n.t('自动处理'), I18n.t('查到直接进隔离库')),
      ('ask', I18n.t('询问我'), I18n.t('弹窗让你决定（默认）')),
      ('record', I18n.t('仅记录'), I18n.t('只记一笔，不动文件')),
    ];
    final cur = opts.firstWhere(
      (o) => o.$1 == _virusAction,
      orElse: () => opts[1],
    );
    return _actionRow(
      Icons.notifications_active_rounded,
      I18n.t('发现病毒时'),
      cur.$2,
      () async {
        final r = await showDialog<String>(
          context: context,
          builder: (_) => SimpleDialog(
            title: Text(I18n.t('发现病毒时')),
            children: [
              for (final o in opts)
                SimpleDialogOption(
                  onPressed: () => Navigator.of(context).pop(o.$1),
                  child: Row(
                    children: [
                      Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            o.$2,
                            style: const TextStyle(fontWeight: FontWeight.w600),
                          ),
                          const SizedBox(height: 2),
                          Text(o.$3, style: const TextStyle(fontSize: 11)),
                        ],
                      ),
                      const Spacer(),
                      if (_virusAction == o.$1)
                        const Icon(Icons.check_rounded, size: 18),
                    ],
                  ),
                ),
            ],
          ),
        );
        if (r == null) return;
        if (!await strictAuth(context, I18n.t('修改发现病毒时的处理方式'))) return;
        setState(() => _virusAction = r);
        Api.securitySet('virus_action', r);
      },
      guard: false,
    );
  }

  /// 选频率：1/2/4/6/8/12 小时，1~5 天，关闭（关闭要二级确认）
  Future<void> _pickInterval(
    String title,
    int cur,
    String key,
    ValueChanged<int> done,
  ) async {
    final opts = [
      (60, I18n.t('1 小时')),
      (120, I18n.t('2 小时')),
      (240, I18n.t('4 小时')),
      (360, I18n.t('6 小时')),
      (480, I18n.t('8 小时')),
      (720, I18n.t('12 小时')),
      (1440, I18n.t('1 天')),
      (2880, I18n.t('2 天')),
      (4320, I18n.t('3 天')),
      (5760, I18n.t('4 天')),
      (7200, I18n.t('5 天')),
      (-1, I18n.t('自定义…')),
      (0, I18n.t('关闭')),
    ];
    final r = await showDialog<int>(
      context: context,
      builder: (_) => SimpleDialog(
        title: Text(title),
        children: [
          for (final o in opts)
            SimpleDialogOption(
              onPressed: () => Navigator.of(context).pop(o.$1),
              child: Row(
                children: [
                  Text(o.$2),
                  const Spacer(),
                  if (cur == o.$1) const Icon(Icons.check_rounded, size: 18),
                ],
              ),
            ),
        ],
      ),
    );
    if (r == null) return;
    if (r == -1) {
      // 自定义间隔：只让填分钟数，30 = 半小时、1440 = 1 天
      final ctrl = TextEditingController(text: cur > 0 ? '$cur' : '');
      final v = await showDialog<int>(
        context: context,
        builder: (ctx) => QDialog(
          icon: Icons.timer_rounded,
          title: I18n.ts('{title} · 自定义', {'title': title}),
          body: I18n.t('填间隔分钟数。例：30 = 半小时一次，1440 = 一天一次，最小 5 分钟。'),
          okText: I18n.t('确定'),
          cancelText: I18n.t('取消'),
          child: TextField(
            controller: ctrl,
            keyboardType: TextInputType.number,
            decoration: InputDecoration(hintText: I18n.t('例如 45')),
          ),
          onOk: () => Navigator.of(ctx).pop(int.tryParse(ctrl.text.trim())),
        ),
      );
      ctrl.dispose();
      if (v == null) return;
      if (v < 5) {
        if (mounted) _alert(context, I18n.t('间隔太短'), I18n.t('最少 5 分钟，太频繁会一直占着磁盘。'));
        return;
      }
      if (!await strictAuth(context, title)) return;
      setState(() => done(v));
      Api.securitySet(key, v);
      return;
    }
    if (r == 0) {
      final ok = await showDialog<bool>(
        context: context,
        builder: (_) => QDialog(
          icon: Icons.hourglass_disabled_rounded,
          title: I18n.t('确定要关闭吗？'),
          body: I18n.t('关闭之后就不会再自动清理和查杀，垃圾会慢慢攒起来，病毒也没人盯着，安全性会下降。'),
          okText: I18n.t('仍然关闭'),
          cancelText: I18n.t('保持开启'),
        ),
      );
      if (ok != true) return;
    }
    if (_pwdEnabled && !_strictMode) {
      final pass = await _askPasswordFor(I18n.t('修改后台任务频率'));
      if (!pass) return;
    } else if (!await strictAuth(context, I18n.t('修改后台任务频率'))) {
      return;
    }
    setState(() => done(r));
    Api.securitySet(key, r);
  }

  /// AI 代理（MCP）：只读服务端接入说明。
  /// 不把删除/隔离/改设置开放给 AI，避免提示注入或误操作动用户文件。
  Future<void> _showMcpInfo() async {
    final dir = File(Platform.resolvedExecutable).parent.path;
    final sep = Platform.isWindows ? '\\' : '/';
    final mcp = '$dir${sep}qw_mcp${Platform.isWindows ? '.exe' : ''}';
    final has = await File(mcp).exists();
    final config = JsonEncoder.withIndent('  ').convert({
      'mcpServers': {
        'qwguard': {'command': mcp},
      },
    });
    var copied = false;
    await showDialog<void>(
      context: context,
      builder: (ctx) => QDialog(
        icon: Icons.smart_toy_rounded,
        title: I18n.t('AI 代理 · MCP 助手'),
        body: has
            ? I18n.t('把下面的配置加到 Claude Desktop / Cursor 的 MCP 配置里，重启客户端即可连接。\n\n只开放 6 个只读工具：安全状态、硬件指标、清理预览、隔离库列表、白名单、单文件扫描。AI 不能删除文件、不能改设置、不能动隔离区，严格模式不会被它绕过。')
            : I18n.t('没有找到 qw_mcp 服务端。请用 build_windows.ps1 重新构建安装包，或确认 qw_mcp.exe 与 QWGuard.exe 在同一目录。'),
        okText: has ? I18n.t('复制配置') : I18n.t('知道了'),
        cancelText: has ? I18n.t('关闭') : null,
        child: has
            ? ConstrainedBox(
                constraints: const BoxConstraints(maxHeight: 330),
                child: SingleChildScrollView(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      SelectableText(
                        I18n.ts('服务端：{mcp}', {'mcp': mcp}),
                        style: const TextStyle(fontSize: 11, height: 1.5),
                      ),
                      const SizedBox(height: 10),
                      Container(
                        width: double.infinity,
                        padding: const EdgeInsets.all(12),
                        decoration: BoxDecoration(
                          color: Colors.black.withOpacity(0.18),
                          borderRadius: BorderRadius.circular(14),
                        ),
                        child: SelectableText(
                          config,
                          style: const TextStyle(
                            fontSize: 11,
                            height: 1.5,
                            fontFamily: 'monospace',
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
              )
            : null,
        onOk: has
            ? () {
                Clipboard.setData(ClipboardData(text: config));
                copied = true;
                Navigator.of(ctx).pop();
              }
            : () => Navigator.of(ctx).pop(),
      ),
    );
    if (copied && mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(I18n.t('MCP 配置已复制，粘贴到 AI 客户端的 mcpServers 里即可'))),
      );
    }
  }

  Future<String?> _askNewPassword() async {
    final a = TextEditingController();
    final b = TextEditingController();
    var err = '';
    final res = await showDialog<String>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setS) => QDialog(
          icon: Icons.lock_rounded,
          title: I18n.t('设置密码'),
          body: err.isEmpty ? I18n.t('设置之后，退出后台再打开、关闭自启动、关闭软件都要验证。') : err,
          okText: I18n.t('保存'),
          cancelText: I18n.t('取消'),
          child: Column(
            children: [
              TextField(
                controller: a,
                obscureText: true,
                decoration: InputDecoration(
                  hintText: I18n.t('输入密码（至少 3 位）'),
                  isDense: true,
                ),
              ),
              const SizedBox(height: 8),
              TextField(
                controller: b,
                obscureText: true,
                decoration: InputDecoration(
                  hintText: I18n.t('再输一次'),
                  isDense: true,
                ),
              ),
            ],
          ),
          onOk: () {
            if (a.text.length < 3) {
              setS(() => err = I18n.t('至少 3 位'));
              return;
            }
            if (a.text != b.text) {
              setS(() => err = I18n.t('两次输入不一致'));
              return;
            }
            Navigator.of(ctx).pop(a.text);
          },
        ),
      ),
    );
    a.dispose();
    b.dispose();
    return res;
  }

  Future<bool> _askPasswordFor(String action) =>
      askPasswordFor(context, action);

  /// 作者信息：二维码 + GitHub 大字 + 仓库链接（点开走系统浏览器）+ 酷安
  Widget _authorRow() {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final accent = Theme.of(context).colorScheme.primary;
    return LiquidGlass(
      radius: 26,
      padding: const EdgeInsets.all(14),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.center,
        children: [
          GestureDetector(
            onTap: () => _showQr(context),
            child: ClipRRect(
              borderRadius: BorderRadius.circular(10),
              child: Image.asset(
                'assets/donate_qr.png',
                width: 108,
                height: 108,
                fit: BoxFit.cover,
              ),
            ),
          ),
          const SizedBox(width: 16),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  'QW351784',
                  style: const TextStyle(
                    fontSize: 22,
                    fontWeight: FontWeight.w800,
                    height: 1.1,
                  ),
                ),
                const SizedBox(height: 4),
                MouseRegion(
                  cursor: SystemMouseCursors.click,
                  child: GestureDetector(
                    onTap: () =>
                        _openUrl('https://github.com/QW351784/QWGuard'),
                    child: Text(
                      'github.com/QW351784/QWGuard',
                      style: TextStyle(
                        fontSize: 12,
                        color: accent,
                        decoration: TextDecoration.none,
                        height: 1.3,
                      ),
                    ),
                  ),
                ),
                const SizedBox(height: 10),
                Text(
                  I18n.t('酷安：QW123456780'),
                  style: TextStyle(
                    fontSize: 12,
                    color: isDark ? Colors.white60 : Colors.black54,
                  ),
                ),
                const SizedBox(height: 2),
                Text(
                  I18n.t('作者制作维护不容易，爱心捐款，一杯奶茶价钱，就是作者继续维护更新的动力。'),
                  style: TextStyle(
                    fontSize: 10.5,
                    color: isDark ? Colors.white38 : Colors.black38,
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  /// 用系统默认程序打开链接：Windows 走 url.dll，不会在应用内跳转
  void _openUrl(String url) {
    try {
      if (Platform.isWindows) {
        Process.run('rundll32', ['url.dll,FileProtocolHandler', url]);
      } else if (Platform.isMacOS) {
        Process.run('open', [url]);
      } else {
        Process.run('xdg-open', [url]);
      }
    } catch (_) {}
  }

  Widget _section(String t) => _anchored(
        '§$t',
        Padding(
        padding: const EdgeInsets.fromLTRB(4, 18, 4, 8),
        child: Text(
          t,
          style: const TextStyle(
            fontSize: 12,
            fontWeight: FontWeight.w700,
            letterSpacing: 0.6,
          ),
        ),
      ),
      );

  static const _animIcons = {
    'glass': Icons.auto_awesome_rounded,
    'blur': Icons.blur_linear_rounded,
    'refraction': Icons.water_rounded,
    'raytrace': Icons.flare_rounded,
    'water': Icons.tsunami_rounded,
    'sweep': Icons.waves_rounded,
    'particles': Icons.blur_on_rounded,
    'blobs': Icons.circle_outlined,
    'dockSpring': Icons.animation_rounded,
    'pageTransition': Icons.swap_horiz_rounded,
    'buttonPress': Icons.touch_app_rounded,
    'cardEntrance': Icons.view_carousel_rounded,
  };

  /// 实时帧耗时：把帧总耗时摊开给用户看
  Widget _perfRow() {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    return Padding(
      padding: const EdgeInsets.only(bottom: 8),
      child: LiquidGlass(
        radius: 26,
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
        child: Row(
          children: [
            const Icon(Icons.speed_rounded, size: 20),
            const SizedBox(width: 12),
            Expanded(
              child: Text(I18n.t('实时帧耗时'), style: const TextStyle(fontSize: 14)),
            ),
            ValueListenableBuilder<double>(
              valueListenable: Ui.frameMs,
              builder: (_, ms, __) {
                final fps = ms <= 0 ? 0.0 : 1000 / ms;
                return Text(
                  ms <= 0
                      ? '—'
                      : '${ms.toStringAsFixed(1)} ms · ${fps.toStringAsFixed(0)} FPS',
                  style: TextStyle(
                    fontSize: 12,
                    color: isDark ? Colors.white70 : Colors.black54,
                  ),
                );
              },
            ),
          ],
        ),
      ),
    );
  }

  /// 设置页的主题入口：智能 / 跟随系统 / 浅色 / 深色
  Widget _themeRow() {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final cur = Ui.theme.value;
    final label = switch (cur) {
      ThemeOption.smart => I18n.t('智能（白天浅色，夜间深色）'),
      ThemeOption.system => I18n.t('跟随系统'),
      ThemeOption.light => I18n.t('浅色模式'),
      ThemeOption.dark => I18n.t('深色模式'),
    };
    return Padding(
      padding: const EdgeInsets.only(bottom: 8),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          LiquidGlass(
            radius: 26,
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
            onTap: () async {
              if (!await strictAuth(context, I18n.t('修改界面主题'))) return;
              await _pickTheme();
            },
            child: Row(
              children: [
                const Icon(Icons.brightness_6_rounded, size: 20),
                const SizedBox(width: 12),
                Expanded(
                  child: Text(I18n.t('界面主题'), style: const TextStyle(fontSize: 14)),
                ),
                Flexible(
                  child: Text(
                    label,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 12.5,
                      color: isDark ? Colors.white70 : Colors.black54,
                    ),
                  ),
                ),
                const SizedBox(width: 4),
                const Icon(Icons.chevron_right_rounded, size: 18),
              ],
            ),
          ),
          if (cur == ThemeOption.smart)
            Padding(
              padding: const EdgeInsets.only(top: 5, left: 6),
              child: Text(
                I18n.t('智能调度：06:00–18:00 浅色，18:00–06:00 深色'),
                style: TextStyle(
                  fontSize: 11,
                  color: isDark ? Colors.white38 : Colors.black45,
                ),
              ),
            ),
        ],
      ),
    );
  }

  Future<void> _pickTheme() async {
    final cur = Ui.theme.value;
    final opts = <(ThemeOption, String, String)>[
      (
        ThemeOption.smart,
        I18n.t('智能（白天浅色，夜间深色）'),
        I18n.t('06:00–18:00 浅色，18:00–06:00 深色，按本地时间自动切'),
      ),
      (ThemeOption.system, I18n.t('跟随系统'), I18n.t('跟随 Windows 的浅色 / 深色设置')),
      (ThemeOption.light, I18n.t('浅色模式'), I18n.t('始终使用浅色界面')),
      (ThemeOption.dark, I18n.t('深色模式'), I18n.t('始终使用深色界面')),
    ];
    final picked = await showDialog<ThemeOption>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(I18n.t('界面主题'), style: const TextStyle(fontSize: 16)),
        contentPadding: const EdgeInsets.fromLTRB(8, 10, 8, 8),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            for (final o in opts)
              ListTile(
                dense: true,
                leading: Icon(
                  o.$1 == cur
                      ? Icons.radio_button_checked_rounded
                      : Icons.radio_button_off_rounded,
                  size: 18,
                  color: const Color(0xFF2F7BFF),
                ),
                title: Text(o.$2, style: const TextStyle(fontSize: 13)),
                subtitle: Text(o.$3, style: const TextStyle(fontSize: 11)),
                onTap: () => Navigator.of(ctx).pop(o.$1),
              ),
          ],
        ),
      ),
    );
    if (picked == null) return;
    Ui.theme.value = picked;
    await AppSettings.saveTheme(picked);
    if (mounted) setState(() {});
  }

  /// 设置页的材质入口：点开选五档
  Widget _materialRow() {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final label = switch (Ui.material.value) {
      'mica' => I18n.t('Windows 11 云母'),
      'aero' => I18n.t('Aero Win7 液态玻璃'),
      'glass' => I18n.t('QM 玻璃'),
      'solid' => I18n.t('纯色'),
      _ => I18n.t('液态玻璃'),
    };
    return Padding(
      padding: const EdgeInsets.only(bottom: 8),
      child: LiquidGlass(
        radius: 26,
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
        onTap: () async {
          if (!await strictAuth(context, I18n.t('修改界面材质'))) return;
          await _pickMaterial();
        },
        child: Row(
          children: [
            const Icon(Icons.palette_rounded, size: 20),
            const SizedBox(width: 12),
            Expanded(child: Text(I18n.t('界面材质'), style: const TextStyle(fontSize: 14))),
            Text(
              label,
              style: TextStyle(
                fontSize: 12.5,
                color: isDark ? Colors.white70 : Colors.black54,
              ),
            ),
            const SizedBox(width: 4),
            const Icon(Icons.chevron_right_rounded, size: 18),
          ],
        ),
      ),
    );
  }

  Future<void> _pickMaterial() async {
    final cur = Ui.material.value;
    final opts = <(String, String, String)>[
      ('glass', I18n.t('QM 玻璃（默认）'), I18n.t('边缘色散、流动折射、厚度高光')),
      ('auto', I18n.t('液态玻璃'), I18n.t('控件液态玻璃 + 窗口背景系统材质')),
      ('aero', I18n.t('Aero Win7 液态玻璃'), I18n.t('薄雾玻璃加顶部强高光')),
      ('mica', I18n.t('Windows 11 云母'), I18n.t('整窗云母，中性冷调')),
      ('solid', I18n.t('纯色'), I18n.t('不透明实色，最省性能')),
    ];
    final picked = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(I18n.t('界面材质'), style: const TextStyle(fontSize: 16)),
        contentPadding: const EdgeInsets.fromLTRB(8, 10, 8, 8),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            for (final o in opts)
              ListTile(
                dense: true,
                leading: Icon(
                  o.$1 == cur
                      ? Icons.radio_button_checked_rounded
                      : Icons.radio_button_off_rounded,
                  size: 18,
                  color: const Color(0xFF2F7BFF),
                ),
                title: Text(o.$2, style: const TextStyle(fontSize: 13)),
                subtitle: Text(o.$3, style: const TextStyle(fontSize: 11)),
                onTap: () => Navigator.of(ctx).pop(o.$1),
              ),
          ],
        ),
      ),
    );
    if (picked == null) return;
    setState(() => Ui.material.value = picked);
    final sp = await SharedPreferences.getInstance();
    await sp.setString('ui_material', picked);
  }

  Widget _animRow(AnimDef a) {
    final label = I18n.t('animName_${a.key}');
    final icon = _animIcons[a.key] ?? Icons.animation_rounded;
    return _switchRow(icon, label, Ui.isOn(a.key), (v) async {
      setState(() => Ui.on(a.key).value = v);
      final sp = await SharedPreferences.getInstance();
      await sp.setBool('anim_${a.key}', v);
      if (a.key == 'glass') {
        await sp.setBool('ui_glass', v);
        if (Platform.isWindows) {
          try {
            // 以前这里不管开还是关，都按当前材质直接调一次窗口特效，
            // 结果「开玻璃」反而把窗口刷成了普通/纯色底，看起来像被改回普安。
            // 现在只在关闭时降级为纯色；开启时按用户选的材质给对应特效，
            // 绝不偷偷把材质档改成 solid。
            final style = currentMatStyle();
            final WindowEffect eff;
            if (!v) {
              eff = WindowEffect.solid;
            } else {
              switch (style) {
                case MatStyle.glass:
                case MatStyle.auto:
                  eff = WindowEffect.mica;
                  break;
                case MatStyle.aero:
                  eff = WindowEffect.aero;
                  break;
                case MatStyle.mica:
                  eff = WindowEffect.mica;
                  break;
                case MatStyle.solid:
                  eff = WindowEffect.solid;
                  break;
              }
            }
            await Window.setEffect(effect: eff);
          } catch (_) {}
        }
      }
    });
  }

  Widget _switchRow(
    IconData icon,
    String title,
    bool value,
    ValueChanged<bool> onChanged, {
    bool enabled = true,
    bool guard = true,
  }) {
    return _anchored(
        title,
        LiquidGlass(
      radius: 26,
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 4),
      child: SwitchListTile(
        contentPadding: EdgeInsets.zero,
        secondary: Icon(icon, size: 20, color: enabled ? null : Colors.grey),
        title: Text(
          title,
          style: TextStyle(fontSize: 14, color: enabled ? null : Colors.grey),
        ),
        value: value,
        onChanged: !enabled
            ? null
            : (v) async {
                if (guard && !await strictAuth(context, title)) return;
                onChanged(v);
              },
      ),
        ),
      );
  }

  Widget _actionRow(
    IconData icon,
    String title,
    String subtitle,
    VoidCallback onTap, {
    bool guard = true,
  }) {
    return _anchored(
        title,
        Padding(
      padding: const EdgeInsets.only(bottom: 10),
      child: LiquidGlass(
        radius: 26,
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
        onTap: guard
            ? () async {
                if (!await strictAuth(context, title)) return;
                onTap();
              }
            : onTap,
        child: Row(
          children: [
            Icon(icon, size: 20, color: const Color(0xFF2F7BFF)),
            const SizedBox(width: 12),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    title,
                    style: const TextStyle(
                      fontSize: 14,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                  if (subtitle.isNotEmpty)
                    Padding(
                      padding: const EdgeInsets.only(top: 3),
                      child: Text(
                        subtitle,
                        maxLines: 2,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(fontSize: 11),
                      ),
                    ),
                ],
              ),
            ),
            const Icon(Icons.chevron_right_rounded, size: 18),
          ],
        ),
      ),
        ),
      );
  }

  Future<void> _applyGpu(String m) async {
    setState(() => _gpuMode = m);
    Api.setSetting('gpu_mode', m);
    final r = Api.applyGpuPreference(m);
    if (!mounted) return;
    setState(() {
      if (r['success'] == true && r['data'] is Map) {
        final d = (r['data'] as Map).cast<String, dynamic>();
        _renderMsg = I18n.ts('已指向 {gpu}（{kind}）· 重启生效', {
          'gpu': '${d['gpu']}',
          'kind': d['kind'] == 'discrete' ? I18n.t('独显') : I18n.t('核显'),
        });
      } else {
        _renderMsg = r['message']?.toString() ?? I18n.t('设置失败');
      }
    });
  }

  Widget _gpuInfoRow() {
    if (_gpus.isEmpty) {
      return Padding(
        padding: const EdgeInsets.only(bottom: 8),
        child: Text(
          I18n.t('未检测到显卡信息'),
          style: TextStyle(
            fontSize: 11,
            color: Theme.of(context).brightness == Brightness.dark
                ? Colors.white38
                : Colors.black38,
          ),
        ),
      );
    }
    return Padding(
      padding: const EdgeInsets.only(bottom: 8),
      child: Wrap(
        spacing: 8,
        runSpacing: 6,
        children: [
          for (final g in _gpus)
            Container(
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
              decoration: BoxDecoration(
                color: const Color(0xFF2F7BFF).withOpacity(0.12),
                borderRadius: BorderRadius.circular(999),
              ),
              child: Text(
                I18n.ts('{vendor} {name} · {kind}', {'vendor': '[${g['vendor']}]', 'name': '${g['name']}', 'kind': g['kind'] == 'discrete' ? I18n.t('独显') : I18n.t('核显')}),
                style: const TextStyle(fontSize: 11, color: Color(0xFF2F7BFF)),
              ),
            ),
        ],
      ),
    );
  }

  Widget _choiceRow(List<String> modes) {
    final labels = {
      'auto': I18n.t('auto'),
      'discrete': I18n.t('discrete'),
      'integrated': I18n.t('integrated'),
    };
    return LiquidGlass(
      radius: 26,
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      child: Row(
        children: [
          const Icon(
            Icons.videogame_asset_rounded,
            size: 20,
            color: Color(0xFF2F7BFF),
          ),
          const SizedBox(width: 12),
          for (final m in modes) ...[
            ChoiceChip(
              label: Text(labels[m]!),
              selected: _gpuMode == m,
              onSelected: (_) async {
                if (!await strictAuth(context, I18n.t('修改显卡模式'))) return;
                _applyGpu(m);
              },
            ),
            const SizedBox(width: 8),
          ],
        ],
      ),
    );
  }

  Widget _metricRow() {
    final opts = {
      'cpu': 'CPU',
      'mem': I18n.t('内存'),
      'gpu': 'GPU',
      'npu': 'NPU',
      'temp': I18n.t('温度'),
    };
    return Padding(
      padding: const EdgeInsets.only(bottom: 10),
      child: LiquidGlass(
        radius: 26,
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
        child: Wrap(
          spacing: 8,
          runSpacing: 6,
          children: [
            const Icon(Icons.tune_rounded, size: 18, color: Color(0xFF2F7BFF)),
            for (final e in opts.entries)
              FilterChip(
                label: Text(e.value),
                selected: Ui.floatMetrics.value.contains(e.key),
                onSelected: (v) async {
                  if (!await strictAuth(context, I18n.t('修改监控指标'))) return;
                  final set = {...Ui.floatMetrics.value};
                  v ? set.add(e.key) : set.remove(e.key);
                  Ui.floatMetrics.value = set;
                  final sp = await SharedPreferences.getInstance();
                  await sp.setStringList('float_metrics', set.toList());
                },
              ),
          ],
        ),
      ),
    );
  }

  Widget _langRow() {
    return LiquidGlass(
      radius: 26,
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      child: Row(
        children: [
          const Icon(
            Icons.translate_rounded,
            size: 20,
            color: Color(0xFF2F7BFF),
          ),
          const SizedBox(width: 12),
          Text(I18n.t('简体 / 繁體 / English'), style: const TextStyle(fontSize: 13)),
          const Spacer(),
          for (final l in ['zh', 'hant', 'en']) ...[
            ChoiceChip(
              label: Text({'zh': I18n.t('简体中文'), 'hant': I18n.t('繁體中文'), 'en': 'English'}[l]!),
              selected: I18n.lang == l,
              onSelected: (_) async {
                if (!await strictAuth(context, I18n.t('切换语言'))) return;
                setState(() => I18n.lang = l);
                await AppSettings.saveLang(l);
              },
            ),
            const SizedBox(width: 6),
          ],
        ],
      ),
    );
  }

  Widget _repoRow() {
    final ctrl = TextEditingController(text: _repo);
    return LiquidGlass(
      radius: 26,
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      child: Row(
        children: [
          const Icon(Icons.link_rounded, size: 20, color: Color(0xFF2F7BFF)),
          const SizedBox(width: 12),
          Expanded(
            child: TextField(
              controller: ctrl,
              decoration: InputDecoration(
                hintText: 'owner/repo',
                isDense: true,
              ),
              onChanged: (v) => _repo = v.trim(),
              onSubmitted: (v) async {
                if (!await strictAuth(context, I18n.t('修改更新仓库'))) return;
                final sp = await SharedPreferences.getInstance();
                await sp.setString('github_repo', v.trim());
              },
            ),
          ),
        ],
      ),
    );
  }

  Future<void> _checkUpdate() async {
    if (_repo.isEmpty) {
      setState(() => _updateMsg = I18n.t('请先填写 GitHub 仓库 owner/repo'));
      return;
    }
    setState(() => _updateMsg = I18n.t('检查中…'));
    final r = Api.update(_repo, _current);
    if (!mounted) return;
    if (r['success'] == true) {
      final d = (r['data'] as Map).cast<String, dynamic>();
      final has = await UpdateUtil.shouldUpdate(d);
      setState(
        () => _updateMsg =
            has ? '${I18n.t('hasUpdate')}: ${d['latest']}' : I18n.t('noUpdate'),
      );
      // 静默更新开启时，检查到新版、或同版本重发包，就直接下载并后台覆盖升级。
      // 不再弹安装向导，也不让用户再确认一次。
      final url = d['download_url']?.toString() ?? '';
      final assetTime = d['download_updated_at']?.toString() ??
          d['published_at']?.toString() ??
          '';
      if (has && _silentUpdate && url.isNotEmpty) {
        setState(() => _updateMsg = I18n.t('正在后台下载新版本…'));
        final dst = '${Directory.systemTemp.path}${Platform.pathSeparator}'
            'QWGuard-update-${DateTime.now().millisecondsSinceEpoch}.exe';
        final err = await UpdateUtil.downloadAndVerify(url, dst, d);
        if (err == null) {
          final dir = File(Platform.resolvedExecutable).parent.path;
          await Process.start(
              dst,
              [
                '--silent',
                '--dir=$dir',
                '--asset-time=$assetTime',
              ],
              mode: ProcessStartMode.detached);
          await Future.delayed(const Duration(seconds: 2));
          exit(0);
        } else if (mounted) {
          setState(() => _updateMsg = err);
        }
      }
    } else {
      setState(() => _updateMsg = r['message']?.toString() ?? I18n.t('失败'));
    }
  }

  void _showList(
    BuildContext context,
    String title,
    List<String> items,
    Future<void> Function(String) onRemove,
  ) {
    showDialog(
      context: context,
      builder: (_) => AlertDialog(
        title: Text(title),
        content: SizedBox(
          width: 420,
          child: items.isEmpty
              ? Text(I18n.t('空'))
              : ListView(
                  shrinkWrap: true,
                  children: [
                    for (final i in items)
                      ListTile(
                        dense: true,
                        title: Text(
                          i,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                        ),
                        trailing: IconButton(
                          icon: const Icon(Icons.close_rounded, size: 18),
                          onPressed: () async {
                            await onRemove(i);
                            if (context.mounted) Navigator.pop(context);
                          },
                        ),
                      ),
                  ],
                ),
        ),
      ),
    );
  }

  void _alert(BuildContext context, String title, String msg) {
    showDialog(
      context: context,
      builder: (_) => AlertDialog(
        title: Text(title),
        content: Text(msg),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(_),
            child: const Text('OK'),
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
      // 错峰封顶：以前是 60ms × 序号无上限，工具页十几张卡时最后一张要等
      // 1 秒多才开始动，整页看着「半屏卡住」。现在最多 6 档、每档 45ms，
      // 第 7 张以后和第 6 张同时入场 —— 层次感在，但不拖。
      final step = widget.index.clamp(0, 6);
      Future.delayed(Duration(milliseconds: 45 * step), () {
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
    // 入场用 soft（不过冲）而不是 spring：spring 会让卡片先冲过终点再弹回来，
    // 入场时整屏卡片一起「抽一下」，很乱。spring 留给按钮按压和 Dock 选中。
    final curved = CurvedAnimation(parent: _c, curve: Ui.soft);
    // 透明度单独用线性映射：soft 在前段上升快，卡片会几乎一出现就全不透明，
    // 淡入的柔和感就没了。位移走 soft，透明度走 easeOut。
    final fade = CurvedAnimation(parent: _c, curve: Curves.easeOut);
    return FadeTransition(
      opacity: fade,
      child: SlideTransition(
        position: Tween(
          begin: const Offset(0, 0.10),
          end: Offset.zero,
        ).animate(curved),
        child: widget.child,
      ),
    );
  }
}


/// 屏幕坏点测试：纯色全屏轮播，点一下换一色，长按退出。
class _DeadPixelTestPage extends StatefulWidget {
  const _DeadPixelTestPage();

  @override
  State<_DeadPixelTestPage> createState() => _DeadPixelTestPageState();
}

class _DeadPixelTestPageState extends State<_DeadPixelTestPage> {
  static List<(String, Color)> get _colors => [
    (I18n.t('dpxWhite'), const Color(0xFFFFFFFF)),
    (I18n.t('dpxBlack'), const Color(0xFF000000)),
    (I18n.t('dpxRed'), const Color(0xFFFF0000)),
    (I18n.t('dpxGreen'), const Color(0xFF00FF00)),
    (I18n.t('dpxBlue'), const Color(0xFF0000FF)),
    (I18n.t('dpxGray'), const Color(0xFF808080)),
  ];
  int _i = 0;

  @override
  Widget build(BuildContext context) {
    final c = _colors[_i];
    return Scaffold(
      backgroundColor: c.$2,
      body: GestureDetector(
        behavior: HitTestBehavior.opaque,
        onTap: () => setState(() => _i = (_i + 1) % _colors.length),
        onLongPress: () => Navigator.of(context).maybePop(),
        child: Stack(
          children: [
            Align(
              alignment: Alignment.topCenter,
              child: Padding(
                padding: const EdgeInsets.only(top: 28),
                child: Text(
                  I18n.ts('dpxHint', {'color': c.$1}),
                  style: TextStyle(
                    fontSize: 12,
                    color: c.$2 == const Color(0xFFFFFFFF)
                        ? Colors.black54
                        : Colors.white54,
                  ),
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

// ===================== 配置加密导出 / 导入（.qwbk） =====================

const _configSections = <String>[
  'settings',
  'security',
  'quarantine',
  'rules',
  'backups',
  'other',
];

String _configSectionLabel(String key) {
  switch (key) {
    case 'settings':
      return I18n.t('configSection_settings');
    case 'security':
      return I18n.t('configSection_security');
    case 'quarantine':
      return I18n.t('configSection_quarantine');
    case 'rules':
      return I18n.t('configSection_rules');
    case 'backups':
      return I18n.t('configSection_backups');
    default:
      return I18n.t('configSection_other');
  }
}

String _prettyBytes(num b) {
  final v = b.toDouble();
  if (v < 1024) return '${v.toStringAsFixed(0)} B';
  if (v < 1024 * 1024) return '${(v / 1024).toStringAsFixed(1)} KB';
  if (v < 1024 * 1024 * 1024) {
    return '${(v / 1024 / 1024).toStringAsFixed(1)} MB';
  }
  return '${(v / 1024 / 1024 / 1024).toStringAsFixed(2)} GB';
}

String _defaultBackupPath() {
  final home =
      Platform.environment['USERPROFILE'] ??
      Platform.environment['HOME'] ??
      Directory.current.path;
  final n = DateTime.now();
  String p2(int v) => v.toString().padLeft(2, '0');
  final name =
      'QWGuard-config-${n.year}${p2(n.month)}${p2(n.day)}-${p2(n.hour)}${p2(n.minute)}.qwbk';
  return '$home${Platform.pathSeparator}$name';
}

Future<Map<String, dynamic>> _collectFlutterPrefs() async {
  final sp = await SharedPreferences.getInstance();
  final out = <String, dynamic>{};
  for (final k in sp.getKeys()) {
    final v = sp.get(k);
    if (v is String || v is num || v is bool || v is List<String>) {
      out[k] = v;
    }
  }
  return out;
}

Future<void> _applyFlutterPrefs(dynamic rawPrefs) async {
  if (rawPrefs is! Map) return;
  final sp = await SharedPreferences.getInstance();
  for (final e in rawPrefs.entries) {
    final k = e.key.toString();
    final v = e.value;
    if (v is bool) {
      await sp.setBool(k, v);
    } else if (v is int) {
      await sp.setInt(k, v);
    } else if (v is double) {
      await sp.setDouble(k, v);
    } else if (v is String) {
      await sp.setString(k, v);
    } else if (v is List) {
      await sp.setStringList(k, v.map((x) => x.toString()).toList());
    }
  }
}

class _ConfigExportDialog extends StatefulWidget {
  const _ConfigExportDialog();

  @override
  State<_ConfigExportDialog> createState() => _ConfigExportDialogState();
}

class _ConfigExportDialogState extends State<_ConfigExportDialog> {
  late final TextEditingController _path;
  final _pwd = TextEditingController();
  final _pwd2 = TextEditingController();
  bool _busy = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    _path = TextEditingController(text: _defaultBackupPath());
  }

  @override
  void dispose() {
    _path.dispose();
    _pwd.dispose();
    _pwd2.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    if (_busy) return;
    final path = _path.text.trim();
    final pwd = _pwd.text;
    if (path.isEmpty) {
      setState(() => _error = I18n.t('请选择备份保存路径'));
      return;
    }
    if (pwd.length < 6) {
      setState(() => _error = I18n.t('备份密码至少 6 位'));
      return;
    }
    if (pwd != _pwd2.text) {
      setState(() => _error = I18n.t('两次输入的密码不一致'));
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final prefs = await _collectFlutterPrefs();
      final r = Api.configBackupExport(path, pwd, prefs);
      if (!mounted) return;
      if (r['success'] == true) {
        Navigator.of(context).pop(r);
      } else {
        setState(() {
          _busy = false;
          _error = '${r['message'] ?? I18n.t('导出失败')}';
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _busy = false;
          _error = '$e';
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    return QDialog(
      icon: Icons.enhanced_encryption_rounded,
      title: I18n.t('configExportDialogTitle'),
      body: I18n.t('configExportDialogBody'),
      okText: I18n.t('configExportBtn'),
      cancelText: I18n.t('取消'),
      onOk: _submit,
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          TextField(
            controller: _path,
            decoration: InputDecoration(
              labelText: I18n.t('configExportPathHint'),
              isDense: true,
            ),
            style: const TextStyle(fontSize: 12.5),
          ),
          const SizedBox(height: 10),
          TextField(
            controller: _pwd,
            obscureText: true,
            decoration: InputDecoration(
              labelText: I18n.t('configExportPwdHint'),
              isDense: true,
            ),
            style: const TextStyle(fontSize: 12.5),
          ),
          const SizedBox(height: 10),
          TextField(
            controller: _pwd2,
            obscureText: true,
            decoration: InputDecoration(
              labelText: I18n.t('configExportPwdConfirm'),
              isDense: true,
            ),
            style: const TextStyle(fontSize: 12.5),
            onSubmitted: (_) => _submit(),
          ),
          if (_busy)
            const Padding(
              padding: EdgeInsets.only(top: 12),
              child: LinearProgressIndicator(minHeight: 2),
            ),
          if (_error != null)
            Padding(
              padding: const EdgeInsets.only(top: 10),
              child: Text(
                _error!,
                style: const TextStyle(
                  fontSize: 11.5,
                  color: Color(0xFFFF453A),
                ),
              ),
            ),
        ],
      ),
    );
  }
}

class _ConfigImportDialog extends StatefulWidget {
  const _ConfigImportDialog();

  @override
  State<_ConfigImportDialog> createState() => _ConfigImportDialogState();
}

class _ConfigImportDialogState extends State<_ConfigImportDialog> {
  final _path = TextEditingController();
  final _pwd = TextEditingController();
  Map<String, dynamic>? _meta;
  final Set<String> _selected = <String>{};
  bool _busy = false;
  String? _error;

  @override
  void dispose() {
    _path.dispose();
    _pwd.dispose();
    super.dispose();
  }

  Future<void> _inspect() async {
    if (_busy) return;
    final path = _path.text.trim();
    final pwd = _pwd.text;
    if (path.isEmpty || pwd.isEmpty) {
      setState(() => _error = I18n.t('请填写备份路径和密码'));
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final r = Api.configBackupInspect(path, pwd);
      if (!mounted) return;
      if (r['success'] == true) {
        final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? {};
        final sections = (d['sections'] as List?) ?? const [];
        final sel = <String>{};
        for (final s in sections) {
          if (s is Map && ((s['count'] as num?) ?? 0) > 0) {
            final k = '${s['key']}';
            if (_configSections.contains(k)) sel.add(k);
          }
        }
        setState(() {
          _busy = false;
          _meta = d;
          _selected
            ..clear()
            ..addAll(sel);
        });
      } else {
        setState(() {
          _busy = false;
          _error = '${r['message'] ?? I18n.t('备份校验失败')}';
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _busy = false;
          _error = '$e';
        });
      }
    }
  }

  Future<void> _import() async {
    if (_busy) return;
    if (_selected.isEmpty) {
      setState(() => _error = I18n.t('configImportNoSection'));
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final r = Api.configBackupImport(
        _path.text.trim(),
        _pwd.text,
        _selected.toList(),
      );
      if (!mounted) return;
      if (r['success'] == true) {
        final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? {};
        await _applyFlutterPrefs(d['prefs']);
        if (mounted) Navigator.of(context).pop(r);
      } else {
        setState(() {
          _busy = false;
          _error = '${r['message'] ?? I18n.t('导入失败')}';
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _busy = false;
          _error = '$e';
        });
      }
    }
  }

  Widget _fields() {
    return Column(
      mainAxisSize: MainAxisSize.min,
      children: [
        TextField(
          controller: _path,
          decoration: InputDecoration(
            labelText: I18n.t('configImportPickPath'),
            isDense: true,
          ),
          style: const TextStyle(fontSize: 12.5),
        ),
        const SizedBox(height: 10),
        TextField(
          controller: _pwd,
          obscureText: true,
          decoration: InputDecoration(
            labelText: I18n.t('configExportPwdHint'),
            isDense: true,
          ),
          style: const TextStyle(fontSize: 12.5),
          onSubmitted: (_) => _inspect(),
        ),
      ],
    );
  }

  Widget _picker() {
    final meta = _meta ?? const <String, dynamic>{};
    final sections = (meta['sections'] as List?) ?? const [];
    final byKey = <String, Map>{
      for (final s in sections)
        if (s is Map) '${s['key']}': s,
    };
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          I18n.ts('configImportPickBody', {
            'v': '${meta['app_version'] ?? '?'}',
            'n': '${meta['file_count'] ?? 0}',
            'b': _prettyBytes((meta['total_bytes'] as num?) ?? 0),
          }),
          style: const TextStyle(fontSize: 11.5),
        ),
        const SizedBox(height: 8),
        for (final key in _configSections)
          Builder(
            builder: (_) {
              final info = byKey[key];
              final count = (info?['count'] as num?)?.toInt() ?? 0;
              if (count <= 0) return const SizedBox.shrink();
              final bytes = (info?['bytes'] as num?) ?? 0;
              return CheckboxListTile(
                dense: true,
                contentPadding: EdgeInsets.zero,
                visualDensity: VisualDensity.compact,
                controlAffinity: ListTileControlAffinity.leading,
                value: _selected.contains(key),
                title: Text(
                  '${_configSectionLabel(key)} ($count)',
                  style: const TextStyle(fontSize: 12.5),
                ),
                subtitle: Text(
                  _prettyBytes(bytes),
                  style: const TextStyle(fontSize: 10.5),
                ),
                onChanged: _busy
                    ? null
                    : (v) => setState(() {
                        if (v == true) {
                          _selected.add(key);
                        } else {
                          _selected.remove(key);
                        }
                      }),
              );
            },
          ),
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    final inspecting = _meta == null;
    return QDialog(
      icon: inspecting
          ? Icons.lock_open_rounded
          : Icons.fact_check_rounded,
      title: inspecting
          ? I18n.t('configImportDialogTitle')
          : I18n.t('configImportPickTitle'),
      body: inspecting
          ? I18n.t('configImportDialogBody')
          : '',
      okText: inspecting
          ? I18n.t('configImportVerify')
          : I18n.t('configImportBtn'),
      cancelText: I18n.t('取消'),
      onOk: inspecting ? _inspect : _import,
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          if (inspecting) _fields() else _picker(),
          if (_busy)
            const Padding(
              padding: EdgeInsets.only(top: 12),
              child: LinearProgressIndicator(minHeight: 2),
            ),
          if (_error != null)
            Padding(
              padding: const EdgeInsets.only(top: 10),
              child: Text(
                _error!,
                style: const TextStyle(
                  fontSize: 11.5,
                  color: Color(0xFFFF453A),
                ),
              ),
            ),
        ],
      ),
    );
  }
}

// ===================== QW 插件中心 =====================

Future<void> showPluginCenter(BuildContext context) {
  return showDialog<void>(
    context: context,
    builder: (_) => const _PluginCenterDialog(),
  );
}

Future<Map<String, dynamic>?> showPluginImportDialog(BuildContext context) {
  return showDialog<Map<String, dynamic>>(
    context: context,
    builder: (_) => const _PluginImportDialog(),
  );
}

class _PluginImportDialog extends StatefulWidget {
  const _PluginImportDialog();

  @override
  State<_PluginImportDialog> createState() => _PluginImportDialogState();
}

class _PluginImportDialogState extends State<_PluginImportDialog> {
  final _path = TextEditingController();
  bool _busy = false;
  String? _error;

  @override
  void dispose() {
    _path.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    if (_busy) return;
    final path = _path.text.trim();
    if (path.isEmpty) {
      setState(() => _error = I18n.t('请选择插件包路径'));
      return;
    }
    if (!await strictAuth(context, I18n.t('安装插件'))) return;
    if (!mounted) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final r = Api.pluginsInstall(path);
      if (!mounted) return;
      if (r['success'] == true) {
        Navigator.of(context).pop(r);
      } else {
        setState(() {
          _busy = false;
          _error = '${r['message'] ?? I18n.t('插件安装失败')}';
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _busy = false;
          _error = '$e';
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    return QDialog(
      icon: Icons.extension_rounded,
      title: I18n.t('pluginImportTitle'),
      body: I18n.t('pluginImportBody'),
      okText: I18n.t('pluginInstallBtn'),
      cancelText: I18n.t('取消'),
      onOk: _submit,
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          TextField(
            controller: _path,
            decoration: InputDecoration(
              labelText: I18n.t('pluginImportPathHint'),
              isDense: true,
            ),
            style: const TextStyle(fontSize: 12.5),
            onSubmitted: (_) => _submit(),
          ),
          if (_busy)
            const Padding(
              padding: EdgeInsets.only(top: 12),
              child: LinearProgressIndicator(minHeight: 2),
            ),
          if (_error != null)
            Padding(
              padding: const EdgeInsets.only(top: 10),
              child: Text(
                _error!,
                style: const TextStyle(
                  fontSize: 11.5,
                  color: Color(0xFFFF453A),
                ),
              ),
            ),
        ],
      ),
    );
  }
}

class _PluginCenterDialog extends StatefulWidget {
  const _PluginCenterDialog();

  @override
  State<_PluginCenterDialog> createState() => _PluginCenterDialogState();
}

class _PluginCenterDialogState extends State<_PluginCenterDialog> {
  List<Map<String, dynamic>> _plugins = const [];
  bool _loading = true;
  String? _error;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    if (mounted) {
      setState(() {
        _loading = true;
        _error = null;
      });
    }
    try {
      final r = Api.pluginsList();
      if (!mounted) return;
      if (r['success'] == true) {
        final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? {};
        final raw = (d['plugins'] as List?) ?? const [];
        setState(() {
          _loading = false;
          _plugins = raw
              .whereType<Map>()
              .map((e) => e.cast<String, dynamic>())
              .toList();
        });
      } else {
        setState(() {
          _loading = false;
          _error = '${r['message'] ?? I18n.t('读取失败')}';
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _loading = false;
          _error = '$e';
        });
      }
    }
  }

  Future<void> _import() async {
    final r = await showPluginImportDialog(context);
    if (r == null || !mounted) return;
    final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? {};
    final p = (d['plugin'] as Map?)?.cast<String, dynamic>() ?? {};
    if (mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            '${I18n.t('pluginInstallDone')}: ${p['name'] ?? ''} v${p['version'] ?? ''}',
          ),
        ),
      );
    }
    await _load();
  }

  Future<void> _uninstall(Map<String, dynamic> p) async {
    final name = '${p['name'] ?? p['id'] ?? ''}';
    final ok = await showDialog<bool>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.delete_outline_rounded,
        title: I18n.t('pluginUninstall'),
        body: I18n.ts('pluginUninstallConfirm', {'name': name}),
        okText: I18n.t('pluginUninstall'),
        cancelText: I18n.t('取消'),
      ),
    );
    if (ok != true || !mounted) return;
    if (!await strictAuth(context, I18n.t('pluginUninstall'))) return;
    final r = Api.pluginsUninstall('${p['id'] ?? ''}');
    if (!mounted) return;
    if (r['success'] == true) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(r['message']?.toString() ?? I18n.t('pluginUninstallDone'))),
      );
      await _load();
    } else {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('${r['message'] ?? I18n.t('卸载失败')}')),
      );
    }
  }

  Widget _pluginCard(Map<String, dynamic> p) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final name = '${p['name'] ?? p['id'] ?? ''}';
    final version = '${p['version'] ?? ''}';
    final desc = '${p['description'] ?? ''}'.trim();
    final author = '${p['author'] ?? ''}'.trim();
    final id = '${p['id'] ?? ''}'.trim();
    final minApp = '${p['min_app_version'] ?? ''}'.trim();
    return Padding(
      padding: const EdgeInsets.only(bottom: 10),
      child: LiquidGlass(
        radius: 20,
        blur: false,
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Container(
              width: 36,
              height: 36,
              decoration: BoxDecoration(
                borderRadius: BorderRadius.circular(12),
                color: const Color(0xFF2F7BFF).withOpacity(isDark ? 0.22 : 0.12),
              ),
              child: const Icon(
                Icons.extension_rounded,
                size: 19,
                color: Color(0xFF2F7BFF),
              ),
            ),
            const SizedBox(width: 12),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      Flexible(
                        child: Text(
                          name,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(
                            fontSize: 14,
                            fontWeight: FontWeight.w700,
                          ),
                        ),
                      ),
                      const SizedBox(width: 8),
                      Container(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 7,
                          vertical: 2,
                        ),
                        decoration: BoxDecoration(
                          borderRadius: BorderRadius.circular(999),
                          color: const Color(0xFF2F7BFF).withOpacity(0.14),
                        ),
                        child: Text(
                          I18n.ts('pluginVersion', {'v': version}),
                          style: const TextStyle(
                            fontSize: 10.5,
                            fontWeight: FontWeight.w600,
                            color: Color(0xFF2F7BFF),
                          ),
                        ),
                      ),
                    ],
                  ),
                  if (desc.isNotEmpty)
                    Padding(
                      padding: const EdgeInsets.only(top: 4),
                      child: Text(
                        desc,
                        maxLines: 2,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 11.5,
                          color: isDark
                              ? Colors.white.withOpacity(0.72)
                              : Colors.black.withOpacity(0.68),
                        ),
                      ),
                    ),
                  const SizedBox(height: 5),
                  Text(
                    [
                      if (id.isNotEmpty) id,
                      if (minApp.isNotEmpty)
                        I18n.ts('pluginMinApp', {'v': minApp}),
                      if (author.isNotEmpty)
                        I18n.ts('pluginByAuthor', {'a': author}),
                    ].join(' · '),
                    maxLines: 2,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 10.5,
                      color: isDark ? Colors.white38 : Colors.black45,
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(width: 4),
            IconButton(
              tooltip: I18n.t('pluginUninstall'),
              visualDensity: VisualDensity.compact,
              icon: const Icon(Icons.delete_outline_rounded, size: 18),
              onPressed: () => _uninstall(p),
            ),
          ],
        ),
      ),
    );
  }

  Widget _header() {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    return Row(
      children: [
        const Icon(
          Icons.extension_rounded,
          size: 22,
          color: Color(0xFF2F7BFF),
        ),
        const SizedBox(width: 10),
        Expanded(
          child: Text(
            I18n.t('pluginCenterTitle'),
            style: const TextStyle(fontSize: 18, fontWeight: FontWeight.w700),
          ),
        ),
        Container(
          padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
          decoration: BoxDecoration(
            borderRadius: BorderRadius.circular(999),
            color: (isDark ? Colors.white : Colors.black).withOpacity(0.07),
          ),
          child: Text(
            I18n.ts('pluginInstalledCount', {'n': '${_plugins.length}'}),
            style: const TextStyle(fontSize: 11.5, fontWeight: FontWeight.w600),
          ),
        ),
        const SizedBox(width: 4),
        IconButton(
          visualDensity: VisualDensity.compact,
          icon: const Icon(Icons.close_rounded, size: 20),
          onPressed: () => Navigator.of(context).pop(),
        ),
      ],
    );
  }

  Widget _body() {
    if (_loading) {
      return Center(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            const SizedBox(
              width: 22,
              height: 22,
              child: CircularProgressIndicator(strokeWidth: 2.2),
            ),
            const SizedBox(height: 10),
            Text(
              I18n.t('pluginLoading'),
              style: const TextStyle(fontSize: 11.5),
            ),
          ],
        ),
      );
    }
    if (_error != null) {
      return Center(
        child: Text(
          _error!,
          style: const TextStyle(fontSize: 12, color: Color(0xFFFF453A)),
        ),
      );
    }
    if (_plugins.isEmpty) {
      final isDark = Theme.of(context).brightness == Brightness.dark;
      return Center(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(
              Icons.extension_off_rounded,
              size: 34,
              color: isDark ? Colors.white24 : Colors.black26,
            ),
            const SizedBox(height: 10),
            Text(
              I18n.t('pluginInstalledEmpty'),
              style: const TextStyle(fontSize: 13.5, fontWeight: FontWeight.w600),
            ),
            const SizedBox(height: 4),
            Text(
              I18n.t('pluginInstalledEmptyHint'),
              textAlign: TextAlign.center,
              style: TextStyle(
                fontSize: 11.5,
                color: isDark ? Colors.white38 : Colors.black45,
              ),
            ),
          ],
        ),
      );
    }
    return ListView(
      padding: const EdgeInsets.only(top: 2),
      children: [for (final p in _plugins) _pluginCard(p)],
    );
  }

  @override
  Widget build(BuildContext context) {
    return Dialog(
      backgroundColor: Colors.transparent,
      elevation: 0,
      insetPadding: const EdgeInsets.symmetric(horizontal: 24, vertical: 28),
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 620, maxHeight: 640),
        child: LiquidGlass(
          radius: 26,
          padding: const EdgeInsets.all(20),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              _header(),
              const SizedBox(height: 12),
              Center(
                child: LiquidGlass(
                  radius: 18,
                  forceGlass: true,
                  blur: false,
                  padding: const EdgeInsets.symmetric(
                    horizontal: 18,
                    vertical: 10,
                  ),
                  onTap: _import,
                  child: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      const Icon(
                        Icons.add_box_rounded,
                        size: 17,
                        color: Color(0xFF2F7BFF),
                      ),
                      const SizedBox(width: 7),
                      Text(
                        I18n.t('pluginImport'),
                        style: const TextStyle(
                          fontSize: 13,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                    ],
                  ),
                ),
              ),
              const SizedBox(height: 14),
              Expanded(child: _body()),
            ],
          ),
        ),
      ),
    );
  }
}
