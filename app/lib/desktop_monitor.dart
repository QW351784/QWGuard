import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:window_manager/legacy.dart';

import 'bridge.dart';
import 'i18n.dart';
import 'state.dart';

/// 打开桌面级监控窗口（独立 Flutter 引擎窗口）
/// 失败时返回 false，由调用方退回应用内浮层
/// 桌面级监控窗：独立进程 + 独立 Win32 窗口。
///
/// 之前用 desktop_multi_window 在主进程里再起一个 Flutter 引擎，
/// 创建窗口时会把主窗口的消息循环一起拖住，表现就是「一打开整个软件卡死」。
/// 现在改成拉自己的第二个进程，主进程只负责记 pid / 关闭时收尸。
String get _monitorPidPath =>
    '${Directory.systemTemp.path}${Platform.pathSeparator}qw_monitor.pid';

Future<bool> openDesktopMonitor() async {
  try {
    // 已经有监控窗就先杀掉旧进程，避免点两次开两个
    await closeDesktopMonitor();
    final p = await Process.start(
        Platform.resolvedExecutable,
        const [
          '--monitor',
        ],
        mode: ProcessStartMode.detached);
    await File(_monitorPidPath).writeAsString('${p.pid}');
    return true;
  } catch (_) {
    return false;
  }
}

Future<void> closeDesktopMonitor() async {
  try {
    final f = File(_monitorPidPath);
    if (!await f.exists()) return;
    final pid = int.tryParse((await f.readAsString()).trim());
    if (pid != null) {
      Process.killPid(pid);
    }
    await f.delete();
  } catch (_) {}
}

/// 监控进程入口：独立窗口，置顶，可拖到桌面任意位置。
Future<void> runMonitorWindow() async {
  await windowManager.ensureInitialized();
  final opts = WindowOptions(
    size: Size(320, 230),
    minimumSize: Size(260, 170),
    maximumSize: Size(420, 320),
    alwaysOnTop: true,
    backgroundColor: Color(0xFF10141B),
    titleBarStyle: TitleBarStyle.hidden,
    title: I18n.t('QW 监控'),
  );
  await windowManager.waitUntilReadyToShow(opts, () async {
    await windowManager.show();
    await windowManager.setAlwaysOnTop(true);
    await windowManager.setResizable(false);
    await windowManager.setSkipTaskbar(true);
  });
  runApp(const DesktopMonitorApp(windowId: 0, standalone: true));
}

/// 子窗口内容：精简版监控面板
class DesktopMonitorApp extends StatefulWidget {
  final int windowId;
  final bool standalone;
  const DesktopMonitorApp({
    super.key,
    required this.windowId,
    this.standalone = false,
  });

  @override
  State<DesktopMonitorApp> createState() => _DesktopMonitorAppState();
}

class _DesktopMonitorAppState extends State<DesktopMonitorApp> {
  Map<String, dynamic>? _data;
  Timer? _timer;
  bool _polling = false;

  @override
  void initState() {
    super.initState();
    _poll();
    _timer = Timer.periodic(const Duration(milliseconds: 4000), (_) => _poll());
  }

  Future<void> _poll() async {
    if (_polling) return;
    _polling = true;
    try {
      // 丢后台 isolate，别让轻量监控窗口的 UI 线程等 System::new_all
      final r = await Native.hardwareMetricsAsync();
      if (!mounted) return;
      if (r['success'] == true && r['data'] is Map) {
        setState(() => _data = (r['data'] as Map).cast<String, dynamic>());
      }
    } catch (_) {
      // 采样失败保持上一帧
    } finally {
      _polling = false;
    }
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final d = _data;
    final m = Ui.floatMetrics.value;
    final isDark = Theme.of(context).brightness == Brightness.dark;

    return MaterialApp(
      debugShowCheckedModeBanner: false,
      theme: ThemeData(
        useMaterial3: true,
        brightness: Brightness.dark,
        colorSchemeSeed: const Color(0xFF2F7BFF),
        scaffoldBackgroundColor: const Color(0xFF10141B),
        fontFamily: 'NotoSansSC',
      ),
      home: Scaffold(
        backgroundColor:
            isDark ? const Color(0xFF10141B) : const Color(0xFFF4F8FF),
        body: Padding(
          padding: const EdgeInsets.all(12),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              GestureDetector(
                behavior: HitTestBehavior.opaque,
                onPanStart: widget.standalone
                    ? (_) => windowManager.startDragging()
                    : null,
                child: Row(
                  children: [
                    const Icon(
                      Icons.monitor_heart_rounded,
                      size: 14,
                      color: Color(0xFF2F7BFF),
                    ),
                    const SizedBox(width: 6),
                    Expanded(
                      child: Text(
                        I18n.t('QW 监控'),
                        style: const TextStyle(
                          fontSize: 11,
                          fontWeight: FontWeight.w700,
                          color: Colors.white,
                        ),
                      ),
                    ),
                    InkWell(
                      onTap: () async {
                        if (widget.standalone) {
                          try {
                            await windowManager.destroy();
                          } catch (_) {}
                          exit(0);
                        }
                      },
                      child: const Icon(
                        Icons.close_rounded,
                        size: 14,
                        color: Colors.white54,
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 6),
              if (d == null)
                Text(
                  I18n.t('读取中…'),
                  style: const TextStyle(fontSize: 11, color: Colors.white54),
                )
              else ...[
                if (m.contains('cpu'))
                  _row(
                    'CPU',
                    '${_num(d['cpu_load'])}%',
                    d['cpu_temp'] != null ? '${_num(d['cpu_temp'])}℃' : null,
                  ),
                if (m.contains('mem')) _row(I18n.t('内存'), _mem(d), _memPct(d)),
                if (m.contains('gpu'))
                  _row(
                    'GPU',
                    '${_gpuShort(d)} ${_gpuLoad(d)}',
                    d['gpu_temp'] != null ? '${_num(d['gpu_temp'])}℃' : null,
                  ),
                if (m.contains('temp')) _row(I18n.t('温度'), _temps(d), null),
                if (m.contains('npu') && d['npu'] != null)
                  _row('NPU', '${d['npu']}', null),
              ],
              const Spacer(),
              Text(
                I18n.t('拖动窗口可移动 · 关闭点右上角'),
                style: const TextStyle(fontSize: 9, color: Colors.white30),
              ),
            ],
          ),
        ),
      ),
    );
  }

  static String _num(dynamic v) {
    final n = (v as num?)?.toDouble();
    if (n == null) return '--';
    return n.toStringAsFixed(n == n.roundToDouble() ? 0 : 1);
  }

  static String _mem(Map<String, dynamic> d) {
    final used = (d['mem_used_gb'] ?? d['memory_used_gb']) as num?;
    final total = (d['mem_total_gb'] ?? d['memory_total_gb']) as num?;
    if (used == null || total == null) return '--';
    return '${used.toStringAsFixed(1)}/${total.toStringAsFixed(1)} GB';
  }

  static String? _memPct(Map<String, dynamic> d) {
    final used = (d['mem_used_gb'] ?? d['memory_used_gb']) as num?;
    final total = (d['mem_total_gb'] ?? d['memory_total_gb']) as num?;
    if (used == null || total == null || total <= 0) return null;
    final pct = (used / total * 100).round();
    final free = (total - used).clamp(0, total).toStringAsFixed(1);
    return I18n.ts('{pct}% · 剩{free}G', {'pct': '$pct', 'free': free});
  }

  static String _temps(Map<String, dynamic> d) {
    final cpu = d['cpu_temp'];
    final gpu = d['gpu_temp'];
    if (cpu == null && gpu == null) return I18n.t('未检测到');
    final parts = <String>[];
    if (cpu != null) parts.add('CPU ${_num(cpu)}℃');
    if (gpu != null) parts.add('GPU ${_num(gpu)}℃');
    return parts.join(' · ');
  }

  static String _gpuLoad(Map<String, dynamic> d) {
    final load = (d['gpu_load'] as num?)?.toDouble();
    return load == null ? '' : '${load.round()}%';
  }

  String _gpuShort(Map<String, dynamic> d) {
    final gpus = (d['gpus'] as List?) ?? const [];
    if (gpus.isEmpty) return I18n.t('核显');
    final g = gpus.first as Map;
    final name = g['name']?.toString() ?? '';
    final kind = g['kind'] == 'discrete' ? I18n.t('独显') : I18n.t('核显');
    final vram = (g['vram_mb'] as num?)?.toDouble() ?? 0;
    final short = name.length > 14 ? name.substring(0, 14) : name;
    return vram > 0
        ? '$kind $short ${(vram / 1024).toStringAsFixed(0)}G'
        : '$kind $short';
  }

  Widget _row(String label, String value, String? extra) {
    return Padding(
      padding: const EdgeInsets.only(top: 4),
      child: Row(
        children: [
          SizedBox(
            width: 38,
            child: Text(
              label,
              style: const TextStyle(
                fontSize: 10,
                fontWeight: FontWeight.w700,
                color: Colors.white70,
              ),
            ),
          ),
          Expanded(
            child: Text(
              value,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: const TextStyle(fontSize: 11, color: Colors.white),
            ),
          ),
          if (extra != null)
            Text(
              extra,
              style: const TextStyle(
                fontSize: 11,
                fontWeight: FontWeight.w700,
                color: Color(0xFF5AA2FF),
              ),
            ),
        ],
      ),
    );
  }
}
