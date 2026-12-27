import 'dart:convert';
import 'dart:ffi' as ffi;
import 'dart:isolate';
import 'package:ffi/ffi.dart';
import 'dart:io';

import 'package:shared_preferences/shared_preferences.dart';
import 'native_i18n.dart';

typedef _IntFn = ffi.Int32 Function();
typedef _BufFn = ffi.Int32 Function(ffi.Pointer<ffi.Uint8>, ffi.Size);
typedef _StrBufFn = ffi.Int32 Function(
    ffi.Pointer<ffi.Char>, ffi.Pointer<ffi.Uint8>, ffi.Size);
typedef _DartIntFn = int Function();
typedef _DartBufFn = int Function(ffi.Pointer<ffi.Uint8>, int);
typedef _DartStrBufFn = int Function(
    ffi.Pointer<ffi.Char>, ffi.Pointer<ffi.Uint8>, int);

/// Rust 底层桥
class Native {
  static ffi.DynamicLibrary? _lib;
  static String? loadError;

  static ffi.DynamicLibrary? get lib {
    if (_lib != null) return _lib;
    try {
      // 用 exe 同目录的绝对路径加载：引擎扫描跑在后台 isolate 里，
      // 相对名在 isolate 中可能解析不到，绝对路径最稳
      final dir = File(Platform.resolvedExecutable).parent.path;
      if (Platform.isWindows) {
        final abs = File('$dir/toolkit_native.dll');
        _lib = ffi.DynamicLibrary.open(
            abs.existsSync() ? abs.path : 'toolkit_native.dll');
      } else if (Platform.isLinux) {
        final abs = File('$dir/libtoolkit_native.so');
        _lib = ffi.DynamicLibrary.open(
            abs.existsSync() ? abs.path : 'libtoolkit_native.so');
      } else if (Platform.isMacOS) {
        final abs = File('$dir/libtoolkit_native.dylib');
        _lib = ffi.DynamicLibrary.open(
            abs.existsSync() ? abs.path : 'libtoolkit_native.dylib');
      }
    } catch (e) {
      loadError = e.toString();
    }
    return _lib;
  }

  static Map<String, dynamic>? _callBuf(String fn, {int cap = 16384}) {
    final l = lib;
    if (l == null)
      return {
        'success': false,
        'message': loadError ?? 'native library missing'
      };
    final f = l.lookupFunction<_BufFn, _DartBufFn>(fn);
    final buf = calloc<ffi.Uint8>(cap);
    try {
      final ret = f(buf, cap);
      final raw = buf.cast<ffi.Char>();
      if (ret < 0 && ret != -1) {
        final text = raw.cast<Utf8>().toDartString();
        if (text.trim().isNotEmpty)
          return NativeI18n.decode(text);
      }
      final text = raw.cast<Utf8>().toDartString();
      if (text.trim().isEmpty) {
        return {'success': false, 'code': ret, 'message': 'empty response'};
      }
      return NativeI18n.decode(text);
    } catch (e) {
      return {'success': false, 'message': e.toString()};
    } finally {
      calloc.free(buf);
    }
  }

  static bool ping() {
    final l = lib;
    if (l == null) return false;
    try {
      return l.lookupFunction<_IntFn, _DartIntFn>('ping')() == 20261119;
    } catch (_) {
      return false;
    }
  }

  static Map<String, dynamic> hardware() =>
      _callBuf('get_hardware_info', cap: 65536) ?? <String, dynamic>{};

  /// 监控窗口专用轻量硬件指标：静态信息 Rust 进程内缓存，不枚举磁盘；温度按 5 秒缓存。
  static Map<String, dynamic> hardwareMetrics() =>
      _callBuf('get_hardware_metrics', cap: 65536) ?? <String, dynamic>{};
  static Future<Map<String, dynamic>> hardwareMetricsAsync() =>
      Isolate.run(() => hardwareMetrics());

  /// 硬件信息（后台版）
  /// get_hardware_info 内部要起 PowerShell 跑 Get-CimInstance，实测量级是秒。
  /// 直接在 UI isolate 上同步调用，窗口会先白屏再「未响应」——用户看到的就是
  /// 「一打开就没响应 + 硬件检测空白」。放 isolate 里跑，UI 线程全程不受阻。
  static Future<Map<String, dynamic>> hardwareAsync() => Isolate.run(
      () => _callBuf('get_hardware_info', cap: 65536) ?? <String, dynamic>{});

  /// 只读网络连接盘点（Linux /proc、macOS lsof、Windows PowerShell/netstat）
  static Future<Map<String, dynamic>> networkConnectionsAsync() =>
      Isolate.run(() => _callBuf('network_connections', cap: 262144) ?? <String, dynamic>{});
  /// 启动项管理（扫描 / 可逆启用禁用当前用户项）
  static Future<Map<String, dynamic>> persistenceScanAsync() =>
      Isolate.run(() => _callBuf('persistence_scan', cap: 262144) ?? <String, dynamic>{});
  static Future<Map<String, dynamic>> persistenceToggleAsync(String id, bool enable) =>
      Isolate.run(() => _str1('persistence_toggle', jsonEncode({'id': id, 'enable': enable}), cap: 262144));

  /// 进程管理（只读列表 / 结束进程）
  static Future<Map<String, dynamic>> processListAsync() =>
      Isolate.run(() => _callBuf('process_list', cap: 262144) ?? <String, dynamic>{});
  static Future<Map<String, dynamic>> processKillAsync(int pid, {bool force = true}) =>
      Isolate.run(() => _str1('process_kill', jsonEncode({'pid': pid, 'force': force}), cap: 8192));

  /// 磁盘分析（卷 + 顶层占用 + 大文件）
  static Future<Map<String, dynamic>> diskAnalyzeAsync(String path) =>
      Isolate.run(() => _str1('disk_analyze', path, cap: 262144));

  /// 注册表无效项扫描 / 备份后清理（仅 Windows）
  static Future<Map<String, dynamic>> registryScanAsync() =>
      Isolate.run(() => _callBuf('registry_scan', cap: 131072) ?? <String, dynamic>{});
  static Future<Map<String, dynamic>> registryCleanAsync(List<String> ids, {bool dryRun = false}) =>
      Isolate.run(() => _str1('registry_clean', jsonEncode({'ids': ids, 'dry_run': dryRun}), cap: 131072));

  /// 网络诊断（接口/网关/DNS + 目标连通性 + 本地端口占用）
  static Future<Map<String, dynamic>> networkDiagnoseAsync(String host, int port, {int localPort = 0}) =>
      Isolate.run(() => _str1('network_diagnose', jsonEncode({'host': host, 'port': port, 'local_port': localPort}), cap: 65536));

  /// CPU 跑分（单核/多核固定整数负载）
  static Future<Map<String, dynamic>> cpuBenchAsync() =>
      Isolate.run(() => _callBuf('cpu_bench', cap: 8192) ?? <String, dynamic>{});

  /// 系统输出音量峰值（0~1），律动光效用
  static Map<String, dynamic> audioPeak() =>
      _callBuf('audio_peak', cap: 512) ?? <String, dynamic>{};
  static Future<Map<String, dynamic>> audioPeakAsync() =>
      Isolate.run(() => audioPeak());

  /// PCIe 链路宽度/速率
  static Future<Map<String, dynamic>> pcieAsync() =>
      Isolate.run(() => _callBuf('pcie_info', cap: 32768) ?? <String, dynamic>{});

  /// CPU 指令集明细（CPUID 直读）
  static Future<Map<String, dynamic>> cpuFeaturesAsync() =>
      Isolate.run(() => _callBuf('cpu_features', cap: 8192) ?? <String, dynamic>{});

  /// 动态资源最大级压缩（工作集/临时文件/后台优先级/全核亲和）
  static Future<Map<String, dynamic>> resourceOptimizeAsync() =>
      Isolate.run(() => _callBuf('resource_optimize', cap: 8192) ?? <String, dynamic>{});

  /// 多 CPU 调度：绑全核
  static Future<Map<String, dynamic>> multiCpuAsync() =>
      Isolate.run(() => _callBuf('multi_cpu_apply', cap: 4096) ?? <String, dynamic>{});

  /// 内核防护：状态 / 事件 / 安装 / 卸载 / 清空 / 下发拦截名单
  static Future<Map<String, dynamic>> kernelStatusAsync() =>
      Isolate.run(() => _callBuf('kernel_status', cap: 8192) ?? <String, dynamic>{});
  static Future<Map<String, dynamic>> kernelEventsAsync() =>
      Isolate.run(() => _callBuf('kernel_events', cap: 65536) ?? <String, dynamic>{});
  static Future<Map<String, dynamic>> kernelInstallAsync() =>
      Isolate.run(() => _callBuf('kernel_install', cap: 16384) ?? <String, dynamic>{});
  static Future<Map<String, dynamic>> kernelUninstallAsync() =>
      Isolate.run(() => _callBuf('kernel_uninstall', cap: 8192) ?? <String, dynamic>{});
  static Future<Map<String, dynamic>> kernelClearAsync() =>
      Isolate.run(() => _callBuf('kernel_clear', cap: 2048) ?? <String, dynamic>{});
  static Future<Map<String, dynamic>> kernelSetRulesAsync(String names) =>
      Isolate.run(() => _str1('kernel_set_rules', names, cap: 8192));
  static Future<Map<String, dynamic>> fsHipsStatusAsync() =>
      Isolate.run(() => _callBuf('fs_hips_status', cap: 131072) ?? <String, dynamic>{});
  static Future<Map<String, dynamic>> fsHipsConfigAsync(String req) =>
      Isolate.run(() => _str1('fs_hips_config', req, cap: 131072));
  static Future<Map<String, dynamic>> fsHipsDriverAsync(String action) =>
      Isolate.run(() => _str1('fs_hips_driver', jsonEncode({'action': action}), cap: 131072));
  static Future<Map<String, dynamic>> wfpStatusAsync() =>
      Isolate.run(() => _callBuf('wfp_status', cap: 65536) ?? <String, dynamic>{});
  static Future<Map<String, dynamic>> wfpSetBlockAsync(String req) =>
      Isolate.run(() => _str1('wfp_set_block', req, cap: 65536));
  static Future<Map<String, dynamic>> wfpDriverAsync(String action) =>
      Isolate.run(() => _str1('wfp_driver', jsonEncode({'action': action}), cap: 65536));
  static Future<Map<String, dynamic>> elamStatusAsync() =>
      Isolate.run(() => _callBuf('elam_status', cap: 16384) ?? <String, dynamic>{});
  static Future<Map<String, dynamic>> elamDriverAsync(String action) =>
      Isolate.run(() => _str1('elam_driver', jsonEncode({'action': action}), cap: 16384));
  static Future<Map<String, dynamic>> kernelProtectSelfAsync() =>
      Isolate.run(() => _callBuf('kernel_protect_self', cap: 8192) ?? <String, dynamic>{});
  static Future<Map<String, dynamic>> realtimeSetBlockAsync(bool on) =>
      Isolate.run(() => _str1('realtime_set_block', on ? 'on' : 'off', cap: 4096));
  static Future<Map<String, dynamic>> realtimeSetAutobackupAsync(bool on) =>
      Isolate.run(() => _str1('realtime_set_autobackup', on ? 'on' : 'off', cap: 4096));
  static Future<Map<String, dynamic>> kernelSetHipsAsync(bool on) =>
      Isolate.run(() => _str1('kernel_set_hips', on ? 'on' : 'off', cap: 8192));

  /// 1.4.0 系统修复与工具箱扩展：MBR / 文件关联 / 图标壁纸 / 自动垃圾 / DNS 优化 / 感染修复
  static Future<Map<String, dynamic>> mbrBackupAsync() =>
      Isolate.run(() => _callBuf('mbr_backup', cap: 16384) ?? <String, dynamic>{});
  static Future<Map<String, dynamic>> mbrRepairAsync() =>
      Isolate.run(() => _callBuf('mbr_repair', cap: 16384) ?? <String, dynamic>{});
  static Future<Map<String, dynamic>> fileAssocRepairAsync() =>
      Isolate.run(() => _callBuf('file_assoc_repair', cap: 32768) ?? <String, dynamic>{});
  static Future<Map<String, dynamic>> visualRepairAsync() =>
      Isolate.run(() => _callBuf('visual_repair', cap: 16384) ?? <String, dynamic>{});
  static Future<Map<String, dynamic>> autoJunkCleanAsync(String mode) =>
      Isolate.run(() => _str1('auto_junk_clean', mode, cap: 65536));
  static Future<Map<String, dynamic>> dnsOptimizeAsync(String choice) =>
      Isolate.run(() => _str1('dns_optimize', choice, cap: 32768));
  static Future<Map<String, dynamic>> infectionRepairAsync(String req) =>
      Isolate.run(() => _str1('infection_repair', req, cap: 131072));
  static Future<Map<String, dynamic>> injectionScanAsync() =>
      Isolate.run(() => _callBuf('injection_scan', cap: 131072) ?? <String, dynamic>{});
  static Future<Map<String, dynamic>> injectionKillAsync(String req) =>
      Isolate.run(() => _str1('injection_kill', req, cap: 65536));
  static Future<Map<String, dynamic>> docBackupAsync() =>
      Isolate.run(() => _callBuf('doc_backup', cap: 131072) ?? <String, dynamic>{});
  static Future<Map<String, dynamic>> docRestoreAsync() =>
      Isolate.run(() => _str1('doc_restore', '', cap: 131072));
  static Future<Map<String, dynamic>> usbGuardAsync(String mode) =>
      Isolate.run(() => _str1('usb_guard', mode, cap: 65536));
  static Future<Map<String, dynamic>> usbAutoscanAsync() =>
      Isolate.run(() => _str1('usb_autoscan', '', cap: 262144));
  static Future<Map<String, dynamic>> netBlockAsync(String req) =>
      Isolate.run(() => _str1('net_block', req, cap: 65536));

  /// 第 4 项：GPU 加速查杀 / 烤机压力测试 / 内存 SPD / 硬件报告导出
  static Future<Map<String, dynamic>> gpuScanAccelAsync(String path) =>
      Isolate.run(() => _str1('gpu_scan_accel', path, cap: 262144));
  static Future<Map<String, dynamic>> burnInTestAsync(int seconds) =>
      Isolate.run(() => _str1('burn_in_test', '$seconds', cap: 16384));
  static Future<Map<String, dynamic>> memorySpdAsync() =>
      Isolate.run(() => _callBuf('memory_spd', cap: 32768) ?? <String, dynamic>{});
  static Future<Map<String, dynamic>> hwExportAsync(String path) =>
      Isolate.run(() => _str1('hw_export', path, cap: 16384));

  /// 系统音量/亮度读取与设置（鸿蒙式粒子条）
  static Future<Map<String, dynamic>> avStatusAsync() =>
      Isolate.run(() => _callBuf('av_status', cap: 4096) ?? <String, dynamic>{});
  static Future<Map<String, dynamic>> volumeSetAsync(int pct) =>
      Isolate.run(() => _str1('system_volume_set', '$pct', cap: 2048));
  static Future<Map<String, dynamic>> brightnessSetAsync(int pct) =>
      Isolate.run(() => _str1('system_brightness_set', '$pct', cap: 2048));

  /// GPU 降低占用（传空字符串=当前 QWGuard 进程）与多 GPU 同时调度
  static Future<Map<String, dynamic>> gpuLowerUsageAsync([String exe = '']) =>
      Isolate.run(() => _str1('gpu_lower_usage', exe, cap: 32768));
  static Future<Map<String, dynamic>> multiGpuAsync() =>
      Isolate.run(() => _callBuf('multi_gpu_schedule', cap: 65536) ?? <String, dynamic>{});

  /// 主程序系统优先级（Windows 原生 6 档，默认 high）+ GPU 能力探测（全部后端/双显卡/计算特性）
  static Future<Map<String, dynamic>> processPrioritySetAsync(String level) =>
      Isolate.run(() => _str1('process_priority_set', level, cap: 16384));
  static Future<Map<String, dynamic>> gpuCapabilitiesAsync() =>
      Isolate.run(() => _callBuf('gpu_capabilities', cap: 131072) ?? <String, dynamic>{});
  /// 硬件虚拟化探测（决定是否解锁查杀网络驱动器 / 云查杀开关）
  static Future<Map<String, dynamic>> virtualizationProbeAsync() =>
      Isolate.run(() => _callBuf('virtualization_probe', cap: 8192) ?? <String, dynamic>{});
  /// Windows 硬件虚拟化加固（VBS/HVCI）状态与开关
  static Future<Map<String, dynamic>> hvmStatusAsync() =>
      Isolate.run(() => _callBuf('hvm_status', cap: 16384) ?? <String, dynamic>{});
  static Future<Map<String, dynamic>> hvmConfigureAsync(bool enabled) =>
      Isolate.run(() => _str1('hvm_configure', jsonEncode({'enabled': enabled}), cap: 16384));
  /// 自研 HVM 能力探测驱动（阶段一）状态与安装/卸载
  static Future<Map<String, dynamic>> hvmKernelStatusAsync() =>
      Isolate.run(() => _callBuf('hvm_kernel_status', cap: 16384) ?? <String, dynamic>{});
  static Future<Map<String, dynamic>> hvmDriverAsync(String action) =>
      Isolate.run(() => _str1('hvm_driver', jsonEncode({'action': action}), cap: 16384));
  /// 云查杀测试连接（PYAS / VirusTotal / 通用接口，用全 0 哈希探路）
  static Future<Map<String, dynamic>> cloudTestAsync() =>
      Isolate.run(() => _callBuf('cloud_test', cap: 8192) ?? <String, dynamic>{});

  /// 显存位宽 / 带宽（NVML）
  static Future<Map<String, dynamic>> gpuMemAsync() =>
      Isolate.run(() => _callBuf('gpu_mem_detail', cap: 8192) ?? <String, dynamic>{});

  /// 驱动备份 / 还原（pnputil）
  static Future<Map<String, dynamic>> driverBackupAsync(String dir) =>
      Isolate.run(() => _str1('driver_backup', dir, cap: 65536));
  static Future<Map<String, dynamic>> driverRestoreAsync(String dir) =>
      Isolate.run(() => _str1('driver_restore', dir));

  /// AI 搜索（文件路径 → 本地规则/启发式证据）
  static Future<Map<String, dynamic>> aiSearchAsync(String path) =>
      Isolate.run(() => _str1('ai_search', path, cap: 32768));

  /// 驱动检测（官方/签名/风险）
  static Future<Map<String, dynamic>> driverCheckAsync() =>
      Isolate.run(() => _callBuf('driver_check', cap: 262144) ?? <String, dynamic>{});

  /// 内存安全检测
  static Future<Map<String, dynamic>> memCheckAsync() =>
      Isolate.run(() => _callBuf('mem_check', cap: 16384) ?? <String, dynamic>{});

  /// U 盘查杀
  static Future<Map<String, dynamic>> usbAuditAsync(String letter) =>
      Isolate.run(() => _str1('usb_audit', letter, cap: 65536));

  /// 程序自检（哈希清单 + 数字签名）
  static Map<String, dynamic> selfCheck() =>
      _callBuf('self_check', cap: 65536) ?? <String, dynamic>{};

  /// 安全体检（跨平台）
  static Future<Map<String, dynamic>> securityPostureAsync() =>
      Isolate.run(() => _callBuf('security_posture', cap: 32768) ?? <String, dynamic>{});

  /// 关闭自动播放
  static Future<Map<String, dynamic>> autoplaySetAsync(bool off) =>
      Isolate.run(() => _callBufInt1('autoplay_set', off ? 1 : 0));

  /// 实时进程防护
  static Map<String, dynamic> realtimeStart() =>
      _callBuf('realtime_start') ?? <String, dynamic>{};
  static Map<String, dynamic> realtimeStop() =>
      _callBuf('realtime_stop') ?? <String, dynamic>{};
  static Map<String, dynamic> realtimeStatus() =>
      _callBuf('realtime_status', cap: 65536) ?? <String, dynamic>{};
  static Future<Map<String, dynamic>> realtimeStatusAsync() =>
      Isolate.run(() => realtimeStatus());

  /// 保存文本文件（CSV 导出）
  static Future<Map<String, dynamic>> saveTextAsync(String path, String content) =>
      Isolate.run(() => _str2('save_text', path, content));

  /// SMART 原始值
  static Future<Map<String, dynamic>> smartAsync() =>
      Isolate.run(() => _callBuf('smart_raw', cap: 32768) ?? <String, dynamic>{});

  /// 规则库状态：哈希条数 / 文件名条数 / 内置 YARA 是否就绪
  static Map<String, dynamic> rulesStatus() =>
      _callBuf('rules_status', cap: 8192) ?? <String, dynamic>{};

  /// 查杀实时进度（前端 200ms 轮一次）
  static Map<String, dynamic> scanProgress() =>
      _callBuf('scan_progress', cap: 4096) ?? <String, dynamic>{};

  /// 从本地 txt 导入 SHA-256 黑名单
  static Map<String, dynamic> rulesImport(String path) =>
      _str1('rules_import', path);

  /// 在线更新病毒库：从 GitHub 公开 IOC 源拉取 SHA-256 并合并（url 空串用默认源）
  static Map<String, dynamic> rulesUpdate([String url = '']) =>
      _str1('rules_update', url);

  /// 导入外部 YARA 规则（.yar/.yara）
  static Map<String, dynamic> yaraImport(String path) =>
      _str1('yara_import', path, cap: 16384);

  /// 导入 winapp2.ini 兼容清理规则并查询状态
  static Map<String, dynamic> winapp2Import(String path) =>
      _str1('winapp2_import', path, cap: 16384);
  static Map<String, dynamic> winapp2Status() =>
      _callBuf('winapp2_status', cap: 8192) ?? <String, dynamic>{};

  /// 启动项 / 持久化点只读查杀
  static Map<String, dynamic> persistenceScan() =>
      _callBuf('persistence_scan', cap: 262144) ?? <String, dynamic>{};
  /// 系统加固体检（hosts/代理/Winlogon Notify/AppInit/IFEO/WMI/.exe 关联）
  static Map<String, dynamic> systemCheck() =>
      _callBuf('system_check', cap: 65536) ?? <String, dynamic>{};
  static Future<Map<String, dynamic>> systemCheckAsync() =>
      Isolate.run(() => systemCheck());

  /// 信任区感染型复核（腾讯电脑管家思路）
  static Map<String, dynamic> trustRecheck() =>
      _callBuf('trust_recheck', cap: 131072) ?? <String, dynamic>{};
  /// 系统体检可修复项修复（自动备份 hosts/注册表）
  static Map<String, dynamic> systemRepair() =>
      _callBuf('system_repair', cap: 131072) ?? <String, dynamic>{};
  static Future<Map<String, dynamic>> systemRepairAsync() =>
      Isolate.run(() => systemRepair());
  static Future<Map<String, dynamic>> trustRecheckAsync() =>
      Isolate.run(() => trustRecheck());

  /// 清除云查杀缓存
  static Map<String, dynamic> cloudCacheClear() =>
      _callBuf('cloud_cache_clear', cap: 4096) ?? <String, dynamic>{};

  /// 防御模型只读体检（Defender/防火墙/UAC/Secure Boot/VBS/HVCI 等）
  static Map<String, dynamic> defenseAudit() =>
      _callBuf('defense_audit', cap: 65536) ?? <String, dynamic>{};
  static Future<Map<String, dynamic>> defenseAuditAsync() =>
      Isolate.run(() => defenseAudit());

  /// 断网修复 / 漏洞扫描 / 弹窗拦截
  static Map<String, dynamic> netRepair() =>
      _callBuf('net_repair', cap: 65536) ?? <String, dynamic>{};
  static Future<Map<String, dynamic>> netRepairAsync() =>
      Isolate.run(() => netRepair());
  static Map<String, dynamic> vulnScan() =>
      _callBuf('vuln_scan', cap: 65536) ?? <String, dynamic>{};
  static Future<Map<String, dynamic>> vulnScanAsync() =>
      Isolate.run(() => vulnScan());
  static Map<String, dynamic> popupBlocker(int doClose) =>
      _callBufInt1('popup_blocker', doClose);

  static Map<String, dynamic> _callBufInt1(String fn, int arg) {
    final l = lib;
    if (l == null) {
      return {
        'success': false,
        'message': loadError ?? 'native library missing'
      };
    }
    final f = l.lookupFunction<
        ffi.Int32 Function(ffi.Int32, ffi.Pointer<ffi.Uint8>, ffi.Size),
        int Function(int, ffi.Pointer<ffi.Uint8>, int)>(fn);
    final buf = calloc<ffi.Uint8>(8192);
    try {
      final ret = f(arg, buf, 8192);
      final text = buf.cast<ffi.Char>().cast<Utf8>().toDartString();
      if (text.trim().isEmpty) return {'success': false, 'code': ret};
      return NativeI18n.decode(text);
    } catch (e) {
      return {'success': false, 'message': e.toString()};
    } finally {
      calloc.free(buf);
    }
  }

  static Map<String, dynamic> _str1(String fn, String arg, {int cap = 8192}) {
    final l = lib;
    if (l == null)
      return {
        'success': false,
        'message': loadError ?? 'native library missing'
      };
    final f = l.lookupFunction<_StrBufFn, _DartStrBufFn>(fn);
    final a = arg.toNativeUtf8();
    final buf = calloc<ffi.Uint8>(cap);
    try {
      final ret = f(a.cast(), buf, cap);
      final text = buf.cast<ffi.Char>().cast<Utf8>().toDartString();
      if (text.trim().isEmpty) return {'success': false, 'code': ret};
      return NativeI18n.decode(text);
    } catch (e) {
      return {'success': false, 'message': e.toString()};
    } finally {
      calloc.free(a);
      calloc.free(buf);
    }
  }

  static Map<String, dynamic> _str2(String fn, String a1, String a2,
      {int cap = 65536}) {
    final l = lib;
    if (l == null)
      return {
        'success': false,
        'message': loadError ?? 'native library missing'
      };
    final f = l.lookupFunction<
        ffi.Int32 Function(ffi.Pointer<ffi.Char>, ffi.Pointer<ffi.Char>,
            ffi.Pointer<ffi.Uint8>, ffi.Size),
        int Function(ffi.Pointer<ffi.Char>, ffi.Pointer<ffi.Char>,
            ffi.Pointer<ffi.Uint8>, int)>(fn);
    final s1 = a1.toNativeUtf8();
    final s2 = a2.toNativeUtf8();
    final buf = calloc<ffi.Uint8>(cap);
    try {
      final ret = f(s1.cast(), s2.cast(), buf, cap);
      final text = buf.cast<ffi.Char>().cast<Utf8>().toDartString();
      if (text.trim().isEmpty) return {'success': false, 'code': ret};
      return NativeI18n.decode(text);
    } catch (e) {
      return {'success': false, 'message': e.toString()};
    } finally {
      calloc.free(s1);
      calloc.free(s2);
      calloc.free(buf);
    }
  }

  static Map<String, dynamic> scanCleanup() =>
      _callBuf('scan_cleanup') ?? <String, dynamic>{};

  static Map<String, dynamic> executeCleanup(List<String> paths,
      {bool dryRun = true, bool trash = true}) {
    final l = lib;
    if (l == null)
      return {
        'success': false,
        'message': loadError ?? 'native library missing'
      };
    final f = l.lookupFunction<
        ffi.Int32 Function(
            ffi.Pointer<ffi.Char>, ffi.Pointer<ffi.Uint8>, ffi.Size),
        int Function(ffi.Pointer<ffi.Char>, ffi.Pointer<ffi.Uint8>,
            int)>('execute_cleanup');
    final cstr = jsonEncode({'paths': paths, 'dry_run': dryRun, 'trash': trash}).toNativeUtf8();
    final buf = calloc<ffi.Uint8>(8192);
    try {
      final ret = f(cstr.cast(), buf, 8192);
      final text = buf.cast<ffi.Char>().cast<Utf8>().toDartString();
      if (text.trim().isEmpty) return {'success': false, 'code': ret};
      return NativeI18n.decode(text);
    } finally {
      calloc.free(cstr);
      calloc.free(buf);
    }
  }

  /// 撤销上一次移入回收站的清理（还原到原位置，不覆盖已有文件）。
  static Map<String, dynamic> undoLastCleanup() {
    final l = lib;
    if (l == null)
      return {
        'success': false,
        'message': loadError ?? 'native library missing'
      };
    final f = l.lookupFunction<
        ffi.Int32 Function(ffi.Pointer<ffi.Uint8>, ffi.Size),
        int Function(ffi.Pointer<ffi.Uint8>, int)>('undo_last_cleanup');
    final buf = calloc<ffi.Uint8>(16384);
    try {
      final ret = f(buf, 16384);
      final text = buf.cast<ffi.Char>().cast<Utf8>().toDartString();
      if (text.trim().isEmpty) return {'success': false, 'code': ret};
      return NativeI18n.decode(text);
    } finally {
      calloc.free(buf);
    }
  }

  /// 清理范围扫描：quick / full / custom
  static Map<String, dynamic> cleanupScanMode(String mode, String path) {
    final l = lib;
    if (l == null)
      return {
        'success': false,
        'message': loadError ?? 'native library missing'
      };
    final f = l.lookupFunction<
        ffi.Int32 Function(ffi.Pointer<ffi.Char>, ffi.Pointer<ffi.Char>,
            ffi.Pointer<ffi.Uint8>, ffi.Size),
        int Function(ffi.Pointer<ffi.Char>, ffi.Pointer<ffi.Char>,
            ffi.Pointer<ffi.Uint8>, int)>('cleanup_scan_mode');
    final a = mode.toNativeUtf8();
    final b = path.toNativeUtf8();
    final buf = calloc<ffi.Uint8>(16384);
    try {
      final ret = f(a.cast(), b.cast(), buf, 16384);
      final text = buf.cast<ffi.Char>().cast<Utf8>().toDartString();
      if (text.trim().isEmpty) return {'success': false, 'code': ret};
      return NativeI18n.decode(text);
    } finally {
      calloc.free(a);
      calloc.free(b);
      calloc.free(buf);
    }
  }

  /// 清理扫描实时进度
  static Map<String, dynamic> cleanupProgress() =>
      _callBuf('cleanup_progress', cap: 4096) ?? <String, dynamic>{};

  static Map<String, dynamic> scanFile(String engine, String target) {
    final l = lib;
    if (l == null)
      return {
        'success': false,
        'message': loadError ?? 'native library missing'
      };
    final f = l.lookupFunction<
        ffi.Int32 Function(ffi.Pointer<ffi.Char>, ffi.Pointer<ffi.Char>,
            ffi.Pointer<ffi.Uint8>, ffi.Size),
        int Function(ffi.Pointer<ffi.Char>, ffi.Pointer<ffi.Char>,
            ffi.Pointer<ffi.Uint8>, int)>('scan_file');
    final e = engine.toNativeUtf8();
    final t = target.toNativeUtf8();
    final buf = calloc<ffi.Uint8>(16384);
    try {
      final ret = f(e.cast(), t.cast(), buf, 16384);
      final text = buf.cast<ffi.Char>().cast<Utf8>().toDartString();
      if (text.trim().isEmpty) return {'success': false, 'code': ret};
      return NativeI18n.decode(text);
    } finally {
      calloc.free(e);
      calloc.free(t);
      calloc.free(buf);
    }
  }

  /// 火绒 hrscan：把目标路径直接交给火绒扫（非阻塞，火绒是 GUI 进程）
  static Map<String, dynamic> scanHuorong(String target) {
    final l = lib;
    if (l == null)
      return {
        'success': false,
        'message': loadError ?? 'native library missing'
      };
    final f = l.lookupFunction<
        ffi.Int32 Function(
            ffi.Pointer<ffi.Char>, ffi.Pointer<ffi.Uint8>, ffi.Size),
        int Function(ffi.Pointer<ffi.Char>, ffi.Pointer<ffi.Uint8>,
            int)>('scan_huorong');
    final t = target.toNativeUtf8();
    final buf = calloc<ffi.Uint8>(16384);
    try {
      final ret = f(t.cast(), buf, 16384);
      final text = buf.cast<ffi.Char>().cast<Utf8>().toDartString();
      if (text.trim().isEmpty) return {'success': false, 'code': ret};
      return NativeI18n.decode(text);
    } finally {
      calloc.free(t);
      calloc.free(buf);
    }
  }

  /// PYAS 扫描（带日志回传）
  static Map<String, dynamic> scanPyas(String target) {
    final l = lib;
    if (l == null)
      return {
        'success': false,
        'message': loadError ?? 'native library missing'
      };
    final f = l.lookupFunction<
        ffi.Int32 Function(
            ffi.Pointer<ffi.Char>, ffi.Pointer<ffi.Uint8>, ffi.Size),
        int Function(
            ffi.Pointer<ffi.Char>, ffi.Pointer<ffi.Uint8>, int)>('scan_pyas');
    final t = target.toNativeUtf8();
    final buf = calloc<ffi.Uint8>(16384);
    try {
      final ret = f(t.cast(), buf, 16384);
      final text = buf.cast<ffi.Char>().cast<Utf8>().toDartString();
      if (text.trim().isEmpty) return {'success': false, 'code': ret};
      return NativeI18n.decode(text);
    } finally {
      calloc.free(t);
      calloc.free(buf);
    }
  }

  static Map<String, dynamic> launch(String name) {
    final l = lib;
    if (l == null)
      return {
        'success': false,
        'message': loadError ?? 'native library missing'
      };
    final f = l.lookupFunction<
        ffi.Int32 Function(
            ffi.Pointer<ffi.Char>, ffi.Pointer<ffi.Uint8>, ffi.Size),
        int Function(ffi.Pointer<ffi.Char>, ffi.Pointer<ffi.Uint8>,
            int)>('launch_external');
    final n = name.toNativeUtf8();
    final buf = calloc<ffi.Uint8>(4096);
    try {
      final ret = f(n.cast(), buf, 4096);
      final text = buf.cast<ffi.Char>().cast<Utf8>().toDartString();
      if (text.trim().isEmpty) return {'success': false, 'code': ret};
      return NativeI18n.decode(text);
    } finally {
      calloc.free(n);
      calloc.free(buf);
    }
  }
}

enum ThemeOption { light, dark, system, smart }

/// 本地设置（首启引导、主题、语言）
class AppSettings {
  static const _kTheme = 'theme_option';
  static const _kFirst = 'first_run_done';
  static const _kLang = 'lang';

  static Future<ThemeOption> theme() async {
    final sp = await SharedPreferences.getInstance();
    switch (sp.getString(_kTheme)) {
      case 'light':
        return ThemeOption.light;
      case 'dark':
        return ThemeOption.dark;
      case 'smart':
        return ThemeOption.smart;
      default:
        return ThemeOption.system;
    }
  }

  static Future<void> saveTheme(ThemeOption v) async {
    final sp = await SharedPreferences.getInstance();
    await sp.setString(_kTheme, v.name);
  }

  static Future<bool> firstRun() async {
    final sp = await SharedPreferences.getInstance();
    return !(sp.getBool(_kFirst) ?? false);
  }

  static Future<void> markFirstRunDone() async {
    final sp = await SharedPreferences.getInstance();
    await sp.setBool(_kFirst, true);
  }

  static Future<String> lang() async {
    final sp = await SharedPreferences.getInstance();
    final saved = sp.getString(_kLang);
    if (saved != null && saved.isNotEmpty) return saved;
    // 首次启动按系统区域选语言：ja/ko 直接进对应字典，
    // zh 再区分简繁，其他区域默认英文。
    final locale = Platform.localeName.toLowerCase();
    if (locale.startsWith('ja')) return 'ja';
    if (locale.startsWith('ko')) return 'ko';
    if (locale.startsWith('zh')) {
      if (locale.contains('hant') ||
          locale.contains('tw') ||
          locale.contains('hk') ||
          locale.contains('mo')) {
        return 'hant';
      }
      return 'zh';
    }
    if (locale.startsWith('en')) return 'en';
    return 'en';
  }

  static Future<void> saveLang(String v) async {
    final sp = await SharedPreferences.getInstance();
    await sp.setString(_kLang, v);
  }
}
