import 'dart:convert';
import 'dart:ffi' as ffi;

import 'package:ffi/ffi.dart';

import 'bridge.dart';
import 'native_i18n.dart';

/// 扩展能力：显卡 / 设置 / 自启动 / U盘 / 安装目录 / 运行库 / 更新 / 白名单 / 多线程
class Api {
  static Map<String, dynamic> _buf(String fn, {int cap = 16384}) {
    final lib = Native.lib;
    if (lib == null) {
      return {
        'success': false,
        'message': Native.loadError ?? 'native library missing',
      };
    }
    try {
      final f = lib
          .lookupFunction<
            ffi.Int32 Function(ffi.Pointer<ffi.Uint8>, ffi.Size),
            int Function(ffi.Pointer<ffi.Uint8>, int)
          >(fn);
      final buf = calloc<ffi.Uint8>(cap);
      try {
        final ret = f(buf, cap);
        final text = buf.cast<ffi.Char>().cast<Utf8>().toDartString();
        if (text.trim().isEmpty) return {'success': false, 'code': ret};
        return NativeI18n.decode(text);
      } finally {
        calloc.free(buf);
      }
    } catch (e) {
      return {'success': false, 'message': e.toString()};
    }
  }

  static Map<String, dynamic> _str(
    String fn,
    List<String> args, {
    int cap = 16384,
  }) {
    final lib = Native.lib;
    if (lib == null) {
      return {
        'success': false,
        'message': Native.loadError ?? 'native library missing',
      };
    }
    try {
      final f = lib
          .lookupFunction<
            ffi.Int32 Function(
              ffi.Pointer<ffi.Char>,
              ffi.Pointer<ffi.Char>,
              ffi.Pointer<ffi.Uint8>,
              ffi.Size,
            ),
            int Function(
              ffi.Pointer<ffi.Char>,
              ffi.Pointer<ffi.Char>,
              ffi.Pointer<ffi.Uint8>,
              int,
            )
          >(fn);
      final a = args[0].toNativeUtf8();
      final b = args.length > 1 ? args[1].toNativeUtf8() : calloc<ffi.Char>(1);
      final buf = calloc<ffi.Uint8>(cap);
      try {
        final ret = f(a.cast(), b.cast(), buf, cap);
        final text = buf.cast<ffi.Char>().cast<Utf8>().toDartString();
        if (text.trim().isEmpty) return {'success': false, 'code': ret};
        return NativeI18n.decode(text);
      } finally {
        calloc.free(a);
        calloc.free(b);
        calloc.free(buf);
      }
    } catch (e) {
      return {'success': false, 'message': e.toString()};
    }
  }

  /// 单字符串参数 + 缓冲区
  static Map<String, dynamic> _one(String fn, String arg, {int cap = 4096}) {
    final lib = Native.lib;
    if (lib == null) return {'success': false};
    try {
      final f = lib
          .lookupFunction<
            ffi.Int32 Function(
              ffi.Pointer<ffi.Char>,
              ffi.Pointer<ffi.Uint8>,
              ffi.Size,
            ),
            int Function(ffi.Pointer<ffi.Char>, ffi.Pointer<ffi.Uint8>, int)
          >(fn);
      final a = arg.toNativeUtf8();
      final buf = calloc<ffi.Uint8>(cap);
      try {
        final ret = f(a.cast(), buf, cap);
        final text = buf.cast<ffi.Char>().cast<Utf8>().toDartString();
        if (text.trim().isEmpty) return {'success': false, 'code': ret};
        return NativeI18n.decode(text);
      } finally {
        calloc.free(a);
        calloc.free(buf);
      }
    } catch (e) {
      return {'success': false, 'message': e.toString()};
    }
  }

  static Map<String, dynamic> setTopmost(String title) =>
      _one('set_topmost', title);
  static Map<String, dynamic> singleInstance() => _buf('single_instance');
  static Map<String, dynamic> setWindowCorners(String title) =>
      _one('set_window_corners', title);
  static Map<String, dynamic> scanAuto(String target) =>
      _one('scan_auto', target, cap: 16384);

  /// 四种扫描模式：quick / full / usb / custom
  static Map<String, dynamic> scanByMode(String mode, String path) =>
      _str('scan_by_mode', [mode, path], cap: 262144);
  static void scanCancel() => _str('scan_cancel', ['']);
  static Map<String, dynamic> cleanupScanMode(String mode, String path) =>
      Native.cleanupScanMode(mode, path);
  static Map<String, dynamic> cleanupProgress() => Native.cleanupProgress();
  static Map<String, dynamic> applyGpuPreference(String mode) =>
      _one('apply_gpu_preference', mode);
  static Map<String, dynamic> scanHuorong(String target) =>
      _one('scan_huorong', target, cap: 16384);
  static Map<String, dynamic> scanPyas(String target) =>
      _one('scan_pyas', target, cap: 16384);

  // ===== 规则库（病毒库） =====
  static Map<String, dynamic> rulesStatus() => Native.rulesStatus();
  static Map<String, dynamic> rulesImport(String path) =>
      Native.rulesImport(path);
  static Map<String, dynamic> rulesUpdate([String url = '']) =>
      Native.rulesUpdate(url);
  static Map<String, dynamic> yaraImport(String path) =>
      Native.yaraImport(path);
  static Map<String, dynamic> winapp2Import(String path) =>
      Native.winapp2Import(path);
  static Map<String, dynamic> winapp2Status() => Native.winapp2Status();
  static Map<String, dynamic> cloudCacheClear() => Native.cloudCacheClear();
  static Future<Map<String, dynamic>> defenseAudit() =>
      Native.defenseAuditAsync();
  static Future<Map<String, dynamic>> systemCheck() =>
      Native.systemCheckAsync();
  static Future<Map<String, dynamic>> systemRepair() =>
      Native.systemRepairAsync();
  static Future<Map<String, dynamic>> netRepair() => Native.netRepairAsync();
  static Future<Map<String, dynamic>> vulnScan() => Native.vulnScanAsync();
  static Map<String, dynamic> popupBlocker(bool doClose) =>
      Native.popupBlocker(doClose ? 1 : 0);
  static Future<Map<String, dynamic>> trustRecheck() =>
      Native.trustRecheckAsync();

  static Map<String, dynamic> gpu() => _buf('detect_gpu');
  static Map<String, dynamic> gpuPreference() => _buf('get_gpu_preference');

  static Map<String, dynamic> settings() => _buf('get_settings');
  static Map<String, dynamic> setSetting(String key, Object value) =>
      _str('set_setting', [key, value is String ? value : jsonEncode(value)]);

  static Map<String, dynamic> autostartList() => _buf('autostart_list');
  static void realtimeStart() {
    Native.realtimeStart();
  }

  static Map<String, dynamic> realtimeStatus() => Native.realtimeStatus();

  static Map<String, dynamic> autostartSet(String name, String exe, bool on) {
    final lib = Native.lib;
    if (lib == null) return {'success': false};
    try {
      final f = lib
          .lookupFunction<
            ffi.Int32 Function(
              ffi.Pointer<ffi.Char>,
              ffi.Pointer<ffi.Char>,
              ffi.Int32,
              ffi.Pointer<ffi.Uint8>,
              ffi.Size,
            ),
            int Function(
              ffi.Pointer<ffi.Char>,
              ffi.Pointer<ffi.Char>,
              int,
              ffi.Pointer<ffi.Uint8>,
              int,
            )
          >('autostart_set');
      final n = name.toNativeUtf8();
      final e = exe.toNativeUtf8();
      final buf = calloc<ffi.Uint8>(4096);
      try {
        final ret = f(n.cast(), e.cast(), on ? 1 : 0, buf, 4096);
        final text = buf.cast<ffi.Char>().cast<Utf8>().toDartString();
        if (text.trim().isEmpty) return {'success': false, 'code': ret};
        return NativeI18n.decode(text);
      } finally {
        calloc.free(n);
        calloc.free(e);
        calloc.free(buf);
      }
    } catch (err) {
      return {'success': false, 'message': err.toString()};
    }
  }

  static Map<String, dynamic> usb() => _buf('usb_check');
  static Map<String, dynamic> recommendDir() => _buf('recommend_install_dir');
  static Map<String, dynamic> runtime() => _buf('runtime_check');
  static Map<String, dynamic> cpuProfile() => _buf('cpu_profile');
  static Map<String, dynamic> scanDirFast(String dir) =>
      _str('scan_dir_fast', [dir]);
  static Map<String, dynamic> update(String repo, String current) =>
      _str('check_update', [repo, current]);

  /// 下载更新安装包到本地临时文件（仅允许 GitHub Release 的 https 地址）
  static Map<String, dynamic> downloadUpdate(String url, String dst) =>
      _str('download_update', [url, dst], cap: 8192);

  static Map<String, dynamic> whitelist() => _buf('whitelist_list');
  static Map<String, dynamic> whitelistAdd(String p) =>
      _str('whitelist_add', [p]);
  static Map<String, dynamic> whitelistRemove(String p) =>
      _str('whitelist_remove', [p]);

  // ============ 隔离库 ============
  static Map<String, dynamic> quarantineList() =>
      _buf('quarantine_list', cap: 65536);

  /// 三字符串参数（路径 / 引擎 / 原因）
  static Map<String, dynamic> _three(
    String fn,
    List<String> args, {
    int cap = 4096,
  }) {
    final lib = Native.lib;
    if (lib == null) {
      return {
        'success': false,
        'message': Native.loadError ?? 'native library missing',
      };
    }
    try {
      final f = lib
          .lookupFunction<
            ffi.Int32 Function(
              ffi.Pointer<ffi.Char>,
              ffi.Pointer<ffi.Char>,
              ffi.Pointer<ffi.Char>,
              ffi.Pointer<ffi.Uint8>,
              ffi.Size,
            ),
            int Function(
              ffi.Pointer<ffi.Char>,
              ffi.Pointer<ffi.Char>,
              ffi.Pointer<ffi.Char>,
              ffi.Pointer<ffi.Uint8>,
              int,
            )
          >(fn);
      final a = args[0].toNativeUtf8();
      final b = args[1].toNativeUtf8();
      final c = args[2].toNativeUtf8();
      final buf = calloc<ffi.Uint8>(cap);
      try {
        final ret = f(a.cast(), b.cast(), c.cast(), buf, cap);
        final text = buf.cast<ffi.Char>().cast<Utf8>().toDartString();
        if (text.trim().isEmpty) return {'success': false, 'code': ret};
        return NativeI18n.decode(text);
      } finally {
        calloc.free(a);
        calloc.free(b);
        calloc.free(c);
        calloc.free(buf);
      }
    } catch (e) {
      return {'success': false, 'message': e.toString()};
    }
  }

  static Map<String, dynamic> quarantineAdd(
    String path,
    String engine,
    String reason,
  ) => _three('quarantine_add', [path, engine, reason]);
  static Map<String, dynamic> quarantineRestore(String id) =>
      _one('quarantine_restore', id);
  static Map<String, dynamic> quarantineDelete(String id) =>
      _one('quarantine_delete', id);
  static Map<String, dynamic> quarantineClear() => _buf('quarantine_clear');

  // ============ 隔离沙盒 ============
  static Map<String, dynamic> quarantineSandboxPrepare(String id) =>
      _one('quarantine_sandbox_prepare', id, cap: 32768);
  static Map<String, dynamic> quarantineSandboxStatus(String id) =>
      _one('quarantine_sandbox_status', id, cap: 32768);
  static Map<String, dynamic> quarantineSandboxRun(String id) =>
      _one('quarantine_sandbox_run', id, cap: 32768);
  static Map<String, dynamic> quarantineSandboxClean(String id) =>
      _one('quarantine_sandbox_clean', id, cap: 8192);

  // ============ 密码 / 安全设置 ============
  static Map<String, dynamic> passwordSet(String pwd) =>
      _one('password_set', pwd);
  static Map<String, dynamic> passwordVerify(String pwd) =>
      _one('password_verify', pwd);
  static Map<String, dynamic> passwordClear() => _buf('password_clear');
  static Map<String, dynamic> ensureElevated() => _buf('ensure_elevated');

  static Map<String, dynamic> selfProtect() => _buf('self_protect');

  static Map<String, dynamic> passwordState() => _buf('password_state');

  static Map<String, dynamic> securitySettings() => _buf('security_settings');
  static Map<String, dynamic> securitySet(String key, Object v) =>
      _str('security_set', [key, v is String ? v : jsonEncode(v)]);

  // ============ 后台任务 ============
  static Map<String, dynamic> idleState() => _buf('idle_state');
  static Map<String, dynamic> bgStart() => _buf('bg_start');
  static Map<String, dynamic> bgStop() => _buf('bg_stop');
  static Map<String, dynamic> bgStatus() => _buf('bg_status');
  static Map<String, dynamic> bgRunOnce() => _buf('bg_run_once');

  // ============ 运行库补全 ============
  /// 扫 DLL 看缺哪些运行库
  static Map<String, dynamic> runtimeScan() => _buf('runtime_scan', cap: 8192);

  /// 看两个内置修复工具在不在、哈希对不对
  static Map<String, dynamic> runtimeTools() =>
      _buf('runtime_tools', cap: 8192);

  /// 开始修：mode = vc / dx / all
  static Map<String, dynamic> runtimeFix(String mode) =>
      _one('runtime_fix', mode, cap: 4096);

  /// 轮询进度
  static Map<String, dynamic> runtimeStatus() =>
      _buf('runtime_status', cap: 8192);

  // ============ 小工具 ============
  static Map<String, dynamic> shortcutArrow(bool on) =>
      _one('shortcut_arrow', on ? '1' : '0');
  static Map<String, dynamic> fileExtShow(bool show) =>
      _one('file_ext_show', show ? '1' : '0');
  static Map<String, dynamic> shredderRun(
    List<String> paths, {
    int passes = 3,
    bool dryRun = false,
  }) {
    final lib = Native.lib;
    if (lib == null) return {'success': false};
    try {
      final f = lib
          .lookupFunction<
            ffi.Int32 Function(
              ffi.Pointer<ffi.Char>,
              ffi.Int32,
              ffi.Int32,
              ffi.Pointer<ffi.Uint8>,
              ffi.Size,
            ),
            int Function(
              ffi.Pointer<ffi.Char>,
              int,
              int,
              ffi.Pointer<ffi.Uint8>,
              int,
            )
          >('shredder_run');
      final a = jsonEncode(paths).toNativeUtf8();
      final buf = calloc<ffi.Uint8>(8192);
      try {
        final ret = f(a.cast(), passes, dryRun ? 1 : 0, buf, 8192);
        final text = buf.cast<ffi.Char>().cast<Utf8>().toDartString();
        if (text.trim().isEmpty) return {'success': false, 'code': ret};
        return NativeI18n.decode(text);
      } finally {
        calloc.free(a);
        calloc.free(buf);
      }
    } catch (e) {
      return {'success': false, 'message': e.toString()};
    }
  }

  static Map<String, dynamic> envCheck() => _buf('env_check');
  static Map<String, dynamic> osVersion() => _buf('os_version');
  static Map<String, dynamic> isInstalled() => _buf('is_installed');

  // ============ 安装 / 卸载 ============
  static Map<String, dynamic> systemTheme() => _buf('system_theme');
  static Map<String, dynamic> installPrecheck(String src) =>
      _one('install_precheck', src);

  /// 安装进度轮询（安装跑在后台 isolate 里，这里只读取一个计数器）
  static Map<String, dynamic> installProgress() =>
      _buf('install_progress', cap: 4096);

  static Map<String, dynamic> installRun(
    String src,
    String dst, {
    bool desktopIcon = true,
    bool autostart = false,
  }) {
    final lib = Native.lib;
    if (lib == null) return {'success': false};
    try {
      final f = lib
          .lookupFunction<
            ffi.Int32 Function(
              ffi.Pointer<ffi.Char>,
              ffi.Pointer<ffi.Char>,
              ffi.Int32,
              ffi.Int32,
              ffi.Pointer<ffi.Uint8>,
              ffi.Size,
            ),
            int Function(
              ffi.Pointer<ffi.Char>,
              ffi.Pointer<ffi.Char>,
              int,
              int,
              ffi.Pointer<ffi.Uint8>,
              int,
            )
          >('install_run');
      final a = src.toNativeUtf8();
      final b = dst.toNativeUtf8();
      final buf = calloc<ffi.Uint8>(8192);
      try {
        final ret = f(
          a.cast(),
          b.cast(),
          desktopIcon ? 1 : 0,
          autostart ? 1 : 0,
          buf,
          8192,
        );
        final text = buf.cast<ffi.Char>().cast<Utf8>().toDartString();
        if (text.trim().isEmpty) return {'success': false, 'code': ret};
        return NativeI18n.decode(text);
      } finally {
        calloc.free(a);
        calloc.free(b);
        calloc.free(buf);
      }
    } catch (e) {
      return {'success': false, 'message': e.toString()};
    }
  }

  static Map<String, dynamic> uninstallRun(
    String appDir, {
    bool keepConfig = false,
    String pwd = '',
  }) {
    final lib = Native.lib;
    if (lib == null) return {'success': false};
    try {
      final f = lib
          .lookupFunction<
            ffi.Int32 Function(
              ffi.Pointer<ffi.Char>,
              ffi.Int32,
              ffi.Pointer<ffi.Char>,
              ffi.Pointer<ffi.Uint8>,
              ffi.Size,
            ),
            int Function(
              ffi.Pointer<ffi.Char>,
              int,
              ffi.Pointer<ffi.Char>,
              ffi.Pointer<ffi.Uint8>,
              int,
            )
          >('uninstall_run');
      final a = appDir.toNativeUtf8();
      final p = pwd.toNativeUtf8();
      final buf = calloc<ffi.Uint8>(8192);
      try {
        final ret = f(a.cast(), keepConfig ? 1 : 0, p.cast(), buf, 8192);
        final text = buf.cast<ffi.Char>().cast<Utf8>().toDartString();
        if (text.trim().isEmpty) return {'success': false, 'code': ret};
        return NativeI18n.decode(text);
      } finally {
        calloc.free(a);
        calloc.free(buf);
      }
    } catch (e) {
      return {'success': false, 'message': e.toString()};
    }
  }

  // ---- 加密配置备份/导入 ----
  static Map<String, dynamic> configBackupExport(
    String path,
    String password,
    Map<String, dynamic> prefs,
  ) => _one(
    'config_backup_export',
    jsonEncode({'path': path, 'password': password, 'prefs': prefs}),
    cap: 65536,
  );

  static Map<String, dynamic> configBackupInspect(
    String path,
    String password,
  ) => _one(
    'config_backup_inspect',
    jsonEncode({'path': path, 'password': password}),
    cap: 65536,
  );

  static Map<String, dynamic> configBackupImport(
    String path,
    String password,
    List<String> sections,
  ) => _one(
    'config_backup_import',
    jsonEncode({'path': path, 'password': password, 'sections': sections}),
    cap: 131072,
  );

  // ---- QW 插件 ----
  static Map<String, dynamic> pluginsList() =>
      _buf('plugins_list', cap: 65536);

  static Map<String, dynamic> pluginsInstall(String path) => _one(
    'plugins_install',
    jsonEncode({'path': path}),
    cap: 32768,
  );

  static Map<String, dynamic> pluginsUninstall(String id) => _one(
    'plugins_uninstall',
    jsonEncode({'id': id}),
    cap: 4096,
  );
}
