import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:ui';

import 'package:desktop_multi_window/desktop_multi_window.dart';
import 'package:flutter/material.dart';
import 'package:flutter/physics.dart';
import 'package:flutter/services.dart';
import 'package:flutter/scheduler.dart';
import 'package:flutter_acrylic/flutter_acrylic.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:tray_manager/legacy.dart';
import 'package:window_manager/window_manager.dart';

import 'ai_search.dart';
import 'api.dart';
import 'glass_shader.dart';
import 'bridge.dart';
import 'i18n.dart';
import 'installer.dart';
import 'oobe.dart';
import 'pages.dart';
import 'personalize.dart';
import 'state.dart';
import 'theme.dart';
import 'update_util.dart';
import 'fmt.dart';
import 'desktop_monitor.dart';
import 'floating_monitor.dart';

/// 双显卡机器上把本 exe 登记为高性能 GPU（HKCU\...\UserGpuPreferences），
/// 否则 Flutter 默认落在核显。下次启动生效。
Future<void> _preferHighPerformanceGpu() async {
  if (!Platform.isWindows) return;
  try {
    final exe = Platform.resolvedExecutable;
    await Process.run('reg', [
      'add',
      r'HKCU\SOFTWARE\Microsoft\DirectX\UserGpuPreferences',
      '/v',
      exe,
      '/t',
      'REG_SZ',
      '/d',
      'GpuPreference=2;',
      '/f',
    ]);
  } catch (_) {}
}

/// DWM / flutter_acrylic 切换材质时会重建窗口表面，SetWindowRgn 的 region
/// 可能在 show、Mica 生效或首帧布局之后才被清掉。这里错峰补几次，
/// 不阻塞启动；主窗口不可缩放，没有 resize 事件可依赖。
void _nudgeRoundWindow() {
  for (final ms in const [80, 240, 700, 1500]) {
    Future<void>.delayed(Duration(milliseconds: ms), () {
      Api.roundWindow(34);
    });
  }
}

Future<void> _setupWindow({bool silent = false}) async {
  if (!Platform.isWindows) return;
  try {
    await windowManager.ensureInitialized();
    // 尺寸必须显式给：以前只设了标题，用的是 flutter create 脚手架的默认
    // 1280x720，在 1080p 屏上被系统缩放后几乎铺满整块屏幕 ——
    // 一个安装向导占满全屏，看起来就像软件本体，而不是「安装器」。
    // 真软件的安装窗口一般 800-900 宽，这里定 900x620、居中、不可放大。
    const opts = WindowOptions(
      size: Size(920, 660),
      minimumSize: Size(900, 640),
      center: true,
      title: 'QW 安全电脑管家',
      // 不显示系统原生标题栏，避免安装器外面再套一圈 Win11 白框；
      // 下面 _body 顶部有自绘拖动条和关闭按钮。
      titleBarStyle: TitleBarStyle.hidden,
    );
    await windowManager.waitUntilReadyToShow(opts, () async {
      if (silent) {
        // 自动更新：不在前台露安装向导，窗口只作为 Flutter 引擎的宿主
        await windowManager.hide();
      } else {
        await windowManager.show();
        await windowManager.focus();
      }
    });
    await windowManager.setResizable(false);
    await windowManager.setMaximizable(false);
    try {
      await windowManager.setAsFrameless();
      // 无边框后仍可能有 DWM 项目阴影，导致外面出现一圈和原生圆角一样的
      // 矩形轮廓；关掉阴影，再让外层 ClipPath 自己收成 34 的圆角。
      await windowManager.setHasShadow(false);
      // 必须在 setAsFrameless 之后裁：它会重设窗口样式，先裁会被覆盖。
      Api.roundWindow(34);
      _nudgeRoundWindow();
    } catch (_) {}
    // 让 DWM 的 Mica 从客户区透出来；Scaffold/背景层再用低透明度柔光上色。
    try {
      await windowManager.setBackgroundColor(Colors.transparent);
      // setBackgroundColor 也会动窗口样式，最后再锁一次圆角。
      Api.roundWindow(34);
      _nudgeRoundWindow();
    } catch (_) {}
  } catch (_) {}
}

/// 从 Windows DWM 读系统强调色，作为 Material 3 的种子色实现动态取色。
/// 读不到 / 非 Windows / 颜色太灰太暗时回退品牌蓝，不影响启动。
Future<Color?> _readSystemAccent() async {
  if (!Platform.isWindows) return null;
  try {
    final r = await Process.run('reg', [
      'query',
      r'HKCU\Software\Microsoft\Windows\DWM',
      '/v',
      'ColorizationColor',
    ]);
    if (r.exitCode != 0) return null;
    final m = RegExp(r'0x[0-9a-fA-F]{8}').firstMatch(r.stdout.toString());
    if (m == null) return null;
    final v = int.parse(m.group(0)!.substring(2), radix: 16);
    final rgb = v & 0xFFFFFF;
    if (rgb == 0) return null;
    final c = Color(0xFF000000 | rgb);
    final hsl = HSLColor.fromColor(c);
    if (hsl.saturation < 0.18) return AppTheme.fallbackSeed;
    return hsl
        .withSaturation(hsl.saturation.clamp(0.30, 0.80).toDouble())
        .withLightness(hsl.lightness.clamp(0.38, 0.68).toDouble())
        .toColor();
  } catch (_) {
    return null;
  }
}

/// 整个主程序、安装向导、卸载器都以管理员运行。
/// 不靠 exe 清单（mt.exe 合并清单在 CI 上会 LNK1327），而是运行时判断后 UAC 重开自己。
Future<void> _ensureAdminMode(List<String> args) async {
  if (!Platform.isWindows) return;
  if (args.contains('--elevated')) {
    // 已经是被 UAC 拉起来的那一份，仍然不是管理员就只能报错，避免无限重开。
    if (!Api.isElevatedNow()) {
      final p =
          File('${Platform.environment['TEMP'] ?? '.'}\\qwguard-elevate.txt');
      try {
        p.writeAsStringSync('UAC 提权失败：新进程仍不是管理员。');
      } catch (_) {}
      exit(1);
    }
    return;
  }
  if (Api.isElevatedNow()) return;

  final exe = Platform.resolvedExecutable;
  final next = <String>[...args, '--elevated'];
  String q(String v) => "'${v.replaceAll("'", "''")}'";
  final argList = next.map(q).join(',');
  final script =
      "Start-Process -FilePath ${q(exe)} -ArgumentList @($argList) -Verb RunAs";
  try {
    final r = await Process.run(
      'powershell',
      ['-NoProfile', '-WindowStyle', 'Hidden', '-Command', script],
    );
    if (r.exitCode != 0) {
      final p =
          File('${Platform.environment['TEMP'] ?? '.'}\\qwguard-elevate.txt');
      p.writeAsStringSync('UAC 被取消或启动失败：${r.stderr}');
    }
  } catch (e) {
    final p =
        File('${Platform.environment['TEMP'] ?? '.'}\\qwguard-elevate.txt');
    try {
      p.writeAsStringSync('UAC 启动异常：$e');
    } catch (_) {}
  }
  exit(0);
}

/// 离线搜索的词表：内置别名 + assets 配置 + 用户目录覆盖。
/// 加载失败一律忽略，内置词表仍然可用。
Future<void> _loadSearchAliases() async {
  try {
    final text = await rootBundle.loadString('assets/search_synonyms.json');
    final m = jsonDecode(text);
    if (m is Map) AiSearch.mergeAliases(m.cast<String, dynamic>());
  } catch (_) {}
  try {
    final f = File(
      '${Personalize.dataDir.path}${Platform.pathSeparator}search_synonyms.json',
    );
    if (await f.exists()) {
      final m = jsonDecode(await f.readAsString());
      if (m is Map) AiSearch.mergeAliases(m.cast<String, dynamic>());
    }
  } catch (_) {}
}

Future<void> main(List<String> args) async {
  WidgetsFlutterBinding.ensureInitialized();
  await _ensureAdminMode(args);
  // 安装向导也要走 Mica：必须在任何窗口分支之前初始化 Acrylic 桥。
  // 之前这行放在主程序分支后面，--setup 提前 return，安装窗口永远没有窗口级云母。
  if (Platform.isWindows) {
    try {
      await Window.initialize();
    } catch (_) {}
  }
  await _preferHighPerformanceGpu();
  await _loadSearchAliases();
  final accent = await _readSystemAccent();
  if (accent != null) AppTheme.setSeed(accent);

  // 安装 / 卸载模式：跟主程序同一个二进制，靠参数分流
  if (args.contains('--setup') || args.contains('--uninstall')) {
    final silent = args.contains('--silent');
    final dirArg = args.firstWhere(
      (a) => a.startsWith('--dir='),
      orElse: () => '',
    );
    await _setupWindow(silent: silent);
    runApp(
      SetupApp(
        uninstall: args.contains('--uninstall'),
        silent: silent,
        initialDir: dirArg.isEmpty ? null : dirArg.substring('--dir='.length),
        assetTime: argValue(args, '--asset-time='),
      ),
    );
    return;
  }

// 同一份二进制按文件名分流：QWGuard-Setup.exe 进安装向导，
// QWGuard-Uninstall.exe 进卸载向导，共用同一套 Flutter 引擎。
  if (Platform.isWindows) {
    final exeName = Platform.resolvedExecutable
        .split(Platform.pathSeparator)
        .last
        .toLowerCase();
    if (exeName.contains('setup')) {
      final silent = args.contains('--silent');
      final dirArg = args.firstWhere(
        (a) => a.startsWith('--dir='),
        orElse: () => '',
      );
      await _setupWindow(silent: silent);
      runApp(
        SetupApp(
          uninstall: false,
          silent: silent,
          initialDir: dirArg.isEmpty ? null : dirArg.substring('--dir='.length),
          assetTime: argValue(args, '--asset-time='),
        ),
      );
      return;
    }
    if (exeName.contains('uninstall')) {
      runApp(const SetupApp(uninstall: true));
      return;
    }
  }

  // 第二个引擎窗口（桌面级监控）
  if (args.isNotEmpty && args.first == 'multi_window') {
    final id = args.length > 1 ? int.tryParse(args[1]) ?? 0 : 0;
    runApp(DesktopMonitorApp(windowId: id));
    return;
  }

  final theme = await AppSettings.theme();
  I18n.lang = await AppSettings.lang();

  final sp = await SharedPreferences.getInstance();
  for (final a in Ui.anims) {
    (Ui.on(a.key) as AnimToggle).setNow(
      sp.getBool('anim_${a.key}') ?? a.defaultOn,
    );
  }
  Ui.floating.value = sp.getBool('ui_floating') ?? false;
  Ui.material.value = sp.getString('ui_material') ?? 'auto';
  final fm = sp.getStringList('float_metrics');
  if (fm != null && fm.isNotEmpty) Ui.floatMetrics.value = fm.toSet();

  // 首页“已保护 X 天”的起点：只在第一次运行时写一次。
  // 老用户第一次升级到这一版没有这个键，用 exe 的修改时间做近似，
  // 比直接写“今天”更接近真实安装时间。
  if (sp.getInt('protect_since_ms') == null) {
    var since = DateTime.now().millisecondsSinceEpoch;
    try {
      final m = File(Platform.resolvedExecutable)
          .lastModifiedSync()
          .millisecondsSinceEpoch;
      if (m > 0 && m < since) since = m;
    } catch (_) {}
    await sp.setInt('protect_since_ms', since);
  }

  if (Platform.isWindows) {
    try {
      DesktopMultiWindow.setMethodHandler((call, fromWindowId) async {
        if (call.method == 'close') {
          await DesktopMultiWindow.invokeMethod(fromWindowId, 'close');
        }
        return null;
      });
    } catch (_) {}

    // 圆角无边框窗口
    await windowManager.ensureInitialized();
    const opts = WindowOptions(
      size: Size(1260, 840),
      minimumSize: Size(1000, 660),
      center: true,
      // 之前是 Colors.transparent —— 透明窗口会让 DWM 每帧把整窗重新合成一遍，
      // 这是 4060 上空闲还占 40% 的主要来源，而且核显机器根本扛不住。
      // 圆角交给 Windows 11 自己裁（无边框窗口系统会给 DWMWCP_ROUND），
      // 代价是 Win10 上角是直角 —— 拿圆角换掉整窗合成，值得。
      backgroundColor: Color(0xFF14171D),
      titleBarStyle: TitleBarStyle.hidden,
      title: 'QW 安全电脑管家',
    );
    await windowManager.waitUntilReadyToShow(opts, () async {
      await windowManager.show();
      await windowManager.focus();
      try {
        // 主窗口也去掉原生标题栏/边框，再用 HWND region 裁大圆角。
        await windowManager.setAsFrameless();
        await windowManager.setHasShadow(false);
      } catch (_) {}
      Api.roundWindow(34);
    });
  }

  await GlassShader.load();
  runApp(ToolboxApp(initialTheme: theme));
  WidgetsBinding.instance.addPostFrameCallback((_) {
    Api.roundWindow(34);
    _autoUpdateCheck();
    // 自定义图标不会自动持久化到 HWND，启动时重新挂一次；
    // 音效和窗口显示同步，晚了就会像“开机后才响”。
    IconService.applySavedIcon();
    BootSound.playStartup();
  });
}

/// 启动后在后台检查一次更新：有新版就直接下载安装包并以静默模式拉起安装器。
/// 不在前台弹窗，也不打断用户当前操作；安装器窗口会被隐藏。
Future<void> _autoUpdateCheck() async {
  if (!Platform.isWindows) return;
  try {
    // 更新源固定为作者仓库，不再读取历史遗留的 github_repo 偏好：
    // 旧版本允许手填仓库，升级上来的机器可能还留着别的地址。
    const repo = 'QW351784/QWGuard';
    final sec = Api.securitySettings();
    final silent = sec['success'] == true && sec['data'] is Map
        ? (sec['data'] as Map)['silent_update'] != false
        : true;
    if (!silent) return;
    final r = Api.update(repo.trim(), UpdateUtil.currentVersion);
    if (r['success'] != true || r['data'] is! Map) return;
    final d = (r['data'] as Map).cast<String, dynamic>();
    final url = d['download_url']?.toString() ?? '';
    // 版本更高，或同版本但 Release/资产是重新发布的，都走升级
    if (!await UpdateUtil.shouldUpdate(d) || url.isEmpty) return;
    final dst = '${Directory.systemTemp.path}${Platform.pathSeparator}'
        'QWGuard-update-${DateTime.now().millisecondsSinceEpoch}.exe';
    final dl = Api.downloadUpdate(url, dst);
    if (dl['success'] != true) return;
    final installDir = File(Platform.resolvedExecutable).parent.path;
    final assetTime = d['download_updated_at']?.toString() ??
        d['published_at']?.toString() ??
        '';
    await Process.start(
        dst,
        [
          '--silent',
          '--dir=$installDir',
          '--asset-time=$assetTime',
        ],
        mode: ProcessStartMode.detached);
    // 给安装器留出解包时间，然后退出主程序，避免它占着要替换的 exe/dll。
    await Future.delayed(const Duration(seconds: 3));
    exit(0);
  } catch (_) {
    // 更新失败不影响正常启动；下次启动会再试。
  }
}

class ToolboxApp extends StatefulWidget {
  final ThemeOption initialTheme;
  const ToolboxApp({super.key, required this.initialTheme});

  static _ToolboxAppState? of(BuildContext context) =>
      context.findAncestorStateOfType<_ToolboxAppState>();

  @override
  State<ToolboxApp> createState() => _ToolboxAppState();
}

class _ToolboxAppState extends State<ToolboxApp> with WidgetsBindingObserver {
  late ThemeOption _theme = widget.initialTheme;
  Timer? _smartTimer;

  /// 给设置页读取当前主题用（_ToolboxAppState 是私有类型，但成员可以公开访问）
  ThemeOption get theme => _theme;

  /// 白天 06:00–18:00 算浅色，其余算深色。
  /// 不按系统深色开关走：用户明确要「白天浅色、晚上深色」的时间调度。
  bool get _isDayTime {
    final h = DateTime.now().hour;
    return h >= 6 && h < 18;
  }

  ThemeMode get _mode => switch (_theme) {
        ThemeOption.light => ThemeMode.light,
        ThemeOption.dark => ThemeMode.dark,
        ThemeOption.system => ThemeMode.system,
        ThemeOption.smart => _isDayTime ? ThemeMode.light : ThemeMode.dark,
      };

  @override
  void initState() {
    super.initState();
    Ui.theme.value = _theme;
    Ui.theme.addListener(_onThemeChanged);
    WidgetsBinding.instance.addObserver(this);
    _armSmartTimer();
  }

  @override
  void dispose() {
    Ui.theme.removeListener(_onThemeChanged);
    _smartTimer?.cancel();
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  void _onThemeChanged() {
    final t = Ui.theme.value;
    if (t == _theme) return;
    setState(() => _theme = t);
    _armSmartTimer();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    // 睡眠唤醒后 Timer 可能被延后，恢复时立刻按当前时间重算一次
    if (state == AppLifecycleState.resumed &&
        _theme == ThemeOption.smart &&
        mounted) {
      setState(() {});
    }
  }

  /// 只在 06:00 / 18:00 两个边界唤醒，不做每分钟轮询
  void _armSmartTimer() {
    _smartTimer?.cancel();
    final now = DateTime.now();
    DateTime next;
    if (now.hour < 6) {
      next = DateTime(now.year, now.month, now.day, 6);
    } else if (now.hour < 18) {
      next = DateTime(now.year, now.month, now.day, 18);
    } else {
      next = DateTime(now.year, now.month, now.day + 1, 6);
    }
    final wait = next.difference(now) + const Duration(seconds: 1);
    _smartTimer = Timer(wait, () {
      _armSmartTimer();
      if (mounted && _theme == ThemeOption.smart) setState(() {});
    });
  }

  void setTheme(ThemeOption t) {
    if (Ui.theme.value == t) return;
    Ui.theme.value = t; // 监听器统一负责 setState 与重新排智能调度
  }

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'QW 安全电脑管家',
      debugShowCheckedModeBanner: false,
      theme: AppTheme.light(),
      darkTheme: AppTheme.dark(),
      themeMode: _mode,
      // 再兜一层：任何没有 Material 祖先的文本也不会继承到装饰线。
      builder: (context, child) => DefaultTextStyle.merge(
        style: const TextStyle(
          decoration: TextDecoration.none,
          decorationColor: Colors.transparent,
        ),
        child: child ?? const SizedBox.shrink(),
      ),
      home: const Shell(),
    );
  }
}

class Shell extends StatefulWidget {
  const Shell({super.key});
  @override
  State<Shell> createState() => _ShellState();
}

class _ShellState extends State<Shell>
    with WindowListener, TrayListener, TickerProviderStateMixin {
  int _index = 0;
  bool _oobe = true;

  /// OOBE 自己负责收束和背景落定，主界面从一开始就是完成态。
  /// 这个进度只给背景做 1.12 → 1.0 的轻微缩放，避免两套入场叠在一起闪两次。
  final ValueNotifier<double> _oobeProgress = ValueNotifier<double>(0);

  Timer? _tickerTimer;

  /// 旧版 OOBE 的白光/弹簧转场参数。现在由 OobeIntro 内部完成，
  /// 控制器保持完成态，下面的兼容层不再参与实际动画。
  late final AnimationController _reveal = AnimationController(
    vsync: this,
    duration: const Duration(milliseconds: 619),
    value: 1.0,
  );

  /// Tab 切换的入场动效：保留 IndexedStack 里的页面状态，只动整页的透明/位移/缩放。
  late final AnimationController _pageAnim = AnimationController(
    vsync: this,
    value: 1.0,
    duration: const Duration(milliseconds: 320),
  );

  /// 墙钟时钟：只在启动时归零，之后一直往前走。
  /// 用它而不是 Ticker 的 elapsed，是因为窗口最小化 / 失焦 / 被系统挂起时
  /// 引擎会停发帧，Ticker 也跟着停，恢复后画面等于"停在那"。
  final Stopwatch _clock = Stopwatch();

  /// 帧耗时发布的限速表（防止每帧写 notifier 造成自我驱动循环）
  final Stopwatch _framePubClock = Stopwatch();

  static const _icons = [
    Icons.home_rounded,
    Icons.memory_rounded,
    Icons.cleaning_services_rounded,
    Icons.shield_rounded,
    Icons.widgets_rounded,
    Icons.inventory_2_rounded,
  ];

  @override
  void initState() {
    super.initState();
    // 全局唯一动画时钟：60 秒一轮，所有动态层共用
    // 单调递增的秒数，不回绕：回绕会让 22s/14s 这种非整除周期在接缝处跳一帧
    _clock.start();
    // 开机就把安装目录里的 exe/dll 占住：运行期间 Explorer 删不掉，
    // 官方卸载器（先 taskkill 再清理）不受影响。
    Api.selfProtect();
    // 关键：这里不能再用 createTicker —— Ticker 一旦 start()，引擎就会持续按
    // 刷新率出帧、整窗重绘，回调里 return 也拦不住。这正是「动画全关、界面换成
    // 纯文本，GPU 仍 70%」的根因。改成普通定时器：没人监听就彻底不出帧。
    _syncTicker();

    // 全局时钟只在有按帧动画时跑；恢复相位由 onWindowRestore / onWindowFocus 补一次。
    SchedulerBinding.instance.addTimingsCallback(_onFrameTimings);
    for (final a in Ui.anims) {
      Ui.on(a.key).addListener(_rebuild);
      // 淡出包络每 16ms 变一次，结束时必须再同步一次帧时钟，否则
      // perFrameActive 已经为 false，33ms 定时器还在空转。
      Ui.level(a.key).addListener(_syncTicker);
    }
    Ui.floating.addListener(_rebuild);
    Ui.floatMetrics.addListener(_rebuild);
    Ui.material.addListener(_rebuild);
    if (Platform.isWindows) {
      try {
        windowManager.addListener(this);
        windowManager.setPreventClose(true);
        trayManager.addListener(this);
        _initTray();
      } catch (_) {}
    }
    WidgetsBinding.instance.addPostFrameCallback((_) async {
      await _envCheck();
      await _guard();
      if (mounted) await _maybeWelcome();
    });
  }

  @override
  void dispose() {
    _pageAnim.dispose();
    _reveal.dispose();
    _oobeProgress.dispose();
    SchedulerBinding.instance.removeTimingsCallback(_onFrameTimings);
    _clock.stop();
    _tickerTimer?.cancel();
    _roundTimer?.cancel();
    for (final a in Ui.anims) {
      Ui.on(a.key).removeListener(_rebuild);
    }
    Ui.floating.removeListener(_rebuild);
    Ui.floatMetrics.removeListener(_rebuild);
    Ui.material.removeListener(_rebuild);
    if (Platform.isWindows) {
      try {
        windowManager.removeListener(this);
        trayManager.removeListener(this);
      } catch (_) {}
    }
    super.dispose();
  }

  /// 按需启停全局时钟。
  /// 之前是一个常驻的 16ms Timer：哪怕所有按帧动画都关着，它也每秒唤醒 60 次，
  /// 白白把事件循环叫醒、顺带把整窗推着重绘。现在只有真开着按帧动画时才启动，
  /// 其余时候彻底停摆 —— 静止时应当一帧都不出。
  void _syncTicker() {
    // 窗口失焦/最小化时直接停掉全局时钟：用户在别的程序里干活，
    // 管家不该还在后台每 16ms 重绘呼吸光/光斑。
    final need = Ui.perFrameActive && !_animPaused;
    if (need && _tickerTimer == null) {
      // 30fps 全局时钟：这些动效都是 6–60 秒级的慢变化，
      // 30fps 和 60fps 肉眼几乎分辨不出，但整窗重绘次数直接减半。
      _tickerTimer = Timer.periodic(const Duration(milliseconds: 33), (_) {
        if (!Ui.tick.anyListener) return;
        Ui.tick.value = _clock.elapsedMicroseconds / 1000000.0;
      });
    } else if (!need && _tickerTimer != null) {
      _tickerTimer!.cancel();
      _tickerTimer = null;
    }
  }

  void _switchPage(int i) {
    if (i == _index) return;
    setState(() => _index = i);
    _pageAnim.duration = Ui.dur('pageTransition', 320);
    _pageAnim.forward(from: 0);
  }

  void _rebuild() {
    _syncTicker();
    setState(() {});
    // 材质档变了（比如用户切到 Aero）要重设窗口特效，其余开关只重建界面
    _applyMaterial();
  }

  /// 帧耗时回调：只在设置页可见时限速发布（2.5 次/秒，量化 0.1ms），
  /// 避免 ValueListenableBuilder 重建反过来驱动下一帧。
  void _onFrameTimings(List<FrameTiming> timings) {
    if (timings.isEmpty) return;
    if (_index != 6) return; // 只有设置页（IndexedStack 第 7 个）显示这个读数
    if (_framePubClock.isRunning && _framePubClock.elapsedMilliseconds < 400) {
      return;
    }
    _framePubClock
      ..reset()
      ..start();
    final ms = timings.last.totalSpan.inMicroseconds / 1000.0;
    final q = (ms * 10).roundToDouble() / 10.0;
    if ((q - Ui.frameMs.value).abs() > 0.05) Ui.frameMs.value = q;
  }

  // ===== 窗口事件：失焦/最小化停帧，恢复/聚焦时对齐时钟继续 =====
  bool _animPaused = false;
  Timer? _roundTimer;

  /// 窗口大小变化后重新裁 HWND region；120ms 防抖，拖动边缘时不会每帧建 region。
  void _roundWindowSoon() {
    if (!Platform.isWindows) return;
    _roundTimer?.cancel();
    _roundTimer = Timer(const Duration(milliseconds: 120), () {
      if (!mounted) return;
      Api.roundWindow(34);
    });
  }

  @override
  void onWindowResize() {
    _roundWindowSoon();
  }

  @override
  void onWindowResized() {
    _roundWindowSoon();
  }

  @override
  void onWindowMaximize() {
    Api.clearWindowRegion();
  }

  @override
  void onWindowUnmaximize() {
    _roundWindowSoon();
  }

  @override
  void onWindowMinimize() {
    _animPaused = true;
    _syncTicker();
  }

  @override
  void onWindowBlur() {
    _animPaused = true;
    _syncTicker();
  }

  @override
  void onWindowRestore() {
    _animPaused = false;
    _resumeAnim();
    _syncTicker();
    _roundWindowSoon();
  }

  @override
  void onWindowFocus() {
    _animPaused = false;
    _resumeAnim();
    _syncTicker();
    // 首次显示/从托盘回来时 DWM 可能已经重画过窗口，再补一次 region。
    _roundWindowSoon();
  }

  void _resumeAnim() {
    final v = _clock.elapsedMicroseconds / 1000000.0;
    if ((v - Ui.tick.value).abs() > 0.001) Ui.tick.value = v;
    if (mounted) setState(() {});
  }

  bool _trayReady = false;
  bool _quitAsked = false;

  /// 托盘图标用 exe 同目录的绝对路径，避免从别的目录启动时相对路径找不到图标。
  /// Flutter 自带 assets 已经打包在 data/flutter_assets 里，优先用那份；
  /// 旧包如果还留有根目录 assets/tray.ico，则兼容回退。
  String _trayIconPath() {
    final exeDir = File(Platform.resolvedExecutable).parent.path;
    final sep = Platform.pathSeparator;
    final bundled =
        '$exeDir${sep}data${sep}flutter_assets${sep}assets${sep}tray.ico';
    if (File(bundled).existsSync()) return bundled;
    final legacy = '$exeDir${sep}assets${sep}tray.ico';
    if (File(legacy).existsSync()) return legacy;
    return 'assets/tray.ico';
  }

  /// 托盘：图标、悬停名、右键菜单。名字一律中文，不露英文 exe 名
  Future<void> _initTray() async {
    if (_trayReady) return;
    try {
      final custom = await IconService.savedIconPath();
      await trayManager.setIcon(custom ?? _trayIconPath());
      await trayManager.setToolTip('QW 安全电脑管家');
      await trayManager.setContextMenu(
        Menu(
          items: [
            MenuItem(key: 'show', label: '打开主界面'),
            MenuItem.separator(),
            MenuItem(key: 'exit', label: '退出 QW 安全电脑管家'),
          ],
        ),
      );
      _trayReady = true;
    } catch (_) {}
  }

  /// 关窗口：只收进托盘，进程和后台防护继续跑 —— 不弹确认、不退出
  @override
  void onWindowClose() async {
    if (_quitAsked) return;
    try {
      await windowManager.hide();
    } catch (_) {}
  }

  Future<void> _showFromTray({bool intro = true}) async {
    try {
      await windowManager.show();
      await windowManager.focus();
      _resumeAnim();
      // 关到托盘只是隐藏，进程和 _oobe 状态还在。再次从托盘打开时
      // 把入场动画重新挂上，不能只有冷启动那次有。
      if (intro && mounted && !_oobe) {
        _oobeProgress.value = 0;
        setState(() => _oobe = true);
        BootSound.playStartup();
      }
      // 等窗口真的可见再往下走。紧接着就 showDialog 时，如果窗口还没完成
      // 显示，弹框会挂到一个尚未可见的 surface 上，用户仍然看不到。
      await Future<void>.delayed(const Duration(milliseconds: 120));
    } catch (_) {}
  }

  /// 托盘菜单里点「退出」。
  /// 注意：点退出时窗口是 hide() 状态，必须先把窗口叫出来，
  /// 否则 showDialog 会渲染在那个不可见的窗口上 —— 用户看不到框、
  /// 没处可点，await 永远挂着，表现就是「点退出没反应、托盘一直在」。
  Future<void> _quitApp() async {
    await _showFromTray(intro: false);
    if (!mounted) return;

    // 退出必须提示：退出后防护全停，这台电脑就不再受保护
    final yes = await showDialog<bool>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.power_settings_new_rounded,
        title: '确定要退出吗？',
        body: '退出后实时防护与后台查杀停止。',
        okText: '仍然退出',
        cancelText: '继续保护',
        // 用户要求：仍然退出在左，继续保护在右
        swapActions: true,
      ),
    );
    if (yes != true) return;

    final st = Api.passwordState();
    final needPwd = st['success'] == true &&
        st['data'] is Map &&
        st['data']['enabled'] == true;
    if (needPwd) {
      final ok = await _askPassword('退出软件');
      if (!ok) return;
    }

    _quitAsked = true;
    try {
      await trayManager.destroy();
    } catch (_) {}
    // 退出前先淡出。之前窗口是「啪」一下直接消失，没有任何过渡，
    // 看着像崩了而不是退出。逐帧降不透明度，约 220ms 走完。
    try {
      for (var i = 10; i >= 0; i--) {
        await windowManager.setOpacity(i / 10.0);
        await Future<void>.delayed(const Duration(milliseconds: 22));
      }
    } catch (_) {}
    try {
      await windowManager.setPreventClose(false);
      await windowManager.destroy();
    } catch (_) {}
    // 兜底：destroy() 偶发卡在窗口线程上不返回，加个强制结束
    await Future<void>.delayed(const Duration(milliseconds: 300));
    exit(0);
  }

  @override
  void onTrayIconMouseDown() => _showFromTray();

  @override
  void onTrayIconRightMouseDown() {
    try {
      trayManager.popUpContextMenu();
    } catch (_) {}
  }

  @override
  void onTrayMenuItemClick(MenuItem menuItem) {
    if (menuItem.key == 'show') _showFromTray();
    if (menuItem.key == 'exit') _quitApp();
  }

  /// 密码验证弹窗，通过返回 true。复用 pages.dart 的全局实现，
  /// 不再在两处各维护一套相同的 TextField / 校验 / 错误态。
  Future<bool> _askPassword(String action) async {
    if (!mounted) return false;
    return askPasswordFor(context, action, barrierDismissible: false);
  }

  /// 启动自检：系统版本过低 / 只是被单独提取出来，都明说，不给白屏
  Future<void> _envCheck() async {
    final os = Api.osVersion();
    if (os['success'] == true &&
        os['data'] is Map &&
        os['data']['supported'] == false) {
      if (!mounted) return;
      await showDialog(
        context: context,
        builder: (_) => QDialog(
          icon: Icons.error_outline_rounded,
          title: '系统版本过低',
          body:
              "${os['data']['label']}（内部版本 ${os['data']['build']}）。\n\n${os['data']['tip']}",
          okText: '知道了',
        ),
      );
      return;
    }

    final env = Api.envCheck();
    // 只有「真的缺文件」才拦。没有安装记录（免安装解压版）不算错误，
    // 以前拿 installed==false 就弹框退出，导致 portable 包根本打不开。
    if (env['success'] == true &&
        env['data'] is Map &&
        env['data']['ok'] == false) {
      final issues = (env['data']['issues'] as List?)?.join('、') ?? '未知';
      if (!mounted) return;
      await showDialog(
        context: context,
        barrierDismissible: false,
        builder: (_) => QDialog(
          icon: Icons.folder_off_rounded,
          title: '缺少必要文件',
          body: '程序目录缺少运行所需的文件，无法启动。\n'
              '缺少：$issues\n\n'
              '请重新解压完整压缩包，或运行安装包重新安装。',
          okText: '确定',
        ),
      );
      // 文件都不齐，留着也跑不起来
      exit(0);
    }
  }

  Future<void> _guard() async {
    final st = Api.passwordState();
    if (st['success'] != true ||
        st['data'] is! Map ||
        st['data']['enabled'] != true) return;
    await _askPassword('打开软件');
  }

  Future<void> _maybeWelcome() async {
    final first = await AppSettings.firstRun();
    if (!mounted) return;
    if (!first) return;
    final res = await showDialog<List<Object>>(
      context: context,
      barrierDismissible: false,
      builder: (_) => WelcomeSheet(
        initial: ToolboxApp.of(context)?._theme ?? ThemeOption.system,
        initialLang: I18n.lang,
      ),
    );
    if (res != null) {
      final t = res[0] as ThemeOption;
      final lang = res[1] as String;
      ToolboxApp.of(context)?.setTheme(t);
      if (mounted) setState(() => I18n.lang = lang);
      await _applyMaterial();
    }
  }

  /// 上一次真正下发的窗口特效。材质开关来回点时不重复调 DWM，
  /// 否则每切一次都会重建一次合成表面，看起来就是「云母闪一下」。
  String? _lastEffect;

  /// 按材质档切窗口本体特效：
  /// 混搭 / 云母 / 液态玻璃 → 系统 Mica；Aero → Acrylic（最接近 Win7 雾面玻璃）；纯色 → Solid
  Future<void> _applyMaterial() async {
    if (!Platform.isWindows) return;
    if (!mounted) return;
    try {
      final dark = Theme.of(context).brightness == Brightness.dark;
      final key = '${currentMatStyle().name}-$dark';
      if (_lastEffect == key) return;
      switch (currentMatStyle()) {
        case MatStyle.auto:
          // 智能搭配：窗口走系统级云母（Win11 Mica / Win10 Acrylic），
          // 卡片只贴半透明玻璃面，模糊由 DWM 提供，Flutter 侧不再逐卡 BackdropFilter。
          try {
            await Window.setEffect(effect: WindowEffect.mica, dark: dark);
          } catch (_) {
            await Window.setEffect(effect: WindowEffect.acrylic, dark: dark);
          }
        case MatStyle.mica:
        case MatStyle.glass:
          // Win11 用 Mica；Win10 上 Mica 不生效，退回 Acrylic
          try {
            await Window.setEffect(effect: WindowEffect.mica, dark: dark);
          } catch (_) {
            await Window.setEffect(effect: WindowEffect.acrylic, dark: dark);
          }
        case MatStyle.aero:
          // 原生 Aero 玻璃，Win7/Vista 那种
          await Window.setEffect(effect: WindowEffect.aero, dark: dark);
        case MatStyle.solid:
          await Window.setEffect(effect: WindowEffect.solid);
      }
      _lastEffect = key;
      // Mica / Acrylic 的实现会重设窗口样式，把我们之前设的无边框覆盖掉，
      // 结果原生标题栏（标题文字 + 三键）和我们自绘的那条同时出现 ——
      // 这就是截图里「标题栏和界面重叠」的另一半原因。这里补一刀。
      try {
        // Mica/Acrylic 会重建窗口合成表面，把之前 SetWindowRgn 的圆角区域清掉。
        // 只补 setAsFrameless 不够，必须在材质之后再裁一次，否则就是用户看到的
        // “R 角这一版倒退了、根本没有”。
        await windowManager.setAsFrameless();
        Api.roundWindow(34);
        _nudgeRoundWindow();
      } catch (_) {}
    } catch (_) {}
  }

  @override
  Widget build(BuildContext context) {
    final brightness = Theme.of(context).brightness;

    // 每次前台启动播一遍 OOBE；最小化还原不重播（进程没重启）。
    // 主界面在 OOBE 下面先构建好，收束时才能直接露出真正的桌面，
    // 不再用一张假背景去接。
    final content = Stack(
      children: [
        Positioned.fill(
          child: RepaintBoundary(
            child: DecoratedBox(decoration: AppTheme.background(brightness)),
          ),
        ),
        Positioned.fill(
          child: FadeGate(
            animKey: 'aurora',
            child: const IgnorePointer(child: AuroraFlow()),
          ),
        ),
        Positioned.fill(child: ParticleLayer()),
        Positioned(
          top: -120,
          left: -100,
          child: FloatingBlob(
            color: AppTheme.blobTop(brightness),
            size: 320,
            phase: 0.4,
          ),
        ),
        Positioned(
          bottom: -160,
          right: -130,
          child: FloatingBlob(
            color: AppTheme.blobBottom(brightness),
            size: 400,
            phase: 2.1,
          ),
        ),

        Positioned.fill(
          child: RepaintBoundary(
            child: Padding(
              padding: const EdgeInsets.fromLTRB(18, 54, 18, 96),
              child: ClipPath(
                // 同心圆角：窗口外框 34，内边距 18，内层应为 34-18=16。
                // 之前写 6（按外框 24 算的），比外框小太多，四角看起来发尖、
                // 像是被硬切过；这一版按真实窗口半径重新对同心。
                clipper: const SquircleClipper(16),
                child: BackdropFilter(
                  // 所有卡片共用这一层背景模糊：只做一次全页采样，
                  // 不再让每张 LiquidGlass 自己开 BackdropFilter/shader。
                  // 这样玻璃面能透出后面的极光和光斑，GPU 也不会随卡片数量翻倍。
                  filter: ImageFilter.blur(sigmaX: 12, sigmaY: 12),
                  child: Container(
                    decoration: BoxDecoration(
                      color: brightness == Brightness.dark
                          ? const Color(0xFF11151D)
                              .withValues(alpha: Ui.glass.value ? 0.10 : 0.92)
                          : Colors.white.withValues(
                              alpha: Ui.glass.value ? 0.08 : 0.94,
                            ),
                      border: Border.all(
                        color: Colors.white.withValues(
                          alpha: Ui.glass.value
                              ? (brightness == Brightness.dark ? 0.10 : 0.28)
                              : 0.0,
                        ),
                        width: 1,
                      ),
                    ),
                    // 用 IndexedStack 而不是 AnimatedSwitcher：切页时旧页不再被销毁，
                    // 扫描进度、清理进度、已读到的硬件信息都留在原页面。
                    // 之前切到「工具合集」扫描就停、切回来进度归零，就是 AnimatedSwitcher
                    // 把页面 dispose 掉了。
                    child: AnimatedBuilder(
                      animation: _pageAnim,
                      // 切页时外面套着 Opacity + Transform：加一层 RepaintBoundary，
                      // 页面内容只在真正的数据变化时重绘，动画本身只做图层合成，
                      // 320ms 的切页不会再每帧把整页重画一遍。
                      child: RepaintBoundary(
                        child: IndexedStack(
                          index: _index,
                          // 隐藏页不跑 Ticker：以前六个页面都留在树里，切走的页
                          // 仍在跑自己的动画/控制器，重复渲染白烧 GPU。
                          children: [
                            TickerMode(
                              enabled: _index == 0,
                              child: HomePage(onNavigate: _switchPage),
                            ),
                            TickerMode(
                              enabled: _index == 1,
                              child: const HardwarePage(),
                            ),
                            TickerMode(
                              enabled: _index == 2,
                              child: const CleanPage(),
                            ),
                            TickerMode(
                              enabled: _index == 3,
                              child: const ScanPage(),
                            ),
                            TickerMode(
                              enabled: _index == 4,
                              child: const ToolsPage(),
                            ),
                            TickerMode(
                              enabled: _index == 5,
                              child: const QuarantinePage(),
                            ),
                            TickerMode(
                              enabled: _index == 6,
                              child: const SettingsPage(),
                            ),
                          ],
                        ),
                      ),
                      builder: (_, child) {
                        final v =
                            Curves.easeOutCubic.transform(_pageAnim.value);
                        return Opacity(
                          opacity: 0.72 + 0.28 * v,
                          child: Transform.translate(
                            offset: Offset(0, 16 * (1 - v)),
                            child: Transform.scale(
                              scale: 0.985 + 0.015 * v,
                              child: child,
                            ),
                          ),
                        );
                      },
                    ),
                  ),
                ),
              ),
            ),
          ),
        ),

        // 悬浮液态玻璃 Dock
        Positioned(
          left: 0,
          right: 0,
          bottom: 22,
          child: Center(
            child: RepaintBoundary(
              child: _Dock(index: _index, icons: _icons, onTap: _switchPage),
            ),
          ),
        ),

        // 窗口标题栏（拖动区 + 三键）
        Positioned(
          top: 0,
          left: 0,
          right: 0,
          child: RepaintBoundary(child: const _WindowBar()),
        ),

        // 悬浮监控窗
        if (Ui.floating.value) const FloatingMonitor(),

        // OOBE 交接的白光：从中心扩散到整屏，和主界面的缩放/去虚化同步
        Positioned.fill(
          child: IgnorePointer(
            child: AnimatedBuilder(
              animation: _reveal,
              builder: (_, __) {
                if (_reveal.isCompleted) return const SizedBox.shrink();
                final t = Curves.easeOutQuint.transform(_reveal.value);
                return DecoratedBox(
                  decoration: BoxDecoration(
                    gradient: RadialGradient(
                      radius: 0.06 + 1.25 * t,
                      colors: [
                        Colors.white.withValues(alpha: 0.30 * (1 - t)),
                        Colors.white.withValues(alpha: 0.0),
                      ],
                      stops: const [0.0, 1.0],
                    ),
                  ),
                );
              },
            ),
          ),
        ),

        // 水纹层压在最上面：收指针事件但不挡点击
        const Positioned.fill(child: WaterRipple()),
      ],
    );

    // 圆角交给 Windows（DWMWCP_ROUND），这层不再 ClipPath，否则四角会露底色。
    // 动画结束必须回到原 child，别让 ImageFiltered 常驻整棵树。
    final shown = AnimatedBuilder(
      animation: _reveal,
      builder: (_, child) {
        if (_reveal.isCompleted) return child!;
        final v = const _SpringCurve().transform(_reveal.value);
        // alpha：60ms 起、230ms 到 1，对应原版 startOffset=60 + duration=230
        final a = const Interval(
          60 / 619,
          290 / 619,
          curve: Curves.easeInOutSine,
        ).transform(_reveal.value);
        return Opacity(
          opacity: a,
          child: Transform.scale(scale: 1.3 - 0.3 * v, child: child),
        );
      },
      child: content,
    );

    final body = Listener(
      behavior: HitTestBehavior.translucent,
      onPointerDown: (e) => Ui.burst(e.localPosition),
      child: shown,
    );

    return Scaffold(
      backgroundColor: Colors.transparent,
      body: Stack(
        fit: StackFit.expand,
        children: [
          Positioned.fill(
            child: ExcludeSemantics(
              excluding: _oobe,
              child: TickerMode(
                // OOBE 盖着时主界面不跑页面动画，收束完再恢复，
                // 别让看不见的首页在下面白烧 60 帧。
                enabled: !_oobe,
                child: ValueListenableBuilder<double>(
                  valueListenable: _oobeProgress,
                  child: body,
                  builder: (_, p, child) {
                    final e = Curves.easeInOutCubic.transform(
                      ((p - 0.56) / 0.38).clamp(0.0, 1.0),
                    );
                    return Transform.scale(
                      scale: 1.12 - 0.12 * e,
                      child: child,
                    );
                  },
                ),
              ),
            ),
          ),
          if (_oobe)
            Positioned.fill(
              child: OobeIntro(
                progress: _oobeProgress,
                onDone: () {
                  if (mounted) setState(() => _oobe = false);
                },
              ),
            ),
        ],
      ),
    );
  }
}

class _WindowBar extends StatelessWidget {
  const _WindowBar();

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    Widget btn(IconData icon, VoidCallback onTap) => InkWell(
          onTap: onTap,
          borderRadius: BorderRadius.circular(8),
          child: Padding(
            padding: const EdgeInsets.all(8),
            child: Icon(icon, size: 14),
          ),
        );

    return SizedBox(
      height: 36,
      child: Row(
        children: [
          Expanded(
            child: GestureDetector(
              behavior: HitTestBehavior.opaque,
              onPanStart: (_) {
                if (Platform.isWindows) windowManager.startDragging();
              },
              onDoubleTap: () async {
                if (!Platform.isWindows) return;
                if (await windowManager.isMaximized()) {
                  windowManager.unmaximize();
                } else {
                  windowManager.maximize();
                }
              },
              child: Align(
                alignment: Alignment.centerLeft,
                child: Padding(
                  padding: const EdgeInsets.only(left: 16),
                  child: Text(
                    'QW 安全电脑管家',
                    style: TextStyle(
                      fontSize: 11,
                      color: isDark ? Colors.white38 : Colors.black38,
                    ),
                  ),
                ),
              ),
            ),
          ),
          if (Platform.isWindows) ...[
            btn(Icons.remove_rounded, () => windowManager.minimize()),
            btn(Icons.crop_square_rounded, () async {
              if (await windowManager.isMaximized()) {
                windowManager.unmaximize();
              } else {
                windowManager.maximize();
              }
            }),
            btn(Icons.close_rounded, () => windowManager.close()),
            const SizedBox(width: 8),
          ],
        ],
      ),
    );
  }
}

class _Dock extends StatefulWidget {
  final int index;
  final List<IconData> icons;
  final ValueChanged<int> onTap;

  const _Dock({required this.index, required this.icons, required this.onTap});

  @override
  State<_Dock> createState() => _DockState();
}

/// 底部玻璃 Dock：开玻璃时可横向拖动，松手按弹簧曲线回到中间。
/// 拖动时整条轻微倾斜、放大，跟手但不飘；关闭玻璃时保持固定，避免误触。
class _DockState extends State<_Dock> with SingleTickerProviderStateMixin {
  Offset _drag = Offset.zero;
  late final AnimationController _back = AnimationController(
    vsync: this,
    duration: const Duration(milliseconds: 520),
  );

  bool get _draggable => Ui.glass.value && Ui.isOn('dockGlass');

  @override
  void initState() {
    super.initState();
    Ui.level('dockGlass').addListener(_onFade);
  }

  void _onFade() {
    if (mounted) setState(() {});
  }

  @override
  void dispose() {
    Ui.level('dockGlass').removeListener(_onFade);
    _back.dispose();
    super.dispose();
  }

  void _update(DragUpdateDetails d) {
    if (!_draggable) return;
    setState(() {
      _drag = Offset(
        (_drag.dx + d.delta.dx).clamp(-110.0, 110.0),
        (_drag.dy + d.delta.dy * 0.18).clamp(-22.0, 22.0),
      );
    });
  }

  void _settle() {
    if (_drag == Offset.zero) return;
    final from = _drag;
    _back
      ..stop()
      ..duration = Ui.dur('dockSpring', 520)
      ..reset();
    final anim = Tween<Offset>(begin: from, end: Offset.zero).animate(
      CurvedAnimation(
        parent: _back,
        curve: Ui.isOn('dockSpring') && !Ui.reduceMotion
            ? Ui.spring
            : Curves.easeOutCubic,
      ),
    );
    void tick() {
      if (mounted) setState(() => _drag = anim.value);
    }

    anim.addListener(tick);
    _back.forward().whenComplete(() {
      anim.removeListener(tick);
      if (mounted) setState(() => _drag = Offset.zero);
    });
  }

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final glass = Ui.glass.value && Ui.visible('dockGlass');
    final fade = Ui.alpha('dockGlass').clamp(0.0, 1.0);

    final bar = Container(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
      decoration: BoxDecoration(
        color: glass
            ? Color.lerp(
                isDark ? const Color(0xFF1B2029) : Colors.white,
                isDark
                    ? const Color(0xFF1A1F29).withValues(alpha: 0.55)
                    : Colors.white.withValues(alpha: 0.62),
                fade,
              )
            : (isDark ? const Color(0xFF1B2029) : Colors.white),
        borderRadius: BorderRadius.circular(999),
        border: Border.all(
          color: Colors.white.withValues(
            alpha: glass ? (isDark ? 0.16 : 0.80) * fade : 0.10,
          ),
          width: 1.1,
        ),
        boxShadow: [
          BoxShadow(
            color: Colors.black.withValues(
              alpha: glass ? (isDark ? 0.42 : 0.14) * fade : 0.10,
            ),
            blurRadius: glass ? 30 : 14,
            offset: const Offset(0, 10),
          ),
          if (glass)
            BoxShadow(
              color: Colors.white.withValues(
                alpha: (isDark ? 0.06 : 0.55) * fade,
              ),
              blurRadius: 12,
              offset: const Offset(-5, -5),
            ),
        ],
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          for (var i = 0; i < widget.icons.length; i++) ...[
            _DockItem(
              icon: widget.icons[i],
              label: [
                I18n.t('home'),
                I18n.t('hw'),
                I18n.t('clean'),
                I18n.t('scan'),
                I18n.t('tools'),
                '隔离库',
              ][i],
              selected: widget.index == i,
              onTap: () => widget.onTap(i),
            ),
            const SizedBox(width: 4),
          ],
          Container(
            width: 1,
            height: 24,
            color: isDark ? Colors.white24 : Colors.black12,
            margin: const EdgeInsets.symmetric(horizontal: 6),
          ),
          _DockItem(
            icon: Icons.settings_rounded,
            label: I18n.t('settings'),
            selected: widget.index == 6,
            onTap: () => widget.onTap(6),
          ),
        ],
      ),
    );

    Widget body = bar;
    if (glass) {
      body = ClipRRect(
        borderRadius: BorderRadius.circular(999),
        child: BackdropFilter(
          filter: Ui.realtimeBlur.value
              ? ImageFilter.blur(sigmaX: 22 * fade, sigmaY: 22 * fade)
              : ImageFilter.blur(sigmaX: 0, sigmaY: 0),
          child: bar,
        ),
      );
    }

    final dx = _drag.dx;
    final lift = (dx.abs() / 110).clamp(0.0, 1.0);
    body = Transform.translate(
      offset: _drag,
      child: Transform.rotate(
        angle: dx * 0.00035,
        child: Transform.scale(scale: 1 + lift * 0.035, child: body),
      ),
    );

    return GestureDetector(
      behavior: HitTestBehavior.translucent,
      onHorizontalDragUpdate: _update,
      onHorizontalDragEnd: (_) => _settle(),
      onHorizontalDragCancel: _settle,
      child: body,
    );
  }
}

class _DockItem extends StatefulWidget {
  final IconData icon;
  final String label;
  final bool selected;
  final VoidCallback onTap;

  const _DockItem({
    required this.icon,
    required this.label,
    required this.selected,
    required this.onTap,
  });

  @override
  State<_DockItem> createState() => _DockItemState();
}

class _DockItemState extends State<_DockItem> {
  bool _hover = false;

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final fg = widget.selected
        ? const Color(0xFF2F7BFF)
        : (isDark ? Colors.white70 : Colors.black54);

    return MouseRegion(
      onEnter: (_) => setState(() => _hover = true),
      onExit: (_) => setState(() => _hover = false),
      cursor: SystemMouseCursors.click,
      child: GestureDetector(
        onTap: widget.onTap,
        child: AnimatedContainer(
          duration: Ui.dur('dockSpring', 220),
          curve: Ui.curve('dockSpring'),
          padding: EdgeInsets.symmetric(
            horizontal: widget.selected || _hover ? 14 : 10,
            vertical: 9,
          ),
          decoration: BoxDecoration(
            borderRadius: BorderRadius.circular(999),
            color: widget.selected
                ? const Color(0xFF2F7BFF)
                    .withValues(alpha: isDark ? 0.24 : 0.13)
                : (_hover
                    ? (isDark
                        ? Colors.white.withValues(alpha: 0.06)
                        : Colors.black.withValues(alpha: 0.04))
                    : Colors.transparent),
          ),
          child: Row(
            children: [
              Icon(widget.icon, size: 19, color: fg),
              if (widget.selected || _hover) ...[
                const SizedBox(width: 7),
                Text(
                  widget.label,
                  style: TextStyle(
                    fontSize: 12.5,
                    fontWeight:
                        widget.selected ? FontWeight.w700 : FontWeight.w500,
                    color: fg,
                  ),
                ),
              ],
            ],
          ),
        ),
      ),
    );
  }
}

/// HyperCeiler provision 的 enter_home spring：damping 0.65 / response 0.55s。
/// Android 的 response 是弹簧周期量级，这里换算成 Flutter 的 stiffness。
/// 归一化到 0→1，允许轻微过冲（原版就是弹一下再落定）。
class _SpringCurve extends Curve {
  const _SpringCurve();
  static final SpringDescription _desc = SpringDescription.withDampingRatio(
    mass: 1,
    stiffness: 130,
    ratio: 0.65,
  );
  @override
  double transform(double t) {
    if (t <= 0) return 0;
    if (t >= 1) return 1;
    final sim = SpringSimulation(_desc, 0, 1, 0);
    final end = sim.x(0.619);
    return sim.x(t * 0.619) / (end == 0 ? 1 : end);
  }
}
