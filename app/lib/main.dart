import 'dart:async';
import 'dart:convert';
import 'dart:isolate';
import 'dart:io';
import 'dart:ui';

import 'package:flutter/material.dart';
import 'package:flutter/physics.dart';
import 'package:flutter/scheduler.dart';
import 'package:flutter/services.dart';
import 'package:flutter_acrylic/flutter_acrylic.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:tray_manager/legacy.dart';
import 'package:window_manager/legacy.dart';

import 'ai_search.dart';
import 'api.dart';
import 'glass_shader.dart';
import 'bridge.dart';
import 'i18n.dart';
import 'installer.dart';
import 'oobe.dart';
import 'pages.dart';
import 'state.dart';
import 'theme.dart';
import 'update_util.dart';
import 'desktop_monitor.dart';
import 'floating_monitor.dart';

/// 安装 / 卸载窗口的标题
///
/// 之前这两个分支进来什么都没设，窗口标题就是 flutter create 脚手架里的
/// 工程名 `system_toolbox` —— 用户截图左上角那个英文就是它，必须改成中文。
/// 把本程序登记成「高性能 GPU」
///
/// Flutter 在 Windows 上走 ANGLE → D3D11，由系统按默认策略挑显卡。
/// 双显卡机器（核显 + 独显）上默认给的是**核显** —— 界面上那些模糊、
/// 折射、合成全压在核显上，占用率直接飙到 90%，用户还以为在消耗 4060。
/// 在 HKCU 的 DirectX\UserGpuPreferences 里把本 exe 标成 GpuPreference=2
/// （2 = 高性能），系统就会把它分给独显。生效时机是下一次启动。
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

Future<void> _setupWindow({bool silent = false}) async {
  if (!Platform.isWindows) return;
  try {
    await windowManager.ensureInitialized();
    // 尺寸必须显式给：以前只设了标题，用的是 flutter create 脚手架的默认
    // 1280x720，在 1080p 屏上被系统缩放后几乎铺满整块屏幕 ——
    // 一个安装向导占满全屏，看起来就像软件本体，而不是「安装器」。
    // 真软件的安装窗口一般 800-900 宽，这里定 900x620、居中、不可放大。
    const opts = WindowOptions(
      size: Size(900, 620),
      minimumSize: Size(880, 600),
      center: true,
      title: 'QW 安全电脑管家',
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
  } catch (_) {}
}

String _argValue(List<String> args, String prefix) {
  for (final a in args) {
    if (a.startsWith(prefix)) return a.substring(prefix.length);
  }
  return '';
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

/// 启动顺序：① 自检 ② OOBE ③ 启动音 ④ 硬件检测 ⑤ 检查更新。
/// 这里只保存第 ③ 步要用的开关，真正执行放到首帧渲染完。
bool startupSoundOn = false;

Future<void> main(List<String> args) async {
  WidgetsFlutterBinding.ensureInitialized();
  // 桌面级监控窗：独立进程，不能走主界面/托盘/单实例逻辑
  if (args.contains('--monitor')) {
    await runMonitorWindow();
    return;
  }
  await _preferHighPerformanceGpu();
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
        assetTime: _argValue(args, '--asset-time='),
      ),
    );
    return;
  }

  // 同一份二进制按「文件名」分流：
  //   QWGuard-Setup.exe      → 安装向导
  //   QWGuard-Uninstall.exe  → 卸载向导
  // 这样装包 / 卸包都是独立的 exe，用户双击就进对应界面，
  // 不用带参数、不用记命令行，也共用同一套 Flutter 引擎和玻璃动画。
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
          assetTime: _argValue(args, '--asset-time='),
        ),
      );
      return;
    }
    if (exeName.contains('uninstall')) {
      runApp(const SetupApp(uninstall: true));
      return;
    }
  }

  // 单实例：第二个进程只把已有窗口叫出来，然后自己退出。
  // 没有这道闸门时，快捷方式 + 安装器自动启动 + 托盘残留会各注册一个托盘图标。
  if (Platform.isWindows) {
    final si = Api.singleInstance();
    if (si['success'] == true &&
        si['data'] is Map &&
        (si['data'] as Map)['primary'] == false) {
      exit(0);
    }
  }

  final theme = await AppSettings.theme();
  I18n.lang = await AppSettings.lang();

  final sp = await SharedPreferences.getInstance();
  // 1.2.0 的性能版把默认值统一成「全开」：
  // 老版本可能把 blur/粒子等写成 false 存在本地，直接读会看起来像“动画没全启”。
  // 这里只做一次迁移，之后用户在设置里关掉什么就尊重什么。
  final allOnMigrated = sp.getBool('anim_all_on_v2') ?? false;
  for (final a in Ui.anims) {
    Ui.on(a.key).value =
        allOnMigrated ? (sp.getBool('anim_${a.key}') ?? a.defaultOn) : true;
  }
  if (!allOnMigrated) {
    for (final a in Ui.anims) {
      await sp.setBool('anim_${a.key}', true);
    }
    await sp.setBool('anim_all_on_v2', true);
  }
  // 低占用模式：用户上次关掉就尊重，默认关（不是所有人都愿意牺牲观感）
  Ui.lowGpu.value = sp.getBool('ui_lowgpu') ?? false;

  // 自定义字体：设置里导入过的 .ttf/.otf，启动时重新注册；
  // 文件被删/损坏就静默回到内置字体，绝不让界面空成豆腐块。
  final fontSaved = sp.getString('font_path') ?? '';
  if (fontSaved.isNotEmpty) {
    try {
      final f = File(fontSaved);
      if (f.existsSync()) {
        final bytes = await f.readAsBytes();
        final loader = FontLoader('QwCustomFont')
          ..addFont(Future.value(ByteData.view(bytes.buffer)));
        await loader.load();
        Ui.fontPath.value = fontSaved;
      }
    } catch (_) {}
  }

  // 实时防护默认开启：进程一起来就按文件名规则/临时目录特征打分，
  // 只在本地记事件，不主动杀进程。用户明确要求「默认开」。
  if (!(sp.containsKey('realtime_on') && (sp.getBool('realtime_on') == false))) {
    try {
      Api.realtimeStart();
      await sp.setBool('realtime_on', true);
    } catch (_) {}
  }

  // 启动音效：默认关闭。这里只记录开关，真正播放放到启动顺序第 3 步
  // （自检 → OOBE → 启动音 → 硬件检测 → 检查更新），避免开机就炸一声。
  startupSoundOn = Platform.isWindows && (sp.getBool('startup_sound') ?? false);
  // 自启动默认开启：全新机器/便携版也要真正写进 HKCU Run，
  // 不能只在设置页把开关画成「开」。用户主动关过就尊重 false。
  if (Platform.isWindows && !sp.containsKey('autostart')) {
    try {
      Api.autostartSet('QW安全电脑管家', Platform.resolvedExecutable, true);
      await sp.setBool('autostart', true);
    } catch (_) {}
  }
  Ui.floating.value = sp.getBool('ui_floating') ?? false;
  Ui.material.value = sp.getString('ui_material') ?? 'glass';
  final fm = sp.getStringList('float_metrics');
  if (fm != null && fm.isNotEmpty) Ui.floatMetrics.value = fm.toSet();

  if (Platform.isWindows) {
    try {
      await Window.initialize();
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
      titleBarStyle: TitleBarStyle.normal,
      title: 'QW 安全电脑管家',
    );
    await windowManager.waitUntilReadyToShow(opts, () async {
      await windowManager.show();
      await windowManager.focus();
      // 显式让 DWM 走 Win11 原生圆角，避免无边框窗口在部分驱动上被切成直角
      Api.setWindowCorners('QW 安全电脑管家');
    });
  }

  await GlassShader.load();
  await _loadSearchAliases();
  runApp(ToolboxApp(initialTheme: theme));
  WidgetsBinding.instance.addPostFrameCallback((_) => _autoUpdateCheck());
  // 不只开机查一次：挂 1 小时周期。6 小时太长，用户下午发的版本
  // 经常到关机都没被检查到；1 小时对 GitHub API 的请求量仍然可以忽略。
  Timer.periodic(const Duration(hours: 1), (_) => _autoUpdateCheck());
}

/// 外部搜索词表：先读打包内的 assets，再叠加用户目录的覆盖文件。
/// 读不到就算了，内置同义词照样能用。
Future<void> _loadSearchAliases() async {
  try {
    final raw = await rootBundle.loadString('assets/search_synonyms.json');
    final m = jsonDecode(raw);
    if (m is Map) AiSearch.mergeAliases(m.cast<String, dynamic>());
  } catch (_) {}
  try {
    final env = Platform.environment;
    final base = env['APPDATA'];
    if (base == null || base.isEmpty) return;
    final f = File('$base\\QWGuard\\search_synonyms.json');
    if (!await f.exists()) return;
    final m = jsonDecode(await f.readAsString());
    if (m is Map) AiSearch.mergeAliases(m.cast<String, dynamic>());
  } catch (_) {}
}

/// 启动后在后台检查一次更新：有新版就直接下载安装包并以静默模式拉起安装器。
/// 不在前台弹窗，也不打断用户当前操作；安装器窗口会被隐藏。
Future<void> _autoUpdateCheck() async {
  if (!Platform.isWindows) return;
  try {
    final sp = await SharedPreferences.getInstance();
    final repo = sp.getString('github_repo') ?? 'QW351784/QWGuard';
    if (repo.trim().isEmpty) return;
    final sec = Api.securitySettings();
    final silent = sec['success'] == true && sec['data'] is Map
        ? (sec['data'] as Map)['silent_update'] != false
        : true;
    final r = Api.update(repo.trim(), UpdateUtil.currentVersion);
    if (r['success'] != true || r['data'] is! Map) return;
    final d = (r['data'] as Map).cast<String, dynamic>();
    final url = d['download_url']?.toString() ?? '';
    // 版本更高，或同版本但 Release/资产是重新发布的，都走升级
    if (!await UpdateUtil.shouldUpdate(d)) return;
    // 关了静默安装也要检查并把结果留在设置页，不能让「有更新」彻底没提示。
    if (!silent) {
      await sp.setString('pending_update', d['latest']?.toString() ?? '');
      return;
    }
    if (url.isEmpty) return;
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

  /// 只构建访问过的页面：六个页面全量建出来会多出大量玻璃卡片和 ClipPath，
  /// 首屏内存和首次布局时间都会白涨。访问过的页面继续保留状态。
  final Set<int> _visited = {0};
  bool _oobe = true;
  Timer? _tickerTimer;
  int _tickCount = 0;
  Timer? _idleTimer;
  Timer? _freezeTimer;
  Timer? _usbWatch;
  Set<String> _usbSeen = {};
  bool _idle = false;

  /// 静止后是否已经把引擎的帧回调摘掉。
  /// 只摘 onBeginFrame/onDrawFrame，不动渲染表面和窗口本身：唤醒时把原回调
  /// 挂回去、请求一帧就能继续出画，不用重建窗口。这是空闲 GPU 落到 0 的硬手段。
  bool _framesOff = false;
  void Function(Duration)? _savedBeginFrame;
  void Function()? _savedDrawFrame;

  /// OOBE 交棒给主界面的那一段，照 HyperCeiler 的 provision 动画抄的参数：
  /// enter_home_anim：缩放 1.3 → 1.0、619ms、spring(damping 0.65, response 0.55s)；
  /// alpha 0 → 1、230ms、延迟 60ms、sine in-out。
  /// 这就是「新手设置完进入桌面」的观感：桌面从近处弹回落定，不是淡入。
  late final AnimationController _reveal = AnimationController(
    vsync: this,
    duration: const Duration(milliseconds: 900),
  );

  /// Tab 切换的入场动效：保留 IndexedStack 里的页面状态，只动整页的透明/位移/缩放。
  late final AnimationController _pageAnim = AnimationController(
    vsync: this,
    value: 1.0,
    duration: const Duration(milliseconds: 360),
  );

  /// 上一个页面：切换动画期间它要退场（淡出 + 反向滑出），结束后才彻底离屏。
  /// 没有它的话旧页是瞬间消失的，只剩新页淡入，看着像「闪了一下」。
  int? _prevIndex;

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
    Icons.playlist_add_check_rounded,
    Icons.inventory_2_rounded,
    Icons.widgets_rounded,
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
    _wakeAnim();
    // U 盘接入必须在全局检测：以前轮询写在查杀页，用户停在硬件/设置页插盘
    // 就完全没反应。现在 Shell 每 3 秒枚举一次，发现新盘自动切到查杀页并
    // 把盘符交给页面弹选择窗。
    _usbSeen = {};
    _usbWatch = Timer.periodic(const Duration(seconds: 3), (_) => _pollUsb());

    // 这里原来还有一个 250ms 的「心跳定时器」，无条件把 Ui.tick 往前推。
    // 它的本意是「窗口挂起恢复后相位别错」，代价却是每 250ms 触发一次
    // 所有 repaint: Ui.tick 的画笔重绘 + 所有 AnimatedBuilder 重建，
    // 等于动画关掉之后每秒还在整窗重画四次。这就是 4060 上仍占 40% 的主因之一。
    // 恢复相位已经由 onWindowRestore / onWindowFocus 里的 _resumeAnim() 一次性处理，
    // 不需要常驻心跳，直接去掉。
    SchedulerBinding.instance.addTimingsCallback(_onFrameTimings);
    for (final a in Ui.anims) {
      Ui.on(a.key).addListener(_rebuild);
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
      // 首帧后立刻把窗口落到用户选定的材质档，避免默认 DWM 合成表面每帧再模糊一遍。
      await _applyMaterial();
      // ① 程序自检：哈希/清单/数字签名，发现被改过就拦在启动页
      await _selfCheckGate();
      // ② OOBE：只有首次运行才弹
      if (mounted) await _maybeWelcome();
      // ③ 启动音
      await _playStartupSound();
      // ④ 硬件检测（后台 isolate，不挡界面）
      await _envCheck();
      // ⑤ 检查更新
      await _guard();
    });
  }

  @override
  void dispose() {
    _pageAnim.dispose();
    _reveal.dispose();
    SchedulerBinding.instance.removeTimingsCallback(_onFrameTimings);
    _clock.stop();
    _tickerTimer?.cancel();
    _idleTimer?.cancel();
    _freezeTimer?.cancel();
    // 冻结状态下退出：必须把帧回调挂回去，否则引擎会带着空回调卸载。
    if (_framesOff) {
      _framesOff = false;
      _restoreFrameCallbacks();
    }
    _usbWatch?.cancel();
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
  /// 环境动画（流光、光斑、呼吸辉光、光追）统一 10fps：
  /// 这些效果本身是 6~20 秒的慢周期，10fps 肉眼看不出差别，
  /// 但整窗重绘次数只有 30fps 的三分之一，Win11 核显/独显都能压到 2% 以内。
  /// 页面切换、按钮回弹仍由各自的 AnimationController 跑 60fps。
  ///
  /// 用户刚操作过：恢复全局时钟，并把「静止」倒计时重置为 1.2 秒。
  void _wakeAnim() {
    _unfreezeFrames();
    _idleTimer?.cancel();
    if (_idle) {
      _idle = false;
      Ui.idle.value = false;
      _syncTicker();
      if (mounted) setState(() {});
      _applyMaterial();
    }
    // 600ms 没操作就进静止：比原来的 1.2 秒更早落纯色、更早停帧。
    _idleTimer = Timer(const Duration(milliseconds: 600), () {
      if (!mounted || _idle) return;
      _idle = true;
      Ui.idle.value = true;
      _syncTicker();
      if (mounted) setState(() {});
      _applyMaterial();
      _freezeFramesSoon();
    });
  }

  /// 静止后再等 300ms：让「落纯色」这一帧真正呈现，再把引擎帧回调摘掉。
  /// 不这么做的话最后一帧会被吞掉，用户会看到半透明残影。
  ///
  /// 只摘 onBeginFrame/onDrawFrame，不碰窗口和渲染表面：
  /// 引擎没有 begin-frame 就不会按刷新率 raster，空闲 GPU 才能真降到 0；
  /// 唤醒时原样挂回，紧接着 scheduleFrame 就能继续画。
  void _freezeFramesSoon() {
    _freezeTimer?.cancel();
    _freezeTimer = Timer(const Duration(milliseconds: 300), () {
      if (!mounted || !_idle || _framesOff) return;
      final dispatcher = PlatformDispatcher.instance;
      _savedBeginFrame = dispatcher.onBeginFrame;
      _savedDrawFrame = dispatcher.onDrawFrame;
      if (_savedBeginFrame == null) return;
      _framesOff = true;
      dispatcher.onBeginFrame = null;
      dispatcher.onDrawFrame = null;
    });
  }

  void _restoreFrameCallbacks() {
    final dispatcher = PlatformDispatcher.instance;
    // 期间系统 lifecycle 可能已经把回调重挂回去，这里只在真的空着时补。
    if (_savedBeginFrame != null) {
      dispatcher.onBeginFrame ??= _savedBeginFrame;
      dispatcher.onDrawFrame ??= _savedDrawFrame;
    }
    _savedBeginFrame = null;
    _savedDrawFrame = null;
    SchedulerBinding.instance.scheduleFrame();
  }

  void _unfreezeFrames() {
    _freezeTimer?.cancel();
    if (!_framesOff) return;
    _framesOff = false;
    _restoreFrameCallbacks();
    SchedulerBinding.instance.ensureVisualUpdate();
  }

  /// 最小化/失焦：不等 600ms，立刻进静止并停帧。
  void _enterIdleNow() {
    _idleTimer?.cancel();
    if (!_idle) {
      _idle = true;
      Ui.idle.value = true;
      _syncTicker();
      if (mounted) setState(() {});
    }
    _freezeFramesSoon();
  }

  void _syncTicker() {
    // 窗口失焦/最小化/静止 1.2 秒后直接停掉全局时钟：用户在别的程序里干活，
    // 管家不该还在后台每 100ms 重绘呼吸光/光斑。
    final need = Ui.perFrameActive && !_animPaused && !_idle;
    if (need && _tickerTimer == null) {
      // 环境光效统一 6.25fps（160ms）。这些效果本身是 3~62 秒的慢周期，
      // 30fps 和 6fps 肉眼几乎分不出来，但整窗重绘次数降到五分之一。
      // 页面切换/按钮回弹仍由各自的 AnimationController 跑 60fps，不受影响。
      _tickerTimer = Timer.periodic(const Duration(milliseconds: 160), (_) {
        final t = _clock.elapsedMicroseconds / 1000000.0;
        // 没人在听时 ValueNotifier 的赋值只是更新一个 double，不触发任何重绘，
        // 所以不必再判 hasListeners（省下的两次 protected 访问就是两次空判断）。
        Ui.tick.value = t;
        // 极光/光斑走慢时钟：每两拍推一次，等于 320ms 一帧
        _tickCount++;
        if (_tickCount.isEven) Ui.tickSlow.value = t;
        _pollAudioLevel();
      });
    } else if (!need && _tickerTimer != null) {
      _tickerTimer!.cancel();
      _tickerTimer = null;
    }
  }

  /// 音频律动：只有开关打开时才去读电平，否则清零，别白花 CPU。
  /// 峰值本身在 Rust 里 60ms 缓存，这里 160ms 跟 ticker 同频，够跟得上鼓点。
  bool _audioPolling = false;
  void _pollAudioLevel() {
    if (!Ui.isOn('audioglow')) {
      if (Ui.audio.value != 0) Ui.audio.value = 0;
      return;
    }
    if (_audioPolling) return;
    _audioPolling = true;
    Native.audioPeakAsync().then((r) {
      _audioPolling = false;
      if (!mounted) return;
      final d = r['data'];
      if (d is Map) {
        final v = (d['peak'] as num?)?.toDouble() ?? 0.0;
        // 平滑一下，避免电平抖动导致光晕一跳一跳
        Ui.audio.value = Ui.audio.value * 0.45 + v * 0.55;
      }
    }).catchError((_) {
      _audioPolling = false;
    });
  }

  Future<void> _pollUsb() async {
    if (!mounted) return;
    // 枚举可移动盘会走 WMI / SetupAPI，放在 UI isolate 会周期性卡住主线程。
    final r = await Isolate.run(() => Api.usb());
    if (!mounted) return;
    if (r['success'] != true || r['data'] is! Map) return;
    final list = ((r['data']['drives'] as List?) ?? const [])
        .whereType<Map>()
        .map((e) => e['letter']?.toString() ?? '')
        .where((e) => e.isNotEmpty)
        .toSet();
    final added = list.difference(_usbSeen);
    _usbSeen = list;
    if (added.isEmpty) return;
    final letter = added.first;
    _switchPage(3);
    Ui.usbRequest.value = letter;
    // U 盘防护（默认开）：插入就自动扫 autorun 与根目录可执行文件
    final sp = await SharedPreferences.getInstance();
    if (!(sp.getBool('usb_guard') ?? true)) return;
    final audit = await Native.usbAuditAsync(letter);
    if (!mounted) return;
    final d = (audit['data'] as Map?)?.cast<String, dynamic>() ?? <String, dynamic>{};
    final high = d['high'] ?? 0;
    final n = (d['findings'] as List?)?.length ?? 0;
    ScaffoldMessenger.maybeOf(context)?.showSnackBar(SnackBar(
      content: Text(n == 0
          ? 'U 盘 $letter 自动扫描：未发现可疑项'
          : 'U 盘 $letter 自动扫描：$n 项可疑，其中高风险 $high 项'),
      duration: const Duration(seconds: 4),
    ));
  }

  void _switchPage(int i) {
    if (i == _index) return;
    _wakeAnim();
    setState(() {
      _prevIndex = _index;
      _index = i;
      _visited.add(i);
    });
    _pageAnim.duration = Ui.dur('pageTransition', 360);
    _pageAnim.forward(from: 0);
  }

  void _rebuild() {
    // 托盘菜单/设置变化可能发生在冻结状态，先把帧调度叫回来再重建。
    _wakeAnim();
    _syncTicker();
    setState(() {});
    // 材质档变了（比如用户切到 Aero）要重设窗口特效，其余开关只重建界面
    _applyMaterial();
  }

  /// 帧回调：把每帧总耗时（build+raster）喂给 Ui.frameMs，设置页显示。
  ///
  /// 这里以前是**每帧无条件写一次**，而设置页挂在 IndexedStack 里永不销毁，
  /// 页面里的 ValueListenableBuilder 收到通知就重建 → 重建又请求下一帧 →
  /// 下一帧再写一次，自我驱动成 60fps 死循环。动画全关、界面换成纯文本都停
  /// 不下来，4060 上空闲 40% 的主因就是它。
  /// 现在：只在设置页可见时发布，且限速 2.5 次/秒、量化到 0.1ms。
  void _onFrameTimings(List<FrameTiming> timings) {
    if (timings.isEmpty) return;
    if (_index != 7) return; // 首页插到最前之后，设置页是第 8 个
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

  @override
  void onWindowMinimize() {
    _animPaused = true;
    _syncTicker();
    _enterIdleNow();
  }

  @override
  void onWindowBlur() {
    _animPaused = true;
    _syncTicker();
    _enterIdleNow();
  }

  @override
  void onWindowRestore() {
    _animPaused = false;
    _resumeAnim();
    _syncTicker();
  }

  @override
  void onWindowFocus() {
    _animPaused = false;
    _resumeAnim();
    _syncTicker();
  }

  void _resumeAnim() {
    _wakeAnim();
    final v = _clock.elapsedMicroseconds / 1000000.0;
    if ((v - Ui.tick.value).abs() > 0.001) Ui.tick.value = v;
    if ((v - Ui.tickSlow.value).abs() > 0.001) Ui.tickSlow.value = v;
    if (mounted) setState(() {});
  }

  bool _trayReady = false;
  bool _quitAsked = false;

  /// 托盘：图标、悬停名、右键菜单。名字一律中文，不露英文 exe 名
  Future<void> _initTray() async {
    if (_trayReady) return;
    try {
      await trayManager.setIcon('assets/tray.ico');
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

  Future<void> _showFromTray() async {
    try {
      await windowManager.show();
      await windowManager.focus();
      _resumeAnim();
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
    await _showFromTray();
    if (!mounted) return;

    // 退出必须提示：退出后防护全停，这台电脑就不再受保护
    final yes = await showDialog<bool>(
      context: context,
      builder: (_) => QDialog(
        icon: Icons.power_settings_new_rounded,
        title: '确定要退出吗？',
        body: '退出后实时防护和后台查杀都会停止，这台电脑将不再受保护。',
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
    await closeDesktopMonitor();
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

  /// 密码验证弹窗，通过返回 true
  Future<bool> _askPassword(String action) async {
    if (!mounted) return false;
    final ctrl = TextEditingController();
    var err = '';
    final ok = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setS) => QDialog(
          icon: Icons.lock_rounded,
          title: '需要验证身份',
          body: "执行「$action」需要密码。${err.isEmpty ? '' : '\n$err'}",
          okText: '验证',
          cancelText: '取消',
          child: Padding(
            padding: const EdgeInsets.only(top: 12),
            child: TextField(
              controller: ctrl,
              obscureText: true,
              autofocus: true,
              decoration: const InputDecoration(
                hintText: '输入密码',
                isDense: true,
              ),
            ),
          ),
          onOk: () {
            final r = Api.passwordVerify(ctrl.text);
            if (r['success'] == true) {
              Navigator.of(ctx).pop(true);
            } else {
              setS(() => err = r['message']?.toString() ?? '密码错误');
            }
          },
        ),
      ),
    );
    ctrl.dispose();
    return ok == true;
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
          body: '程序目录里少了运行所需的文件，无法启动。\n'
              '缺的东西：$issues\n\n'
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

  /// ① 程序自检：比对 manifest 哈希 + 读数字签名；被改动就弹红框
  Future<void> _selfCheckGate() async {
    try {
      final r = await Isolate.run(() => Native.selfCheck());
      final d = (r['data'] as Map?)?.cast<String, dynamic>() ?? <String, dynamic>{};
      if (d['ok'] == false && mounted) {
        final bad = (d['bad'] as List?)?.take(8).join('\n') ?? '';
        await showDialog<void>(
          context: context,
          barrierDismissible: false,
          builder: (_) => QDialog(
            icon: Icons.gpp_maybe_rounded,
            title: '程序自检未通过',
            body: '以下文件与安装清单不一致，可能被篡改或被其它程序覆盖：\n$bad',
            okText: '仍要继续',
            cancelText: '退出',
            onOk: () {},
            child: SelectableText(
              'SHA-256：${d['sha256'] ?? '-'}\n签名状态：${d['signature'] ?? '-'}\n已校验 ${d['files_checked'] ?? 0} 个文件',
              style: const TextStyle(fontSize: 12, height: 1.6),
            ),
          ),
        );
      }
    } catch (_) {}
  }

  /// ③ 启动音：放在 OOBE 之后，避免欢迎页和提示音一起炸
  Future<void> _playStartupSound() async {
    if (!startupSoundOn) return;
    try {
      await Process.start(
        'powershell',
        [
          '-NoProfile',
          '-WindowStyle',
          'Hidden',
          '-Command',
          '[System.Media.SystemSounds]::Asterisk.Play()',
        ],
        mode: ProcessStartMode.detached,
      );
    } catch (_) {}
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
  /// 云母 → Mica；Aero → Acrylic；智能混搭 / 液态玻璃 / 纯色 → Solid。
  /// 智能混搭和液态玻璃的页面背景本身就是不透明渐变，再让 DWM 合成一层
  /// Mica 只会白吃一次全窗合成，用户看不到任何差别，GPU 却一直多干活。
  Future<void> _openSearch() async {
    final page = await showDialog<int>(
      context: context,
      builder: (_) => const _SearchPalette(),
    );
    if (page != null && mounted) _switchPage(page);
  }

  Future<void> _applyMaterial() async {
    if (!Platform.isWindows) return;
    if (!mounted) return;
    try {
      final dark = Theme.of(context).brightness == Brightness.dark;
      // 静止时不再让 DWM 逐帧合成整窗玻璃；直接落纯色，任务管理器回落到 ~0%。
      final want = Ui.idle.value ? MatStyle.solid : currentMatStyle();
      // glass / auto / solid 最终都是 DWM 的 solid：key 里再带 idle 状态，
      // 每次进静止都会重复调一遍 DWM，白闪一下还多一次合成。
      final effectKey = switch (want) {
        MatStyle.mica => 'mica',
        MatStyle.aero => 'aero',
        _ => 'solid',
      };
      final key = '$effectKey-$dark';
      if (_lastEffect == key) return;
      switch (want) {
        case MatStyle.auto:
        case MatStyle.glass:
        case MatStyle.solid:
          await Window.setEffect(effect: WindowEffect.solid);
        case MatStyle.mica:
          // Win11 用 Mica；Win10 上 Mica 不生效，退回 Acrylic，
          // 否则 Win10 会变成一块完全不透明的灰板，看起来像「云母坏了」。
          if (Platform.operatingSystemVersion.contains('Windows 10')) {
            await Window.setEffect(effect: WindowEffect.acrylic, dark: dark);
          } else {
            try {
              await Window.setEffect(effect: WindowEffect.mica, dark: dark);
            } catch (_) {
              await Window.setEffect(effect: WindowEffect.acrylic, dark: dark);
            }
          }
        case MatStyle.aero:
          // 原生 Aero 玻璃，Win7/Vista 那种
          await Window.setEffect(effect: WindowEffect.aero, dark: dark);
      }
      _lastEffect = key;
      // flutter_acrylic 切材质会把 DWM 的圆角/边框属性冲掉；
      // 每次切完都重新钉一遍，用户才不会看到「有时圆、有时直角」。
      try {
        Api.setWindowCorners('QW 安全电脑管家');
      } catch (_) {}
      // 现在窗口走 Windows 原生边框（最小化/最大化/关闭 + DWM 圆角），
      // 不能再 setAsFrameless，否则三键和圆角都会被我们自己拆掉。
    } catch (_) {}
  }

  @override
  Widget build(BuildContext context) {
    final brightness = Theme.of(context).brightness;

    // 每次前台启动播一遍 OOBE；最小化还原不重播（进程没重启）
    if (_oobe) {
      return Scaffold(
        backgroundColor: Colors.transparent,
        body: DecoratedBox(
          // 窗口外框统一交给 Windows 原生 DWM 圆角，不再自己 ClipPath，
          // 避免出现「外层直角、里面圆角」的双层 R 角。
          decoration: AppTheme.background(brightness),
          child: OobeIntro(
            onDone: () {
              setState(() => _oobe = false);
              _reveal.forward(from: 0);
            },
          ),
        ),
      );
    }

    // 拖动光粒：整窗监听指针移动，ParticleLayer 沿路径留下鸿蒙式光点。
    // 用 Listener 的原始指针事件，滚动/滑条/拖窗口都能跟手。
    final content = Listener(
      onPointerMove: (e) {
        if (!_idle && Ui.isOn('particles')) Ui.trail(e.localPosition);
      },
      child: Stack(
      children: [
        Positioned.fill(
          child: RepaintBoundary(
            child: DecoratedBox(decoration: AppTheme.background(brightness)),
          ),
        ),
        // 静止时这些画面元素直接不建：不留 layer、不参与合成，
        // 引擎停帧之后 DWM 只需要合成一张静态位图。
        if (!_idle)
          Positioned.fill(
            child: ValueListenableBuilder<bool>(
              valueListenable: Ui.on('aurora'),
              builder: (_, on, __) => on
                  ? const IgnorePointer(child: AuroraFlow())
                  : const SizedBox.shrink(),
            ),
          ),
        if (!_idle) Positioned.fill(child: ParticleLayer()),
        if (!_idle)
          Positioned(
            top: -120,
            left: -100,
            child: FloatingBlob(
              color: AppTheme.blobTop(brightness),
              size: 320,
              phase: 0.4,
            ),
          ),
        if (!_idle)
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
              padding: const EdgeInsets.fromLTRB(18, 22, 18, 96),
              child: CustomPaint(
                foregroundPainter: SquircleBorderPainter(
                  color: const Color(0xFF2F7BFF).withOpacity(
                    brightness == Brightness.dark ? 0.55 : 0.38,
                  ),
                  radius: 22,
                ),
                child: ClipPath(
                  clipper: const SquircleClipper(22),
                  child: Container(
                  decoration: BoxDecoration(
                    color: brightness == Brightness.dark
                        ? const Color(0xFF11151D)
                            .withOpacity(Ui.glass.value ? 0.34 : 0.92)
                        : Colors.white.withOpacity(
                            Ui.glass.value ? 0.42 : 0.94,
                          ),
                  ),
                  // 用 IndexedStack 而不是 AnimatedSwitcher：切页时旧页不再被销毁，
                  // 扫描进度、清理进度、已读到的硬件信息都留在原页面。
                  // 之前切到「工具合集」扫描就停、切回来进度归零，就是 AnimatedSwitcher
                  // 把页面 dispose 掉了。
                  // 切换动画下沉到 _LazyPageStack 里逐页处理：
                  // 旧页退场、新页入场各自算自己的透明度和位移。
                  // 以前是把整栈套一层 Opacity/Transform，旧页瞬间消失，
                  // 而且两个页面叠在一起淡，交叉处会发灰。
                  child: _LazyPageStack(
                    index: _index,
                    prevIndex: _prevIndex,
                    visited: _visited,
                    onNavigate: _switchPage,
                    anim: _pageAnim,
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
              child: _Dock(
                index: _index,
                icons: _icons,
                onTap: _switchPage,
                onSearch: _openSearch,
              ),
            ),
          ),
        ),

        // 悬浮监控窗
        if (Ui.floating.value) const FloatingMonitor(),

        // 窗口最外圈高光边：贴在 SetWindowRgn 的裁剪边上，
        // 不给鼠标事件，只负责让「窗口有边」这件事看得见。
        Positioned.fill(
          child: IgnorePointer(
            child: CustomPaint(
              painter: WindowEdgePainter(
                dark: brightness == Brightness.dark,
              ),
            ),
          ),
        ),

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
                        Colors.white.withOpacity(0.42 * (1 - t)),
                        Colors.white.withOpacity(0.0),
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
      ),
    );

    // 窗口现在是不透明底（0xFF14171D），外层再套 ClipPath 裁圆角的话，
    // 被裁掉的四个角会露出窗口底色 —— 浅色主题下就是四块深色缺口，
    // 这就是「角没适配好」的真正原因。圆角交给 Windows 自己裁（Win11 会给
    // DWMWCP_ROUND），Flutter 这层不再重复裁。
    // 动画结束就返回原样的 child，不再保留任何 saveLayer ——
    // 否则 ImageFiltered 会一直挂在整棵树上，静态界面也要多画一层。
    final shown = AnimatedBuilder(
      animation: _reveal,
      builder: (_, child) {
        if (_reveal.isCompleted) return child!;
        final v = const _SpringCurve().transform(_reveal.value);
        // alpha：60ms 起、230ms 到 1，对应原版 startOffset=60 + duration=230
        final a = const Interval(
          60 / 900,
          290 / 900,
          curve: Curves.easeInOutSine,
        ).transform(_reveal.value);
        return Opacity(
          opacity: a,
          child: Transform.scale(scale: 1.45 - 0.45 * v, child: child),
        );
      },
      child: content,
    );

    return Scaffold(
      // 窗口本身已经是不透明底；Scaffold 再用透明色会多一层 alpha 合成。
      backgroundColor: Theme.of(context).scaffoldBackgroundColor,
      body: Listener(
        behavior: HitTestBehavior.translucent,
        onPointerDown: (e) {
          _wakeAnim();
          Ui.burst(e.localPosition);
        },
        // 静止后第一次移动/滚轮就把时钟叫回来；已经在动时不再反复重置定时器。
        onPointerMove: (_) {
          if (_idle) _wakeAnim();
        },
        onPointerSignal: (_) {
          if (_idle) _wakeAnim();
        },
        child: shown,
      ),
    );
  }
}

/// 懒加载页面栈：只 build 访问过的页面，未访问的页面连 widget 都不创建。
/// 访问过的页面用 Offstage + TickerMode 保活：扫描/清理进度不会丢，
/// 但后台页面的 AnimationController 不再跟着 vsync 空转。
class _LazyPageStack extends StatelessWidget {
  final int index;
  final int? prevIndex;
  final Set<int> visited;
  final ValueChanged<int> onNavigate;
  final Animation<double> anim;

  _LazyPageStack({
    required this.index,
    required this.prevIndex,
    required this.visited,
    required this.onNavigate,
    required this.anim,
  });

  late final List<Widget> _pages = <Widget>[
    HomePage(onNavigate: onNavigate),
    const HardwarePage(),
    const CleanPage(),
    const ScanPage(),
    const WhitelistPage(),
    const QuarantinePage(),
    const ToolsPage(),
    const SettingsPage(),
  ];

  @override
  Widget build(BuildContext context) {
    return AnimatedBuilder(
      animation: anim,
      builder: (context, _) {
        final prev = prevIndex;
        final running = !anim.isCompleted && prev != null && prev != index;
        // 方向跟着 Dock 的点击顺序走：点右边的页，新页从右边进来。
        final dir = (prev != null && index < prev) ? -1.0 : 1.0;
        final v = Curves.easeOutCubic.transform(anim.value);
        // 绘制顺序：先画旧页，再画新页，最后才是其余离屏页。
        // Stack 按 children 顺序叠放，如果直接按索引升序排，
        // 从设置页（7）跳回首页（0）时旧页排在上面，退场时会把正在淡入的
        // 新页盖掉一半 —— 从左往右切没问题，反过来切就是 bug。
        // 退场页的索引；不在切换动画里就是 -1，后面比较时不用再判空。
        final prevIdx = running ? prev : -1;
        final order = <int>[
          if (prevIdx >= 0) prevIdx,
          index,
          for (var i = 0; i < _pages.length; i++)
            if (visited.contains(i) && i != index && i != prevIdx) i,
        ];
        return Stack(
          fit: StackFit.expand,
          children: [
            for (final i in order)
              // 仍然全部挂在树上（Offstage），页面 State 不丢：
              // 扫描进度、清理进度、已读到的硬件信息切回来都还在。
              Offstage(
                offstage: i != index && i != prevIdx,
                child: _pageAt(i, v, running, dir),
              ),
          ],
        );
      },
    );
  }

  /// 单页的进/退场。动画跑完之后直接返回页面本体，
  /// 不留 Opacity / Transform 这两层合成层 —— 静态页面每多一层离屏合成都是白烧 GPU。
  Widget _pageAt(int i, double v, bool running, double dir) {
    final isNew = i == index;
    // 退场的那一页在动画前半段淡出，入场的那一页从 35% 起淡入，
    // 两者只有一小段重叠：既不是硬切，也不会两层半透明叠出一片灰。
    final t = isNew
        ? ((v - 0.35) / 0.65).clamp(0.0, 1.0)
        : (v / 0.45).clamp(0.0, 1.0);
    final opacity = isNew ? t : 1.0 - t;
    final dx = isNew ? dir * 30 * (1 - t) : -dir * 18 * t;

    final page = TickerMode(
      // 退场那一页的动画控制器要继续跑完，强制 enabled
      enabled: isNew || running,
      child: RepaintBoundary(child: _pages[i]),
    );
    if (!running || (opacity >= 0.999 && dx.abs() < 0.01)) return page;
    return Opacity(
      opacity: opacity,
      child: Transform.translate(offset: Offset(dx, 0), child: page),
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

class _SearchPalette extends StatefulWidget {
  const _SearchPalette();

  @override
  State<_SearchPalette> createState() => _SearchPaletteState();
}

class _SearchPaletteState extends State<_SearchPalette> {
  static const _all = <(String, String, int, IconData)>[
    ('首页', '防护概况、病毒库、隔离数与快捷入口', 0, Icons.home_rounded),
    ('硬件检测', 'CPU / 主板 / BIOS / 内存 / 显卡 / 硬盘', 1, Icons.memory_rounded),
    ('垃圾清理', '扫描并清理临时文件、缓存', 2, Icons.cleaning_services_rounded),
    ('病毒查杀', '全盘 / 指定目录 / U 盘扫描', 3, Icons.shield_rounded),
    ('白名单', '信任文件与目录', 4, Icons.playlist_add_check_rounded),
    ('隔离库', '隔离、恢复、彻底删除', 5, Icons.inventory_2_rounded),
    ('工具合集', '硬件检测 / 系统优化 / 磁盘 / 网络', 6, Icons.widgets_rounded),
    ('设置', '外观 / 材质 / 动画 / 更新', 7, Icons.settings_rounded),
    ('密码保护', '设置、修改、关闭密码', 7, Icons.lock_rounded),
    ('开机自启动', '开机自动运行管家', 7, Icons.power_settings_new_rounded),
    ('界面材质', 'QM 玻璃 / 液态玻璃 / Aero / 云母', 7, Icons.blur_on_rounded),
    ('检查更新', '手动检查新版本', 7, Icons.system_update_alt_rounded),
    ('悬浮监控', 'CPU / 内存 / GPU / 温度', 7, Icons.monitor_heart_rounded),
  ];
  final _ctrl = TextEditingController();
  String _kw = '';

  @override
  void dispose() {
    _ctrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final list = _kw.trim().isEmpty
        ? _all
        : AiSearch.rank(
            <AiDoc<(String, String, int, IconData)>>[
              for (final e in _all)
                AiDoc<(String, String, int, IconData)>(
                  value: e,
                  title: e.$1,
                  subtitle: e.$2,
                ),
            ],
            _kw,
          ).map((d) => d.value).toList();
    return Dialog(
      backgroundColor: Colors.transparent,
      elevation: 0,
      child: LiquidGlass(
        radius: 24,
        padding: const EdgeInsets.all(18),
        child: SizedBox(
          width: 460,
          height: 430,
          child: Column(
            children: [
              TextField(
                controller: _ctrl,
                autofocus: true,
                onChanged: (v) => setState(() => _kw = v),
                decoration: const InputDecoration(
                  hintText: '搜设置、页面或功能…',
                  prefixIcon: Icon(Icons.search_rounded),
                  isDense: true,
                ),
              ),
              const SizedBox(height: 10),
              Expanded(
                child: ListView.builder(
                  itemCount: list.length,
                  itemBuilder: (_, i) {
                    final e = list[i];
                    return ListTile(
                      dense: true,
                      leading: Icon(e.$4, size: 20),
                      title: Text(e.$1),
                      subtitle: Text(e.$2),
                      onTap: () => Navigator.of(context).pop(e.$3),
                    );
                  },
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _Dock extends StatelessWidget {
  final int index;
  final List<IconData> icons;
  final ValueChanged<int> onTap;
  final VoidCallback onSearch;

  const _Dock({
    required this.index,
    required this.icons,
    required this.onTap,
    required this.onSearch,
  });

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final glass = Ui.glass.value && Ui.isOn('dockGlass');

    final bar = Container(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
      decoration: BoxDecoration(
        color: glass
            ? (isDark
                ? const Color(0xFF1A1F29).withOpacity(0.55)
                : Colors.white.withOpacity(0.62))
            : (isDark ? const Color(0xFF1B2029) : Colors.white),
        borderRadius: BorderRadius.circular(999),
        border: Border.all(
          color: Colors.white.withOpacity(
            glass ? (isDark ? 0.16 : 0.80) : 0.10,
          ),
          width: 1.1,
        ),
        boxShadow: [
          BoxShadow(
            color: Colors.black.withOpacity(
              glass ? (isDark ? 0.42 : 0.14) : 0.10,
            ),
            blurRadius: glass ? 30 : 14,
            offset: const Offset(0, 10),
          ),
          if (glass)
            BoxShadow(
              color: Colors.white.withOpacity(isDark ? 0.06 : 0.55),
              blurRadius: 12,
              offset: const Offset(-5, -5),
            ),
        ],
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          for (var i = 0; i < icons.length; i++) ...[
            _DockItem(
              icon: icons[i],
              label: [
                I18n.t('home'),
                I18n.t('hw'),
                I18n.t('clean'),
                I18n.t('scan'),
                I18n.t('whitelist'),
                I18n.t('quarantineTab'),
                I18n.t('tools'),
              ][i],
              selected: index == i,
              onTap: () => onTap(i),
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
            icon: Icons.search_rounded,
            label: I18n.t('search'),
            selected: false,
            onTap: onSearch,
          ),
          _DockItem(
            icon: Icons.settings_rounded,
            label: I18n.t('settings'),
            selected: index == 7,
            onTap: () => onTap(7),
          ),
        ],
      ),
    );

    // Dock 以前整条套 BackdropFilter，等于每帧多一次全宽模糊采样；
    // 半透明底 + 高光描边已经够像玻璃，静态时不再让整条 Dock 拖 GPU。
    return bar;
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
  bool _down = false;

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    // 选中色跟随主题色：以前写死 0xFF2F7BFF，换了主题色 Dock 选中项还是蓝的
    final primary = Theme.of(context).colorScheme.primary;
    final fg = widget.selected
        ? primary
        : (isDark ? Colors.white70 : Colors.black54);

    return MouseRegion(
      onEnter: (_) => setState(() => _hover = true),
      onExit: (_) => setState(() => _hover = false),
      cursor: SystemMouseCursors.click,
      child: GestureDetector(
        onTap: widget.onTap,
        // 按下去先缩一点、松手弹回来。之前 Dock 项是「点了没反应」，
        // 要等页面切换动效跑起来才看得出点中了。
        onTapDown: Ui.isOn('buttonPress')
            ? (_) => setState(() => _down = true)
            : null,
        onTapUp: (_) => setState(() => _down = false),
        onTapCancel: () => setState(() => _down = false),
        child: AnimatedScale(
          scale: _down ? 0.90 : 1.0,
          duration: Ui.dur('buttonPress', 200),
          curve: Ui.curve('buttonPress'),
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
                  ? primary.withOpacity(isDark ? 0.24 : 0.13)
                  : (_hover
                      ? (isDark
                          ? Colors.white.withOpacity(0.06)
                          : Colors.black.withOpacity(0.04))
                      : Colors.transparent),
            ),
            child: Row(
              children: [
                // 图标在选中/悬停时轻微放大：和文字一起撑开胶囊，
                // 选中态的落点更明显
                AnimatedScale(
                  scale: widget.selected ? 1.12 : (_hover ? 1.05 : 1.0),
                  duration: Ui.dur('dockSpring', 220),
                  curve: Ui.curve('dockSpring'),
                  child: Icon(widget.icon, size: 19, color: fg),
                ),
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
