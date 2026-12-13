import 'dart:async';
import 'dart:io';
import 'dart:isolate';

import 'package:flutter/material.dart';

import 'api.dart';
import 'state.dart';
import 'theme.dart';
import 'update_util.dart';

/// 安装 / 卸载界面
///
/// 跟主程序共用同一套 Flutter 引擎和主题，动画完全一致：
/// 液态玻璃、页面切换、呼吸型光效（这里强制开启，没有开关）。
/// 配色不跟随软件设置，而是跟随系统深浅色。
class SetupApp extends StatefulWidget {
  final bool uninstall;

  /// 自动更新：不显示向导，直接按原安装目录静默覆盖升级
  final bool silent;

  /// 自动更新传入的原安装目录；为空时仍走推荐目录
  final String? initialDir;

  /// 自动更新传入的这次发布包时间；安装成功后写成本地更新基线
  final String? assetTime;
  const SetupApp({
    super.key,
    this.uninstall = false,
    this.silent = false,
    this.initialDir,
    this.assetTime,
  });

  @override
  State<SetupApp> createState() => _SetupAppState();
}

class _SetupAppState extends State<SetupApp> {
  bool _dark = false;
  bool _ready = false;

  /// 0 欢迎  1 选项  2 进度  3 完成
  int _step = 0;
  String _dir = 'C:\\Program Files\\QWGuard';

  /// 首次算出来的推荐路径，用来看当前是不是还被用户改过
  String _recDir = '';
  bool _desktopIcon = true;
  // 安装过程不再询问自启动；默认开启，装完就写开机启动项（用户可在设置里关）
  bool _autostart = true;
  bool _busy = false;
  double _prog = 0.0;
  String _phase = '准备中';
  String _file = '';
  String _hint = '';
  String _result = '';
  int _eggClicks = 0;

  /// 安装器标题连点 5 次：安卓 17 风格彩蛋 + 猜数字小游戏。
  void _eggTap() {
    _eggClicks++;
    if (_eggClicks < 5) return;
    _eggClicks = 0;
    showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (_) => const _EasterEggGame(),
    );
  }

  /// 上一步到底是成功还是失败。
  /// 以前没有这个字段，完成页不管结果如何都画绿勾 +「安装完成」，
  /// 失败原因只塞进正文小字里 —— 用户只看到那四个字，以为装好了。
  bool _ok = false;

  /// 卸载的两层确认
  bool _confirm1 = false;
  bool _confirm2 = false;

  /// 密码保护开启时，卸载前还要过这一关
  bool _needPwd = false;
  String _pwdErr = '';
  final TextEditingController _pwdCtrl = TextEditingController();

  @override
  void initState() {
    super.initState();
    _init();
  }

  @override
  void dispose() {
    _pwdCtrl.dispose();
    super.dispose();
  }

  Future<void> _init() async {
    // 卸载必须先拿管理员权限：安装目录的 ACL 默认只给 Administrators 删除权限，
    // 普通权限下删文件只会得到「拒绝访问」。
    if (widget.uninstall) {
      final e = Api.ensureElevated();
      final d = (e['data'] as Map?)?.cast<String, dynamic>();
      if (d?['relaunching'] == true) {
        // 提权实例已经拉起，这个普通权限的窗口必须退出，否则它自己也占着文件
        await Future.delayed(const Duration(milliseconds: 500));
        exit(0);
        return;
      }
      if (d?['elevated'] != true) {
        exit(0);
        return;
      }
    }
    final t = Api.systemTheme();
    final dark = t['success'] == true && t['data'] is Map
        ? (t['data']['dark'] == true)
        : false;
    String dir = _dir;
    final forced = widget.initialDir?.trim() ?? '';
    if (forced.isNotEmpty) {
      // 覆盖升级必须装回原位置，不能按“推荐盘符”另装一份
      dir = forced;
    } else {
      final rec = Api.recommendDir();
      if (rec['success'] == true && rec['data'] is Map) {
        final p = rec['data']['path']?.toString() ?? '';
        if (p.isNotEmpty) {
          // 推荐盘符 + 固定目录名
          final base = p.endsWith('\\') || p.endsWith('/')
              ? p
              : '$p${Platform.pathSeparator}';
          dir = '$base${widget.uninstall ? '' : 'QWGuard'}';
          if (widget.uninstall) {
            dir = p;
          }
        }
      }
    }
    if (!mounted) return;
    setState(() {
      _dark = dark;
      _dir = dir;
      _recDir = dir;
      _ready = true;
    });
    if (widget.silent && !widget.uninstall) {
      // 等这一帧把状态落下去再跑安装，避免在 initState 里同步 setState
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) _doInstall();
      });
    }
  }

  double get _progress => _step == 2 ? 1.0 : 0.0;

  /// 高级选项：自定义安装位置（主程序可以改；工具箱里的工具、运行库不允许改）
  Future<void> _pickDir() async {
    final ctrl = TextEditingController(text: _dir);
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('自定义安装位置'),
        content: TextField(
          controller: ctrl,
          decoration: const InputDecoration(
            hintText: r'例如 D:\QWGuard',
            border: OutlineInputBorder(),
            isDense: true,
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx, false),
            child: const Text('取消'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, true),
            child: const Text('确定'),
          ),
        ],
      ),
    );
    if (ok != true) return;
    final p = ctrl.text.trim();
    if (p.isEmpty) return;
    if (mounted) setState(() => _dir = p);
  }

  Future<void> _doInstall() async {
    setState(() {
      _busy = true;
      _step = 2;
      _hint = '正在复制文件…';
    });
    // 源目录 = 自己所在的目录（安装包就是个完整 Release 目录）
    final exe = Platform.resolvedExecutable;
    final src = File(exe).parent.path;
    // 静默分支与后台 isolate 都用同一个目标目录，提前取出来，避免作用域错位。
    final installDir = _dir;
    final pre = Api.installPrecheck(src);
    // 静默安装不在 UI 层拦截：install_run 会做 manifest 校验并给出明确错误，
    // 预检失败还停在窗口里只会让无人值守安装永远等不到结果。
    if (pre['success'] != true && !widget.silent) {
      setState(() {
        _busy = false;
        _step = 1;
        _hint = pre['message']?.toString() ?? '环境自检失败';
      });
      return;
    }
    // 静默安装没有界面可卡：直接在本 isolate 调 FFI，绕开 isolate 序列化，
    // 装完写结果并退出。这是自动更新唯一可靠的路径。
    if (widget.silent) {
      final r = Api.installRun(
        src,
        installDir,
        desktopIcon: _desktopIcon,
        autostart: _autostart,
      );
      final ok = r['success'] == true;
      if (ok) {
        try {
          final backend = Platform.environment['QWGUARD_RENDER'] ?? 'd3d12';
          File('$installDir${Platform.pathSeparator}render-backend.txt')
              .writeAsStringSync(backend);
        } catch (_) {}
        await UpdateUtil.writeInstallBaseline(widget.assetTime);
      }
      try {
        File(
          '${Directory.systemTemp.path}${Platform.pathSeparator}qw_update_result.txt',
        ).writeAsStringSync('${ok ? 'OK' : 'FAIL'}: ${r['message'] ?? ''}');
      } catch (_) {}
      await Future.delayed(const Duration(milliseconds: 600));
      exit(ok ? 0 : 1);
    }

    // 解压 + 校验 170MB 是纯 CPU/磁盘活，直接在 UI isolate 里调 FFI 会把消息循环堵死，
    // Windows 就给窗口挂上「未响应」。丢到后台 isolate，进度动画继续跑。
    _prog = 0;
    _phase = '正在校验安装文件';
    // 每 80ms 读一次 Rust 侧的进度。Rust 给的是跨阶段单调递增的 overall，
    // 校验和写入不会再各跑一遍进度条。
    final timer = Timer.periodic(const Duration(milliseconds: 80), (_) {
      final p = Api.installProgress();
      if (!mounted) return;
      if (p['success'] == true && p['data'] is Map) {
        final d = p['data'] as Map;
        final overall = (d['progress'] as num?)?.toDouble();
        final total = (d['total'] as num?)?.toDouble() ?? 0;
        final copied = (d['copied'] as num?)?.toDouble() ?? 0;
        final next = overall != null
            ? overall
            : (total <= 0 ? 0.0 : (copied / total).clamp(0.0, 1.0));
        setState(() {
          // 只增不减：并发复制完成顺序乱、阶段切换时都不会倒退
          _prog = next.clamp(_prog, 1.0);
          _phase = d['phase']?.toString() ?? _phase;
          _file = d['file']?.toString() ?? '';
        });
      }
    });
    // Isolate.run 会序列化闭包；不能让它捕获 State（内部有动画/绘制对象）。
    final desktopIcon = _desktopIcon;
    final autostart = _autostart;
    Map<String, dynamic> r;
    final rp = ReceivePort();
    try {
      // Isolate.run 仍会把闭包的上下文一起序列化；在 Flutter 里闭包很容易
      // 间接带上 State / FocusNode。改成顶层函数 + 显式消息，只传字符串和 bool。
      await Isolate.spawn<List<Object?>>(_installEntry, [
        rp.sendPort,
        src,
        installDir,
        desktopIcon,
        autostart,
      ]);
      final msg = await rp.first;
      r = (msg as Map).cast<String, dynamic>();
    } finally {
      rp.close();
      timer.cancel();
    }
    final ok = r['success'] == true;
    setState(() {
      _busy = false;
      _step = 3;
      _ok = ok;
      _prog = ok ? 1.0 : _prog;
      _result = ok
          ? '已写入 ${r['data']?['copied'] ?? 0} 个文件'
          : (r['message']?.toString() ?? '安装失败');
    });
    if (ok && !widget.uninstall) {
      // qw_setup 探测出的后端通过环境变量传进来：落到安装目录，
      // 之后从快捷方式冷启动也能读到同一份降级结果。
      try {
        final backend = Platform.environment['QWGUARD_RENDER'] ?? 'd3d12';
        File('$installDir${Platform.pathSeparator}render-backend.txt')
            .writeAsStringSync(backend);
      } catch (_) {}
      // 无论手动装还是静默升级，成功后都把这次包的发布时间记下来。
      // 下次同版本重发时，发布时间晚于这个基线才会再次升级。
      await UpdateUtil.writeInstallBaseline(widget.assetTime);
      // 完成页停留 1.2 秒让用户看到结果，然后自动拉起主程序。
      if (!widget.silent && mounted) {
        await Future.delayed(const Duration(milliseconds: 1200));
        if (mounted && _step == 3 && _ok) {
          final err = await _launchInstalled();
          if (err == null) {
            exit(0);
          } else if (mounted) {
            setState(() => _result = err);
          }
        }
      }
    }
    if (widget.silent) {
      // 静默升级没有界面可看，失败原因写到临时文件，方便排查
      try {
        File(
          '${Directory.systemTemp.path}${Platform.pathSeparator}qw_update_result.txt',
        ).writeAsStringSync('${ok ? 'OK' : 'FAIL'}: $_result');
      } catch (_) {}
      await Future.delayed(const Duration(milliseconds: 600));
      exit(ok ? 0 : 1);
    }
  }

  /// 点「确认卸载」后先查密码状态：开了密码保护就先弹输入页
  Future<void> _beforeUninstall() async {
    final st = Api.passwordState();
    final has =
        st['success'] == true &&
        st['data'] is Map &&
        (st['data'] as Map)['has_password'] == true;
    if (!has) {
      await _doUninstall();
      return;
    }
    setState(() {
      _needPwd = true;
      _pwdErr = '';
    });
  }

  Future<void> _submitPwd() async {
    final r = Api.passwordVerify(_pwdCtrl.text);
    if (r['success'] == true) {
      setState(() => _needPwd = false);
      await _doUninstall(pwd: _pwdCtrl.text);
    } else {
      setState(() => _pwdErr = r['message']?.toString() ?? '密码错误');
    }
  }

  Future<void> _doUninstall({String pwd = ''}) async {
    setState(() {
      _busy = true;
      _step = 2;
      _hint = '正在清理…';
    });
    final appDir = File(Platform.resolvedExecutable).parent.path;
    final r = Api.uninstallRun(appDir, pwd: pwd);
    final ok = r['success'] == true;
    setState(() {
      _busy = false;
      _step = 3;
      _ok = ok;
      _result = ok ? '保护已取消，安装目录与注册表已清理' : (r['message']?.toString() ?? '卸载失败');
    });
  }

  @override
  Widget build(BuildContext context) {
    // 必须用 AppTheme，不能裸 ThemeData.light()：
    // 裸的没设 fontFamily，Flutter 默认 Roboto，中文全走系统回退字体，
    // 「包」这种带「巳」的字会被画得口不封、末笔竖折走形。
    // AppTheme 里 fontFamily 是 Microsoft YaHei，字形正常。
    final theme = _dark ? AppTheme.dark() : AppTheme.light();
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      theme: theme,
      home: Scaffold(
        // 这里是安装器自己的窗口。_setupWindow() 里没给 WindowOptions 设不透明底，
        // Scaffold 再写 transparent，整个向导就会透出桌面。必须自己画底色。
        backgroundColor: _dark
            ? const Color(0xFF14171D)
            : const Color(0xFFF4F7FB),
        body: _ready
            ? _body()
            : const Center(child: CircularProgressIndicator()),
      ),
    );
  }

  Widget _body() {
    final accent = widget.uninstall
        ? const Color(0xFFFF6B6B)
        : const Color(0xFF2F7BFF);
    final brightness = _dark ? Brightness.dark : Brightness.light;

    return Stack(
      children: [
        Positioned.fill(
          child: DecoratedBox(decoration: AppTheme.background(brightness)),
        ),
        // 呼吸光效：安装/卸载强制开启
        Positioned(
          top: -140,
          right: -120,
          child: BreathingGlow(color: accent, size: 460, forceOn: true),
        ),
        Positioned(
          bottom: -180,
          left: -140,
          child: BreathingGlow(
            color: accent.withOpacity(0.7),
            size: 520,
            forceOn: true,
          ),
        ),
        Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 520),
            child: LiquidGlass(
              radius: 28,
              forceGlass: true,
              padding: const EdgeInsets.all(30),
              child: AnimatedSwitcher(
                duration: const Duration(milliseconds: 320),
                switchInCurve: Ui.spring,
                child: KeyedSubtree(
                  key: ValueKey('$_step-${widget.uninstall}-$_confirm2'),
                  child: _content(accent),
                ),
              ),
            ),
          ),
        ),
      ],
    );
  }

  Widget _content(Color accent) {
    if (widget.uninstall) {
      if (_needPwd) return _uninstallPassword(accent);
      if (!_confirm1) return _uninstallConfirm1(accent);
      if (!_confirm2) return _uninstallConfirm2(accent);
    }
    switch (_step) {
      case 0:
        return _welcome(accent);
      case 1:
        return _options(accent);
      case 2:
        return _progressView(accent);
      default:
        return _done(accent);
    }
  }

  // ---------- 安装 ----------

  Widget _welcome(Color accent) {
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        GestureDetector(
          onTap: _eggTap,
          behavior: HitTestBehavior.opaque,
          child: Row(
            children: [
              Container(
                width: 46,
                height: 46,
                decoration: BoxDecoration(
                  shape: BoxShape.circle,
                  gradient: LinearGradient(
                    colors: [accent.withOpacity(0.9), accent],
                  ),
                ),
                child: const Icon(
                  Icons.shield_rounded,
                  color: Colors.white,
                  size: 24,
                ),
              ),
              const SizedBox(width: 14),
              const Text(
                'QW 安全电脑管家',
                style: TextStyle(fontSize: 21, fontWeight: FontWeight.w700),
              ),
            ],
          ),
        ),
        const SizedBox(height: 18),
        const Text(
          '安装程序会把这套安全管家装到你的电脑上：硬件检测、垃圾清理、病毒查杀、隔离库和一整套小工具。',
          style: TextStyle(fontSize: 13.5, height: 1.6),
        ),
        const SizedBox(height: 10),
        const Text(
          '装完之后原来的解压目录可以删掉，程序会独立运行。',
          style: TextStyle(fontSize: 12.5, height: 1.6),
        ),
        const SizedBox(height: 26),
        Row(
          mainAxisAlignment: MainAxisAlignment.end,
          children: [
            TextButton(onPressed: () => exit(0), child: const Text('取消')),
            const SizedBox(width: 8),
            LiquidButton(
              text: '下一步',
              icon: Icons.arrow_forward_rounded,
              onTap: () => setState(() => _step = 1),
            ),
          ],
        ),
      ],
    );
  }

  Widget _options(Color accent) {
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        const Text(
          '安装选项',
          style: TextStyle(fontSize: 19, fontWeight: FontWeight.w700),
        ),
        const SizedBox(height: 16),
        const Text(
          '安装位置',
          style: TextStyle(fontSize: 13, fontWeight: FontWeight.w600),
        ),
        const SizedBox(height: 8),
        InkWell(
          borderRadius: BorderRadius.circular(12),
          onTap: _busy ? null : _pickDir,
          child: Container(
            padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
            decoration: BoxDecoration(
              borderRadius: BorderRadius.circular(12),
              color: _dark
                  ? Colors.white.withOpacity(0.07)
                  : Colors.black.withOpacity(0.04),
            ),
            child: Row(
              children: [
                const Icon(Icons.folder_rounded, size: 18),
                const SizedBox(width: 10),
                Expanded(
                  child: Text(_dir, style: const TextStyle(fontSize: 12.5)),
                ),
                Text(
                  _dir == _recDir ? '推荐' : '自定义',
                  style: TextStyle(fontSize: 11, color: accent),
                ),
                const SizedBox(width: 8),
                Text('更改', style: TextStyle(fontSize: 11.5, color: accent)),
              ],
            ),
          ),
        ),
        const SizedBox(height: 6),
        Text(
          '高级选项：点上面的路径可以自定义安装位置，默认装系统盘的程序目录。',
          style: TextStyle(
            fontSize: 11,
            color: _dark ? Colors.white38 : Colors.black45,
          ),
        ),
        const SizedBox(height: 18),
        _check(
          '创建桌面快捷方式',
          _desktopIcon,
          (v) => setState(() => _desktopIcon = v),
        ),
        if (_hint.isNotEmpty) ...[
          const SizedBox(height: 10),
          Text(
            _hint,
            style: TextStyle(fontSize: 11.5, color: Colors.redAccent),
          ),
        ],
        const SizedBox(height: 22),
        Row(
          mainAxisAlignment: MainAxisAlignment.end,
          children: [
            TextButton(
              onPressed: _busy ? null : () => setState(() => _step = 0),
              child: const Text('上一步'),
            ),
            const SizedBox(width: 8),
            LiquidButton(
              text: '开始安装',
              icon: Icons.download_rounded,
              onTap: _busy ? null : _doInstall,
            ),
          ],
        ),
      ],
    );
  }

  Widget _progressView(Color accent) {
    final pct = (_prog * 100).clamp(0, 100).toStringAsFixed(0);
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: [
            Text(
              widget.uninstall ? '正在卸载' : '正在安装',
              style: const TextStyle(fontSize: 15, fontWeight: FontWeight.w700),
            ),
            const Spacer(),
            Text(
              '$pct%',
              style: TextStyle(
                fontSize: 16,
                fontWeight: FontWeight.w800,
                color: accent,
              ),
            ),
          ],
        ),
        const SizedBox(height: 14),
        _GlowProgress(value: _prog, color: accent),
        const SizedBox(height: 12),
        Row(
          children: [
            Icon(
              widget.uninstall
                  ? Icons.folder_delete_outlined
                  : Icons.folder_open_rounded,
              size: 13,
              color: _dark ? Colors.white54 : Colors.black45,
            ),
            const SizedBox(width: 6),
            Expanded(
              child: Text(
                '${widget.uninstall ? '卸载目录' : '安装目录'}：$_dir',
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: TextStyle(
                  fontSize: 11,
                  color: _dark ? Colors.white60 : Colors.black54,
                ),
              ),
            ),
          ],
        ),
        const SizedBox(height: 6),
        Text(
          _phase,
          style: TextStyle(
            fontSize: 12.5,
            color: _dark ? Colors.white70 : Colors.black54,
          ),
        ),
        if (_file.isNotEmpty)
          Padding(
            padding: const EdgeInsets.only(top: 3),
            child: Text(
              '正在处理：$_file',
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                fontSize: 10.5,
                color: _dark ? Colors.white38 : Colors.black38,
              ),
            ),
          ),
        const SizedBox(height: 4),
        Text(
          '这段时间请不要关闭窗口',
          style: TextStyle(
            fontSize: 11,
            color: _dark ? Colors.white38 : Colors.black45,
          ),
        ),
      ],
    );
  }

  /// 找安装目录里真实存在的主程序并拉起。返回 null 表示成功，否则返回错误文案。
  Future<String?> _launchInstalled() async {
    String? exe;
    for (final name in ['QWGuard.exe', 'system_toolbox.exe']) {
      final f = File('$_dir\\$name');
      if (f.existsSync()) {
        exe = f.path;
        break;
      }
    }
    if (exe == null) {
      final dir = Directory(_dir);
      if (dir.existsSync()) {
        for (final f in dir.listSync()) {
          final n = f.path.toLowerCase();
          if (f is File &&
              n.endsWith('.exe') &&
              !n.contains('setup') &&
              !n.contains('uninstall')) {
            exe = f.path;
            break;
          }
        }
      }
    }
    if (exe == null) return '安装目录里找不到主程序 exe：$_dir';
    try {
      await Process.start(
        exe,
        const [],
        workingDirectory: _dir,
        mode: ProcessStartMode.detached,
      );
      return null;
    } catch (e) {
      return '启动失败：$e';
    }
  }

  Widget _done(Color accent) {
    // 成不成功必须一眼看出来：失败是红叉 +「安装失败」，不是绿勾 +「安装完成」。
    // 之前不管结果都画绿勾，用户装坏了也以为装好了。
    final failed = !_ok;
    final color = failed ? const Color(0xFFE5484D) : accent;
    final title = failed
        ? (widget.uninstall ? '卸载失败' : '安装失败')
        : (widget.uninstall ? '卸载完成' : '安装完成');

    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: [
            Icon(
              failed ? Icons.error_rounded : Icons.check_circle_rounded,
              color: color,
              size: 26,
            ),
            const SizedBox(width: 10),
            Text(
              title,
              style: const TextStyle(fontSize: 19, fontWeight: FontWeight.w700),
            ),
          ],
        ),
        const SizedBox(height: 14),
        Text(_result, style: const TextStyle(fontSize: 13, height: 1.6)),
        const SizedBox(height: 24),
        Align(
          alignment: Alignment.centerRight,
          child: failed
              // 失败就给「返回重试」，不给「立即启动」——
              // 装坏了还让人去启动，等于把人往坑里推
              ? LiquidButton(
                  text: '返回重试',
                  icon: Icons.refresh_rounded,
                  onTap: () => setState(() {
                    _step = 1;
                    _result = '';
                  }),
                )
              : LiquidButton(
                  text: widget.uninstall ? '关闭' : '立即启动',
                  icon: widget.uninstall
                      ? Icons.close_rounded
                      : Icons.play_arrow_rounded,
                  onTap: () async {
                    if (widget.uninstall) {
                      exit(0);
                    }
                    final err = await _launchInstalled();
                    if (err != null) {
                      setState(() => _result = err);
                      return;
                    }
                    exit(0);
                  },
                ),
        ),
      ],
    );
  }

  // ---------- 卸载 ----------

  Widget _uninstallConfirm1(Color accent) {
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: [
            Icon(Icons.delete_outline_rounded, color: accent, size: 24),
            const SizedBox(width: 10),
            const Text(
              '确定要卸载吗？',
              style: TextStyle(fontSize: 19, fontWeight: FontWeight.w700),
            ),
          ],
        ),
        const SizedBox(height: 16),
        const Text(
          '卸载会把这套安全管家从电脑上移除，安装目录、配置和快捷方式都会清掉。',
          style: TextStyle(fontSize: 13, height: 1.6),
        ),
        const SizedBox(height: 24),
        Row(
          mainAxisAlignment: MainAxisAlignment.end,
          children: [
            TextButton(onPressed: () => exit(0), child: const Text('取消')),
            const SizedBox(width: 8),
            LiquidButton(
              text: '继续',
              icon: Icons.arrow_forward_rounded,
              onTap: () => setState(() => _confirm1 = true),
            ),
          ],
        ),
      ],
    );
  }

  Widget _uninstallPassword(Color accent) {
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: [
            Icon(Icons.lock_rounded, color: accent, size: 24),
            const SizedBox(width: 10),
            const Text(
              '卸载需要密码',
              style: TextStyle(fontSize: 19, fontWeight: FontWeight.w700),
            ),
          ],
        ),
        const SizedBox(height: 16),
        const Text(
          '你已经开启了密码保护。请输入密码，验证通过后才会继续卸载。',
          style: TextStyle(fontSize: 13, height: 1.6),
        ),
        const SizedBox(height: 16),
        TextField(
          controller: _pwdCtrl,
          autofocus: true,
          obscureText: true,
          onSubmitted: (_) => _submitPwd(),
          decoration: InputDecoration(
            hintText: '输入密码',
            errorText: _pwdErr.isEmpty ? null : _pwdErr,
          ),
        ),
        const SizedBox(height: 20),
        Row(
          mainAxisAlignment: MainAxisAlignment.end,
          children: [
            TextButton(onPressed: () => exit(0), child: const Text('取消')),
            const SizedBox(width: 8),
            LiquidButton(
              text: '验证并卸载',
              icon: Icons.lock_open_rounded,
              onTap: _submitPwd,
            ),
          ],
        ),
      ],
    );
  }

  Widget _uninstallConfirm2(Color accent) {
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: [
            Icon(Icons.warning_amber_rounded, color: accent, size: 26),
            const SizedBox(width: 10),
            const Text(
              '再确认一次',
              style: TextStyle(fontSize: 19, fontWeight: FontWeight.w700),
            ),
          ],
        ),
        const SizedBox(height: 16),
        const Text(
          '卸载之后，这台电脑将处于危险环境之中，实时防护、病毒查杀和垃圾清理都会一并取消，不会再有人替你盯着。',
          style: TextStyle(
            fontSize: 13.5,
            height: 1.7,
            fontWeight: FontWeight.w600,
          ),
        ),
        const SizedBox(height: 10),
        const Text(
          '要是只是暂时不想用，把窗口关掉就行，不必卸载。',
          style: TextStyle(fontSize: 12, height: 1.6),
        ),
        const SizedBox(height: 24),
        Row(
          mainAxisAlignment: MainAxisAlignment.end,
          children: [
            TextButton(
              onPressed: () => setState(() => _confirm1 = false),
              child: const Text('我再想想'),
            ),
            const SizedBox(width: 8),
            LiquidButton(
              text: '确认卸载',
              icon: Icons.delete_forever_rounded,
              primary: false,
              onTap: _beforeUninstall,
            ),
          ],
        ),
      ],
    );
  }

  Widget _check(String label, bool value, ValueChanged<bool> onChanged) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 4),
      child: Row(
        children: [
          Checkbox(
            value: value,
            onChanged: (v) => onChanged(v ?? false),
            visualDensity: VisualDensity.compact,
          ),
          Expanded(child: Text(label, style: const TextStyle(fontSize: 12.5))),
        ],
      ),
    );
  }
}

/// 带光效的进度条：底色玻璃槽 + 已写入部分的渐变 + 一道循环扫过的高光
class _GlowProgress extends StatefulWidget {
  final double value;
  final Color color;
  const _GlowProgress({required this.value, required this.color});
  @override
  State<_GlowProgress> createState() => _GlowProgressState();
}

class _GlowProgressState extends State<_GlowProgress>
    with SingleTickerProviderStateMixin {
  late final AnimationController _c = AnimationController(
    vsync: this,
    duration: const Duration(milliseconds: 2200),
  )..repeat();

  @override
  void dispose() {
    _c.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final dark = Theme.of(context).brightness == Brightness.dark;
    return SizedBox(
      height: 12,
      width: double.infinity,
      child: AnimatedBuilder(
        animation: _c,
        builder: (_, __) => CustomPaint(
          painter: _GlowBarPainter(
            value: widget.value.clamp(0.0, 1.0),
            color: widget.color,
            t: _c.value,
            dark: dark,
          ),
        ),
      ),
    );
  }
}

class _GlowBarPainter extends CustomPainter {
  final double value;
  final Color color;
  final double t;
  final bool dark;
  _GlowBarPainter({
    required this.value,
    required this.color,
    required this.t,
    required this.dark,
  });

  @override
  void paint(Canvas canvas, Size size) {
    final r = RRect.fromRectAndRadius(
      Offset.zero & size,
      const Radius.circular(6),
    );
    // 槽：半透明，能透出背后的玻璃
    canvas.drawRRect(
      r,
      Paint()
        ..color = dark
            ? Colors.white.withOpacity(0.10)
            : Colors.black.withOpacity(0.08),
    );
    if (value <= 0) return;
    final w = size.width * value;
    final fill = RRect.fromRectAndRadius(
      Rect.fromLTWH(0, 0, w, size.height),
      const Radius.circular(6),
    );
    canvas.save();
    canvas.clipRRect(fill);
    final g = LinearGradient(
      colors: [color.withOpacity(0.65), color, color.withOpacity(0.75)],
      begin: Alignment.centerLeft,
      end: Alignment.centerRight,
    ).createShader(Offset.zero & size);
    canvas.drawRRect(fill, Paint()..shader = g);
    // 循环扫光：一条 60px 宽的斜向白光，只在已写入的区间里走
    final bandX = -80 + (size.width + 160) * t;
    final band = Paint()
      ..shader = LinearGradient(
        colors: [
          Colors.white.withOpacity(0.0),
          Colors.white.withOpacity(0.55),
          Colors.white.withOpacity(0.0),
        ],
      ).createShader(Rect.fromLTWH(bandX, 0, 60, size.height))
      ..blendMode = BlendMode.plus;
    canvas.drawRect(Rect.fromLTWH(bandX, 0, 60, size.height), band);
    canvas.restore();
    // Windows 11 那种“光从左边一路推进去”的感觉：
    // 三道小光条在已写入区间里循环流动，前缘再聚一团焦光。
    for (var i = 0; i < 3; i++) {
      final p = ((t * 1.15 + i / 3) % 1.0);
      final x = p * w;
      final streak = Paint()
        ..blendMode = BlendMode.plus
        ..shader = LinearGradient(
          colors: [
            Colors.white.withOpacity(0),
            Colors.white.withOpacity(0.38),
            Colors.white.withOpacity(0),
          ],
        ).createShader(Rect.fromLTWH(x - 18, 0, 36, size.height));
      canvas.drawRect(Rect.fromLTWH(x - 18, 1, 36, size.height - 2), streak);
    }
    // 光线折射：贴着填充边缘的红/青色散，1px 就够，多了就脏
    canvas.drawLine(
      Offset(0.5, 2),
      Offset(0.5, size.height - 2),
      Paint()
        ..color = const Color(0xFFFF5A5A).withOpacity(0.35)
        ..blendMode = BlendMode.plus,
    );
    canvas.drawLine(
      Offset(w - 1, 2),
      Offset(w - 1, size.height - 2),
      Paint()
        ..color = const Color(0xFF5AD8FF).withOpacity(0.35)
        ..blendMode = BlendMode.plus,
    );
    // 光线聚中：前缘一团白热光核
    if (value < 0.995) {
      final focus = Offset(w - 1, size.height / 2);
      canvas.drawCircle(
        focus,
        15,
        Paint()
          ..blendMode = BlendMode.plus
          ..shader = RadialGradient(
            colors: [
              Colors.white.withOpacity(0.55),
              color.withOpacity(0.18),
              Colors.transparent,
            ],
          ).createShader(Rect.fromCircle(center: focus, radius: 15)),
      );
      canvas.drawCircle(
        focus,
        2.6,
        Paint()..color = Colors.white.withOpacity(0.9),
      );
    }
  }

  @override
  bool shouldRepaint(covariant _GlowBarPainter old) =>
      old.value != value ||
      old.t != t ||
      old.color != color ||
      old.dark != dark;
}

/// 顶层入口：只接收可发送的基本类型，避免闭包捕获 UI 对象。
void _installEntry(List<Object?> args) {
  final port = args[0] as SendPort;
  try {
    final r = Api.installRun(
      args[1] as String,
      args[2] as String,
      desktopIcon: args[3] as bool,
      autostart: args[4] as bool,
    );
    port.send(r);
  } catch (e) {
    port.send(<String, dynamic>{'success': false, 'message': '安装失败：$e'});
  }
}

/// 安装器 5 连点彩蛋：猜 1~100，5 次机会。
class _EasterEggGame extends StatefulWidget {
  const _EasterEggGame();

  @override
  State<_EasterEggGame> createState() => _EasterEggGameState();
}

class _EasterEggGameState extends State<_EasterEggGame> {
  late int _target = DateTime.now().microsecondsSinceEpoch.abs() % 100 + 1;
  final _input = TextEditingController();
  String _tip = '想个 1~100 的数，看看你几次能猜中。';
  int _left = 5;

  @override
  void dispose() {
    _input.dispose();
    super.dispose();
  }

  void _guess() {
    final n = int.tryParse(_input.text.trim());
    if (n == null || n < 1 || n > 100) {
      setState(() => _tip = '请输入 1~100 的整数。');
      return;
    }
    if (n == _target) {
      setState(() => _tip = '中了！彩蛋归你：QW 永远不偷看你的文件。');
      return;
    }
    _left--;
    if (_left <= 0) {
      setState(() => _tip = '机会用完啦，答案是 $_target。再来一次？');
      _left = 5;
      _target = DateTime.now().microsecondsSinceEpoch.abs() % 100 + 1;
      return;
    }
    setState(() => _tip = n < _target ? '小了，还剩 $_left 次。' : '大了，还剩 $_left 次。');
    _input.clear();
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: const Text('QW 彩蛋 · 猜数字'),
      content: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(_tip),
          const SizedBox(height: 12),
          TextField(
            controller: _input,
            autofocus: true,
            keyboardType: TextInputType.number,
            decoration: const InputDecoration(hintText: '1~100'),
            onSubmitted: (_) => _guess(),
          ),
        ],
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('关闭'),
        ),
        FilledButton(onPressed: _guess, child: const Text('猜')),
      ],
    );
  }
}
