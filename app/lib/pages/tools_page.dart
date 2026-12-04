part of '../pages.dart';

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
  static const List<(String, IconData, String)> _tools = [
    ('启动项管理', Icons.toggle_on_rounded, '查看和管理开机启动的程序'),
    ('进程管理', Icons.bar_chart_rounded, '看谁在吃 CPU 和内存'),
    ('网络诊断', Icons.wifi_rounded, '测连通性、看端口占用'),
    ('磁盘分析', Icons.pie_chart_rounded, '哪些目录最占地方'),
    ('文件粉碎机', Icons.delete_forever_rounded, '先解除占用，再三遍覆写'),
    ('注册表清理', Icons.settings_rounded, '清无效项，动手前先备份'),
    ('去除快捷方式小箭头', Icons.shortcut_rounded, '可逆，再点一次恢复'),
    ('显示文件后缀', Icons.text_fields_rounded, '可逆，再点一次隐藏'),
    ('环境自检', Icons.verified_rounded, '检查本机环境是否完整'),
    ('运行库补全', Icons.build_circle_rounded, '检测并补齐 VC++ / DirectX 组件'),
    ('硬件实时监控', Icons.monitor_heart_rounded, 'CPU/GPU 温度、频率、负载曲线'),
    ('磁盘健康', Icons.health_and_safety_rounded, 'SMART 健康度、通电时间、寿命'),
    ('时间同步', Icons.schedule_rounded, '查 NTP 状态，立即校时'),
    ('端口占用', Icons.lan_rounded, '查看本机监听的 TCP/UDP 端口'),
    ('Hosts 编辑', Icons.edit_note_rounded, '可视化编辑 Hosts，保存后刷新 DNS'),
    ('网速测试', Icons.speed_rounded, '下载测速，显示实际 Mbps'),
    ('电池报告', Icons.battery_charging_full_rounded, '生成并打开 Windows 电池报告'),
  ];

  @override
  void dispose() {
    _search.dispose();
    super.dispose();
  }

  List<(String, IconData, String)> get _filtered {
    if (_kw.trim().isEmpty) return _tools;
    final k = _kw.trim().toLowerCase();
    return _tools
        .where(
          (t) =>
              t.$1.toLowerCase().contains(k) || t.$3.toLowerCase().contains(k),
        )
        .toList();
  }

  void _toast(BuildContext context, String msg) {
    if (msg.isEmpty) return;
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(msg)));
  }

  Future<void> _run(BuildContext context, String name) async {
    switch (name) {
      case '去除快捷方式小箭头':
        final on = await showDialog<bool>(
          context: context,
          builder: (ctx) => AlertDialog(
            title: const Text('QW 安全电脑管家 · 快捷方式小箭头'),
            content: const Text('去掉桌面快捷方式左下角的小箭头，随时可以恢复系统默认。'),
            actions: [
              TextButton(
                onPressed: () => Navigator.pop(ctx, false),
                child: const Text('恢复默认'),
              ),
              FilledButton(
                onPressed: () => Navigator.pop(ctx, true),
                child: const Text('去掉箭头'),
              ),
            ],
          ),
        );
        if (on == null || !context.mounted) return;
        // 密码框放在选择之后、真正写入之前，避免用户犹豫超过授权窗口
        if (!await strictAuth(context, '使用去除快捷方式小箭头')) return;
        final r = Api.shortcutArrow(on);
        _toast(context, r['message']?.toString() ?? '');
        break;
      case '显示文件后缀':
        final show = await showDialog<bool>(
          context: context,
          builder: (ctx) => AlertDialog(
            title: const Text('QW 安全电脑管家 · 文件后缀显示'),
            content: const Text('让资源管理器把所有文件的扩展名都显示出来，随时可以恢复隐藏。'),
            actions: [
              TextButton(
                onPressed: () => Navigator.pop(ctx, false),
                child: const Text('恢复隐藏'),
              ),
              FilledButton(
                onPressed: () => Navigator.pop(ctx, true),
                child: const Text('显示全部'),
              ),
            ],
          ),
        );
        if (show == null || !context.mounted) return;
        if (!await strictAuth(context, '使用显示文件后缀')) return;
        final r = Api.fileExtShow(show);
        _toast(context, r['message']?.toString() ?? '');
        break;
      case '文件粉碎机':
        await _shredder(context);
        break;
      case '启动项管理':
        await _startupManager(context);
        break;
      case '进程管理':
        await _processManager(context);
        break;
      case '网络诊断':
        await _networkDiag(context);
        break;
      case '磁盘分析':
        await _diskAnalyzer(context);
        break;
      case '注册表清理':
        await _registryCleaner(context);
        break;
      case '环境自检':
        final r = Api.envCheck();
        _toast(
          context,
          r['success'] == true
              ? (r['data']['ok'] == true
                  ? '环境正常'
                  : '环境异常：${(r['data']['issues'] as List?)?.join('、') ?? ''}')
              : (r['message']?.toString() ?? '自检失败'),
        );
        break;
      case '运行库补全':
        await _runtime(context);
        break;
      case '硬件实时监控':
        await _liveHardware(context);
        break;
      case '磁盘健康':
        await _diskHealth(context);
        break;
      case '时间同步':
        await _timeSync(context);
        break;
      case '端口占用':
        await _portViewer(context);
        break;
      case 'Hosts 编辑':
        await _hostsEditor(context);
        break;
      case '网速测试':
        await _speedTest(context);
        break;
      case '电池报告':
        await _batteryReport(context);
        break;
      default:
        _toast(context, 'QW 安全电脑管家 · $name 正在接入');
    }
  }

  Future<void> _shredder(BuildContext context) async {
    final ctrl = TextEditingController();
    final go = await showDialog<bool>(
      context: context,
      builder: (ctx) => QDialog(
        icon: Icons.delete_forever_rounded,
        title: 'QW 安全电脑管家 · 文件粉碎机',
        body: '把要粉碎的文件或文件夹路径粘进来，一行一个。\n'
            '会先尝试解除占用，再三遍覆写（0x00 / 0xFF / 伪随机），最后删除。',
        okText: '下一步',
        cancelText: '取消',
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
              decoration: const InputDecoration(
                hintText: '一行一个路径，也可以直接把文件 / 文件夹拖进来',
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
        title: '不可恢复',
        body: '粉碎会覆写文件内容，之后难以通过数据恢复还原。\n\n'
            '确定粉碎这 ${paths.length} 项吗？',
        okText: '确定',
        cancelText: '取消',
      ),
    );
    if (sure != true || !context.mounted) return;
    if (!await strictAuth(context, '使用文件粉碎机')) return;

    final r = Api.shredderRun(paths);
    _toast(
      context,
      r['success'] == true
          ? '已粉碎 ${r['data']['files']} 个文件，释放 ${fmtBytes((r['data']['bytes'] as num?) ?? 0)}'
          : (r['message']?.toString() ?? '粉碎失败'),
    );
  }

  /// 运行库失败时只说真实退出码和日志，不再写“多半是没给管理员权限”这种猜测。
  String _runtimeFailText(dynamic code, String logPath) {
    final c = code is num ? code.toInt() : null;
    final hint = switch (c) {
      1223 => 'UAC 被取消或未允许。请重新点击“开始修复”，并在弹窗中选择“是”。',
      5 => '系统返回拒绝访问。具体被拦的文件或工具见日志。',
      -1 => '工具超时或被外部结束。看日志最后一行是哪个工具卡住。',
      null => '工具没有回传退出码。看日志最后一行。',
      _ => '工具返回该退出码，请查看日志定位原因。',
    };
    final log = logPath.trim().isEmpty
        ? '日志路径没拿到，可在安装目录 runtime 下找最新日志。'
        : '日志：$logPath';
    return '流程跑完了，退出码 ${c ?? '未知'}。\n$hint\n$log';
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
          child: const ScanFx(
            stage: '正在扫描运行库',
            detail: '核对 VC++ 运行时可再发行包 / DirectX 组件',
            size: 168,
          ),
        ),
      ),
    );
    final scan = await Isolate.run(() => Api.runtimeScan());
    if (context.mounted) Navigator.of(context, rootNavigator: true).pop();
    await overlay;
    if (scan['success'] != true) {
      _toast(context, scan['message']?.toString() ?? '扫描失败');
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

    final tr = await Isolate.run(() => Api.runtimeTools());
    final tdata =
        (tr['data'] as Map?)?.cast<String, dynamic>() ?? <String, dynamic>{};
    final vcInfo = (tdata['vcredist'] as Map?)?.cast<String, dynamic>();
    final dxInfo = (tdata['dxrepair'] as Map?)?.cast<String, dynamic>();

    final buf = StringBuffer();
    for (final it in items) {
      buf.writeln('${it['ok'] == true ? '[有]' : '[缺]'}  ${it['name']}');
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
        ? 'DirectX Repair 清单比对：数据包不在，跳过这一重'
        : (dxCnt == 0
            ? 'DirectX Repair 清单比对：组件齐全'
            : 'DirectX Repair 清单比对：缺 $dxCnt 个（32 位 ${dx32.length} / 64 位 ${dx64.length}）');

    final body = '本机情况：\n$buf\n'
        '${missing.isEmpty ? '一项都不缺。' : '缺 ${missing.length} 项：${missing.join('、')}'}\n\n'
        '$dxLine\n\n'
        '内置修复组件：随包自带，${(vcInfo?['verified'] == true && dxInfo?['verified'] == true) ? '校验通过' : '校验中'}，'
        '缺什么补什么，不重复安装。';

    final go = await showDialog<bool>(
      context: context,
      builder: (ctx) => QDialog(
        icon: Icons.build_circle_rounded,
        title: 'QW 安全电脑管家 · 运行库补全',
        body: body,
        okText: '开始修复',
        cancelText: '先不修',
        onOk: () => Navigator.of(ctx).pop(true),
      ),
    );
    if (go != true || !context.mounted) return;
    if (!await strictAuth(context, '使用运行库补全')) return;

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
        _toast(context, started['message']?.toString() ?? '启动失败');
      }
      return;
    }
    if (!context.mounted) return;
    final logPath =
        ((started['data'] as Map?)?.cast<String, dynamic>()['log'] ?? '')
            .toString();

    await showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (ctx) {
        Timer? timer;
        var stage = '正在准备…';
        var tail = '';
        var done = false;
        var good = false;
        dynamic code;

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
              code = d['exit_code'];
              if (!ctx2.mounted) return;
              setSt(() {
                if (running) {
                  stage = tool.isEmpty ? '正在准备…' : '正在跑 $tool';
                } else if (finished) {
                  stage = okRun ? '修复完成' : '跑完了，退出码 $code';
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
              title: 'QW 安全电脑管家 · 运行库补全',
              body: done
                  ? (good
                      ? '补全流程跑完了，建议重启一次让新装上的运行库生效。'
                      : _runtimeFailText(code, logPath))
                  : '$stage\n\n这一步交给内置工具自己做，不用管它。',
              child: tail.trim().isEmpty
                  ? const SizedBox.shrink()
                  : Container(
                      width: double.infinity,
                      constraints: const BoxConstraints(maxHeight: 120),
                      padding: const EdgeInsets.all(10),
                      decoration: BoxDecoration(
                        borderRadius: BorderRadius.circular(10),
                        color: Theme.of(ctx2).brightness == Brightness.dark
                            ? Colors.white.withValues(alpha: 0.05)
                            : Colors.black.withValues(alpha: 0.04),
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
              okText: done ? '知道了' : '收起',
              cancelText: done ? '关闭' : null,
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

  Future<String> _ps(String script) async {
    // PowerShell 的默认 stdout 在中文 Windows 上是 OEM 编码，Dart 读出来会乱码。
    // 先强制 UTF-8，再把原生命令输出当文本回传，UI 线程全程 await。
    final prefix =
        r'[Console]::OutputEncoding=[Text.UTF8Encoding]::new(); $OutputEncoding=[Text.UTF8Encoding]::new(); $ErrorActionPreference="SilentlyContinue"; ';
    final r = await Process.run('powershell', [
      '-NoProfile',
      '-NonInteractive',
      '-Command',
      prefix + script,
    ]);
    final out = r.stdout.toString().trim();
    final err = r.stderr.toString().trim();
    if (out.isEmpty) return err.isEmpty ? '没有输出（退出码 ${r.exitCode}）' : err;
    return err.isEmpty ? out : '$out\n\n$err';
  }

  Future<void> _showToolText(
    BuildContext context, {
    required String title,
    required String body,
  }) async {
    if (!context.mounted) return;
    await showDialog<void>(
      context: context,
      builder: (ctx) => QDialog(
        icon: Icons.build_circle_rounded,
        title: 'QW 安全电脑管家 · $title',
        body: body,
        okText: '知道了',
        cancelText: '关闭',
        onOk: () => Navigator.of(ctx).pop(),
      ),
    );
  }

  Future<void> _startupManager(BuildContext context) async {
    final r = await Isolate.run(() => Api.autostartList());
    if (!context.mounted) return;
    if (r['success'] != true) {
      await _showToolText(
        context,
        title: '启动项管理',
        body: r['message']?.toString() ?? '读取启动项失败',
      );
      return;
    }
    final items = ((r['data'] as Map?)?['items'] as List?) ?? const [];
    if (items.isEmpty) {
      await _showToolText(context, title: '启动项管理', body: '当前用户没有开机启动项。');
      return;
    }
    final body = StringBuffer('当前用户开机启动项：\n\n');
    for (final it in items) {
      final m = (it as Map).cast<String, dynamic>();
      body.writeln('• ${m['name'] ?? ''}');
      body.writeln('  ${m['cmd'] ?? ''}\n');
    }
    body.write('只读查看，不会擅自删除启动项。要关闭 QWGuard 自启，可在设置页操作。');
    await _showToolText(context, title: '启动项管理', body: body.toString());
  }

  Future<void> _liveHardware(BuildContext context) async {
    await showDialog<void>(
      context: context,
      barrierDismissible: true,
      builder: (ctx) => const Dialog(
        backgroundColor: Colors.transparent,
        insetPadding: EdgeInsets.all(24),
        child: _LiveHardwareDialog(),
      ),
    );
  }

  Future<void> _diskHealth(BuildContext context) async {
    final raw = await _ps(
      r"$o=foreach($d in Get-PhysicalDisk){$r=$d|Get-StorageReliabilityCounter; [pscustomobject]@{Name=$d.FriendlyName; Media=$d.MediaType; Health=$d.HealthStatus; SizeGB=[math]::Round($d.Size/1GB,1); TempC=$r.Temperature; PowerOnHours=$r.PowerOnHours; Wear=$r.Wear; ReadErrors=$r.ReadErrorsTotal; WriteErrors=$r.WriteErrorsTotal}}; $o|Format-Table -AutoSize|Out-String -Width 220",
    );
    if (!context.mounted) return;
    await _showToolText(context, title: '磁盘健康', body: raw);
  }

  Future<void> _timeSync(BuildContext context) async {
    final status = await _ps(
      r"'--- 当前时间服务 ---'; w32tm /query /status; ''; '--- 时间源 ---'; w32tm /query /peers",
    );
    if (!context.mounted) return;
    final go = await showDialog<bool>(
      context: context,
      builder: (ctx) => QDialog(
        icon: Icons.schedule_rounded,
        title: 'QW 安全电脑管家 · 时间同步',
        body: '$status\n\n要立即向时间服务器校时吗？',
        okText: '立即校时',
        cancelText: '关闭',
      ),
    );
    if (go != true || !context.mounted) return;
    if (!await strictAuth(context, '使用时间同步校时')) return;
    final r = await _ps(r'w32tm /resync /force; w32tm /query /status');
    if (!context.mounted) return;
    await _showToolText(context, title: '时间同步结果', body: r);
  }

  Future<void> _portViewer(BuildContext context) async {
    final raw = await _ps(
      r"Get-NetTCPConnection -State Listen | Select-Object LocalAddress,LocalPort,OwningProcess,@{n='Process';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}} | Sort-Object LocalPort | Format-Table -AutoSize | Out-String -Width 220",
    );
    if (!context.mounted) return;
    await _showToolText(context, title: '端口占用', body: raw);
  }

  Future<void> _hostsEditor(BuildContext context) async {
    final path = Platform.isWindows
        ? r'C:\Windows\System32\drivers\etc\hosts'
        : '/etc/hosts';
    String text;
    try {
      text = await File(path).readAsString();
    } catch (e) {
      if (!context.mounted) return;
      await _showToolText(context, title: 'Hosts 编辑', body: '读取失败：$e');
      return;
    }
    if (!context.mounted) return;
    final ctrl = TextEditingController(text: text);
    final save = await showDialog<bool>(
      context: context,
      builder: (ctx) => Dialog(
        backgroundColor: Colors.transparent,
        insetPadding: const EdgeInsets.all(24),
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 780, maxHeight: 620),
          child: LiquidGlass(
            radius: 24,
            padding: const EdgeInsets.all(20),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  'QW 安全电脑管家 · Hosts 编辑',
                  style: Theme.of(ctx).textTheme.titleMedium?.copyWith(
                        fontWeight: FontWeight.w700,
                      ),
                ),
                const SizedBox(height: 6),
                Text(
                  '保存后会自动刷新 DNS。改错可能导致部分网站打不开，建议先备份。',
                  style: TextStyle(
                    fontSize: 12,
                    color: Theme.of(ctx).brightness == Brightness.dark
                        ? Colors.white54
                        : Colors.black54,
                  ),
                ),
                const SizedBox(height: 12),
                Expanded(
                  child: TextField(
                    controller: ctrl,
                    maxLines: null,
                    expands: true,
                    textAlignVertical: TextAlignVertical.top,
                    style: const TextStyle(fontFamily: 'Consolas', fontSize: 12),
                    decoration: const InputDecoration(border: OutlineInputBorder()),
                  ),
                ),
                const SizedBox(height: 12),
                Row(
                  mainAxisAlignment: MainAxisAlignment.end,
                  children: [
                    TextButton(
                      onPressed: () => Navigator.pop(ctx, false),
                      child: const Text('取消'),
                    ),
                    const SizedBox(width: 10),
                    FilledButton(
                      onPressed: () => Navigator.pop(ctx, true),
                      child: const Text('保存'),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
      ),
    );
    if (save != true || !context.mounted) {
      ctrl.dispose();
      return;
    }
    if (!await strictAuth(context, '修改 Hosts 文件')) {
      ctrl.dispose();
      return;
    }
    try {
      final backup = File('$path.qwguard.bak');
      if (!await backup.exists()) await File(path).copy(backup.path);
      await File(path).writeAsString(ctrl.text, flush: true);
      ctrl.dispose();
      final flush = await _ps(r'ipconfig /flushdns');
      if (context.mounted) {
        _toast(context, 'Hosts 已保存，DNS 已刷新。$flush');
      }
    } catch (e) {
      ctrl.dispose();
      if (context.mounted) _toast(context, '保存失败：$e');
    }
  }

  Future<void> _speedTest(BuildContext context) async {
    final raw = await _ps(
      r'''$u="https://speed.cloudflare.com/__down?bytes=25000000"; $o = & curl.exe -L --max-time 30 -o NUL -w "%{http_code}|%{size_download}|%{time_total}|%{speed_download}" $u; "HTTP|SIZE|TIME|BPS=" + $o''',
    );
    if (!context.mounted) return;
    String body = raw;
    final m = RegExp(r'BPS=(\d+)\|(\d+)\|([\d.]+)\|([\d.]+)').firstMatch(raw);
    if (m != null) {
      final bytes = int.tryParse(m.group(2)!) ?? 0;
      final secs = double.tryParse(m.group(3)!) ?? 0;
      final bps = double.tryParse(m.group(4)!) ?? 0;
      body = 'Cloudflare 下载测速\n\n'
          '下载数据：${(bytes / 1048576).toStringAsFixed(1)} MB\n'
          '耗时：${secs.toStringAsFixed(2)} 秒\n'
          '速度：${(bps / 1048576).toStringAsFixed(2)} MB/s'
          '（约 ${(bps * 8 / 1000000).toStringAsFixed(1)} Mbps）\n\n'
          '原始输出：$raw';
    }
    await _showToolText(context, title: '网速测试', body: body);
  }

  Future<void> _batteryReport(BuildContext context) async {
    final raw = await _ps(
      r'''$p=Join-Path $env:TEMP "qw-battery-report.html"; powercfg /batteryreport /output $p; if(Test-Path $p){ Start-Process $p; "已生成并打开电池报告：`n$p" } else { "电池报告生成失败，可能是台式机没有电池。" }''',
    );
    if (!context.mounted) return;
    await _showToolText(context, title: '电池报告', body: raw);
  }

  Future<void> _processManager(BuildContext context) async {
    final raw = await _ps(
      r"Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 20 Name,Id,CPU,WorkingSet64 | ConvertTo-Json -Compress",
    );
    if (!context.mounted) return;
    String body;
    try {
      final decoded = jsonDecode(raw);
      final list = decoded is List ? decoded : [decoded];
      final b = StringBuffer('占用内存最高的进程：\n\n');
      for (final item in list) {
        final m = (item as Map).cast<String, dynamic>();
        final mb = ((m['WorkingSet64'] as num?)?.toDouble() ?? 0) / 1024 / 1024;
        b.writeln(
          '• ${m['Name'] ?? '?'}  PID ${m['Id'] ?? '?'}  CPU ${m['CPU'] ?? '-'}  内存 ${mb.toStringAsFixed(1)} MB',
        );
      }
      body = b.toString();
    } catch (_) {
      body = raw;
    }
    await _showToolText(context, title: '进程管理', body: body);
  }

  Future<void> _networkDiag(BuildContext context) async {
    final raw = await _ps(
      r"$p = ping -n 3 223.5.5.5; $n = netstat -ano | Select-String 'LISTENING' | Select-Object -First 12; '--- ping 223.5.5.5 ---'; $p; ''; '--- 本机监听端口（前 12 条）---'; $n",
    );
    if (!context.mounted) return;
    await _showToolText(context, title: '网络诊断', body: raw);
  }

  Future<void> _diskAnalyzer(BuildContext context) async {
    final raw = await _ps(
      r"Get-PSDrive -PSProvider FileSystem | Select-Object Name,@{n='UsedGB';e={[math]::Round($_.Used/1GB,1)}},@{n='FreeGB';e={[math]::Round($_.Free/1GB,1)}} | ConvertTo-Json -Compress",
    );
    if (!context.mounted) return;
    String body;
    try {
      final decoded = jsonDecode(raw);
      final list = decoded is List ? decoded : [decoded];
      final b = StringBuffer('磁盘占用：\n\n');
      for (final item in list) {
        final m = (item as Map).cast<String, dynamic>();
        b.writeln(
          '• ${m['Name'] ?? '?'}: 已用 ${m['UsedGB'] ?? '?'} GB，剩余 ${m['FreeGB'] ?? '?'} GB',
        );
      }
      body = b.toString();
    } catch (_) {
      body = raw;
    }
    await _showToolText(context, title: '磁盘分析', body: body);
  }

  Future<void> _registryCleaner(BuildContext context) async {
    final raw = await _ps(
      r"$roots=@('HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'); $bad=@(); foreach($r in $roots){ if(Test-Path $r){ Get-ChildItem $r | ForEach-Object { $p=$_; $loc=(Get-ItemProperty $p.PSPath).InstallLocation; if($loc -and -not (Test-Path $loc)){ $bad += [pscustomobject]@{Name=(Get-ItemProperty $p.PSPath).DisplayName; Path=$loc} } } } }; '扫描到 ' + $bad.Count + ' 个安装目录已不存在的卸载项（只扫描，不自动删除）'; $bad | Select-Object -First 20 | Format-Table -AutoSize | Out-String -Width 200",
    );
    if (!context.mounted) return;
    await _showToolText(context, title: '注册表清理', body: raw);
  }

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final list = _filtered;
    return PageBody(
      children: [
          PageTitle(
            title: I18n.t('tools'),
            subtitle: I18n.lang == 'en'
                ? 'More utilities will be added'
                : '系统小工具按需接入，全部带 QW 前缀',
          ),
          const SizedBox(height: 14),
          Container(
            height: 40,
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
                  size: 18,
                  color: isDark ? Colors.white38 : Colors.black38,
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: TextField(
                    controller: _search,
                    decoration: const InputDecoration(
                      hintText: '搜工具名或用途',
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
                      '没找到这个工具',
                      style: TextStyle(
                        fontSize: 12.5,
                        color: isDark ? Colors.white38 : Colors.black45,
                      ),
                    ),
                  )
                : GridView.count(
                    crossAxisCount:
                        MediaQuery.of(context).size.width > 1180 ? 4 : 3,
                    mainAxisSpacing: 13,
                    crossAxisSpacing: 13,
                    childAspectRatio: 1.12,
                    children: [
                      for (final t in list)
                        LiquidGlass(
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
                                    colors: [
                                      Color(0xFF4B96FF),
                                      Color(0xFF2F7BFF),
                                    ],
                                  ),
                                  boxShadow: [
                                    BoxShadow(
                                      color: const Color(0xFF2F7BFF)
                                          .withValues(alpha: 0.32),
                                      blurRadius: 15,
                                      offset: const Offset(0, 7),
                                    ),
                                  ],
                                ),
                                child: Icon(
                                  t.$2,
                                  color: Colors.white,
                                  size: 22,
                                ),
                              ),
                              const SizedBox(height: 10),
                              Text(
                                'QW 安全电脑管家 · ${t.$1}',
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
                                  color:
                                      isDark ? Colors.white38 : Colors.black45,
                                ),
                              ),
                            ],
                          ),
                        ),
                    ],
                  ),
          ),
          const SizedBox(height: 10),
          Center(
            child: Text(
              '新功能陆续推送，敬请期待',
              style: TextStyle(
                fontSize: 11,
                color: isDark ? Colors.white30 : Colors.black.withValues(alpha: 0.3),
              ),
            ),
          ),
        ],
    );
  }
}
