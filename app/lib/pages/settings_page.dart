part of '../pages.dart';

// ======================= 设置 =======================

class SettingsPage extends StatefulWidget {
  const SettingsPage({super.key});
  @override
  State<SettingsPage> createState() => _SettingsPageState();
}

class _SettingsPageState extends State<SettingsPage> {
  String _gpuMode = 'auto';
  bool _autoStart = false;
  static const String _updateRepo = 'QW351784/QWGuard';
  String _repo = _updateRepo;
  String _current = UpdateUtil.currentVersion;
  String _updateMsg = '';
  List<String> _wl = [];
  String _installMsg = '';
  String _usbMsg = '';
  String _cpuMsg = '';
  bool _desktopFloat = false;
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
  bool _bootSound = true;
  String _customSound = '';
  String _customIcon = '';
  // 云查杀
  bool _cloudEnabled = false;
  String _cloudProvider = 'virustotal';
  String _cloudEndpoint = '';
  bool _cloudKeySet = false;
  String _cloudScope = 'executables';
  int _cloudMaxFiles = 40;
  int _cloudTimeout = 8;

  final ScrollController _scroll = ScrollController();
  String _cat = 'look';
  final Map<String, GlobalKey> _secKeys = {
    for (final c in _cats) c.$1: GlobalKey(debugLabel: 'set_${c.$1}'),
  };

  static const _cats = <(String, String, IconData)>[
    ('look', '外观动画', Icons.auto_awesome_rounded),
    ('personal', '启动个性化', Icons.tune_rounded),
    ('float', '悬浮监控', Icons.picture_in_picture_alt_rounded),
    ('gpu', '显卡渲染', Icons.videogame_asset_rounded),
    ('scan', '查杀防护', Icons.shield_rounded),
    ('tools', '工具合集', Icons.widgets_rounded),
    ('update', '更新维护', Icons.system_update_alt_rounded),
    ('safety', '安全启动', Icons.lock_rounded),
    ('about', '作者关于', Icons.info_outline_rounded),
  ];

  @override
  void dispose() {
    _scroll.dispose();
    super.dispose();
  }

  @override
  void initState() {
    super.initState();
    _loadAll();
  }

  Future<void> _loadAll() async {
    final sp = await SharedPreferences.getInstance();
    final cfg = Api.settings();
    final wl = Api.whitelist();
    final cpu = Api.cpuProfile();
    if (!mounted) return;
    setState(() {
      _autoStart = sp.getBool('autostart') ?? false;
      // 更新源固定为作者仓库，不跟随用户设置，也不再提供输入框。
      _repo = _updateRepo;
      _current = UpdateUtil.currentVersion;
      _desktopFloat = sp.getBool('ui_desktop_float') ?? false;
      final g = Api.gpu();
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
        _cpuMsg = '${cpu['data']['cores']} 核 · ${cpu['data']['note'] ?? ''}';
      }
      final sec = Api.securitySettings();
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
        _cloudEnabled = d['cloud_enabled'] == true;
        _cloudProvider = d['cloud_provider']?.toString() ?? 'virustotal';
        _cloudEndpoint = d['cloud_endpoint']?.toString() ?? '';
        _cloudKeySet = d['cloud_api_key_set'] == true;
        _cloudScope = d['cloud_scope']?.toString() ?? 'executables';
        _cloudMaxFiles = (d['cloud_max_files'] as num?)?.toInt() ?? 40;
        _cloudTimeout = (d['cloud_timeout_secs'] as num?)?.toInt() ?? 8;
      }
      _bootSound = sp.getBool('boot_sound_on') ?? true;
      final sound = sp.getString('boot_sound_path') ?? '';
      final icon = sp.getString('ui_custom_icon') ?? '';
      _customSound = sound.isNotEmpty && File(sound).existsSync() ? sound : '';
      _customIcon = icon.isNotEmpty && File(icon).existsSync() ? icon : '';
    });
  }

  Future<void> _saveBool(String key, bool v) async {
    final sp = await SharedPreferences.getInstance();
    await sp.setBool(key, v);
  }

  String _baseName(String p) => p.split(Platform.pathSeparator).last;

  String get _soundSubtitle => _customSound.isEmpty
      ? '当前：系统默认（文件存在才播放）'
      : '当前：${_baseName(_customSound)}';

  String get _iconSubtitle =>
      _customIcon.isEmpty ? '当前：内置图标' : '当前：${_baseName(_customIcon)}';

  void _toast(String msg) {
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(msg)));
  }

  Future<void> _pickSound() async {
    try {
      final src = await Personalize.pickSound();
      if (src == null) return;
      final saved = await BootSound.importFile(src);
      if (!mounted) return;
      setState(() => _customSound = saved);
      await BootSound.previewEffective();
    } catch (e) {
      _toast('音效设置失败：$e');
    }
  }

  Future<void> _resetSound() async {
    await BootSound.reset();
    if (!mounted) return;
    setState(() => _customSound = '');
    await BootSound.previewEffective();
  }

  Future<void> _pickIcon() async {
    try {
      final src = await Personalize.pickIcon();
      if (src == null) return;
      final saved = await IconService.applyIcon(src);
      if (!mounted) return;
      setState(() => _customIcon = saved);
      _toast('图标已应用；如果任务栏没变，重启软件或刷新图标缓存');
    } catch (e) {
      _toast('图标应用失败：$e');
    }
  }

  Future<void> _resetIcon() async {
    await IconService.restoreIcon();
    if (!mounted) return;
    setState(() => _customIcon = '');
    _toast('已恢复默认图标');
  }

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    return PageBody(
      children: [
        PageTitle(
          title: I18n.t('settings'),
          subtitle: I18n.lang == 'en'
              ? 'Appearance, performance, updates and security'
              : '界面材质、性能、更新与安全项',
        ),
        const SizedBox(height: 14),
        Expanded(
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              SizedBox(width: 138, child: _sidebar()),
              const SizedBox(width: 12),
              Expanded(
                child: SingleChildScrollView(
                  controller: _scroll,
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      _section('外观与动画', 'look'),
                      _perfRow(),
                      _themeRow(),
                      _materialRow(),
                      for (final a in Ui.anims) _animRow(a),
                      _langRow(),
                      _section('启动与个性化', 'personal'),
                      _switchRow(
                        Icons.volume_up_rounded,
                        '启动音效',
                        _bootSound,
                        (v) async {
                          setState(() => _bootSound = v);
                          await _saveBool('boot_sound_on', v);
                          if (v) await BootSound.playStartup();
                        },
                        guard: false,
                      ),
                      _actionRow(
                        Icons.music_note_rounded,
                        '选择启动音效',
                        _soundSubtitle,
                        _pickSound,
                        guard: false,
                      ),
                      if (_customSound.isNotEmpty)
                        _actionRow(
                          Icons.restart_alt_rounded,
                          '恢复系统启动音效',
                          '删除自定义音效，回到 Windows 自带文件',
                          _resetSound,
                          guard: false,
                        ),
                      _actionRow(
                        Icons.image_rounded,
                        '自定义软件图标',
                        _iconSubtitle,
                        _pickIcon,
                        guard: false,
                      ),
                      if (_customIcon.isNotEmpty)
                        _actionRow(
                          Icons.settings_backup_restore_rounded,
                          '恢复默认图标',
                          '窗口、托盘、快捷方式一起还原',
                          _resetIcon,
                          guard: false,
                        ),
                      _section('悬浮监控', 'float'),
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
                        '桌面级悬浮窗（独立置顶窗口）',
                        _desktopFloat,
                        (v) async {
                          setState(() => _desktopFloat = v);
                          _saveBool('ui_desktop_float', v);
                          if (v) {
                            final ok = await openDesktopMonitor();
                            if (!ok && context.mounted) {
                              _alert(context, '无法创建独立窗口',
                                  '当前环境不支持多窗口引擎，已退回应用内浮层。');
                            }
                          } else {
                            await closeDesktopMonitor();
                          }
                        },
                      ),
                      _section(I18n.t('graphicsMode'), 'gpu'),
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
                                ? '${r['data']['cores']} 核 · ${r['data']['note']}'
                                : '不可用',
                          );
                        },
                      ),
                      _section(I18n.t('scan'), 'scan'),
                      _virusActionRow(),
                      _actionRow(
                        Icons.inventory_2_rounded,
                        '隔离库',
                        '病毒收在这里，可恢复可清除',
                        () async {
                          final r = Api.quarantineList();
                          final items = r['success'] == true && r['data'] is Map
                              ? ((r['data']['items'] as List?) ?? const [])
                              : const [];
                          if (!context.mounted) return;
                          _alert(
                            context,
                            '隔离库',
                            items.isEmpty
                                ? '还没关进去过东西。'
                                : '共 ${items.length} 项。到左侧「隔离库」页可以看详情、恢复或清除。',
                          );
                        },
                      ),
                      _actionRow(
                        Icons.playlist_add_check_rounded,
                        I18n.t('whitelist'),
                        '共 ${_wl.length} 项',
                        () async {
                          final r = Api.whitelist();
                          if (r['success'] == true) {
                            setState(
                              () => _wl =
                                  ((r['data']['items'] as List?) ?? const [])
                                      .map((e) => e.toString())
                                      .toList(),
                            );
                          }
                          if (context.mounted)
                            _showList(context, I18n.t('whitelist'), _wl,
                                (p) async {
                              if (!await strictAuth(context, '移除信任文件')) return;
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
                                  ? '未发现 U 盘'
                                  : '${drives.length} 个设备 · 风险 $risky',
                            );
                            if (context.mounted && risky > 0) {
                              _alert(context, 'U 盘风险',
                                  '检测到 autorun.inf，建议先扫描再打开。');
                            }
                          }
                        },
                      ),
                      _section(I18n.t('tools'), 'tools'),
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
                      _section(I18n.t('update'), 'update'),
                      _actionRow(
                        Icons.system_update_rounded,
                        I18n.t('update'),
                        _updateMsg,
                        _checkUpdate,
                      ),
                      _section('后台任务'),
                      _actionRow(
                        Icons.cleaning_services_rounded,
                        '垃圾清理频率',
                        fmtInterval(_cleanInterval),
                        () async {
                          await _pickInterval(
                            '垃圾清理频率',
                            _cleanInterval,
                            'clean_interval_min',
                            (v) => setState(() => _cleanInterval = v),
                          );
                        },
                        guard: false,
                      ),
                      _actionRow(
                        Icons.shield_rounded,
                        '病毒查杀频率',
                        fmtInterval(_scanInterval),
                        () async {
                          await _pickInterval(
                            '病毒查杀频率',
                            _scanInterval,
                            'scan_interval_min',
                            (v) => setState(() => _scanInterval = v),
                          );
                        },
                        guard: false,
                      ),
                      _switchRow(
                        Icons.hourglass_bottom_rounded,
                        '只在系统空闲时运行',
                        _idleOnly,
                        (v) async {
                          setState(() => _idleOnly = v);
                          Api.securitySet('idle_only', v);
                        },
                      ),
                      _switchRow(Icons.speed_rounded, '查杀性能模式', _scanFullSpeed,
                          (
                        v,
                      ) async {
                        setState(() => _scanFullSpeed = v);
                        Api.securitySet('scan_full_speed', v);
                      }),
                      ..._cloudRows(),
                      _actionRow(
                          Icons.play_circle_rounded, '立即执行一轮', '立即执行一次，忽略定时',
                          () async {
                        final r = Api.bgRunOnce();
                        if (context.mounted) {
                          _alert(
                            context,
                            '执行完成',
                            r['success'] == true
                                ? '释放 ${fmtBytes((r['data']['freed'] as num?) ?? 0)}，删除 ${r['data']['deleted'] ?? 0} 个文件，命中 ${r['data']['found'] ?? 0} 项'
                                : '${r['message']}',
                          );
                        }
                      }),
                      _section('安全', 'safety'),
                      _switchRow(
                        Icons.system_update_alt_rounded,
                        '发现新版本时静默安装',
                        _silentUpdate,
                        (v) async {
                          if (!v) {
                            final ok = await showDialog<bool>(
                              context: context,
                              builder: (_) => QDialog(
                                icon: Icons.system_update_alt_rounded,
                                title: '关闭静默更新',
                                body: '关闭后需要手动检查更新。',
                                okText: '确定关闭',
                                cancelText: '保持开启',
                              ),
                            );
                            if (ok != true) return;
                          }
                          if (!await strictAuth(context, '修改静默更新')) return;
                          setState(() => _silentUpdate = v);
                          Api.securitySet('silent_update', v);
                        },
                        guard: false,
                      ),
                      _switchRow(Icons.lock_rounded, '密码保护', _pwdEnabled,
                          (v) async {
                        if (v) {
                          final pwd = await _askNewPassword();
                          if (pwd == null) return;
                          final r = Api.passwordSet(pwd);
                          if (r['success'] != true) {
                            if (context.mounted)
                              _alert(context, '设置失败', '${r['message']}');
                            return;
                          }
                          setState(() => _pwdEnabled = true);
                        } else {
                          final ok = await showDialog<bool>(
                            context: context,
                            builder: (_) => QDialog(
                              icon: Icons.lock_open_rounded,
                              title: '关闭密码保护',
                              body: '关掉之后，退出后台、关闭自启动、关闭软件都不再需要验证身份。确定吗？',
                              okText: '确定关闭',
                              cancelText: '取消',
                            ),
                          );
                          if (ok != true) return;
                          final pass = await _askPasswordFor('关闭密码保护');
                          if (!pass) return;
                          final r = Api.passwordClear();
                          if (r['success'] != true) {
                            if (context.mounted)
                              _alert(context, '关闭失败', '${r['message']}');
                            return;
                          }
                          setState(() => _pwdEnabled = false);
                        }
                      }, guard: false),
                      _switchRow(
                        Icons.verified_user_rounded,
                        '严格模式',
                        _pwdEnabled && _strictMode,
                        (v) async {
                          if (!_pwdEnabled) return;
                          if (!await askPasswordFor(context, '修改严格模式')) return;
                          final r = Api.securitySet('strict_mode', v);
                          if (!mounted) return;
                          if (r['success'] != true) {
                            _alert(context, '修改失败', '${r['message']}');
                            return;
                          }
                          setState(() => _strictMode = v);
                        },
                        enabled: _pwdEnabled,
                        guard: false,
                      ),
                      _section('AI 代理'),
                      _actionRow(
                        Icons.smart_toy_rounded,
                        'AI 代理 · MCP 助手',
                        '只读接入 Claude / Cursor 等 AI 客户端',
                        _showMcpInfo,
                        guard: false,
                      ),
                      _section(I18n.t('autostart')),
                      LiquidGlass(
                        radius: 26,
                        padding: const EdgeInsets.symmetric(
                            horizontal: 12, vertical: 8),
                        child: Row(
                          children: [
                            Expanded(
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  Text(
                                    I18n.t('autostart'),
                                    style: const TextStyle(fontSize: 14),
                                  ),
                                  const SizedBox(height: 3),
                                  Text(
                                    Platform.isWindows
                                        ? '开机登录后自动启动后台防护，写入 HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run。关闭后删除该启动项。'
                                        : '开机登录后自动启动后台防护，写入 ~/.config/autostart。',
                                    style: const TextStyle(fontSize: 11),
                                  ),
                                ],
                              ),
                            ),
                            const SizedBox(width: 12),
                            GlassSwitch(
                              value: _autoStart,
                              onChanged: (v) async {
                                if (!v) {
                                  final ok = await showDialog<bool>(
                                    context: context,
                                    builder: (_) => QDialog(
                                      icon: Icons.power_off_rounded,
                                      title: '关闭自启动',
                                      body: '关闭后开机不会自动启动防护，需要手动打开。',
                                      okText: '仍然关闭',
                                      cancelText: '保持开启',
                                    ),
                                  );
                                  if (ok != true) return;
                                }
                                if (!await strictAuth(context, '修改开机自启动'))
                                  return;
                                if (_pwdEnabled && !_strictMode) {
                                  final pass = await _askPasswordFor('关闭自启动');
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
                                    SnackBar(
                                        content: Text(
                                            r['message']?.toString() ?? '')),
                                  );
                                }
                              },
                            ),
                          ],
                        ),
                      ),
                      Padding(
                        padding: const EdgeInsets.only(top: 10),
                        child: Text(
                          I18n.lang == 'en'
                              ? 'Uninstall removes install dir and HKCU entries.'
                              : '卸载时会清理安装目录与 HKCU 注册表项，避免残留。',
                          style: TextStyle(
                            fontSize: 11,
                            color: isDark ? Colors.white38 : Colors.black38,
                          ),
                        ),
                      ),
                      _section('作者与项目', 'about'),
                      _authorRow(),
                      const SizedBox(height: 30),
                    ],
                  ),
                ),
              ),
            ],
          ),
        ),
      ],
    );
  }

  // ======================= 云查杀 =======================

  String get _cloudProviderLabel => switch (_cloudProvider) {
        'pyas' => 'PYAS 云查杀',
        'generic' => '通用 HTTP 接口',
        _ => 'VirusTotal',
      };

  String get _cloudScopeLabel => switch (_cloudScope) {
        'suspicious' => '只查本地引擎判可疑的文件',
        'all' => '所有文件（仍只发哈希）',
        'off' => '关闭',
        _ => '只查可执行文件（PE）',
      };

  List<Widget> _cloudRows() => [
        _section('云查杀', 'scan'),
        _switchRow(
          Icons.cloud_rounded,
          '启用云查杀',
          _cloudEnabled,
          (v) async {
            if (v && !_cloudKeySet) {
              _alert(context, '先配置 API Key', '云查杀需要先填服务商和 API Key；只查 SHA-256，不上传文件。');
              return;
            }
            final r = Api.securitySet('cloud_enabled', v);
            if (r['success'] == true) {
              setState(() => _cloudEnabled = v);
            } else {
              _alert(context, '保存失败', '${r['message']}');
            }
          },
        ),
        _actionRow(
          Icons.cloud_queue_rounded,
          '云服务商',
          _cloudProviderLabel,
          () async {
            const opts = [
              ('virustotal', 'VirusTotal', '国际多引擎，按哈希查询，需要 API Key'),
              ('pyas', 'PYAS 云查杀', 'PYAS 官方云接口，需要作者提供的 API Key'),
              ('generic', '通用 HTTP 接口', '自建/内网接口，GET {endpoint}/{sha256}'),
            ];
            final r = await showDialog<String>(
              context: context,
              builder: (_) => SimpleDialog(
                title: const Text('云服务商'),
                children: [
                  for (final o in opts)
                    SimpleDialogOption(
                      onPressed: () => Navigator.of(context).pop(o.$1),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(o.$2, style: const TextStyle(fontWeight: FontWeight.w600)),
                          const SizedBox(height: 2),
                          Text(o.$3, style: const TextStyle(fontSize: 11)),
                        ],
                      ),
                    ),
                ],
              ),
            );
            if (r == null || r == _cloudProvider) return;
            if (!mounted) return;
            if (!await strictAuth(context, '修改云查杀服务商')) return;
            final saved = Api.securitySet('cloud_provider', r);
            if (saved['success'] == true) {
              setState(() => _cloudProvider = r);
            } else {
              _alert(context, '保存失败', '${saved['message']}');
            }
          },
          guard: false,
        ),
        _actionRow(
          Icons.link_rounded,
          '接口地址',
          _cloudEndpoint.isEmpty ? '使用服务商默认地址' : _cloudEndpoint,
          () async {
            final ctrl = TextEditingController(text: _cloudEndpoint);
            final v = await showDialog<String>(
              context: context,
              builder: (ctx) => QDialog(
                icon: Icons.link_rounded,
                title: '云查杀接口地址',
                body: '留空则用服务商默认地址。PYAS 填 https://pyas-security.com；通用接口可写 {hash} 占位符。',
                okText: '保存',
                cancelText: '取消',
                child: TextField(
                  controller: ctrl,
                  decoration: const InputDecoration(hintText: 'https://...'),
                ),
                onOk: () => Navigator.of(ctx).pop(ctrl.text.trim()),
              ),
            );
            ctrl.dispose();
            if (v == null) return;
            if (!mounted) return;
            if (!await strictAuth(context, '修改云查杀接口')) return;
            final r = Api.securitySet('cloud_endpoint', v);
            if (r['success'] == true) {
              setState(() => _cloudEndpoint = v);
            } else {
              _alert(context, '保存失败', '${r['message']}');
            }
          },
          guard: false,
        ),
        _actionRow(
          Icons.key_rounded,
          'API Key',
          _cloudKeySet ? '已保存（不回显）' : '未设置',
          () async {
            final ctrl = TextEditingController();
            final v = await showDialog<String>(
              context: context,
              builder: (ctx) => QDialog(
                icon: Icons.key_rounded,
                title: '云查杀 API Key',
                body: '只保存在本机 config.json；界面不会回显。留空取消。',
                okText: '保存',
                cancelText: '取消',
                child: TextField(
                  controller: ctrl,
                  obscureText: true,
                  decoration: const InputDecoration(hintText: '粘贴 API Key'),
                ),
                onOk: () => Navigator.of(ctx).pop(ctrl.text.trim()),
              ),
            );
            ctrl.dispose();
            if (v == null || v.isEmpty) return;
            if (!mounted) return;
            if (!await strictAuth(context, '修改云查杀 API Key')) return;
            final r = Api.securitySet('cloud_api_key', v);
            if (r['success'] == true) {
              setState(() => _cloudKeySet = true);
              _alert(context, '已保存', '建议现在点一次“测试连接”。');
            } else {
              _alert(context, '保存失败', '${r['message']}');
            }
          },
          guard: false,
        ),
        _actionRow(
          Icons.filter_alt_rounded,
          '查询范围',
          _cloudScopeLabel,
          () async {
            const opts = [
              ('executables', '只查可执行文件', 'exe / dll / sys / scr / ocx / cpl，默认'),
              ('suspicious', '只查可疑文件', '本地启发式/YARA 判可疑的才发哈希'),
              ('all', '所有文件', '仍只发 SHA-256，不发文件名和内容'),
              ('off', '关闭云查杀', '保留配置但本轮不查'),
            ];
            final r = await showDialog<String>(
              context: context,
              builder: (_) => SimpleDialog(
                title: const Text('云查杀范围'),
                children: [
                  for (final o in opts)
                    SimpleDialogOption(
                      onPressed: () => Navigator.of(context).pop(o.$1),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(o.$2, style: const TextStyle(fontWeight: FontWeight.w600)),
                          const SizedBox(height: 2),
                          Text(o.$3, style: const TextStyle(fontSize: 11)),
                        ],
                      ),
                    ),
                ],
              ),
            );
            if (r == null || r == _cloudScope) return;
            if (!mounted) return;
            if (!await strictAuth(context, '修改云查杀范围')) return;
            final saved = Api.securitySet('cloud_scope', r);
            if (saved['success'] == true) {
              setState(() => _cloudScope = r);
            } else {
              _alert(context, '保存失败', '${saved['message']}');
            }
          },
          guard: false,
        ),
        _actionRow(
          Icons.numbers_rounded,
          '单次最多查询',
          '$_cloudMaxFiles 个文件',
          () async {
            final r = await _pickCloudNumber('单次最多查询', _cloudMaxFiles, [20, 40, 80, 120, 200]);
            if (r == null) return;
            if (!mounted) return;
            if (!await strictAuth(context, '修改云查杀数量')) return;
            final saved = Api.securitySet('cloud_max_files', r);
            if (saved['success'] == true) {
              setState(() => _cloudMaxFiles = r);
            } else {
              _alert(context, '保存失败', '${saved['message']}');
            }
          },
          guard: false,
        ),
        _actionRow(
          Icons.timer_rounded,
          '请求超时',
          '$_cloudTimeout 秒',
          () async {
            final r = await _pickCloudNumber('请求超时', _cloudTimeout, [5, 8, 12, 20, 30]);
            if (r == null) return;
            if (!mounted) return;
            if (!await strictAuth(context, '修改云查杀超时')) return;
            final saved = Api.securitySet('cloud_timeout_secs', r);
            if (saved['success'] == true) {
              setState(() => _cloudTimeout = r);
            } else {
              _alert(context, '保存失败', '${saved['message']}');
            }
          },
          guard: false,
        ),
        _actionRow(
          Icons.wifi_tethering_rounded,
          '测试连接',
          '不扫文件，只探接口和 API Key',
          () async {
            final r = Api.cloudTest();
            if (!mounted) return;
            _alert(
              context,
              r['success'] == true ? '连接正常' : '连接失败',
              r['success'] == true
                  ? '${r['data']?['message'] ?? '认证通过'}'
                  : '${r['message'] ?? '未知错误'}',
            );
          },
          guard: false,
        ),
      ];

  Future<int?> _pickCloudNumber(String title, int cur, List<int> opts) async {
    return showDialog<int>(
      context: context,
      builder: (_) => SimpleDialog(
        title: Text(title),
        children: [
          for (final n in opts)
            SimpleDialogOption(
              onPressed: () => Navigator.of(context).pop(n),
              child: Row(
                children: [
                  Text('$n'),
                  const Spacer(),
                  if (cur == n) const Icon(Icons.check_rounded, size: 18),
                ],
              ),
            ),
        ],
      ),
    );
  }

  String fmtInterval(int m) {
    if (m <= 0) return '关闭';
    if (m < 1440) return '${m ~/ 60} 小时';
    return '${m ~/ 1440} 天';
  }

  /// 发现病毒时的处理方式：自动 / 询问 / 仅记录
  Widget _virusActionRow() {
    const opts = [
      ('auto', '自动处理', '查到直接进隔离库'),
      ('ask', '询问我', '弹窗让你决定（默认）'),
      ('record', '仅记录', '只记一笔，不动文件'),
    ];
    final cur = opts.firstWhere(
      (o) => o.$1 == _virusAction,
      orElse: () => opts[1],
    );
    return _actionRow(
      Icons.notifications_active_rounded,
      '发现病毒时',
      cur.$2,
      () async {
        final r = await showDialog<String>(
          context: context,
          builder: (_) => SimpleDialog(
            title: const Text('发现病毒时'),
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
        if (!await strictAuth(context, '修改发现病毒时的处理方式')) return;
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
    const opts = [
      (60, '1 小时'),
      (120, '2 小时'),
      (240, '4 小时'),
      (360, '6 小时'),
      (480, '8 小时'),
      (720, '12 小时'),
      (1440, '1 天'),
      (2880, '2 天'),
      (4320, '3 天'),
      (5760, '4 天'),
      (7200, '5 天'),
      (-1, '自定义…'),
      (0, '关闭'),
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
          title: '$title · 自定义',
          body: '填间隔分钟数。例：30 = 半小时一次，1440 = 一天一次，最小 5 分钟。',
          okText: '确定',
          cancelText: '取消',
          child: TextField(
            controller: ctrl,
            keyboardType: TextInputType.number,
            decoration: const InputDecoration(hintText: '例如 45'),
          ),
          onOk: () => Navigator.of(ctx).pop(int.tryParse(ctrl.text.trim())),
        ),
      );
      ctrl.dispose();
      if (v == null) return;
      if (v < 5) {
        if (mounted) _alert(context, '间隔太短', '最少 5 分钟，太频繁会一直占着磁盘。');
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
          title: '确定要关闭吗？',
          body: '关闭后不再自动清理和查杀，需要手动执行。',
          okText: '仍然关闭',
          cancelText: '保持开启',
        ),
      );
      if (ok != true) return;
    }
    if (_pwdEnabled && !_strictMode) {
      final pass = await _askPasswordFor('修改后台任务频率');
      if (!pass) return;
    } else if (!await strictAuth(context, '修改后台任务频率')) {
      return;
    }
    setState(() => done(r));
    Api.securitySet(key, r);
  }

  /// AI 代理（MCP）：接入说明。
  /// 只读工具直接可用；写操作要两段式确认，严格模式还要密码。
  Future<void> _showMcpInfo() async {
    final dir = File(Platform.resolvedExecutable).parent.path;
    final sep = Platform.isWindows ? '\\' : '/';
    final mcp = '$dir${sep}qw_mcp${Platform.isWindows ? '.exe' : ''}';
    final has = await File(mcp).exists();
    final stdioConfig = JsonEncoder.withIndent('  ').convert({
      'mcpServers': {
        'qwguard': {'command': mcp},
      },
    });
    final httpConfig = JsonEncoder.withIndent('  ').convert({
      'mcpServers': {
        'qwguard': {
          'url': 'http://127.0.0.1:39301/mcp',
          'headers': {'Authorization': 'Bearer 把 mcp_token.txt 里的内容粘到这里'},
        },
      },
    });
    final appData = Platform.environment['APPDATA'] ?? r'%APPDATA%';
    final tokenPath = '$appData${sep}QWGuard${sep}mcp_token.txt';
    var copied = false;
    await showDialog<void>(
      context: context,
      builder: (ctx) => QDialog(
        icon: Icons.smart_toy_rounded,
        title: 'AI 代理 · MCP 助手',
        body: has
            ? '两种接入方式，任选一种。\n\n'
                '① stdio（推荐）：客户端自己拉起 qw_mcp.exe，不用开端口。\n'
                '② HTTP：用 --http 或 --port=39301 启动，默认只听 127.0.0.1；'
                '要局域网访问得加 --allow-remote，且每次请求都要带令牌。\n\n'
                '只读 11 个工具：安全状态、硬件、清理预览、隔离库、白名单、单文件扫描、'
                '扫描进度、规则库、环境自检、系统版本、联网检查更新。\n'
                '写操作 8 个（清理、隔离区恢复/删除、白名单增删、改设置、运行库补全、下载更新包）'
                '必须两段式确认：第一次只返回确认令牌，第二次带令牌才执行；'
                '严格模式开启时还要带密码，原生层还有一道 5 秒一次性闸门。'
            : '没有找到 qw_mcp 服务端。请用 build_windows.ps1 重新构建安装包，'
                '或确认 qw_mcp.exe 与 QWGuard.exe 在同一目录。',
        okText: has ? '复制 stdio 配置' : '知道了',
        cancelText: has ? '关闭' : null,
        child: has
            ? ConstrainedBox(
                constraints: const BoxConstraints(maxHeight: 400),
                child: SingleChildScrollView(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      const Text('① stdio 配置',
                          style: TextStyle(
                              fontSize: 12, fontWeight: FontWeight.w600)),
                      const SizedBox(height: 6),
                      _mcpBox(stdioConfig),
                      const SizedBox(height: 12),
                      Row(
                        children: [
                          const Text('② HTTP 接入',
                              style: TextStyle(
                                  fontSize: 12, fontWeight: FontWeight.w600)),
                          const Spacer(),
                          TextButton(
                            onPressed: () {
                              Clipboard.setData(
                                  ClipboardData(text: httpConfig));
                              ScaffoldMessenger.of(context).showSnackBar(
                                const SnackBar(content: Text('HTTP 配置已复制')),
                              );
                            },
                            child: const Text('复制 HTTP 配置',
                                style: TextStyle(fontSize: 11)),
                          ),
                        ],
                      ),
                      const SizedBox(height: 6),
                      SelectableText(
                        '监听地址：http://127.0.0.1:39301/mcp\n'
                        '健康检查：http://127.0.0.1:39301/health\n'
                        '启动：qw_mcp.exe --http    （对外：--allow-remote --bind=0.0.0.0）\n'
                        '令牌文件：$tokenPath\n'
                        '令牌只放在 Authorization 头，不要放在 URL 里',
                        style: const TextStyle(fontSize: 11, height: 1.6),
                      ),
                      const SizedBox(height: 8),
                      _mcpBox(httpConfig),
                    ],
                  ),
                ),
              )
            : null,
        onOk: has
            ? () {
                Clipboard.setData(ClipboardData(text: stdioConfig));
                copied = true;
                Navigator.of(ctx).pop();
              }
            : () => Navigator.of(ctx).pop(),
      ),
    );
    if (copied && mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('MCP 配置已复制，粘贴到 AI 客户端的 mcpServers 里即可')),
      );
    }
  }

  Widget _mcpBox(String text) => Container(
        width: double.infinity,
        padding: const EdgeInsets.all(12),
        decoration: BoxDecoration(
          color: Colors.black.withValues(alpha: 0.18),
          borderRadius: BorderRadius.circular(14),
        ),
        child: SelectableText(
          text,
          style: const TextStyle(
            fontSize: 11,
            height: 1.5,
            fontFamily: 'monospace',
          ),
        ),
      );

  Future<String?> _askNewPassword() async {
    final a = TextEditingController();
    final b = TextEditingController();
    var err = '';
    final res = await showDialog<String>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setS) => QDialog(
          icon: Icons.lock_rounded,
          title: '设置密码',
          body: err.isEmpty ? '设置之后，退出后台再打开、关闭自启动、关闭软件都要验证。' : err,
          okText: '保存',
          cancelText: '取消',
          child: Column(
            children: [
              TextField(
                controller: a,
                obscureText: true,
                decoration: const InputDecoration(
                  hintText: '输入密码（至少 8 位）',
                  isDense: true,
                ),
              ),
              const SizedBox(height: 8),
              TextField(
                controller: b,
                obscureText: true,
                decoration: const InputDecoration(
                  hintText: '再输一次',
                  isDense: true,
                ),
              ),
            ],
          ),
          onOk: () {
            if (a.text.length < 8) {
              setS(() => err = '至少 8 位');
              return;
            }
            if (a.text != b.text) {
              setS(() => err = '两次输入不一致');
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
          ClipRRect(
            borderRadius: BorderRadius.circular(10),
            child: Image.asset(
              'assets/donate_qr.png',
              width: 108,
              height: 108,
              fit: BoxFit.cover,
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
                  '酷安：QW123456780',
                  style: TextStyle(
                    fontSize: 12,
                    color: isDark ? Colors.white60 : Colors.black54,
                  ),
                ),
                const SizedBox(height: 2),
                Text(
                  '作者制作维护不容易，爱心捐款，一杯奶茶价钱，就是作者继续维护更新的动力。',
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

  Widget _section(String t, [String? cat]) {
    final row = Padding(
      padding: const EdgeInsets.fromLTRB(4, 18, 4, 8),
      child: Text(
        t,
        style: const TextStyle(
          fontSize: 12,
          fontWeight: FontWeight.w700,
          letterSpacing: 0.6,
        ),
      ),
    );
    final key = cat == null ? null : _secKeys[cat];
    return key == null ? row : KeyedSubtree(key: key, child: row);
  }

  void _jump(String cat) {
    setState(() => _cat = cat);
    final ctx = _secKeys[cat]?.currentContext;
    if (ctx == null) return;
    Scrollable.ensureVisible(
      ctx,
      alignment: 0.02,
      duration: Ui.dur('pageTransition', 340),
      curve: Ui.isOn('pageTransition') ? Curves.easeOutCubic : Curves.linear,
    );
  }

  Widget _sidebar() {
    return SingleChildScrollView(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          for (final c in _cats)
            Padding(
              padding: const EdgeInsets.only(bottom: 6),
              child: LiquidGlass(
                radius: 10,
                padding: const EdgeInsets.symmetric(
                  horizontal: 10,
                  vertical: 10,
                ),
                blur: false,
                forceGlass: _cat == c.$1,
                onTap: () => _jump(c.$1),
                child: Row(
                  children: [
                    Icon(
                      c.$3,
                      size: 16,
                      color: _cat == c.$1
                          ? null
                          : (Theme.of(context).brightness == Brightness.dark
                              ? Colors.white60
                              : Colors.black54),
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        c.$2,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 12,
                          fontWeight:
                              _cat == c.$1 ? FontWeight.w700 : FontWeight.w500,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ),
        ],
      ),
    );
  }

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
            const Expanded(
              child: Text('实时帧耗时', style: TextStyle(fontSize: 14)),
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
      ThemeOption.smart => '智能（白天浅色，夜间深色）',
      ThemeOption.system => '跟随系统',
      ThemeOption.light => '浅色模式',
      ThemeOption.dark => '深色模式',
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
              if (!await strictAuth(context, '修改界面主题')) return;
              await _pickTheme();
            },
            child: Row(
              children: [
                const Icon(Icons.brightness_6_rounded, size: 20),
                const SizedBox(width: 12),
                const Expanded(
                  child: Text('界面主题', style: TextStyle(fontSize: 14)),
                ),
                // Expanded + Flexible 各占一半，值会停在卡片中线；
                // 这里改成自然宽度 + 右对齐，值贴到最右边、紧挨箭头。
                ConstrainedBox(
                  constraints: const BoxConstraints(maxWidth: 260),
                  child: Text(
                    label,
                    textAlign: TextAlign.right,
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
                '智能调度：06:00–18:00 浅色，18:00–06:00 深色',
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
    const opts = <(ThemeOption, String, String)>[
      (
        ThemeOption.smart,
        '智能（白天浅色，夜间深色）',
        '06:00–18:00 浅色，18:00–06:00 深色，按本地时间自动切',
      ),
      (ThemeOption.system, '跟随系统', '跟随 Windows 的浅色 / 深色设置'),
      (ThemeOption.light, '浅色模式', '始终使用浅色界面'),
      (ThemeOption.dark, '深色模式', '始终使用深色界面'),
    ];
    final picked = await showDialog<ThemeOption>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('界面主题', style: TextStyle(fontSize: 16)),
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
      'mica' => 'Windows 11 云母',
      'aero' => 'Windows 7 Aero',
      'glass' => '液态玻璃',
      'solid' => '纯色',
      _ => '智能混搭',
    };
    return Padding(
      padding: const EdgeInsets.only(bottom: 8),
      child: LiquidGlass(
        radius: 26,
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
        onTap: () async {
          if (!await strictAuth(context, '修改界面材质')) return;
          await _pickMaterial();
        },
        child: Row(
          children: [
            const Icon(Icons.palette_rounded, size: 20),
            const SizedBox(width: 12),
            const Expanded(child: Text('界面材质', style: TextStyle(fontSize: 14))),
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
    const opts = <(String, String, String)>[
      ('auto', '智能混搭（默认）', '控件液态玻璃 + 窗口背景云母'),
      ('mica', 'Windows 11 云母', '整窗云母，中性冷调'),
      ('aero', 'Windows 7 Aero', '薄雾玻璃加顶部强高光'),
      ('glass', '液态玻璃', '边缘色散、流动折射、厚度高光'),
      ('solid', '纯色', '不透明实色，最省性能'),
    ];
    final picked = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('界面材质', style: TextStyle(fontSize: 16)),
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
    final label = I18n.lang == 'en' ? a.en : a.zh;
    final icon = _animIcons[a.key] ?? Icons.animation_rounded;
    return _switchRow(icon, label, Ui.isOn(a.key), (v) async {
      setState(() => Ui.on(a.key).value = v);
      final sp = await SharedPreferences.getInstance();
      await sp.setBool('anim_${a.key}', v);
      if (a.key == 'glass') {
        await sp.setBool('ui_glass', v);
        if (Platform.isWindows) {
          try {
            await Window.setEffect(
              effect: currentMatStyle() == MatStyle.solid
                  ? WindowEffect.solid
                  : WindowEffect.mica,
            );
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
    return LiquidGlass(
      radius: 26,
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
      child: Row(
        children: [
          Icon(icon, size: 20, color: enabled ? null : Colors.grey),
          const SizedBox(width: 12),
          Expanded(
            child: Text(
              title,
              style: TextStyle(
                fontSize: 14,
                color: enabled ? null : Colors.grey,
              ),
            ),
          ),
          const SizedBox(width: 12),
          GlassSwitch(
            value: value,
            onChanged: !enabled
                ? null
                : (v) async {
                    if (guard && !await strictAuth(context, title)) return;
                    onChanged(v);
                  },
          ),
        ],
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
    return Padding(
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
        _renderMsg =
            '已指向 ${d['gpu']}（${d['kind'] == 'discrete' ? '独显' : '核显'}）· 重启生效';
      } else {
        _renderMsg = r['message']?.toString() ?? '设置失败';
      }
    });
  }

  Widget _gpuInfoRow() {
    if (_gpus.isEmpty) {
      return Padding(
        padding: const EdgeInsets.only(bottom: 8),
        child: Text(
          '未检测到显卡信息',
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
                color: const Color(0xFF2F7BFF).withValues(alpha: 0.12),
                borderRadius: BorderRadius.circular(999),
              ),
              child: Text(
                '[${g['vendor']}] ${g['name']} · ${g['kind'] == 'discrete' ? '独显' : '核显'}',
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
            GlassChip(
              label: labels[m]!,
              selected: _gpuMode == m,
              onTap: () async {
                if (!await strictAuth(context, '修改显卡模式')) return;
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
    const opts = {
      'cpu': 'CPU',
      'mem': '内存',
      'gpu': 'GPU',
      'npu': 'NPU',
      'temp': '温度',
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
              GlassChip(
                label: e.value,
                selected: Ui.floatMetrics.value.contains(e.key),
                onTap: () async {
                  if (!await strictAuth(context, '修改监控指标')) return;
                  final on = !Ui.floatMetrics.value.contains(e.key);
                  final set = {...Ui.floatMetrics.value};
                  on ? set.add(e.key) : set.remove(e.key);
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
          const Text('简体 / 繁體 / English', style: TextStyle(fontSize: 13)),
          const Spacer(),
          for (final l in ['zh', 'hant', 'en']) ...[
            GlassChip(
              label: {'zh': '简体中文', 'hant': '繁體中文', 'en': 'English'}[l]!,
              selected: I18n.lang == l,
              onTap: () async {
                if (!await strictAuth(context, '切换语言')) return;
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

  Future<void> _checkUpdate() async {
    setState(() => _updateMsg = '检查中…');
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
        setState(() => _updateMsg = '正在后台下载新版本…');
        final dst = '${Directory.systemTemp.path}${Platform.pathSeparator}'
            'QWGuard-update-${DateTime.now().millisecondsSinceEpoch}.exe';
        final dl = Api.downloadUpdate(url, dst);
        if (dl['success'] == true) {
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
        } else {
          setState(() => _updateMsg = '下载失败：${dl['message']}');
        }
      }
    } else {
      setState(() => _updateMsg = r['message']?.toString() ?? '失败');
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
              ? const Text('空')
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
            child: const Text('知道了'),
          ),
        ],
      ),
    );
  }
}
