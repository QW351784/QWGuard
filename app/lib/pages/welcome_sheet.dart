part of '../pages.dart';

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

  /// 五档材质：默认混搭（控件玻璃 + 背景云母）
  static const _materials = [
    (
      'auto',
      '智能混搭（默认）',
      '按钮和选项用液态玻璃，窗口背景用 Win11 云母，各管一块',
      Icons.auto_awesome_rounded,
    ),
    ('mica', 'Windows 11 云母', '整窗云母，接近系统原生外观', Icons.blur_on_rounded),
    (
      'aero',
      'Windows 7 Aero',
      '薄雾玻璃加顶部强高光，老 Aero 那种通透感',
      Icons.wb_sunny_rounded,
    ),
    ('glass', '液态玻璃', '液态玻璃，含边缘色散与折射高光', Icons.water_drop_rounded),
    ('solid', '纯色', '不透明实色，最省性能', Icons.square_rounded),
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
                        child: Text(I18n.lang == 'en' ? 'Back' : '上一步'),
                      )
                    else
                      const SizedBox(width: 64),
                    const Spacer(),
                    LiquidButton(
                      text: _page == 2
                          ? I18n.t('confirm')
                          : (I18n.lang == 'en' ? 'Next' : '下一步'),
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
        const Text(
          '界面材质',
          style: TextStyle(fontSize: 13, fontWeight: FontWeight.w600),
        ),
        const SizedBox(height: 5),
        Text(
          '默认混搭：控件为液态玻璃，窗口背景为 Windows 11 云母；可改为全玻璃、Aero 或纯色。',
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
        const Text(
          '动画效果',
          style: TextStyle(fontSize: 13, fontWeight: FontWeight.w600),
        ),
        const SizedBox(height: 5),
        Text(
          '每一项都能单独关，关掉后对应效果立即停止，配置会记住。',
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
                Padding(
                  padding: const EdgeInsets.only(bottom: 6),
                  child: LiquidGlass(
                    radius: 20,
                    padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
                    blur: false,
                    child: Row(
                      children: [
                        Expanded(
                          child: Text(
                            I18n.lang == 'en' ? a.en : a.zh,
                            style: const TextStyle(fontSize: 12.5),
                          ),
                        ),
                        const SizedBox(width: 10),
                        GlassSwitch(
                          width: 40,
                          height: 23,
                          value: _anim[a.key] ?? a.defaultOn,
                          onChanged: (v) => setState(() => _anim[a.key] = v),
                        ),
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
        Row(
          children: [
            Text(
              '${I18n.t('language')}:',
              style: const TextStyle(fontSize: 12.5),
            ),
            const SizedBox(width: 8),
            // 写全称，不用「简 / 繁 / EN」这种缩写 —— 用户第一眼要能看懂是什么语言
            GlassChip(
              label: '简体中文',
              selected: _lang == 'zh',
              onTap: () => setState(() => _lang = 'zh'),
            ),
            const SizedBox(width: 6),
            GlassChip(
              label: '繁體中文',
              selected: _lang == 'hant',
              onTap: () => setState(() => _lang = 'hant'),
            ),
            const SizedBox(width: 6),
            GlassChip(
              label: 'English',
              selected: _lang == 'en',
              onTap: () => setState(() => _lang = 'en'),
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
