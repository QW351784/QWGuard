import 'dart:math' as math;

import 'package:flutter/material.dart';

import 'bridge.dart';
import 'i18n.dart';
import 'state.dart';

/// 明暗主题切换过渡动画：
/// 切换主题时，新主题的色调从屏幕中心以圆形光波扩散铺满，
/// 同时浮出主题名称与文案，避免界面「啪」地一下硬切。
class ThemeTransitionVeil extends StatefulWidget {
  final Widget child;
  const ThemeTransitionVeil({super.key, required this.child});

  @override
  State<ThemeTransitionVeil> createState() => _ThemeTransitionVeilState();
}

class _ThemeTransitionVeilState extends State<ThemeTransitionVeil>
    with SingleTickerProviderStateMixin {
  late final AnimationController _c = AnimationController(
    vsync: this,
    duration: const Duration(milliseconds: 760),
  );
  bool _toDark = false;
  String _title = '';
  String _copy = '';

  @override
  void initState() {
    super.initState();
    Ui.theme.addListener(_onTheme);
    _toDark = _resolveDark(Ui.theme.value);
    final c = _copyOf(Ui.theme.value);
    _title = c.$1;
    _copy = c.$2;
  }

  @override
  void dispose() {
    Ui.theme.removeListener(_onTheme);
    _c.dispose();
    super.dispose();
  }

  bool _resolveDark(ThemeOption t) {
    switch (t) {
      case ThemeOption.light:
        return false;
      case ThemeOption.dark:
        return true;
      case ThemeOption.system:
        return WidgetsBinding.instance.platformDispatcher.platformBrightness ==
            Brightness.dark;
      case ThemeOption.smart:
        final h = DateTime.now().hour;
        return !(h >= 6 && h < 18);
    }
  }

  (String, String) _copyOf(ThemeOption t) {
    final dark = _resolveDark(t);
    switch (t) {
      case ThemeOption.light:
        return (I18n.t('浅色模式'), I18n.t('通透晨光 · 玻璃折射更清亮'));
      case ThemeOption.dark:
        return (I18n.t('深色模式'), I18n.t('星夜深蓝 · 护眼沉稳'));
      case ThemeOption.system:
        return dark
            ? (I18n.t('跟随系统 · 深色'), I18n.t('随系统明暗流转 · 星夜'))
            : (I18n.t('跟随系统 · 浅色'), I18n.t('随系统明暗流转 · 晨光'));
      case ThemeOption.smart:
        return dark
            ? (I18n.t('智能 · 深色模式'), I18n.t('夜间自动切换 · 星夜深蓝'))
            : (I18n.t('智能 · 浅色模式'), I18n.t('白天自动切换 · 通透晨光'));
    }
  }

  void _onTheme() {
    if (!mounted) return;
    final c = _copyOf(Ui.theme.value);
    setState(() {
      _toDark = _resolveDark(Ui.theme.value);
      _title = c.$1;
      _copy = c.$2;
    });
    _c.forward(from: 0);
  }

  @override
  Widget build(BuildContext context) {
    return Stack(
      children: [
        widget.child,
        Positioned.fill(
          child: IgnorePointer(
            child: AnimatedBuilder(
              animation: _c,
              builder: (context, _) {
                if (_c.value == 0 || _c.isCompleted) {
                  return const SizedBox.shrink();
                }
                final t = Curves.easeInOutCubic.transform(_c.value);
                // 文案卡片：前 35% 淡入上浮，后 25% 淡出
                final v = _c.value;
                final labelOpacity = v < 0.35
                    ? v / 0.35
                    : v > 0.75
                        ? ((1 - v) / 0.25).clamp(0.0, 1.0)
                        : 1.0;
                final slide = (1 - labelOpacity) * 14.0;
                return Directionality(
                  textDirection: TextDirection.ltr,
                  child: Stack(
                    fit: StackFit.expand,
                    children: [
                      // 圆形光波：从中心向四周扩散
                      CustomPaint(
                        painter: _WavePainter(
                          progress: t,
                          dark: _toDark,
                          fade: v > 0.7 ? 1 - (v - 0.7) / 0.3 : 1.0,
                        ),
                      ),
                      Center(
                        child: Transform.translate(
                          offset: Offset(0, slide),
                          child: Opacity(
                            opacity: labelOpacity.clamp(0.0, 1.0),
                            child: _labelCard(),
                          ),
                        ),
                      ),
                    ],
                  ),
                );
              },
            ),
          ),
        ),
      ],
    );
  }

  Widget _labelCard() {
    final fg = _toDark ? Colors.white : const Color(0xFF1B2434);
    final sub = _toDark ? Colors.white70 : Colors.black54;
    final bg = _toDark
        ? const Color(0xCC1A2230)
        : const Color(0xCCFFFFFF);
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 26, vertical: 18),
      decoration: BoxDecoration(
        color: bg,
        borderRadius: BorderRadius.circular(24),
        boxShadow: [
          BoxShadow(
            color: (_toDark ? Colors.black : const Color(0xFF2F7BFF))
                .withOpacity(_toDark ? 0.45 : 0.18),
            blurRadius: 28,
            spreadRadius: 2,
          ),
        ],
        border: Border.all(
          color: _toDark ? Colors.white24 : Colors.white,
          width: 1,
        ),
      ),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(
            _toDark ? Icons.dark_mode_rounded : Icons.light_mode_rounded,
            size: 34,
            color: _toDark ? const Color(0xFF9EC5FF) : const Color(0xFF2F7BFF),
          ),
          const SizedBox(height: 10),
          Text(
            _title,
            style: TextStyle(
              fontSize: 18,
              fontWeight: FontWeight.w700,
              color: fg,
            ),
          ),
          const SizedBox(height: 4),
          Text(_copy, style: TextStyle(fontSize: 12.5, color: sub)),
        ],
      ),
    );
  }
}

class _WavePainter extends CustomPainter {
  final double progress;
  final bool dark;
  final double fade;
  const _WavePainter({
    required this.progress,
    required this.dark,
    required this.fade,
  });

  @override
  void paint(Canvas canvas, Size size) {
    final center = Offset(size.width / 2, size.height / 2);
    final maxR = math.sqrt(size.width * size.width + size.height * size.height) / 2;
    final r = maxR * progress * 1.08;
    if (r <= 0) return;
    final c0 = dark ? const Color(0xFF1B3A6B) : const Color(0xFFBFD8FF);
    final c1 = dark ? const Color(0xFF0E1420) : const Color(0xFFF4F8FF);
    final paint = Paint()
      ..shader = RadialGradient(
        colors: [
          c0.withOpacity(0.0),
          c0.withOpacity(0.55 * fade),
          c1.withOpacity(0.92 * fade),
        ],
        stops: const [0.0, 0.62, 1.0],
      ).createShader(Rect.fromCircle(center: center, radius: r))
      ..maskFilter = MaskFilter.blur(BlurStyle.normal, 18);
    canvas.drawCircle(center, r, paint);
    // 光波边缘亮环
    final ring = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 2.4
      ..color = (dark ? const Color(0xFF9EC5FF) : Colors.white)
          .withOpacity(0.75 * (1 - progress) * fade);
    canvas.drawCircle(center, r, ring);
  }

  @override
  bool shouldRepaint(covariant _WavePainter old) =>
      old.progress != progress || old.dark != dark || old.fade != fade;
}