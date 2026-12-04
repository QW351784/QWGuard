import 'dart:math' as math;
import 'dart:ui' show ImageFilter;

import 'package:flutter/material.dart';

/// 首次进入时的欢迎页，以及进入主界面的交接。
///
/// 动效参考澎湃 OS 4 首次开机完成的那一下：
/// 全屏蓝紫柔光 -> 欢迎页整幅收进中心 -> 桌面从虚化、轻微放大的状态里落定。
/// 不是旧版的光环旋转 + 白光炸开。
class OobeIntro extends StatefulWidget {
  final VoidCallback onDone;

  /// 给外层做背景缩放用。传 null 时不影响原有调用。
  final ValueNotifier<double>? progress;

  const OobeIntro({super.key, required this.onDone, this.progress});

  @override
  State<OobeIntro> createState() => _OobeIntroState();
}

class _OobeIntroState extends State<OobeIntro>
    with SingleTickerProviderStateMixin {
  late final AnimationController _c = AnimationController(
    vsync: this,
    duration: const Duration(milliseconds: 2200),
  );

  bool _done = false;
  bool _skipping = false;

  @override
  void initState() {
    super.initState();
    _c.addListener(_onTick);
    _c.addStatusListener((s) {
      if (s == AnimationStatus.completed) _complete();
    });
    _c.forward();
  }

  void _onTick() {
    widget.progress?.value = _c.value;
    // 收束结束就交棒，别让已经透明的遮罩继续挡着主界面的点击。
    if (_c.value >= 0.94) _complete();
  }

  void _complete() {
    if (_done || !mounted) return;
    _done = true;
    widget.progress?.value = 1;
    widget.onDone();
  }

  Future<void> _skip() async {
    if (_done || _skipping) return;
    _skipping = true;
    if (_c.value < 0.56) {
      await _c.animateTo(
        0.56,
        duration: const Duration(milliseconds: 110),
        curve: Curves.easeOut,
      );
    }
    if (mounted && !_done) _c.forward();
  }

  @override
  void dispose() {
    _c.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final size = MediaQuery.sizeOf(context);

    return Listener(
      behavior: HitTestBehavior.opaque,
      child: AnimatedBuilder(
        animation: _c,
        builder: (_, __) {
          final t = _c.value;

          // 收起：先慢后快，最后 12% 大小；透明度和虚化稍晚一点收尾。
          final shrink = Curves.easeInOutCubic.transform(
            const Interval(0.56, 0.90).transform(t),
          );
          final fade = const Interval(0.78, 0.90).transform(t);
          final veil = const Interval(0.56, 0.90).transform(t);
          final veilFade = const Interval(0.90, 0.96).transform(t);

          // 卡片还盖着全屏时不做无意义的模糊采样；开始收束后再把背景压虚。
          final blurOn = const Interval(0.56, 0.60).transform(t);
          final blurOff = Curves.easeInCubic.transform(
            const Interval(0.70, 0.94).transform(t),
          );
          final blur = 26.0 * blurOn * (1 - blurOff);

          final cardScale = 1.0 - 0.88 * shrink;
          final cardOpacity = (1.0 - fade).clamp(0.0, 1.0);
          final radius = 34.0 * shrink;

          return Stack(
            fit: StackFit.expand,
            children: [
              if (blur > 0.1)
                BackdropFilter(
                  filter: ImageFilter.blur(sigmaX: blur, sigmaY: blur),
                  child: const SizedBox.expand(),
                ),

              // 白柔光：卡片越小，周围那一圈越明显，随后一起散掉。
              Positioned.fill(
                child: IgnorePointer(
                  child: DecoratedBox(
                    decoration: BoxDecoration(
                      gradient: RadialGradient(
                        radius: 0.18 + 0.95 * veil,
                        colors: [
                          Colors.white.withValues(
                            alpha: 0.16 * veil * (1 - veilFade),
                          ),
                          Colors.white.withValues(alpha: 0),
                        ],
                      ),
                    ),
                  ),
                ),
              ),

              Center(
                child: Transform.scale(
                  scale: cardScale,
                  child: Opacity(
                    opacity: cardOpacity,
                    child: DecoratedBox(
                      decoration: BoxDecoration(
                        borderRadius: BorderRadius.circular(radius),
                        boxShadow: [
                          BoxShadow(
                            color: Colors.white.withValues(
                              alpha: 0.26 * shrink,
                            ),
                            blurRadius: 60,
                            spreadRadius: 2,
                          ),
                        ],
                      ),
                      child: ClipRRect(
                        borderRadius: BorderRadius.circular(radius),
                        child: SizedBox(
                          width: size.width,
                          height: size.height,
                          child: _WelcomeSurface(t: t, onStart: _skip),
                        ),
                      ),
                    ),
                  ),
                ),
              ),
            ],
          );
        },
      ),
    );
  }
}

/// 欢迎页本体。背景不逐帧换 shader，只用固定的几层径向光，
/// 避免一个两秒的入场把 GPU 拉满。
class _WelcomeSurface extends StatelessWidget {
  final double t;
  final VoidCallback onStart;

  const _WelcomeSurface({required this.t, required this.onStart});

  @override
  Widget build(BuildContext context) {
    final size = MediaQuery.sizeOf(context);
    final markSize = math.min(size.height * 0.30, 190.0);
    final brandSize = (size.shortestSide * 0.042).clamp(22.0, 30.0).toDouble();
    final buttonWidth = math.min(size.width - 72, 420.0);

    final welcomeT = Curves.easeOutCubic.transform(
      const Interval(0.00, 0.18).transform(t),
    );
    final brandT = Curves.easeOutCubic.transform(
      const Interval(0.04, 0.24).transform(t),
    );
    final markT = Curves.easeOutCubic.transform(
      const Interval(0.10, 0.34).transform(t),
    );
    final buttonT = Curves.easeOutCubic.transform(
      const Interval(0.22, 0.42).transform(t),
    );

    return Stack(
      fit: StackFit.expand,
      children: [
        _AuroraBackground(t: t),

        // 一层很薄的边缘高光，让整页更像玻璃，而不是一张纯色海报。
        Positioned.fill(
          child: IgnorePointer(
            child: DecoratedBox(
              decoration: BoxDecoration(
                border: Border.all(
                  color: Colors.white.withValues(alpha: 0.16),
                  width: 1,
                ),
              ),
            ),
          ),
        ),

        Padding(
          padding: const EdgeInsets.symmetric(horizontal: 32),
          child: Column(
            children: [
              const Spacer(flex: 17),
              Opacity(
                opacity: welcomeT,
                child: Transform.translate(
                  offset: Offset(0, 8 * (1 - welcomeT)),
                  child: Text(
                    '欢迎使用',
                    style: TextStyle(
                      fontSize: 13,
                      letterSpacing: 4.5,
                      color: Colors.white.withValues(alpha: 0.88),
                      shadows: [
                        Shadow(
                          color: Colors.white.withValues(alpha: 0.28),
                          blurRadius: 14,
                        ),
                      ],
                    ),
                  ),
                ),
              ),
              const SizedBox(height: 9),
              Opacity(
                opacity: brandT,
                child: Transform.translate(
                  offset: Offset(0, 10 * (1 - brandT)),
                  child: Text(
                    'QW 安全电脑管家',
                    textAlign: TextAlign.center,
                    style: TextStyle(
                      fontSize: brandSize,
                      fontWeight: FontWeight.w500,
                      letterSpacing: 2.0,
                      color: Colors.white.withValues(alpha: 0.96),
                      shadows: [
                        Shadow(
                          color:
                              const Color(0xFF5B6ED8).withValues(alpha: 0.35),
                          blurRadius: 18,
                          offset: const Offset(0, 4),
                        ),
                      ],
                    ),
                  ),
                ),
              ),
              const Spacer(flex: 3),
              Opacity(
                opacity: markT,
                child: Transform.scale(
                  scale: 0.94 + 0.06 * markT,
                  child: Text(
                    'QW',
                    style: TextStyle(
                      fontSize: markSize,
                      height: 0.92,
                      fontWeight: FontWeight.w200,
                      letterSpacing: -markSize * 0.045,
                      color: Colors.white.withValues(alpha: 0.22),
                      shadows: [
                        Shadow(
                          color: Colors.white.withValues(alpha: 0.16),
                          blurRadius: 40,
                        ),
                      ],
                    ),
                  ),
                ),
              ),
              const Spacer(flex: 15),
              Opacity(
                opacity: buttonT,
                child: Transform.translate(
                  offset: Offset(0, 10 * (1 - buttonT)),
                  child: _StartButton(width: buttonWidth, onTap: onStart),
                ),
              ),
              const SizedBox(height: 30),
            ],
          ),
        ),
      ],
    );
  }
}

class _StartButton extends StatefulWidget {
  final double width;
  final VoidCallback onTap;

  const _StartButton({required this.width, required this.onTap});

  @override
  State<_StartButton> createState() => _StartButtonState();
}

class _StartButtonState extends State<_StartButton> {
  bool _down = false;

  @override
  Widget build(BuildContext context) {
    return Semantics(
      button: true,
      label: '开始使用',
      child: MouseRegion(
        cursor: SystemMouseCursors.click,
        child: GestureDetector(
          onTapDown: (_) => setState(() => _down = true),
          onTapCancel: () => setState(() => _down = false),
          onTapUp: (_) => setState(() => _down = false),
          onTap: widget.onTap,
          child: AnimatedScale(
            scale: _down ? 0.975 : 1.0,
            duration: const Duration(milliseconds: 120),
            curve: Curves.easeOutCubic,
            child: AnimatedContainer(
              duration: const Duration(milliseconds: 120),
              curve: Curves.easeOutCubic,
              width: widget.width,
              height: 52,
              alignment: Alignment.center,
              decoration: BoxDecoration(
                color: Colors.white.withValues(alpha: _down ? 0.30 : 0.19),
                borderRadius: BorderRadius.circular(26),
                border: Border.all(
                  color: Colors.white.withValues(alpha: 0.48),
                  width: 0.8,
                ),
                boxShadow: [
                  BoxShadow(
                    color: const Color(0xFF3A4DA4).withValues(
                      alpha: _down ? 0.20 : 0.12,
                    ),
                    blurRadius: _down ? 10 : 18,
                    offset: Offset(0, _down ? 4 : 8),
                  ),
                ],
              ),
              child: Text(
                '开始使用',
                style: TextStyle(
                  fontSize: 15,
                  fontWeight: FontWeight.w600,
                  letterSpacing: 2.4,
                  color: const Color(0xFF2B3F86).withValues(
                    alpha: _down ? 0.86 : 1.0,
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _AuroraBackground extends StatelessWidget {
  final double t;

  const _AuroraBackground({required this.t});

  @override
  Widget build(BuildContext context) {
    return LayoutBuilder(
      builder: (context, constraints) {
        final w = constraints.maxWidth;
        final h = constraints.maxHeight;
        final s = math.max(w, h);
        // 很慢的一点点漂移，不是实时噪声；整页只有几个静态渐变在动。
        final drift = math.sin(t * math.pi * 2) * 8.0;

        return Stack(
          fit: StackFit.expand,
          children: [
            const DecoratedBox(
              decoration: BoxDecoration(
                gradient: LinearGradient(
                  begin: Alignment.topCenter,
                  end: Alignment.bottomCenter,
                  colors: [
                    Color(0xFF6F84F2),
                    Color(0xFF9C9BF6),
                    Color(0xFFC9C7FF),
                    Color(0xFFE6F6FF),
                  ],
                  stops: [0.0, 0.38, 0.72, 1.0],
                ),
              ),
            ),
            Positioned(
              left: -s * 0.34 + drift,
              top: -s * 0.26,
              child: _Bloom(color: const Color(0x99F3B4E6), size: s * 0.95),
            ),
            Positioned(
              right: -s * 0.30 - drift,
              top: h * 0.06,
              child: _Bloom(color: const Color(0x88A9DFFF), size: s * 0.90),
            ),
            Positioned(
              left: w * 0.04,
              bottom: -s * 0.36,
              child: _Bloom(color: const Color(0xCCFFFFFF), size: s * 0.85),
            ),
            Positioned.fill(
              child: DecoratedBox(
                decoration: BoxDecoration(
                  gradient: LinearGradient(
                    begin: Alignment.topLeft,
                    end: Alignment.bottomRight,
                    colors: [
                      Colors.white.withValues(alpha: 0.06),
                      Colors.white.withValues(alpha: 0),
                      Colors.white.withValues(alpha: 0.05),
                    ],
                    stops: const [0.0, 0.52, 1.0],
                  ),
                ),
              ),
            ),
          ],
        );
      },
    );
  }
}

class _Bloom extends StatelessWidget {
  final Color color;
  final double size;

  const _Bloom({required this.color, required this.size});

  @override
  Widget build(BuildContext context) {
    return IgnorePointer(
      child: Container(
        width: size,
        height: size,
        decoration: BoxDecoration(
          shape: BoxShape.circle,
          gradient: RadialGradient(
            colors: [color, color.withValues(alpha: 0)],
            stops: const [0.0, 1.0],
          ),
        ),
      ),
    );
  }
}
