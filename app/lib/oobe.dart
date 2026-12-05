import 'dart:math' as math;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

/// 首次进入 / 每次前台启动的欢迎页。
///
/// 视觉参考澎湃 OS 4 首次开机完成的那一下，但不再做“白字铺在浅紫渐变上”
/// 的平面海报：浅蓝底、玻璃球、深色字、明确的入场节奏，点“开始使用”后
/// 整页收束成一条光并交棒给桌面。动画不会自己走完跳过，用户能看到完整过程。
class OobeIntro extends StatefulWidget {
  final VoidCallback onDone;

  /// 只在“收束”阶段写 0..1，外层用它做桌面从虚化/放大中落定。
  final ValueNotifier<double>? progress;

  const OobeIntro({super.key, required this.onDone, this.progress});

  @override
  State<OobeIntro> createState() => _OobeIntroState();
}

class _OobeIntroState extends State<OobeIntro>
    with TickerProviderStateMixin {
  late final AnimationController _entry = AnimationController(
    vsync: this,
    duration: const Duration(milliseconds: 1750),
  );
  late final AnimationController _exit = AnimationController(
    vsync: this,
    duration: const Duration(milliseconds: 760),
  );

  bool _done = false;

  @override
  void initState() {
    super.initState();
    _entry.forward();
    _exit.addListener(() {
      widget.progress?.value = _exit.value;
    });
    _exit.addStatusListener((s) {
      if (s == AnimationStatus.completed) _finish();
    });
  }

  void _finish() {
    if (_done || !mounted) return;
    _done = true;
    widget.progress?.value = 1;
    widget.onDone();
  }

  void _start() {
    if (_done || _exit.isAnimating) return;
    // 入口还没走完就点，也让入口先定住，避免收束时元素还在错位。
    if (_entry.value < 1) _entry.value = 1;
    _exit.forward(from: 0);
  }

  KeyEventResult _onKey(FocusNode node, KeyEvent e) {
    if (e is KeyDownEvent &&
        (e.logicalKey == LogicalKeyboardKey.enter ||
            e.logicalKey == LogicalKeyboardKey.space)) {
      _start();
      return KeyEventResult.handled;
    }
    return KeyEventResult.ignored;
  }

  @override
  void dispose() {
    _entry.dispose();
    _exit.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final size = MediaQuery.sizeOf(context);
    return Focus(
      autofocus: true,
      onKeyEvent: _onKey,
      child: AnimatedBuilder(
        animation: Listenable.merge([_entry, _exit]),
        builder: (_, __) {
          final e = Curves.easeOutCubic.transform(_entry.value);
          final x = Curves.easeInOutCubic.transform(_exit.value);
          final sceneOpacity = (1 - x).clamp(0.0, 1.0);
          final sceneScale = 1 - 0.075 * x;

          return Stack(
            fit: StackFit.expand,
            children: [
              // 整页收束：先轻微缩小、变淡，最后只留中心一条光。
              Opacity(
                opacity: sceneOpacity,
                child: Transform.scale(
                  scale: sceneScale,
                  child: _WelcomeSurface(
                    t: e,
                    size: size,
                    onStart: _start,
                  ),
                ),
              ),

              // 收束时的中心光：不打乱入场，只在 0.55 之后快速扩散、消失。
              if (_exit.value > 0.45)
                Positioned.fill(
                  child: IgnorePointer(
                    child: _CollapseFlash(t: ((_exit.value - 0.45) / 0.55)
                        .clamp(0.0, 1.0)),
                  ),
                ),
            ],
          );
        },
      ),
    );
  }
}

class _WelcomeSurface extends StatelessWidget {
  final double t;
  final Size size;
  final VoidCallback onStart;

  const _WelcomeSurface({
    required this.t,
    required this.size,
    required this.onStart,
  });

  @override
  Widget build(BuildContext context) {
    final markT = Curves.easeOutBack.transform(
      const Interval(0.06, 0.48).transform(t),
    );
    final titleT = Curves.easeOutCubic.transform(
      const Interval(0.24, 0.56).transform(t),
    );
    final subT = Curves.easeOutCubic.transform(
      const Interval(0.34, 0.66).transform(t),
    );
    final btnT = Curves.easeOutCubic.transform(
      const Interval(0.44, 0.78).transform(t),
    );
    final footerT = Curves.easeOutCubic.transform(
      const Interval(0.55, 0.9).transform(t),
    );
    final orb = math.min(size.height * 0.30, 178.0);

    return DecoratedBox(
      decoration: const BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.topCenter,
          end: Alignment.bottomCenter,
          colors: [
            Color(0xFFF1F6FF),
            Color(0xFFE4EEFF),
            Color(0xFFF8FBFF),
          ],
          stops: [0.0, 0.56, 1.0],
        ),
      ),
      child: Stack(
        fit: StackFit.expand,
        children: [
          // 静态柔光，不逐帧换 shader；入场时只做很轻的位移。
          Positioned(
            left: -size.width * 0.25 + 12 * t,
            top: -size.height * 0.16,
            child: _SoftBloom(
              color: const Color(0x669DBEFF),
              size: size.width * 0.78,
            ),
          ),
          Positioned(
            right: -size.width * 0.23 - 10 * t,
            top: size.height * 0.22,
            child: _SoftBloom(
              color: const Color(0x55D8BDFF),
              size: size.width * 0.66,
            ),
          ),
          Positioned(
            left: size.width * 0.1,
            bottom: -size.height * 0.22,
            child: _SoftBloom(
              color: const Color(0xCCFFFFFF),
              size: size.width * 0.7,
            ),
          ),
          // 极细的网格/噪点感：只画几条透明线，让浅色底不空。
          Positioned.fill(
            child: IgnorePointer(
              child: CustomPaint(painter: _SoftGridPainter(t)),
            ),
          ),

          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 30),
            child: Column(
              children: [
                const Spacer(flex: 18),
                Opacity(
                  opacity: titleT,
                  child: Transform.translate(
                    offset: Offset(0, 10 * (1 - titleT)),
                    child: Text(
                      'QW SECURITY',
                      textAlign: TextAlign.center,
                      style: TextStyle(
                        fontSize: 11,
                        fontWeight: FontWeight.w700,
                        letterSpacing: 5.2,
                        color: const Color(0xFF2F7BFF).withValues(alpha: 0.72),
                      ),
                    ),
                  ),
                ),
                const SizedBox(height: 18),
                Opacity(
                  opacity: markT,
                  child: Transform.scale(
                    scale: 0.82 + 0.18 * markT,
                    child: _GlassOrb(size: orb),
                  ),
                ),
                const SizedBox(height: 24),
                Opacity(
                  opacity: titleT,
                  child: Transform.translate(
                    offset: Offset(0, 12 * (1 - titleT)),
                    child: Text(
                      'QW 安全电脑管家',
                      textAlign: TextAlign.center,
                      style: TextStyle(
                        fontSize: 26,
                        height: 1.1,
                        fontWeight: FontWeight.w800,
                        letterSpacing: 0.6,
                        color: const Color(0xFF17233D),
                        shadows: [
                          Shadow(
                            color: Colors.white.withValues(alpha: 0.8),
                            blurRadius: 16,
                            offset: const Offset(0, 2),
                          ),
                        ],
                      ),
                    ),
                  ),
                ),
                const SizedBox(height: 9),
                Opacity(
                  opacity: subT,
                  child: Text(
                    '轻量守护 · 安静运行',
                    style: TextStyle(
                      fontSize: 12.5,
                      letterSpacing: 2.2,
                      color: const Color(0xFF52617A).withValues(alpha: 0.9),
                    ),
                  ),
                ),
                const Spacer(flex: 15),
                Opacity(
                  opacity: btnT,
                  child: Transform.translate(
                    offset: Offset(0, 12 * (1 - btnT)),
                    child: _StartButton(onTap: onStart),
                  ),
                ),
                const SizedBox(height: 16),
                Opacity(
                  opacity: footerT * 0.85,
                  child: const Text(
                    '按 Enter 也可以开始',
                    style: TextStyle(
                      fontSize: 10.5,
                      letterSpacing: 1.2,
                      color: Color(0xFF7B879B),
                    ),
                  ),
                ),
                const SizedBox(height: 26),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

/// 玻璃球：外圈柔光 + 内层玻璃圆 + 蓝色盾牌。
/// 不用图片资源，纯 Flutter 绘制，安装包不增体积。
class _GlassOrb extends StatelessWidget {
  final double size;
  const _GlassOrb({required this.size});

  @override
  Widget build(BuildContext context) {
    final inner = size * 0.62;
    return SizedBox(
      width: size,
      height: size,
      child: Stack(
        alignment: Alignment.center,
        children: [
          // 外层柔光
          Container(
            width: size,
            height: size,
            decoration: BoxDecoration(
              shape: BoxShape.circle,
              gradient: RadialGradient(
                colors: [
                  const Color(0xFF6EA8FF).withValues(alpha: 0.30),
                  const Color(0xFF6EA8FF).withValues(alpha: 0.10),
                  Colors.transparent,
                ],
                stops: const [0.0, 0.58, 1.0],
              ),
            ),
          ),
          // 外圈玻璃环
          Container(
            width: size * 0.83,
            height: size * 0.83,
            decoration: BoxDecoration(
              shape: BoxShape.circle,
              gradient: LinearGradient(
                begin: Alignment.topLeft,
                end: Alignment.bottomRight,
                colors: [
                  Colors.white.withValues(alpha: 0.86),
                  Colors.white.withValues(alpha: 0.28),
                  const Color(0xFFB9D2FF).withValues(alpha: 0.30),
                ],
              ),
              border: Border.all(
                color: Colors.white.withValues(alpha: 0.9),
                width: 1.2,
              ),
              boxShadow: [
                BoxShadow(
                  color: const Color(0xFF2F7BFF).withValues(alpha: 0.22),
                  blurRadius: 36,
                  spreadRadius: 4,
                  offset: const Offset(0, 14),
                ),
                BoxShadow(
                  color: Colors.white.withValues(alpha: 0.9),
                  blurRadius: 18,
                  offset: const Offset(-6, -8),
                ),
              ],
            ),
          ),
          // 内层玻璃面
          Container(
            width: inner,
            height: inner,
            decoration: BoxDecoration(
              shape: BoxShape.circle,
              gradient: LinearGradient(
                begin: Alignment.topLeft,
                end: Alignment.bottomRight,
                colors: [
                  Colors.white.withValues(alpha: 0.96),
                  const Color(0xFFEAF2FF).withValues(alpha: 0.82),
                ],
              ),
              border: Border.all(
                color: Colors.white.withValues(alpha: 0.86),
                width: 1,
              ),
              boxShadow: [
                BoxShadow(
                  color: const Color(0xFF2F7BFF).withValues(alpha: 0.18),
                  blurRadius: 22,
                  offset: const Offset(0, 8),
                ),
              ],
            ),
            child: Icon(
              Icons.shield_rounded,
              size: inner * 0.46,
              color: const Color(0xFF2F7BFF),
            ),
          ),
          // 顶部高光
          Positioned(
            top: size * 0.18,
            left: size * 0.30,
            child: Container(
              width: size * 0.22,
              height: size * 0.10,
              decoration: BoxDecoration(
                borderRadius: BorderRadius.circular(size),
                gradient: LinearGradient(
                  colors: [
                    Colors.white.withValues(alpha: 0.85),
                    Colors.white.withValues(alpha: 0),
                  ],
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _StartButton extends StatefulWidget {
  final VoidCallback onTap;
  const _StartButton({required this.onTap});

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
            scale: _down ? 0.97 : 1.0,
            duration: const Duration(milliseconds: 110),
            curve: Curves.easeOutCubic,
            child: AnimatedContainer(
              duration: const Duration(milliseconds: 110),
              curve: Curves.easeOutCubic,
              width: 238,
              height: 50,
              alignment: Alignment.center,
              decoration: BoxDecoration(
                borderRadius: BorderRadius.circular(25),
                gradient: const LinearGradient(
                  begin: Alignment.topLeft,
                  end: Alignment.bottomRight,
                  colors: [Color(0xFF4C93FF), Color(0xFF2F6BFF)],
                ),
                border: Border.all(
                  color: Colors.white.withValues(alpha: 0.55),
                  width: 0.9,
                ),
                boxShadow: [
                  BoxShadow(
                    color: const Color(0xFF2F6BFF)
                        .withValues(alpha: _down ? 0.22 : 0.34),
                    blurRadius: _down ? 14 : 26,
                    offset: Offset(0, _down ? 5 : 12),
                  ),
                  BoxShadow(
                    color: Colors.white.withValues(alpha: 0.35),
                    blurRadius: 8,
                    offset: const Offset(0, -2),
                  ),
                ],
              ),
              child: const Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Text(
                    '开始使用',
                    style: TextStyle(
                      fontSize: 15,
                      fontWeight: FontWeight.w700,
                      letterSpacing: 2.4,
                      color: Colors.white,
                    ),
                  ),
                  SizedBox(width: 9),
                  Icon(
                    Icons.arrow_forward_rounded,
                    size: 17,
                    color: Colors.white,
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _SoftBloom extends StatelessWidget {
  final Color color;
  final double size;
  const _SoftBloom({required this.color, required this.size});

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

class _SoftGridPainter extends CustomPainter {
  final double t;
  const _SoftGridPainter(this.t);

  @override
  void paint(Canvas canvas, Size size) {
    final paint = Paint()
      ..color = const Color(0xFF2F7BFF).withValues(alpha: 0.035)
      ..strokeWidth = 0.7;
    const gap = 56.0;
    final drift = 8 * t;
    for (double x = -gap + drift; x < size.width + gap; x += gap) {
      canvas.drawLine(Offset(x, 0), Offset(x, size.height), paint);
    }
    for (double y = -gap + drift; y < size.height + gap; y += gap) {
      canvas.drawLine(Offset(0, y), Offset(size.width, y), paint);
    }
  }

  @override
  bool shouldRepaint(covariant _SoftGridPainter old) => old.t != t;
}

class _CollapseFlash extends StatelessWidget {
  final double t;
  const _CollapseFlash({required this.t});

  @override
  Widget build(BuildContext context) {
    final e = Curves.easeOutQuint.transform(t);
    return DecoratedBox(
      decoration: BoxDecoration(
        gradient: RadialGradient(
          radius: 0.04 + 0.75 * e,
          colors: [
            Colors.white.withValues(alpha: 0.75 * (1 - e)),
            Colors.white.withValues(alpha: 0.18 * (1 - e)),
            Colors.white.withValues(alpha: 0),
          ],
          stops: const [0.0, 0.42, 1.0],
        ),
      ),
    );
  }
}
