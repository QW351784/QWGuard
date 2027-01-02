import 'dart:math' as math;

import 'package:flutter/material.dart';

import 'state.dart';
import 'theme.dart';

/// 微式同款磁吸卡片：
/// - 指针进入后卡片朝指针方向轻微平移并做 3D 透视倾斜；
/// - 卡片表面有一团跟随指针的柔光高光，描边同步亮起；
/// - 离开/松手由弹簧缓动回正；支持开关与低占用模式降级为静态玻璃卡。
///
/// 只包裹首页若干卡片，指针事件只在当前悬停卡上触发重建，
/// 不让整页每帧刷新；低占用模式下完全退化为普通 [LiquidGlass]。
class MagneticCard extends StatefulWidget {
  final Widget child;
  final double radius;
  final EdgeInsetsGeometry padding;
  final VoidCallback? onTap;
  final Gradient? gradient;
  final Color? glowColor;
  final bool forceGlass;

  const MagneticCard({
    super.key,
    required this.child,
    this.radius = 24,
    this.padding = const EdgeInsets.all(18),
    this.onTap,
    this.gradient,
    this.glowColor,
    this.forceGlass = false,
  });

  @override
  State<MagneticCard> createState() => _MagneticCardState();
}

class _MagneticCardState extends State<MagneticCard> {
  bool _hover = false;
  bool _down = false;
  Offset _tilt = Offset.zero;
  Offset _spot = const Offset(0.5, 0.5);
  final GlobalKey _boxKey = GlobalKey();

  bool get _motion => Ui.isOn('cardEntrance') && !Ui.lowGpu.value;

  /// 首页卡片位于滚动容器内，布局约束高度可能是无限，不能直接用
  /// constraints.biggest；改从自身 RenderBox 读取真实尺寸。
  Size _boxSize() {
    final ro = _boxKey.currentContext?.findRenderObject();
    return ro is RenderBox && ro.hasSize ? ro.size : Size.zero;
  }

  void _updateFromLocal(Offset local) => _updateWithSize(local, _boxSize());

  void _updateWithSize(Offset local, Size size) {
    if (!_motion || size.width <= 0 || size.height <= 0) return;
    final nx = (local.dx / size.width).clamp(0.0, 1.0);
    final ny = (local.dy / size.height).clamp(0.0, 1.0);
    setState(() {
      _spot = Offset(nx, ny);
      _tilt = Offset((nx - 0.5) * 2, (ny - 0.5) * 2);
    });
  }

  void _leave() {
    if (!_hover && _tilt == Offset.zero) return;
    setState(() {
      _hover = false;
      _down = false;
      _tilt = Offset.zero;
      _spot = const Offset(0.5, 0.5);
    });
  }

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final glow = widget.glowColor ?? Theme.of(context).colorScheme.primary;
    if (!_motion) {
      return LiquidGlass(
        radius: widget.radius,
        padding: widget.padding,
        onTap: widget.onTap,
        gradient: widget.gradient,
        forceGlass: widget.forceGlass,
        child: widget.child,
      );
    }
    return LayoutBuilder(
      builder: (context, constraints) {
        return MouseRegion(
          key: _boxKey,
          cursor: widget.onTap != null
              ? SystemMouseCursors.click
              : SystemMouseCursors.basic,
          onEnter: (_) => setState(() => _hover = true),
          onHover: (e) => _updateFromLocal(e.localPosition),
          onExit: (_) => _leave(),
          child: GestureDetector(
            behavior: HitTestBehavior.opaque,
            onTapDown: (e) {
              setState(() => _down = true);
              _updateFromLocal(e.localPosition);
            },
            onTapUp: (_) => setState(() => _down = false),
            onTapCancel: () => setState(() => _down = false),
            onTap: widget.onTap,
            child: TweenAnimationBuilder<double>(
              tween: Tween(end: (_hover || _down) ? 1.0 : 0.0),
              duration: Ui.dur('cardEntrance', 220),
              curve: Curves.easeOutCubic,
              builder: (_, lift, child) => DecoratedBox(
                decoration: BoxDecoration(
                  borderRadius: BorderRadius.circular(widget.radius),
                  boxShadow: [
                    if (lift > 0.01)
                      BoxShadow(
                        color: glow.withValues(alpha: (isDark ? 0.30 : 0.22) * lift),
                        blurRadius: 30,
                        spreadRadius: -2 + 2 * lift,
                        offset: const Offset(0, 12),
                      ),
                  ],
                ),
                child: child,
              ),
              child: TweenAnimationBuilder<Offset>(
                tween: Tween(end: _tilt),
                duration: Ui.dur('cardEntrance', 190),
                curve: Curves.easeOutCubic,
                builder: (_, tilt, child) {
                  final m = Matrix4.identity()
                    ..setEntry(3, 2, 0.0014)
                    ..rotateX(-tilt.dy * 0.072)
                    ..rotateY(tilt.dx * 0.094);
                  final pull = (_hover || _down) ? 1.0 : 0.0;
                  m.translate(tilt.dx * 5.5 * pull, tilt.dy * 5.5 * pull);
                  final scale = _down ? 0.972 : (_hover ? 1.016 : 1.0);
                  m.scale(scale, scale, 1.0);
                  return Transform(
                    alignment: Alignment.center,
                    transform: m,
                    child: child,
                  );
                },
                child: Stack(
                  children: [
                    LiquidGlass(
                      radius: widget.radius,
                      padding: widget.padding,
                      onTap: widget.onTap,
                      gradient: widget.gradient,
                      forceGlass: widget.forceGlass,
                      child: widget.child,
                    ),
                    Positioned.fill(
                      child: IgnorePointer(
                        child: ClipPath(
                          clipper: SquircleClipper(widget.radius),
                          child: AnimatedOpacity(
                            opacity: (_hover || _down) ? 1 : 0,
                            duration: Ui.dur('cardEntrance', 180),
                            curve: Curves.easeOut,
                            child: CustomPaint(
                              painter: _MagneticSpotPainter(
                                spot: _spot,
                                color: glow,
                                dark: isDark,
                                radius: widget.radius,
                              ),
                            ),
                          ),
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ),
        );
      },
    );
  }
}

class _MagneticSpotPainter extends CustomPainter {
  final Offset spot;
  final Color color;
  final bool dark;
  final double radius;
  const _MagneticSpotPainter({
    required this.spot,
    required this.color,
    required this.dark,
    required this.radius,
  });

  @override
  void paint(Canvas canvas, Size size) {
    if (size.width <= 1 || size.height <= 1) return;
    final center = Offset(spot.dx * size.width, spot.dy * size.height);
    final r = math.max(size.width, size.height) * 0.72;
    // 跟随指针的柔光高光，像磁铁把光吸在指针附近
    final shader = RadialGradient(
      colors: [
        color.withValues(alpha: dark ? 0.30 : 0.22),
        color.withValues(alpha: dark ? 0.10 : 0.08),
        color.withValues(alpha: 0.0),
      ],
      stops: const [0.0, 0.42, 1.0],
    ).createShader(Rect.fromCircle(center: center, radius: r));
    canvas.drawRect(Offset.zero & size, Paint()..shader = shader);

    // 高光移动时描边也顺着指针方向变亮
    final rect = Rect.fromLTWH(0.7, 0.7, size.width - 1.4, size.height - 1.4);
    final path = squirclePath(rect, radius);
    final dx = spot.dx * 2 - 1;
    final dy = spot.dy * 2 - 1;
    final edge = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1.25
      ..shader = LinearGradient(
        begin: Alignment(dx, dy),
        end: Alignment(-dx, -dy),
        colors: [
          Colors.white.withValues(alpha: dark ? 0.72 : 0.95),
          color.withValues(alpha: dark ? 0.55 : 0.42),
          Colors.white.withValues(alpha: 0.08),
        ],
        stops: const [0.0, 0.45, 1.0],
      ).createShader(rect);
    canvas.drawPath(path, edge);
  }

  @override
  bool shouldRepaint(covariant _MagneticSpotPainter old) =>
      old.spot != spot || old.color != color || old.dark != dark || old.radius != radius;
}
