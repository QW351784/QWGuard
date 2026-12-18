import 'dart:math' as math;

import 'package:flutter/material.dart';
import 'package:flutter/scheduler.dart';

/// 鸿蒙式粒子跟随滑块：
/// - 手指/鼠标拖动时，拇指处迸发光粒并沿轨拖尾、随拖动方向飘散淡出；
/// - 松手后余粒继续惯性消散，轨道为玻璃质感圆角条 + 渐变高亮填充。
class HarmonySlider extends StatefulWidget {
  const HarmonySlider({
    super.key,
    required this.value,
    required this.onChanged,
    this.onChangeEnd,
    this.icon = Icons.volume_up_rounded,
    this.accent = const Color(0xFF4DA3FF),
    this.label = '',
    this.unit = '%',
    this.enabled = true,
  });

  /// 0~100
  final double value;
  final ValueChanged<double> onChanged;
  final ValueChanged<double>? onChangeEnd;
  final IconData icon;
  final Color accent;
  final String label;
  final String unit;
  final bool enabled;

  @override
  State<HarmonySlider> createState() => _HarmonySliderState();
}

class _Particle {
  double x; // 0~1 轨道归一化位置
  double y; // 像素偏移（相对轨道中心）
  double vx; // 归一化速度/秒
  double vy; // 像素速度/秒
  double size;
  double life; // 剩余寿命秒
  double age;
  _Particle(this.x, this.y, this.vx, this.vy, this.size, this.life)
      : age = 0;
}

class _HarmonySliderState extends State<HarmonySlider>
    with SingleTickerProviderStateMixin {
  final List<_Particle> _ps = [];
  late final Ticker _ticker;
  Duration _last = Duration.zero;
  bool _dragging = false;
  final math.Random _rnd = math.Random();
  double _trackW = 1;

  @override
  void initState() {
    super.initState();
    _ticker = createTicker(_onTick);
  }

  @override
  void dispose() {
    _ticker.dispose();
    super.dispose();
  }

  void _onTick(Duration now) {
    final dt = _last == Duration.zero
        ? 0.016
        : (now - _last).inMicroseconds / 1e6;
    _last = now;
    final step = dt.clamp(0.0, 0.05);
    var alive = false;
    for (final p in _ps) {
      p.age += step;
      p.life -= step;
      p.x += p.vx * step;
      p.y += p.vy * step;
      p.vy += 60 * step; // 轻微下坠
      if (p.life > 0) alive = true;
    }
    _ps.removeWhere((p) => p.life <= 0);
    if (!alive) {
      _ps.clear();
      _ticker.stop();
      _last = Duration.zero;
    }
    if (mounted) setState(() {});
  }

  void _spawn(double x, double dir) {
    final n = _dragging ? 3 : 2;
    for (var i = 0; i < n; i++) {
      final vx = (dir * (0.05 + _rnd.nextDouble() * 0.25)) +
          (_rnd.nextDouble() - 0.5) * 0.12;
      final vy = (_rnd.nextDouble() - 0.5) * 90 - 20;
      _ps.add(_Particle(
        x + (_rnd.nextDouble() - 0.5) * 0.015,
        (_rnd.nextDouble() - 0.5) * 10,
        vx,
        vy,
        1.2 + _rnd.nextDouble() * 2.8,
        0.35 + _rnd.nextDouble() * 0.45,
      ));
    }
    if (_ps.length > 160) _ps.removeRange(0, _ps.length - 160);
    if (!_ticker.isActive) {
      _last = Duration.zero;
      _ticker.start();
    }
  }

  void _emitAt(double localDx) {
    final w = _trackW <= 1 ? 1.0 : _trackW;
    final x = (localDx / w).clamp(0.0, 1.0);
    final v = (x * 100).roundToDouble();
    if (v != widget.value) widget.onChanged(v);
    _spawn(x, 1);
  }

  @override
  Widget build(BuildContext context) {
    final v = (widget.value.clamp(0.0, 100.0)) / 100.0;
    final disabled = !widget.enabled;
    return Opacity(
      opacity: disabled ? 0.45 : 1,
      child: Padding(
        padding: const EdgeInsets.symmetric(vertical: 10),
        child: Row(
          children: [
            Icon(widget.icon, size: 20, color: widget.accent),
            const SizedBox(width: 10),
            SizedBox(
              width: 40,
              child: Text(widget.label,
                  style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w600)),
            ),
            Expanded(
              child: LayoutBuilder(builder: (ctx, c) {
                _trackW = c.maxWidth;
                return GestureDetector(
                  behavior: HitTestBehavior.opaque,
                  onPanStart: disabled
                      ? null
                      : (d) {
                          _dragging = true;
                          _emitAt(d.localPosition.dx);
                        },
                  onPanUpdate: disabled
                      ? null
                      : (d) => _emitAt(d.localPosition.dx),
                  onPanEnd: disabled
                      ? null
                      : (_) {
                          _dragging = false;
                          widget.onChangeEnd?.call(widget.value);
                        },
                  onTapDown: disabled ? null : (d) => _emitAt(d.localPosition.dx),
                  onTapUp: disabled
                      ? null
                      : (_) => widget.onChangeEnd?.call(widget.value),
                  child: SizedBox(
                    height: 44,
                    child: CustomPaint(
                      painter: _HarmonyPainter(
                        value: v,
                        accent: widget.accent,
                        particles: _ps,
                        dragging: _dragging,
                        enabled: !disabled,
                      ),
                    ),
                  ),
                );
              }),
            ),
            const SizedBox(width: 10),
            SizedBox(
              width: 42,
              child: Text('${widget.value.round()}${widget.unit}',
                  textAlign: TextAlign.right,
                  style: TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w700,
                      color: widget.accent)),
            ),
          ],
        ),
      ),
    );
  }
}

class _HarmonyPainter extends CustomPainter {
  _HarmonyPainter({
    required this.value,
    required this.accent,
    required this.particles,
    required this.dragging,
    required this.enabled,
  });
  final double value;
  final Color accent;
  final List<_Particle> particles;
  final bool dragging;
  final bool enabled;

  @override
  void paint(Canvas canvas, Size size) {
    const pad = 14.0; // 拇指半径留白
    final w = size.width;
    final h = size.height;
    final cy = h / 2;
    final left = pad;
    final trackW = math.max(1.0, w - pad * 2);
    final barH = 8.0;
    final rr = RRect.fromRectAndRadius(
      Rect.fromLTWH(left, cy - barH / 2, trackW, barH),
      const Radius.circular(8),
    );
    // 轨道底：半透明玻璃
    canvas.drawRRect(
      rr,
      Paint()
        ..shader = LinearGradient(
          begin: Alignment.topCenter,
          end: Alignment.bottomCenter,
          colors: [
            Colors.white.withValues(alpha: 0.16),
            Colors.white.withValues(alpha: 0.06),
          ],
        ).createShader(rr.outerRect),
    );
    canvas.drawRRect(
      rr,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1
        ..color = Colors.white.withValues(alpha: 0.14),
    );
    // 高亮填充
    final fillW = trackW * value;
    if (fillW > 0.5) {
      final fr = RRect.fromRectAndRadius(
        Rect.fromLTWH(left, cy - barH / 2, fillW, barH),
        const Radius.circular(8),
      );
      canvas.drawRRect(
        fr,
        Paint()
          ..shader = LinearGradient(
            colors: [accent.withValues(alpha: 0.45), accent],
          ).createShader(fr.outerRect),
      );
      // 填充顶部高光
      canvas.drawRRect(
        RRect.fromRectAndRadius(
          Rect.fromLTWH(left + 2, cy - barH / 2 + 1.2, math.max(0, fillW - 4), 2),
          const Radius.circular(2),
        ),
        Paint()..color = Colors.white.withValues(alpha: 0.35),
      );
    }
    // 刻度小点
    final dot = Paint()..color = Colors.white.withValues(alpha: 0.18);
    for (var i = 1; i < 10; i++) {
      final x = left + trackW * i / 10;
      if (x > left + fillW) canvas.drawCircle(Offset(x, cy), 1.0, dot);
    }
    // 粒子（在拇指下方先画光晕粒子，再画拇指）
    for (final p in particles) {
      final t = (1 - p.life.clamp(0.0, 1.0));
      final fade = p.life.clamp(0.0, 1.0);
      final x = left + trackW * p.x.clamp(0.0, 1.0);
      final y = cy + p.y;
      final r = p.size * (0.6 + t * 1.2);
      canvas.drawCircle(
        Offset(x, y),
        r * 2.6,
        Paint()
          ..maskFilter = const MaskFilter.blur(BlurStyle.normal, 6)
          ..color = accent.withValues(alpha: 0.22 * fade),
      );
      canvas.drawCircle(
        Offset(x, y),
        r,
        Paint()..color = Color.lerp(Colors.white, accent, 0.45)!.withValues(alpha: 0.85 * fade),
      );
    }
    // 拇指 + 呼吸光晕
    final tx = left + trackW * value;
    final pulse = dragging ? 1.25 : 1.0;
    canvas.drawCircle(
      Offset(tx, cy),
      22 * pulse,
      Paint()
        ..maskFilter = const MaskFilter.blur(BlurStyle.normal, 14)
        ..color = accent.withValues(alpha: dragging ? 0.55 : 0.32),
    );
    canvas.drawCircle(
      Offset(tx, cy),
      10.5 * (dragging ? 1.12 : 1.0),
      Paint()..color = Colors.white.withValues(alpha: 0.95),
    );
    canvas.drawCircle(
      Offset(tx, cy),
      6.2 * (dragging ? 1.12 : 1.0),
      Paint()..color = accent.withValues(alpha: enabled ? 0.95 : 0.6),
    );
    // 拖动跟随的小光点（拇指前缘）
    if (dragging) {
      for (var i = 0; i < 5; i++) {
        final a = i / 5 * math.pi * 2;
        final rr2 = 14.0 + (i % 2) * 4;
        canvas.drawCircle(
          Offset(tx + math.cos(a) * rr2, cy + math.sin(a) * rr2 * 0.55),
          1.4,
          Paint()..color = Colors.white.withValues(alpha: 0.75),
        );
      }
    }
  }

  @override
  bool shouldRepaint(covariant _HarmonyPainter old) => true;
}