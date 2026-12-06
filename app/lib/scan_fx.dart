import 'dart:math' as math;

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

import 'state.dart';

/// 扫描页实时数据。放在 ValueNotifier 里，进度刷新只重建 ScanFx，
/// 不用 setState 把整页（列表、按钮、输入框）全重建一遍。
class ScanFxData {
  final String stage;
  final String detail;
  final List<String> recent;
  final double? progress;
  final int hits;
  final int scanned;
  final int bytes;

  const ScanFxData({
    required this.stage,
    this.detail = '',
    this.recent = const [],
    this.progress,
    this.hits = 0,
    this.scanned = 0,
    this.bytes = 0,
  });
}

/// 监听 ScanFxData 的薄壳，只重建扫描动效本身。
class ScanFxLive extends StatelessWidget {
  final ValueListenable<ScanFxData> data;
  final double size;
  const ScanFxLive({super.key, required this.data, this.size = 180});

  @override
  Widget build(BuildContext context) {
    return ValueListenableBuilder<ScanFxData>(
      valueListenable: data,
      builder: (_, d, __) => ScanFx(
        stage: d.stage,
        detail: d.detail,
        recent: d.recent,
        progress: d.progress,
        hits: d.hits,
        scanned: d.scanned,
        size: size,
      ),
    );
  }
}

/// 扫描动效 —— 360 安全卫士 / 火绒那一路风格，但做成澎湃 OS 4 的克制版：
/// 双层反向旋转弧 + 绕圈扫掠光束 + 刻度脉冲 + 呼吸光晕 + 中心盾牌 + 进度环。
///
/// 全部挂在 [Ui.tick] 上只重绘不重建；窗口失焦/最小化时全局时钟会停。
class ScanFx extends StatelessWidget {
  /// 当前阶段文字，如「正在扫描 C:\Users\...」
  final String stage;

  /// 副文本：当前文件名 / 当前子引擎
  final String detail;

  /// 文件名滚动列表（最新在最后），360 / 火绒那种疯狂往下刷的效果
  final List<String> recent;

  /// 0..1；null 表示不确定进度（只转圈）
  final double? progress;

  /// 已命中数
  final int hits;

  /// 已扫描文件数（流式扫描没有总数，就靠这个体现进度）
  final int scanned;

  final double size;

  const ScanFx({
    super.key,
    required this.stage,
    this.detail = '',
    this.recent = const [],
    this.progress,
    this.hits = 0,
    this.scanned = 0,
    this.size = 196,
  });

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    const blue = Color(0xFF2F7BFF);
    return Column(
      mainAxisSize: MainAxisSize.min,
      children: [
        RepaintBoundary(
          child: SizedBox(
            width: size,
            height: size,
            child: TweenAnimationBuilder<double>(
              tween: Tween(end: progress ?? 0),
              duration: Ui.dur('pageTransition', 260),
              curve: Curves.easeOut,
              builder: (_, shown, __) => CustomPaint(
                painter: _ScanFxPainter(
                  dark: isDark,
                  progress: progress == null ? null : shown,
                ),
              ),
            ),
          ),
        ),
        const SizedBox(height: 14),
        AnimatedSwitcher(
          duration: Ui.dur('pageTransition', 220),
          switchInCurve: Curves.easeOutCubic,
          switchOutCurve: Curves.easeIn,
          transitionBuilder: (child, anim) => FadeTransition(
            opacity: anim,
            child: SlideTransition(
              position: Tween(
                begin: const Offset(0, 0.12),
                end: Offset.zero,
              ).animate(anim),
              child: child,
            ),
          ),
          child: Text(
            stage,
            key: ValueKey(stage),
            textAlign: TextAlign.center,
            style: TextStyle(
              fontSize: 15,
              fontWeight: FontWeight.w700,
              color: isDark ? Colors.white : Colors.black87,
            ),
          ),
        ),
        if (recent.isNotEmpty) ...[
          const SizedBox(height: 8),
          SizedBox(
            height: 104,
            child: Column(
              mainAxisAlignment: MainAxisAlignment.end,
              children: [
                for (var i = 0; i < recent.length; i++)
                  Opacity(
                    opacity: (0.16 + 0.84 * ((i + 1) / recent.length))
                        .clamp(0.0, 1.0),
                    child: Padding(
                      padding: const EdgeInsets.symmetric(
                          vertical: 1.6, horizontal: 22),
                      child: SizedBox(
                        width: double.infinity,
                        child: Text(
                          recent[i],
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          textAlign: TextAlign.center,
                          style: TextStyle(
                            fontSize: 10.5,
                            height: 1.15,
                            color: Colors.grey.shade600,
                          ),
                        ),
                      ),
                    ),
                  ),
              ],
            ),
          ),
        ] else if (detail.isNotEmpty) ...[
          const SizedBox(height: 5),
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 28),
            child: Text(
              detail,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              textAlign: TextAlign.center,
              style: TextStyle(fontSize: 11, color: Colors.grey.shade600),
            ),
          ),
        ],
        const SizedBox(height: 10),
        SizedBox(
          width: math.min(280.0, size * 1.55),
          child: ClipRRect(
            borderRadius: BorderRadius.circular(99),
            child: LinearProgressIndicator(
              // 有总数时走真实百分比；流式扫描没有总数时走不确定进度条，
              // 至少让用户看到“还在动”，而不是只有一圈转环。
              value: progress,
              minHeight: 7,
              backgroundColor: (isDark ? Colors.white : Colors.black)
                  .withValues(alpha: 0.08),
              valueColor: const AlwaysStoppedAnimation<Color>(blue),
            ),
          ),
        ),
        const SizedBox(height: 7),
        Text(
          progress == null
              ? (scanned > 0
                  ? '已扫 $scanned 个文件${hits > 0 ? " · 已发现 $hits 项" : ""}'
                  : '扫描中…')
              : '${(progress! * 100).clamp(0, 100).toStringAsFixed(1)}%'
                  '${scanned > 0 ? " · 已扫 $scanned 个文件" : ""}'
                  '${hits > 0 ? " · 已发现 $hits 项" : ""}',
          style: const TextStyle(
            fontSize: 12,
            fontWeight: FontWeight.w600,
            color: blue,
          ),
        ),
      ],
    );
  }
}

const _fxBlue = Color(0xFF2F7BFF);
const _fxLight = Color(0xFF7FB4FF);

/// 36 条刻度的基准方向，整体旋转一次后复用。
final List<Offset> _tickDirs = List<Offset>.generate(36, (i) {
  final a = i * math.pi / 18;
  return Offset(math.cos(a), math.sin(a));
});

Path _shieldPath(Offset c, double s) => Path()
  ..moveTo(c.dx, c.dy - s * 1.15)
  ..lineTo(c.dx + s * 0.86, c.dy - s * 0.62)
  ..lineTo(c.dx + s * 0.86, c.dy + s * 0.22)
  ..quadraticBezierTo(c.dx + s * 0.86, c.dy + s * 0.92, c.dx, c.dy + s * 1.18)
  ..quadraticBezierTo(
      c.dx - s * 0.86, c.dy + s * 0.92, c.dx - s * 0.86, c.dy + s * 0.22)
  ..lineTo(c.dx - s * 0.86, c.dy - s * 0.62)
  ..close();

Path _checkPath(Offset c, double s) => Path()
  ..moveTo(c.dx - s * 0.40, c.dy + s * 0.02)
  ..lineTo(c.dx - s * 0.08, c.dy + s * 0.38)
  ..lineTo(c.dx + s * 0.46, c.dy - s * 0.34);

/// Shader 只在尺寸/明暗变化时重建，其余资源随 _FxRes 复用。
class _FxRes {
  _FxRes(this.size, this.dark)
      : center = size.center(Offset.zero),
        r = size.shortestSide / 2 - 16 {
    final c = center;
    final rr = r + 9;
    rect = Rect.fromCircle(center: c, radius: r);
    rectInner = Rect.fromCircle(center: c, radius: r - 7);
    rectProgress = Rect.fromCircle(center: c, radius: rr);

    halo = Paint()
      ..shader = RadialGradient(colors: [
        _fxBlue.withValues(alpha: dark ? 0.15 : 0.11),
        _fxBlue.withValues(alpha: 0.0),
      ]).createShader(Rect.fromCircle(center: c, radius: r * 1.06));
    ring = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 2
      ..color = (dark ? Colors.white : Colors.black).withValues(alpha: 0.08);
    tick = Paint()..strokeWidth = 1;
    arc = Paint()
      ..style = PaintingStyle.stroke
      ..strokeCap = StrokeCap.round;
    sweep = Paint()
      ..shader = SweepGradient(
        colors: [
          _fxBlue.withValues(alpha: 0.0),
          _fxBlue.withValues(alpha: dark ? 0.24 : 0.17),
          _fxBlue.withValues(alpha: 0.0),
        ],
        stops: const [0.0, 0.10, 0.26],
      ).createShader(rect);
    progress = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 3
      ..strokeCap = StrokeCap.round
      ..shader = const SweepGradient(
        colors: [Color(0xFF4B96FF), Color(0xFF1C63E0)],
      ).createShader(rectProgress);

    final s = r * 0.36;
    shield = _shieldPath(c, s);
    checkPath = _checkPath(c, s);
    final shieldRect = Rect.fromCircle(center: c, radius: s * 1.3);
    shieldFill = Paint()
      ..shader = const LinearGradient(
        begin: Alignment.topLeft,
        end: Alignment.bottomRight,
        colors: [Color(0xFF5AA6FF), Color(0xFF2F7BFF), Color(0xFF1B5FD0)],
      ).createShader(shieldRect);
    shieldGloss = Paint()
      ..shader = LinearGradient(
        begin: Alignment.topCenter,
        end: Alignment.bottomCenter,
        colors: [
          Colors.white.withValues(alpha: 0.52),
          Colors.white.withValues(alpha: 0.0)
        ],
      ).createShader(shieldRect);
    check = Paint()
      ..color = Colors.white
      ..style = PaintingStyle.stroke
      ..strokeWidth = s * 0.16
      ..strokeCap = StrokeCap.round
      ..strokeJoin = StrokeJoin.round;
    pulse = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1.5;
  }

  final Size size;
  final bool dark;
  final Offset center;
  final double r;
  late final Rect rect;
  late final Rect rectInner;
  late final Rect rectProgress;
  late final Paint halo;
  late final Paint ring;
  late final Paint tick;
  late final Paint arc;
  late final Paint sweep;
  late final Paint progress;
  late final Path shield;
  late final Path checkPath;
  late final Paint shieldFill;
  late final Paint shieldGloss;
  late final Paint check;
  late final Paint pulse;

  void draw(Canvas canvas, double t, double? progressValue) {
    if (r <= 8) return;

    final breathe = 0.5 + 0.5 * math.sin(t * 1.25);
    canvas.drawCircle(center, r * (0.92 + 0.10 * breathe), halo);
    canvas.drawCircle(center, r, ring);

    // 刻度：整体旋转一次，逐条只做向量旋转和亮度变化
    final cosT = math.cos(t * 0.28);
    final sinT = math.sin(t * 0.28);
    for (var i = 0; i < 36; i++) {
      final d = _tickDirs[i];
      final dir = Offset(d.dx * cosT - d.dy * sinT, d.dx * sinT + d.dy * cosT);
      final p = 0.35 + 0.65 * (0.5 + 0.5 * math.sin(t * 2.4 + i * 0.55));
      tick.color = _fxBlue.withValues(alpha: 0.20 * p);
      canvas.drawLine(
          center + dir * (r - 9), center + dir * (r - 4 - 2 * p), tick);
    }

    arc
      ..color = _fxBlue.withValues(alpha: 0.9)
      ..strokeWidth = 3.2;
    canvas.drawArc(rect, t * 1.55, 0.55, false, arc);
    arc
      ..color = _fxLight.withValues(alpha: 0.9)
      ..strokeWidth = 2.2;
    canvas.drawArc(rectInner, -t * 2.35, 0.42, false, arc);

    // 扫掠：转画布而不是每帧重建 SweepGradient
    canvas.save();
    canvas.translate(center.dx, center.dy);
    canvas.rotate(t * 2.1);
    canvas.translate(-center.dx, -center.dy);
    canvas.drawCircle(center, r, sweep);
    canvas.restore();

    final p = progressValue;
    if (p != null) {
      canvas.drawArc(rectProgress, -math.pi / 2,
          2 * math.pi * p.clamp(0.0, 1.0), false, progress);
    }

    canvas.drawPath(shield, shieldFill);
    canvas.drawPath(shield, shieldGloss);
    canvas.drawPath(checkPath, check);
    final pulseV = 0.5 + 0.5 * math.sin(t * 2.2);
    pulse.color = _fxLight.withValues(alpha: 0.20 + 0.30 * pulseV);
    canvas.drawPath(shield, pulse);
  }
}

class _ScanFxPainter extends CustomPainter {
  _ScanFxPainter({required this.dark, this.progress}) : super(repaint: Ui.tick);

  final bool dark;
  final double? progress;

  static _FxRes? _cache;

  @override
  void paint(Canvas canvas, Size size) {
    final c = _cache;
    final res = (c != null && c.size == size && c.dark == dark)
        ? c
        : (_cache = _FxRes(size, dark));
    res.draw(canvas, Ui.tick.value, progress);
  }

  @override
  bool shouldRepaint(covariant _ScanFxPainter old) =>
      old.progress != progress || old.dark != dark;
}
