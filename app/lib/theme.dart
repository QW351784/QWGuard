import 'dart:async';
import 'dart:math' as math;
import 'dart:ui';

import 'package:flutter/material.dart';

import 'state.dart';

/// 界面材质档
enum MatStyle { auto, mica, aero, glass, solid }

MatStyle currentMatStyle() => switch (Ui.material.value) {
      'mica' => MatStyle.mica,
      'aero' => MatStyle.aero,
      'glass' => MatStyle.glass,
      'solid' => MatStyle.solid,
      _ => MatStyle.auto,
    };

/// 连续曲率圆角（squircle）：按 phamfoo/figma-squircle 的 p=(1+ξ)R 构造，
/// 曲率从 0 连续升到 1/R，四角严格一致。
Path squirclePath(Rect r, double radius) {
  // 不用 ContinuousRectangleBorder：大半径时角偏方，视觉半径和 BorderRadius 对不上。
  final w = r.width, h = r.height;
  final budget = math.min(w, h) / 2;
  var rr = math.min(radius, budget);
  if (rr <= 0.01) return Path()..addRect(r);
  const smooth = 0.6;
  final pLen = math.min((1 + smooth) * rr, budget);
  final sEff = pLen <= rr ? 0.0 : (pLen / rr - 1);

  final arcMeasure = 90 * (1 - sEff);
  final arcLen = math.sin(arcMeasure / 2 * math.pi / 180) * rr * math.sqrt(2);
  final angleAlpha = (90 - arcMeasure) / 2;
  final p3p4 = rr * math.tan(angleAlpha / 2 * math.pi / 180);
  final angleBeta = 45 * sEff;
  final cc = p3p4 * math.cos(angleBeta * math.pi / 180);
  final dd = cc * math.tan(angleBeta * math.pi / 180);
  final bb = (pLen - arcLen - cc - dd) / 3;
  final aa = 2 * bb;

  final l = r.left, t = r.top, rt = r.right, b = r.bottom;
  final path = Path()..moveTo(rt - pLen, t);

  void arc(double ex, double ey) {
    path.arcToPoint(
      Offset(ex, ey),
      radius: Radius.circular(rr),
      clockwise: true,
    );
  }

  // 右上角
  path.cubicTo(
    rt - pLen + aa,
    t,
    rt - pLen + aa + bb,
    t,
    rt - pLen + aa + bb + cc,
    t + dd,
  );
  arc(rt - pLen + aa + bb + cc + arcLen, t + dd + arcLen);
  path.cubicTo(
    rt,
    t + dd + arcLen + cc,
    rt,
    t + dd + arcLen + bb + cc,
    rt,
    t + pLen,
  );

  // 右下角
  path.lineTo(rt, b - pLen);
  path.cubicTo(
    rt,
    b - pLen + aa,
    rt,
    b - pLen + aa + bb,
    rt - dd,
    b - pLen + aa + bb + cc,
  );
  arc(rt - dd - arcLen, b - pLen + aa + bb + cc + arcLen);
  path.cubicTo(
    rt - dd - arcLen - cc,
    b,
    rt - dd - arcLen - bb - cc,
    b,
    rt - pLen,
    b,
  );

  // 左下角
  path.lineTo(l + pLen, b);
  path.cubicTo(
    l + pLen - aa,
    b,
    l + pLen - aa - bb,
    b,
    l + pLen - aa - bb - cc,
    b - dd,
  );
  arc(l + pLen - aa - bb - cc - arcLen, b - dd - arcLen);
  path.cubicTo(
    l,
    b - dd - arcLen - cc,
    l,
    b - dd - arcLen - bb - cc,
    l,
    b - pLen,
  );

  // 左上角
  path.lineTo(l, t + pLen);
  path.cubicTo(
    l,
    t + pLen - aa,
    l,
    t + pLen - aa - bb,
    l + dd,
    t + pLen - aa - bb - cc,
  );
  arc(l + dd + arcLen, t + pLen - aa - bb - cc - arcLen);
  path.cubicTo(
    l + dd + arcLen + cc,
    t,
    l + dd + arcLen + bb + cc,
    t,
    l + pLen,
    t,
  );

  path.close();
  return path;
}

/// 用 squirclePath 裁形状
class SquircleClipper extends CustomClipper<Path> {
  final double radius;
  const SquircleClipper(this.radius);

  @override
  Path getClip(Size size) => squirclePath(Offset.zero & size, radius);

  @override
  bool shouldReclip(covariant SquircleClipper old) => old.radius != radius;
}

/// 阴影必须和卡片用同一条 squircle 路径，否则圆角卡片下面是直角影子。
class _SquircleShadow extends CustomPainter {
  final List<BoxShadow> shadows;
  final double radius;
  const _SquircleShadow(this.shadows, this.radius);

  @override
  void paint(Canvas canvas, Size size) {
    final base = Offset.zero & size;
    for (final s in shadows) {
      final rect = base.inflate(s.spreadRadius).shift(s.offset);
      final path = squirclePath(rect, radius);
      final paint = Paint()..color = s.color;
      if (s.blurRadius > 0) {
        paint.maskFilter = MaskFilter.blur(BlurStyle.normal, s.blurRadius / 2);
      }
      canvas.drawPath(path, paint);
    }
  }

  @override
  bool shouldRepaint(covariant _SquircleShadow old) =>
      old.radius != radius || old.shadows != shadows;
}

/// iOS 27 液态玻璃 + 澎湃 OS 4 布局 + Win11 云母 / Win7 Aero 混搭
class AppTheme {
  /// 动态取色的种子：启动时从系统强调色读，读不到就用品牌蓝。
  static Color seed = const Color(0xFF2F7BFF);
  static const Color fallbackSeed = Color(0xFF2F7BFF);

  static void setSeed(Color c) => seed = c;

  static ThemeData light() => _base(Brightness.light, seed);
  static ThemeData dark() => _base(Brightness.dark, seed);

  static ThemeData _base(Brightness b, Color seed) {
    final isDark = b == Brightness.dark;
    return ThemeData(
      useMaterial3: true,
      brightness: b,
      colorSchemeSeed: seed,
      // 不能是 transparent：Scaffold、Dialog 的默认底色都从这里取，
      // 写成透明以后，凡是没自己画底色的页面（OOBE、安装向导）一律透出桌面。
      scaffoldBackgroundColor:
          isDark ? const Color(0xFF14171D) : const Color(0xFFF4F7FB),
      fontFamily: 'NotoSansSC',
      // 只挂一个 NotoSansSC 太单薄：这个子集字体不含 emoji、部分数学符号和生僻标点，
      // 遇到就走 .notdef（豆腐块）或者引擎的缺字形回退 —— 用户看到的就是文字下面
      // 的怪线条。补上系统自带的中英文字体做兜底。
      fontFamilyFallback: const [
        'Microsoft YaHei',
        'Microsoft YaHei UI',
        'Segoe UI',
        'Noto Sans CJK SC',
        'Arial',
      ],
      textTheme: _cleanTextTheme(
        ThemeData(brightness: b).textTheme.apply(
          fontFamilyFallback: const ['Microsoft YaHei', 'Segoe UI', 'Arial'],
          bodyColor: isDark ? Colors.white : const Color(0xFF14171C),
          displayColor: isDark ? Colors.white : const Color(0xFF14171C),
          // 全局兜底：任何继承下来的下划线（含双线）统统清掉。
          decoration: TextDecoration.none,
        ),
        isDark,
      ),
    );
  }

  /// 把 TextTheme 里每一个样式的装饰都清干净。
  /// 只靠 .apply(decoration: none) 有一层隐患：Material 的 Typography 在合并时
  /// 可能把 decorationStyle / decorationColor 带回来，于是「双黄线」又出现。
  /// 这里逐个 copyWith，把三件套一起压成 none / transparent / solid。
  static TextTheme _cleanTextTheme(TextTheme t, bool isDark) {
    TextStyle? f(TextStyle? s) => s?.copyWith(
          decoration: TextDecoration.none,
          decorationColor: Colors.transparent,
          decorationStyle: TextDecorationStyle.solid,
          // 柔边：极轻的同色阴影把字形外缘化开一点，不是投影。
          shadows: [
            Shadow(
              color: Colors.black.withValues(alpha: isDark ? 0.45 : 0.10),
              blurRadius: 3.0,
              offset: const Offset(0, 1),
            ),
          ],
        );
    return TextTheme(
      displayLarge: f(t.displayLarge),
      displayMedium: f(t.displayMedium),
      displaySmall: f(t.displaySmall),
      headlineLarge: f(t.headlineLarge),
      headlineMedium: f(t.headlineMedium),
      headlineSmall: f(t.headlineSmall),
      titleLarge: f(t.titleLarge),
      titleMedium: f(t.titleMedium),
      titleSmall: f(t.titleSmall),
      bodyLarge: f(t.bodyLarge),
      bodyMedium: f(t.bodyMedium),
      bodySmall: f(t.bodySmall),
      labelLarge: f(t.labelLarge),
      labelMedium: f(t.labelMedium),
      labelSmall: f(t.labelSmall),
    );
  }

  static BoxDecoration background(Brightness b) {
    final isDark = b == Brightness.dark;
    final s = currentMatStyle();

    // auto 档实际上是「省 GPU 模式」：窗口走 WindowEffect.solid，没有系统材质托底。
    // 之前这里还按「底下有 Mica」的假设只叠 0.30 透明度，结果窗口底色一透到底，
    // 整窗看起来就是透明的。auto 必须自己画不透明底。
    if (s == MatStyle.auto) {
      // auto 以前是一块纯色 #14171D：卡片再透明，后面也没有任何层次，
      // 玻璃看起来就只能是“灰塑料”。这里改成低饱和的深蓝->靛紫渐变，
      // 让页面级模糊有颜色可采；仍是不透明底，不依赖 DWM 是否支持 Mica。
      return BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: isDark
              ? const [
                  Color(0xFF0B1020),
                  Color(0xFF111A2E),
                  Color(0xFF1B2340),
                ]
              : const [
                  Color(0xFFE9F1FF),
                  Color(0xFFFBFDFF),
                  Color(0xFFE6ECFF),
                ],
        ),
      );
    }

    // mica：真的有系统 Mica 在下面，这里只叠一层很淡的色调
    if (s == MatStyle.mica) {
      return BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: isDark
              ? [
                  const Color(0xFF141821).withValues(alpha: 0.30),
                  const Color(0xFF0F1218).withValues(alpha: 0.38),
                  const Color(0xFF171C26).withValues(alpha: 0.26),
                ]
              : [
                  const Color(0xFFF7FBFF).withValues(alpha: 0.38),
                  const Color(0xFFFDFEFF).withValues(alpha: 0.28),
                  const Color(0xFFEAF2FF).withValues(alpha: 0.34),
                ],
        ),
      );
    }

    // Aero：Win7 那种更透、更蓝的薄雾玻璃
    if (s == MatStyle.aero) {
      return BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: isDark
              ? [
                  const Color(0xFF07101E).withValues(alpha: 0.66),
                  const Color(0xFF123055).withValues(alpha: 0.52),
                  const Color(0xFF0A1A2E).withValues(alpha: 0.60),
                ]
              : [
                  const Color(0xFFE8F4FF).withValues(alpha: 0.66),
                  const Color(0xFFB9DAFF).withValues(alpha: 0.50),
                  const Color(0xFFDCEEFF).withValues(alpha: 0.60),
                ],
        ),
      );
    }

    if (s == MatStyle.solid) {
      return BoxDecoration(
        color: isDark ? const Color(0xFF15181F) : const Color(0xFFF6F8FC),
      );
    }

    // 液态玻璃：原来那套不透明渐变，给玻璃控件当折射底
    return BoxDecoration(
      gradient: LinearGradient(
        begin: Alignment.topLeft,
        end: Alignment.bottomRight,
        colors: isDark
            ? const [Color(0xFF141821), Color(0xFF0F1218), Color(0xFF171C26)]
            : const [Color(0xFFF2F7FF), Color(0xFFFBFDFF), Color(0xFFE9F2FF)],
      ),
    );
  }

  static Color blobTop(Brightness b) => b == Brightness.dark
      ? Color.lerp(seed, Colors.black, 0.32)!.withValues(alpha: 0.30)
      : Color.lerp(seed, Colors.white, 0.50)!.withValues(alpha: 0.50);

  static Color blobBottom(Brightness b) => b == Brightness.dark
      ? Color.lerp(seed, Colors.black, 0.52)!.withValues(alpha: 0.24)
      : Color.lerp(seed, Colors.white, 0.70)!.withValues(alpha: 0.56);
}

/// 开关淡出层：value 关掉后仍按 level 保留子层，透明度走完 0 才卸载。
/// 只包视觉效果，不包交互；淡出期间不吃指针。
class FadeGate extends StatelessWidget {
  final String animKey;
  final Widget child;

  const FadeGate({super.key, required this.animKey, required this.child});

  @override
  Widget build(BuildContext context) {
    return ValueListenableBuilder<double>(
      valueListenable: Ui.level(animKey),
      child: child,
      builder: (_, a, child) {
        if (a <= 0.001) return const SizedBox.shrink();
        return IgnorePointer(
          ignoring: a < 0.999,
          child: Opacity(opacity: a, child: child),
        );
      },
    );
  }
}

/// 液态玻璃容器：关闭液态玻璃时退化为纯色卡片，不做模糊/折射
class LiquidGlass extends StatelessWidget {
  final Widget child;
  final double? width;
  final double? height;
  final EdgeInsetsGeometry padding;
  final double radius;
  final bool forceGlass;

  /// 是否让这张卡自己再做一次 BackdropFilter。
  /// 安装页外层只留一层，内层柔光卡一律 false，避免逐卡全屏采样。
  final bool blur;
  final VoidCallback? onTap;

  /// 覆盖默认填充用的渐变（按钮这类需要品牌色，但又要保留玻璃模糊与折射）
  final Gradient? gradient;

  const LiquidGlass({
    super.key,
    required this.child,
    this.width,
    this.height,
    this.padding = const EdgeInsets.all(18),
    this.radius = 24,
    this.forceGlass = false,
    this.blur = true,
    this.onTap,
    this.gradient,
  });

  @override
  Widget build(BuildContext context) {
    // GridView / Positioned.fill 给的是紧约束，但 Stack 往下会把它变松，
    // Container 于是只按文字固有宽度收缩 —— 卡片背景只有左边 55%，
    // 右边只剩一条全宽阴影，这是“玻璃像半张破卡”的根因。
    // 只有父级本来就是紧约束时才强制撑满；按钮那种松约束仍然按内容收缩。
    return LayoutBuilder(
      builder: (context, c) {
        final fillW =
            c.hasBoundedWidth && (c.maxWidth - c.minWidth).abs() < 0.5;
        final fillH =
            c.hasBoundedHeight && (c.maxHeight - c.minHeight).abs() < 0.5;
        return _buildCard(context, fillW, fillH);
      },
    );
  }

  Widget _buildCard(BuildContext context, bool fillW, bool fillH) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final s = currentMatStyle();
    // auto（智能搭配）= 半透明玻璃面 + 系统 Mica 底。
    // 它不走 BackdropFilter（模糊交给 DWM），但必须保留边缘折射和扫光带，
    // 否则卡片会变成「哑光实色卡」—— 用户要的正是那几道灯带。
    // forceGlass 给安装/卸载向导用：那边没有材质设置页，必须无条件走玻璃
    final glassLike = s == MatStyle.glass || forceGlass;
    // 智能搭配 = 液态玻璃的观感 + 系统级云母/Aero 的底：
    // 窗口交给 DWM 合成（Mica/Acrylic），卡片只贴半透明玻璃面，
    // 不再对每张卡片做 BackdropFilter —— 既保留玻璃层次，又不让 GPU 翻倍。
    final autoLike = s == MatStyle.auto;
    final aeroLike = s == MatStyle.aero;
    final micaLike = s == MatStyle.mica;
    final solidLike = s == MatStyle.solid;

    // 液态玻璃开关只管玻璃档；云母和 Aero 是系统材质，不受它影响。
    // auto 也算「玻璃观感」：只开折射/光追灯带，不开逐卡 BackdropFilter。
    final glass = (glassLike || autoLike) && (forceGlass || Ui.glass.value);
    // auto 的模糊由窗口 Mica/Acrylic 提供，卡片不再各自 BackdropFilter；
    // 但安装/卸载向导是 forceGlass（全局材质可能是 auto），那边必须出玻璃。
    // 主界面所有卡片共用页面级的那一层模糊，卡片本身不再各自采样。
    // 只有安装/卸载向导（forceGlass）没有页面级玻璃时才保留单卡模糊。
    final blurOn = blur && forceGlass && !solidLike;

    // iPhone 式 R 角：四角统一走 squirclePath。
    // 不用 ContinuousRectangleBorder —— 它在大半径下角部偏方，
    // 视觉半径比 BorderRadius.circular 小一圈，四角还可能漏一条边，
    // 这正是「R 角一直不对」的根源。
    final clipper = SquircleClipper(radius);

    // 各档的填充、渐变与阴影
    Color? fill;
    Gradient? grad;
    List<BoxShadow> shadows;

    if (solidLike) {
      fill = isDark ? const Color(0xFF1B2029) : Colors.white;
      shadows = [
        BoxShadow(
          color: Colors.black.withValues(alpha: isDark ? 0.30 : 0.08),
          blurRadius: 18,
          offset: const Offset(0, 6),
        ),
      ];
    } else if (autoLike) {
      // 智能搭配：半透明玻璃面（能透出窗口的 Mica/Acrylic），顶部一道冷白高光，
      // 不做模糊、不做折射 —— 观感是玻璃，开销接近实色。
      grad = LinearGradient(
        begin: Alignment.topLeft,
        end: Alignment.bottomRight,
        colors: isDark
            ? [
                Colors.white.withValues(alpha: 0.20),
                Colors.white.withValues(alpha: 0.07),
                const Color(0xFF35507D).withValues(alpha: 0.30),
              ]
            : [
                Colors.white.withValues(alpha: 0.55),
                Colors.white.withValues(alpha: 0.20),
                const Color(0xFFD6E5FF).withValues(alpha: 0.34),
              ],
        stops: const [0.0, 0.52, 1.0],
      );
      shadows = [
        BoxShadow(
          color: Colors.black.withValues(alpha: isDark ? 0.28 : 0.07),
          blurRadius: 16,
          offset: const Offset(0, 5),
        ),
      ];
    } else if (aeroLike) {
      // Win7 Aero：顶部一道强白高光，中段蓝色雾面，底部收暗
      grad = LinearGradient(
        begin: Alignment.topCenter,
        end: Alignment.bottomCenter,
        colors: isDark
            ? [
                Colors.white.withValues(alpha: 0.16),
                const Color(0xFF0E2440).withValues(alpha: 0.34),
                Colors.white.withValues(alpha: 0.05),
              ]
            : [
                Colors.white.withValues(alpha: 0.94),
                const Color(0xFFD6EAFF).withValues(alpha: 0.54),
                Colors.white.withValues(alpha: 0.66),
              ],
        stops: const [0.0, 0.52, 1.0],
      );
      shadows = [
        BoxShadow(
          color: Colors.black.withValues(alpha: isDark ? 0.34 : 0.10),
          blurRadius: 26,
          offset: const Offset(0, 10),
        ),
        BoxShadow(
          color: Colors.white.withValues(alpha: isDark ? 0.10 : 0.85),
          blurRadius: 10,
          offset: const Offset(0, -4),
        ),
      ];
    } else if (micaLike) {
      // 云母：中性偏冷的半透明面，不折射、不抢背景
      grad = LinearGradient(
        begin: Alignment.topLeft,
        end: Alignment.bottomRight,
        colors: isDark
            ? [
                const Color(0xFF232933).withValues(alpha: 0.74),
                const Color(0xFF1A1F28).withValues(alpha: 0.66),
              ]
            : [
                Colors.white.withValues(alpha: 0.80),
                const Color(0xFFF1F5FB).withValues(alpha: 0.66),
              ],
      );
      shadows = [
        BoxShadow(
          color: Colors.black.withValues(alpha: isDark ? 0.22 : 0.06),
          blurRadius: 16,
          offset: const Offset(0, 5),
        ),
      ];
    } else {
      fill = glass
          ? null
          : (isDark
              ? const Color(0xFF1B2029)
              : Colors.white.withValues(alpha: 0.92));
      // 玻璃档的填充必须够透，否则 BackdropFilter 模糊了背景也透不出来 —
      // 之前是 0.92 / 0.55 / 0.60 三层白，叠完等于一张白纸，所以才「质感差」。
      // 现在压到 0.56 / 0.30 / 0.36，背景的彩色光斑能透上来，
      // 亮的层次靠的是边缘反射，不是靠把面填白。
      grad = glass
          ? LinearGradient(
              begin: Alignment.topLeft,
              end: Alignment.bottomRight,
              // 再压一档：玻璃的「质感」来自背景被折射出来的层次，
              // 面填得越白越像塑料。0.34/0.14 让模糊后的背景能透上来，
              // 亮部交给下面 _Refraction 的边缘反射去做。
              colors: isDark
                  ? [
                      Colors.white.withValues(alpha: 0.20),
                      Colors.white.withValues(alpha: 0.08),
                      const Color(0xFF33496F).withValues(alpha: 0.14),
                    ]
                  : [
                      Colors.white.withValues(alpha: 0.32),
                      Colors.white.withValues(alpha: 0.16),
                      const Color(0xFFF1F6FE).withValues(alpha: 0.22),
                    ],
              stops: const [0.0, 0.55, 1.0],
            )
          : null;
// 玻璃阴影三层：接触阴影、中距投影、环境遮蔽，全部中性灰。
      shadows = glass
          ? (isDark
              ? [
                  BoxShadow(
                    color: Colors.black.withValues(alpha: 0.20),
                    blurRadius: 3,
                    offset: const Offset(0, 1),
                  ),
                  BoxShadow(
                    color: Colors.black.withValues(alpha: 0.15),
                    blurRadius: 14,
                    offset: const Offset(0, 6),
                  ),
                  BoxShadow(
                    color: Colors.black.withValues(alpha: 0.12),
                    blurRadius: 38,
                    offset: const Offset(0, 16),
                  ),
                ]
              : [
                  BoxShadow(
                    color: Colors.black.withValues(alpha: 0.05),
                    blurRadius: 3,
                    offset: const Offset(0, 1),
                  ),
                  BoxShadow(
                    color: Colors.black.withValues(alpha: 0.05),
                    blurRadius: 20,
                    offset: const Offset(0, 7),
                  ),
                  BoxShadow(
                    color: Colors.black.withValues(alpha: 0.05),
                    blurRadius: 38,
                    offset: const Offset(0, 16),
                  ),
                ])
          : [
              BoxShadow(
                color: Colors.black.withValues(alpha: isDark ? 0.30 : 0.08),
                blurRadius: 18,
                offset: const Offset(0, 6),
              ),
            ];
    }

    final tint = gradient;
// 圆角靠 ClipPath 裁：ShapeDecoration 对连续曲率路径支持不完整，左下角会漏直角。
// 阴影画在外层，用同一套 squircle 路径，否则四角会露出方形影子。
    Widget box = CustomPaint(
      painter: _SquircleShadow(shadows, radius),
      child: ClipPath(
        clipper: clipper,
        child: SizedBox(
          width: width ?? (fillW ? double.infinity : null),
          height: height ?? (fillH ? double.infinity : null),
          child: Container(
            padding: padding,
            decoration: BoxDecoration(
              color: tint != null ? null : fill,
              gradient: tint ?? grad,
              border: solidLike
                  ? null
                  : Border.all(
                      color:
                          Colors.white.withValues(alpha: isDark ? 0.09 : 0.22),
                      width: 1,
                    ),
            ),
            child: child,
          ),
        ),
      ),
    );

    if (blurOn) {
// 每卡单独跑 ImageFilter.shader 会按卡片数翻倍采样，统一改成一次高斯模糊 + 静态边缘高光。
      final double sigma = aeroLike
          ? (isDark ? 22 : 28)
          : micaLike
              ? (isDark ? 12 : 16)
              : (isDark ? 16 : 20);
      box = ClipPath(
        clipper: clipper,
        child: BackdropFilter(
          filter: ImageFilter.blur(sigmaX: sigma, sigmaY: sigma),
          child: box,
        ),
      );
    }

    // 折射和光追都只挂在液态玻璃档；云母 / Aero / 纯色不做
    final wantRefraction = glass && Ui.visible('refraction');
    final wantRay = glass && Ui.visible('raytrace');
    if (glass && !wantRefraction) {
      // 老用户可能把“光影折射”存成了关闭；没有这层，玻璃只剩 1px 边框，
      // 看起来就是一张半透明贴纸。这里补一条不依赖开关、不逐帧重绘的静态镜面边。
      box = Stack(
        children: [
          box,
          Positioned.fill(
            child: IgnorePointer(
              child: ClipPath(
                clipper: clipper,
                child: CustomPaint(
                  painter: _GlassRimPainter(radius: radius, dark: isDark),
                ),
              ),
            ),
          ),
        ],
      );
    }
    if (wantRefraction || wantRay) {
      box = Stack(
        children: [
          box,
          if (wantRefraction)
            Positioned.fill(
              child: FadeGate(
                animKey: 'refraction',
                child: IgnorePointer(
                  child: ClipPath(
                    clipper: clipper,
                    child: _Refraction(radius: radius),
                  ),
                ),
              ),
            ),
          if (wantRay)
            Positioned.fill(
              child: FadeGate(
                animKey: 'raytrace',
                child: IgnorePointer(
                  child: ClipPath(
                    clipper: clipper,
                    child: _RayTrace(radius: radius),
                  ),
                ),
              ),
            ),
        ],
      );
    }

    if (onTap != null) {
      return Material(
        color: Colors.transparent,
        child: InkWell(
          borderRadius: BorderRadius.circular(radius),
          onTap: onTap,
          child: box,
        ),
      );
    }
    return box;
  }
}

/// 静态镜面边：不订阅动画，不逐帧重绘。
/// 折射开关关闭时也能让玻璃有“上亮下暗”的厚度，而不是一圈死板白线。
class _GlassRimPainter extends CustomPainter {
  final double radius;
  final bool dark;
  const _GlassRimPainter({required this.radius, required this.dark});

  @override
  void paint(Canvas canvas, Size size) {
    if (size.isEmpty) return;
    final path = squirclePath(Offset.zero & size, radius);

    // 外侧一圈很淡的柔光，模拟玻璃边缘把环境光散开
    canvas.drawPath(
      path,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 5
        ..maskFilter = const MaskFilter.blur(BlurStyle.normal, 5)
        ..color = Colors.white.withValues(alpha: dark ? 0.07 : 0.12),
    );

    // 主镜面：左上最亮，右下留一点回光，方向固定，不转彩虹
    final rim = LinearGradient(
      begin: Alignment.topLeft,
      end: Alignment.bottomRight,
      colors: [
        Colors.white.withValues(alpha: dark ? 0.46 : 0.60),
        Colors.white.withValues(alpha: dark ? 0.16 : 0.24),
        Colors.white.withValues(alpha: dark ? 0.04 : 0.08),
        Colors.white.withValues(alpha: dark ? 0.18 : 0.30),
      ],
      stops: const [0.0, 0.34, 0.68, 1.0],
    ).createShader(Offset.zero & size);
    canvas.drawPath(
      path,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.15
        ..shader = rim,
    );

    // 内唇：顶部透白、底部压暗，玻璃才有厚度
    canvas.save();
    canvas.clipPath(path);
    final top = Rect.fromLTWH(0, 0, size.width, size.height * 0.52);
    canvas.drawRect(
      top,
      Paint()
        ..shader = LinearGradient(
          begin: Alignment.topCenter,
          end: Alignment.bottomCenter,
          colors: [
            Colors.white.withValues(alpha: dark ? 0.10 : 0.16),
            Colors.white.withValues(alpha: 0),
          ],
        ).createShader(top),
    );
    final bottom =
        Rect.fromLTWH(0, size.height * 0.52, size.width, size.height * 0.48);
    canvas.drawRect(
      bottom,
      Paint()
        ..shader = LinearGradient(
          begin: Alignment.bottomCenter,
          end: Alignment.topCenter,
          colors: [
            Colors.black.withValues(alpha: dark ? 0.14 : 0.07),
            Colors.black.withValues(alpha: 0),
          ],
        ).createShader(bottom),
    );
    canvas.restore();
  }

  @override
  bool shouldRepaint(covariant _GlassRimPainter old) =>
      old.radius != radius || old.dark != dark;
}

/// 流体按钮：澎湃 OS 4 回弹曲线
class LiquidButton extends StatefulWidget {
  final String text;
  final IconData? icon;
  final VoidCallback? onTap;
  final VoidCallback? onLongPress;
  final bool primary;

  const LiquidButton({
    super.key,
    required this.text,
    this.icon,
    this.onTap,
    this.onLongPress,
    this.primary = true,
  });

  @override
  State<LiquidButton> createState() => _LiquidButtonState();
}

class _LiquidButtonState extends State<LiquidButton> {
  double _scale = 1.0;

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final enabled = widget.onTap != null || widget.onLongPress != null;
    final primary = Theme.of(context).colorScheme.primary;

    return GestureDetector(
      onLongPress: enabled
          ? () {
              setState(() => _scale = 1.0);
              widget.onLongPress?.call();
            }
          : null,
      onTapDown: (enabled && Ui.isOn('buttonPress'))
          ? (_) => setState(() => _scale = 0.94)
          : null,
      onTapUp: widget.onTap != null
          ? (_) {
              setState(() => _scale = 1.0);
              widget.onTap!();
            }
          : null,
      onTapCancel: enabled ? () => setState(() => _scale = 1.0) : null,
      child: AnimatedScale(
        scale: _scale,
        duration: Ui.dur('buttonPress', 180),
        curve: Ui.curve('buttonPress'),
        // 按钮不再是"假玻璃"：走 LiquidGlass，跟着材质档位实时模糊 + 折射 + 光追；
        // 主按钮把动态取色后的主色渐变覆盖上去，玻璃质感还在
        child: Stack(
          clipBehavior: Clip.none,
          children: [
            Positioned.fill(
              child: IgnorePointer(
                child: CustomPaint(painter: _ButtonGlowPainter(color: primary)),
              ),
            ),
            LiquidGlass(
              radius: 999,
              padding: const EdgeInsets.symmetric(horizontal: 22, vertical: 13),
              forceGlass: true,
              gradient: widget.primary
                  ? LinearGradient(
                      begin: Alignment.topLeft,
                      end: Alignment.bottomRight,
                      colors: enabled
                          ? [
                              Color.lerp(primary, Colors.white, 0.28)!,
                              primary,
                              Color.lerp(primary, Colors.black, 0.24)!,
                            ]
                          : [
                              Color.lerp(primary, Colors.white, 0.48)!,
                              primary.withValues(alpha: 0.72),
                              Color.lerp(primary, Colors.black, 0.10)!,
                            ],
                    )
                  : null,
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  if (widget.icon != null) ...[
                    Icon(
                      widget.icon,
                      size: 18,
                      color: widget.primary
                          ? Colors.white
                          : (isDark ? Colors.white : Colors.black87),
                    ),
                    const SizedBox(width: 8),
                  ],
                  Text(
                    widget.text,
                    style: TextStyle(
                      fontSize: 14.5,
                      fontWeight: FontWeight.w600,
                      color: widget.primary
                          ? Colors.white.withValues(alpha: enabled ? 1 : 0.6)
                          : (isDark
                              ? Colors.white
                                  .withValues(alpha: enabled ? 1 : 0.5)
                              : Colors.black87.withValues(
                                  alpha: enabled ? 1 : 0.4,
                                )),
                    ),
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

/// 按钮背后的呼吸辉光：只重绘，不重建按钮。
class _ButtonGlowPainter extends CustomPainter {
  _ButtonGlowPainter({required this.color})
      : super(
          repaint: Listenable.merge([
            Ui.tick,
            Ui.on('glow'),
            Ui.level('glow'),
          ]),
        );
  final Color color;

  @override
  void paint(Canvas canvas, Size size) {
    final fade = Ui.alpha('glow');
    if (fade <= 0) return;
    final t = Ui.tick.value;
    final pulse = 0.58 + 0.42 * math.sin(t * 2.05);
    final rrect = RRect.fromRectAndRadius(
      Offset.zero & size,
      Radius.circular(size.height / 2),
    );
    for (var i = 0; i < 2; i++) {
      canvas.drawRRect(
        rrect.inflate(1.5 + i * 2.0),
        Paint()
          ..color = color.withValues(alpha: (0.26 - i * 0.09) * pulse * fade)
          ..maskFilter = MaskFilter.blur(BlurStyle.normal, 10.0 + i * 6.0),
      );
    }
  }

  @override
  bool shouldRepaint(covariant _ButtonGlowPainter old) => old.color != color;
}

/// 弥散光斑
class LiquidBlob extends StatelessWidget {
  final Color color;
  final double size;

  const LiquidBlob({super.key, required this.color, required this.size});

  @override
  Widget build(BuildContext context) {
    return IgnorePointer(
      child: Container(
        width: size,
        height: size,
        decoration: BoxDecoration(
          shape: BoxShape.circle,
          gradient:
              RadialGradient(colors: [color, color.withValues(alpha: 0.0)]),
        ),
      ),
    );
  }
}

/// 粒子层：关闭时不渲染
class ParticleLayer extends StatefulWidget {
  final int count;
  const ParticleLayer({super.key, this.count = 18});
  @override
  State<ParticleLayer> createState() => _ParticleLayerState();
}

/// 鸿蒙 7「沉浸光感」粒子：平时屏幕是干净的，点按/拖动才从指尖喷一簇光，
/// 900ms 内向外飘散、变淡、熄灭。没有粒子时控制器停着，零重绘。
class _ParticleLayerState extends State<ParticleLayer>
    with SingleTickerProviderStateMixin {
  late final AnimationController _c = AnimationController(
    vsync: this,
    duration: const Duration(milliseconds: 900),
  );
  Offset _origin = Offset.zero;
  int _seq = 0;

  @override
  void initState() {
    super.initState();
    _seq = Ui.burstSeq.value;
    Ui.burstSeq.addListener(_onBurst);
  }

  void _onBurst() {
    if (!mounted) return;
    if (!Ui.isOn('particles') || Ui.reduceMotion) return;
    if (Ui.burstSeq.value == _seq) return;
    _seq = Ui.burstSeq.value;
    _origin = Ui.burstAt.value;
    _c.forward(from: 0);
  }

  @override
  void dispose() {
    Ui.burstSeq.removeListener(_onBurst);
    _c.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    if (!Ui.visible('particles')) return const SizedBox.shrink();
    final dark = Theme.of(context).brightness == Brightness.dark;
    return IgnorePointer(
      child: RepaintBoundary(
        child: FadeGate(
          animKey: 'particles',
          child: CustomPaint(
            painter: _BurstPainter(_c, _origin, widget.count, dark),
            size: Size.infinite,
          ),
        ),
      ),
    );
  }
}

class _BurstPainter extends CustomPainter {
  final Animation<double> c;
  final Offset origin;
  final int count;
  final bool dark;

  /// 每颗粒子的参数只算一次：painter 随 tick 重绘，不该每帧重新摇随机数。
  late final List<_Spark> _sparks = List<_Spark>.generate(count, (i) {
    final rnd = math.Random(0x51F7 + count + i);
    return _Spark(
      delay: rnd.nextDouble() * 0.18,
      angle: rnd.nextDouble() * math.pi * 2,
      dist: 26 + rnd.nextDouble() * 74,
      radius: 1.4 + rnd.nextDouble() * 2.2,
      warm: i.isOdd,
    );
  });

  final Paint _glow = Paint()..blendMode = BlendMode.plus;
  final Paint _core = Paint()..blendMode = BlendMode.plus;

  _BurstPainter(this.c, this.origin, this.count, this.dark) : super(repaint: c);

  @override
  void paint(Canvas canvas, Size size) {
    final t = c.value;
    if (t <= 0 || t >= 1) return;
    for (final s in _sparks) {
      final p = ((t - s.delay) / (1 - s.delay)).clamp(0.0, 1.0);
      if (p <= 0) continue;
      final ease = 1 - math.pow(1 - p, 3).toDouble();
      final dist = s.dist * ease;
      final dir = Offset(
        math.cos(s.angle),
        math.sin(s.angle) * 0.72,
      );
      final pos = origin + dir * dist - Offset(0, 26 * p * p);
      final fade = (1 - p) * (1 - p);
      final r = s.radius * (0.6 + 0.4 * (1 - p));
      final col = s.warm ? const Color(0xFFFFE7C2) : const Color(0xFF8FD8FF);

      // 三层同心圆代替逐粒子 RadialGradient：光晕更稳定，也省掉每帧建 shader
      _glow.color = col.withValues(alpha: (dark ? 0.10 : 0.08) * fade);
      canvas.drawCircle(pos, r * 3.2, _glow);
      _glow.color = col.withValues(alpha: (dark ? 0.18 : 0.14) * fade);
      canvas.drawCircle(pos, r * 1.8, _glow);
      // 尾部拖影：沿速度反方向留一颗小点，粒子才有“划过去”的感觉
      _glow.color = Colors.white.withValues(alpha: 0.22 * fade);
      canvas.drawCircle(pos - dir * (r * 2.4), r * 0.7, _glow);
      _core.color = Colors.white.withValues(alpha: (dark ? 0.72 : 0.62) * fade);
      canvas.drawCircle(pos, r, _core);
    }
  }

  @override
  bool shouldRepaint(covariant _BurstPainter old) =>
      old.origin != origin || old.dark != dark || old.count != count;
}

class _Spark {
  final double delay;
  final double angle;
  final double dist;
  final double radius;
  final bool warm;
  const _Spark({
    required this.delay,
    required this.angle,
    required this.dist,
    required this.radius,
    required this.warm,
  });
}

/// 玻璃胶囊开关：轨道是一块小玻璃，滑块带高光和阴影。
class GlassSwitch extends StatelessWidget {
  final bool value;
  final ValueChanged<bool>? onChanged;
  final double width;
  final double height;

  const GlassSwitch({
    super.key,
    required this.value,
    this.onChanged,
    this.width = 46,
    this.height = 26,
  });

  @override
  Widget build(BuildContext context) {
    final enabled = onChanged != null;
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final primary = Theme.of(context).colorScheme.primary;
    final on = value;
    return Opacity(
      opacity: enabled ? 1 : 0.4,
      child: GestureDetector(
        behavior: HitTestBehavior.opaque,
        onTap: enabled ? () => onChanged!(!value) : null,
        child: SizedBox(
          width: width,
          height: height,
          child: Stack(
            children: [
              Positioned.fill(
                child: LiquidGlass(
                  radius: height / 2,
                  padding: EdgeInsets.zero,
                  blur: false,
                  gradient: on
                      ? LinearGradient(
                          begin: Alignment.topLeft,
                          end: Alignment.bottomRight,
                          colors: [
                            primary.withValues(alpha: 0.78),
                            primary.withValues(alpha: 0.46),
                          ],
                        )
                      : LinearGradient(
                          begin: Alignment.topLeft,
                          end: Alignment.bottomRight,
                          colors: isDark
                              ? [
                                  Colors.white.withValues(alpha: 0.12),
                                  Colors.white.withValues(alpha: 0.05),
                                ]
                              : [
                                  Colors.black.withValues(alpha: 0.10),
                                  Colors.black.withValues(alpha: 0.05),
                                ],
                        ),
                  child: const SizedBox.expand(),
                ),
              ),
              AnimatedAlign(
                alignment: on ? Alignment.centerRight : Alignment.centerLeft,
                duration: Ui.dur('buttonPress', 180),
                curve: Ui.curve('buttonPress'),
                child: Padding(
                  padding: const EdgeInsets.symmetric(horizontal: 3),
                  child: Container(
                    width: height - 6,
                    height: height - 6,
                    decoration: BoxDecoration(
                      shape: BoxShape.circle,
                      gradient: LinearGradient(
                        begin: Alignment.topLeft,
                        end: Alignment.bottomRight,
                        colors: isDark
                            ? [const Color(0xFFF4F8FF), const Color(0xFFCBD9EC)]
                            : [Colors.white, const Color(0xFFE8F1FF)],
                      ),
                      border: Border.all(
                        color: Colors.white.withValues(alpha: 0.78),
                      ),
                      boxShadow: [
                        BoxShadow(
                          color: Colors.black.withValues(alpha: 0.20),
                          blurRadius: 5,
                          offset: const Offset(0, 2),
                        ),
                      ],
                    ),
                    child: on
                        ? Icon(Icons.check_rounded, size: 12, color: primary)
                        : null,
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

/// 玻璃选择片：替代 ChoiceChip / FilterChip，选中态只是一层更浓的玻璃。
class GlassChip extends StatelessWidget {
  final String label;
  final bool selected;
  final VoidCallback? onTap;

  const GlassChip({
    super.key,
    required this.label,
    required this.selected,
    this.onTap,
  });

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final primary = Theme.of(context).colorScheme.primary;
    final fg = selected
        ? primary
        : (isDark ? Colors.white70 : Colors.black.withValues(alpha: 0.68));
    return AnimatedOpacity(
      duration: Ui.dur('buttonPress', 160),
      opacity: onTap == null ? 0.4 : 1,
      child: LiquidGlass(
        radius: 999,
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 7),
        blur: false,
        onTap: onTap,
        gradient: selected
            ? LinearGradient(
                begin: Alignment.topLeft,
                end: Alignment.bottomRight,
                colors: [
                  primary.withValues(alpha: isDark ? 0.34 : 0.26),
                  primary.withValues(alpha: isDark ? 0.18 : 0.12),
                ],
              )
            : LinearGradient(
                begin: Alignment.topLeft,
                end: Alignment.bottomRight,
                colors: isDark
                    ? [
                        Colors.white.withValues(alpha: 0.10),
                        Colors.white.withValues(alpha: 0.04),
                      ]
                    : [
                        Colors.white.withValues(alpha: 0.42),
                        Colors.white.withValues(alpha: 0.18),
                      ],
              ),
        child: Text(
          label,
          style: TextStyle(
            fontSize: 12.5,
            fontWeight: selected ? FontWeight.w600 : FontWeight.w500,
            color: fg,
          ),
        ),
      ),
    );
  }
}

/// 页面统一骨架：20 内边距 + 纵向排布，标题由各页自己放。
class PageBody extends StatelessWidget {
  const PageBody(
      {super.key,
      required this.children,
      this.padding = const EdgeInsets.all(20)});

  final List<Widget> children;
  final EdgeInsets padding;

  @override
  Widget build(BuildContext context) => Padding(
        padding: padding,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: children,
        ),
      );
}

/// 页面标题
class PageTitle extends StatelessWidget {
  final String title;
  final String subtitle;
  final Widget? trailing;

  const PageTitle({
    super.key,
    required this.title,
    required this.subtitle,
    this.trailing,
  });

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                title,
                style: const TextStyle(
                  fontSize: 24,
                  fontWeight: FontWeight.w700,
                  height: 1.2,
                ),
              ),
              const SizedBox(height: 6),
              Text(
                subtitle,
                style: TextStyle(
                  fontSize: 13,
                  color: isDark
                      ? Colors.white.withValues(alpha: 0.55)
                      : Colors.black.withValues(alpha: 0.50),
                ),
              ),
            ],
          ),
        ),
        if (trailing != null) trailing!,
      ],
    );
  }
}

/// 光影折射：边缘色散 + 沿边扫过的高光带（视觉模拟，非采样背景）
/// 折射层：色散 + 扫光 + 高光，全部跟着鼠标走（实时动态）
class _Refraction extends StatefulWidget {
  final double radius;
  const _Refraction({required this.radius});

  @override
  State<_Refraction> createState() => _RefractionState();
}

class _RefractionState extends State<_Refraction> {
  /// 指针在卡片内的局部坐标；移出卡片置空，回退到静态高光
  Offset? _pos;

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    return MouseRegion(
      onHover: (e) {
        if (!Ui.isOn('refraction')) return;
        setState(() => _pos = e.localPosition);
      },
      onExit: (_) {
        if (_pos != null) setState(() => _pos = null);
      },
      child: RepaintBoundary(
        child: CustomPaint(
          painter: _RefractionPainter(
            radius: widget.radius,
            dark: isDark,
            sweep: Ui.isOn('sweep'),
            pointer: _pos,
          ),
          size: Size.infinite,
        ),
      ),
    );
  }
}

class _RefractionPainter extends CustomPainter {
  final double radius;
  final bool dark;
  final bool sweep;
  final Offset? pointer;

  _RefractionPainter({
    required this.radius,
    required this.dark,
    required this.sweep,
    this.pointer,
  });

  @override
  void paint(Canvas canvas, Size size) {
    // 形状必须跟 LiquidGlass 外层完全一致：外层用的是 ContinuousRectangleBorder
    // （苹果式连续曲率 squircle），这里若用 RRect 普通圆角，
    // 高光描边就会跟卡片边缘对不齐，四角出现错位毛刺 —— 也就是「圆角处理不行」。
    // 跟 LiquidGlass 用同一个 squirclePath，四角和边缘才能严丝合缝
    final path = squirclePath(Offset.zero & size, radius);
    final innerPath = squirclePath(
      (Offset.zero & size).deflate(0.6),
      math.max(radius - 1.2, 1.0),
    );

    // 小米式柔光底：左上大范围奶白泛光，先铺一层，再压苹果的硬边高光。
    // 顺序不能反：柔光在底层，硬光在表层，两者叠起来才是「温润但有轮廓」。
    canvas.save();
    canvas.clipPath(path);
    canvas.drawRect(
      Offset.zero & size,
      Paint()
        ..shader = RadialGradient(
          center: const Alignment(-0.55, -0.75),
          radius: 1.35,
          colors: [
            Colors.white.withValues(alpha: dark ? 0.06 : 0.12),
            Colors.white.withValues(alpha: dark ? 0.02 : 0.04),
            Colors.white.withValues(alpha: 0.0),
          ],
          stops: const [0.0, 0.46, 1.0],
        ).createShader(Offset.zero & size),
    );
    // 右下角再压一层很淡的冷光，和左上的暖白形成冷暖过渡，
    // 这是小米柔光玻璃最爱用的「环境光染色」，苹果那边则保持中性。
    canvas.drawRect(
      Offset.zero & size,
      Paint()
        ..shader = RadialGradient(
          center: const Alignment(0.8, 0.9),
          radius: 1.05,
          colors: [
            const Color(0xFF8FB8FF).withValues(alpha: dark ? 0.05 : 0.10),
            const Color(0xFF8FB8FF).withValues(alpha: 0.0),
          ],
        ).createShader(Offset.zero & size),
    );
    canvas.restore();

    // 1. 边缘光：窄高光 + 一圈更宽的柔光晕，硬边和柔光各占一半。
    canvas.drawPath(
      path,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 5.5
        ..maskFilter = const MaskFilter.blur(BlurStyle.normal, 6)
        ..color = Colors.white.withValues(alpha: dark ? 0.05 : 0.11),
    );
    canvas.drawPath(
      path,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.0
        ..maskFilter = const MaskFilter.blur(BlurStyle.normal, 1.6)
        ..color = Colors.white.withValues(alpha: dark ? 0.09 : 0.16),
    );

    // 1.2 镜面描边：苹果液态玻璃只有「白色高光」这一道边，
    //     角度固定从左上打来，上沿最亮、两侧渐弱、下沿最暗。
    //     这里不用彩虹 SweepGradient —— 整圈彩光旋转是廉价感的最大来源，
    //     真玻璃不会自己发出彩色光，它只反射环境。
    final specular = LinearGradient(
      begin: Alignment.topLeft,
      end: Alignment.bottomRight,
      colors: dark
          ? [
              Colors.white.withValues(alpha: 0.42),
              Colors.white.withValues(alpha: 0.13),
              Colors.white.withValues(alpha: 0.03),
              Colors.white.withValues(alpha: 0.16),
            ]
          : [
              Colors.white.withValues(alpha: 0.82),
              Colors.white.withValues(alpha: 0.44),
              Colors.white.withValues(alpha: 0.13),
              Colors.white.withValues(alpha: 0.56),
            ],
      stops: const [0.0, 0.34, 0.66, 1.0],
    ).createShader(Offset.zero & size);
    canvas.drawPath(
      innerPath,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.0
        ..shader = specular,
    );

    // 1.4 内唇：上沿透白、下沿压暗，玻璃才有厚度，不是一张贴纸
    canvas.drawPath(
      innerPath,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 2.0
        ..maskFilter = const MaskFilter.blur(BlurStyle.normal, 2.2)
        ..shader = LinearGradient(
          begin: Alignment.topCenter,
          end: Alignment.bottomCenter,
          colors: [
            Colors.white.withValues(alpha: dark ? 0.10 : 0.16),
            Colors.white.withValues(alpha: 0.0),
            Colors.black.withValues(alpha: dark ? 0.10 : 0.06),
          ],
          stops: const [0.0, 0.42, 1.0],
        ).createShader(Offset.zero & size),
    );

    // 1.5 玻璃切面：边缘一圈极细白线，做出玻璃厚度。
    // 这里原来用 RRect（普通圆弧），跟外层的 squircle 对不上，
    // 四个角会出现「圆弧盖在 squircle 上」的错位毛刺 —— 也换成 squirclePath。
    canvas.drawPath(
      squirclePath(
        (Offset.zero & size).deflate(0.8),
        math.max(radius - 0.8, 1.0),
      ),
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.2
        ..color = Colors.white.withValues(alpha: dark ? 0.12 : 0.40),
    );

    // 1.6 厚玻璃内高光：上沿亮、下沿压暗，iOS 27 那种立体感
    final bodyGlow = LinearGradient(
      begin: Alignment.topCenter,
      end: Alignment.bottomCenter,
      colors: [
        Colors.white.withValues(alpha: dark ? 0.10 : 0.18),
        Colors.white.withValues(alpha: 0.0),
        Colors.black.withValues(alpha: dark ? 0.12 : 0.04),
        Colors.white.withValues(alpha: dark ? 0.02 : 0.05),
      ],
      stops: const [0.0, 0.44, 0.92, 1.0],
    ).createShader(Offset.zero & size);
    canvas.save();
    canvas.clipPath(path);
    canvas.drawRect(Offset.zero & size, Paint()..shader = bodyGlow);
    canvas.restore();

    // 1.7 玻璃厚度：沿边 10px 的折射带。
    // 这一圈是「厚玻璃」和「一张贴纸」的分界：光从边缘进入玻璃后
    // 会在内壁反射一次，形成一圈比中心亮、且方向可辨的窄带。
    // 用 Path 做差集，形状仍然跟外层同一条 squircle，四角不会错位。
    final band = Path.combine(
      PathOperation.difference,
      squirclePath(
        (Offset.zero & size).deflate(1.0),
        math.max(radius - 1.0, 1.0),
      ),
      squirclePath(
        (Offset.zero & size).deflate(15.0),
        math.max(radius - 15.0, 1.0),
      ),
    );
    final bandPaint = Paint()
      ..shader = LinearGradient(
        begin: Alignment.topLeft,
        end: Alignment.bottomRight,
        colors: dark
            ? [
                Colors.white.withValues(alpha: 0.09),
                Colors.white.withValues(alpha: 0.02),
                Colors.white.withValues(alpha: 0.06),
              ]
            : [
                Colors.white.withValues(alpha: 0.18),
                Colors.white.withValues(alpha: 0.03),
                Colors.white.withValues(alpha: 0.10),
              ],
        stops: const [0.0, 0.52, 1.0],
      ).createShader(Offset.zero & size);
    canvas.drawPath(band, bandPaint);

    // 2. 指针柔光：半径压到短边 40% 以内，中心透明度很低；玻璃的亮在边缘，不在中间。
    if (pointer != null) {
      final r = math.min(size.width, size.height) * 0.40;
      final glow = Paint()
        ..shader = RadialGradient(
          colors: [
            Colors.white.withValues(alpha: dark ? 0.07 : 0.14),
            Colors.white.withValues(alpha: 0.0),
          ],
          stops: const [0.0, 1.0],
        ).createShader(Rect.fromCircle(center: pointer!, radius: r));
      canvas.save();
      canvas.clipPath(path);
      canvas.drawCircle(pointer!, r, glow);
      // 指针正下方再补一个小热点，玻璃才有「被光压住」的实体感
      canvas.drawCircle(
        pointer!,
        r * 0.26,
        Paint()
          ..shader = RadialGradient(
            colors: [
              Colors.white.withValues(alpha: dark ? 0.10 : 0.18),
              Colors.white.withValues(alpha: 0.0),
            ],
          ).createShader(Rect.fromCircle(center: pointer!, radius: r * 0.26)),
      );
      canvas.restore();
    }
  }

  @override
  bool shouldRepaint(covariant _RefractionPainter old) =>
      old.dark != dark || old.sweep != sweep || old.pointer != pointer;
}

/// 玻璃表面的光追近似：边缘镜面反射 + 一道扫光，纯 Canvas，不依赖 GPU 光追。
class _RayTrace extends StatefulWidget {
  final double radius;
  const _RayTrace({required this.radius});

  @override
  State<_RayTrace> createState() => _RayTraceState();
}

class _RayTraceState extends State<_RayTrace> {
  // 9 秒一轮：玻璃上的高光移动必须慢，快了就成了「KTV 灯球」。
  // 不再用 AnimationController.repeat()——它每帧都驱动整块玻璃重绘。
  // 这里用 10fps 的独立计时器；9 秒周期在 10fps 下仍有 90 个采样点，
  // 肉眼看到的仍是连续慢光，不会出现肉眼可辨的台阶，但重绘少 6 倍。
  late final ValueNotifier<double> _t = ValueNotifier<double>(0);
  final Stopwatch _watch = Stopwatch()..start();
  Timer? _timer;

  bool _on = true;

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    // 隐藏页（TickerMode 关闭）彻底停表。
    // 以前只在回调里 return，定时器照样每秒醒 10 次；一页几十块玻璃、
    // 六个页面一起挂着，就是几百次/秒的空转，白白抬高 CPU 基线。
    final on = TickerMode.valuesOf(context).enabled;
    if (on == _on && (on ? _timer != null : _timer == null)) return;
    _on = on;
    _timer?.cancel();
    _timer = null;
    if (!on) return;
    _timer = Timer.periodic(const Duration(milliseconds: 100), (_) {
      if (!mounted || !_on) return;
      _t.value = (_watch.elapsedMilliseconds % 9000) / 9000.0;
    });
  }

  @override
  void dispose() {
    _timer?.cancel();
    _t.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    // 只有大块玻璃才开光追：设置页那种列表每行都是一个 LiquidGlass，
    // 几十个 painter 一起跑会拖帧，小块直接不挂
    return LayoutBuilder(
      builder: (ctx, c) {
        if (c.maxWidth < 420 || c.maxHeight < 200)
          return const SizedBox.shrink();
        return IgnorePointer(
          child: RepaintBoundary(
            child: AnimatedBuilder(
              animation: _t,
              builder: (_, __) => CustomPaint(
                painter: _RayTracePainter(
                  radius: widget.radius,
                  dark: isDark,
                  t: _t.value,
                ),
                size: Size.infinite,
              ),
            ),
          ),
        );
      },
    );
  }
}

class _RayTracePainter extends CustomPainter {
  final double radius;
  final bool dark;
  final double t;

  _RayTracePainter({required this.radius, required this.dark, this.t = 0});

  @override
  void paint(Canvas canvas, Size size) {
    if (size.isEmpty) return;
    // 只保留一道边缘反射；多层内反射、焦散、斜纹在玻璃上会显脏，已去掉。
    final path = squirclePath(Offset.zero & size, radius);
    final edge = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1.6
      ..shader = LinearGradient(
        begin: Alignment.topLeft,
        end: Alignment.bottomRight,
        colors: [
          Colors.white.withValues(alpha: dark ? 0.12 : 0.34),
          Colors.white.withValues(alpha: dark ? 0.04 : 0.10),
          Colors.white.withValues(alpha: 0.0),
        ],
        stops: const [0.0, 0.45, 1.0],
      ).createShader(Offset.zero & size);
    canvas.drawPath(path, edge);

    // 主光束：一条斜切过玻璃的极淡高光，随 t 缓慢横移。
    canvas.save();
    canvas.clipPath(path);
    final beamX = -size.width * 0.45 + size.width * 1.9 * t;
    final skew = size.height * 0.22;
    final beam = Path()
      ..moveTo(beamX, 0)
      ..lineTo(beamX + size.width * 0.13, 0)
      ..lineTo(beamX + size.width * 0.13 + skew, size.height)
      ..lineTo(beamX + skew, size.height)
      ..close();
    final beamPaint = Paint()
      ..maskFilter = const MaskFilter.blur(BlurStyle.normal, 22)
      ..shader = LinearGradient(
        begin: Alignment.centerLeft,
        end: Alignment.centerRight,
        colors: [
          Colors.white.withValues(alpha: 0.0),
          Colors.white.withValues(alpha: dark ? 0.04 : 0.085),
          Colors.white.withValues(alpha: 0.0),
        ],
        stops: const [0.0, 0.5, 1.0],
      ).createShader(
        Rect.fromLTWH(beamX, 0, size.width * 0.13 + skew, size.height),
      );
    canvas.drawPath(beam, beamPaint);

    // 焦散：底部一道很淡的弧形聚光，位置固定在右下（模拟主光来自左上）
    final caustic = Path()
      ..addArc(
        Rect.fromCenter(
          center: Offset(size.width * 0.70, size.height * 1.04),
          width: size.width * 0.95,
          height: size.height * 0.52,
        ),
        math.pi * 1.08,
        math.pi * 0.62,
      );
    canvas.drawPath(
      caustic,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.8
        ..maskFilter = const MaskFilter.blur(BlurStyle.normal, 9)
        ..color = Colors.white.withValues(alpha: dark ? 0.08 : 0.16),
    );
    canvas.restore();
  }

  @override
  bool shouldRepaint(covariant _RayTracePainter old) =>
      old.dark != dark || old.radius != radius || old.t != t;
}

/// 水纹层：指针按下 / 划过时在玻璃上溅起同心水波，越往外越淡
class _Ripple {
  final Offset pos;
  final int startMs;
  final double strength;
  _Ripple(this.pos, this.startMs, this.strength);
}

class WaterRipple extends StatefulWidget {
  final int maxRipples;
  const WaterRipple({super.key, this.maxRipples = 10});

  @override
  State<WaterRipple> createState() => _WaterRippleState();
}

class _WaterRippleState extends State<WaterRipple> {
  final List<_Ripple> _rs = [];
  Offset? _last;

  void _spawn(Offset p, double strength) {
    final now = DateTime.now().microsecondsSinceEpoch;
    _rs.add(_Ripple(p, now, strength));
    if (_rs.length > widget.maxRipples) _rs.removeAt(0);
  }

  @override
  Widget build(BuildContext context) {
    if (!Ui.visible('water')) return const SizedBox.shrink();
    final isDark = Theme.of(context).brightness == Brightness.dark;
    return FadeGate(
      animKey: 'water',
      child: Listener(
        // translucent：收得到指针事件，但不抢下层控件的点击
        behavior: HitTestBehavior.translucent,
        onPointerDown: (e) {
          _last = e.position;
          _spawn(e.position, 1.0);
        },
        onPointerMove: (e) {
          final l = _last;
          if (l == null) {
            _last = e.position;
            return;
          }
          if ((e.position - l).distance < 34) return;
          _last = e.position;
          _spawn(e.position, 0.42);
        },
        child: IgnorePointer(
          child: RepaintBoundary(
            child: SizedBox.expand(
              child: CustomPaint(
                painter: _RipplePainter(rs: _rs, dark: isDark),
                size: Size.infinite,
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _RipplePainter extends CustomPainter {
  final List<_Ripple> rs;
  final bool dark;

  _RipplePainter({required this.rs, required this.dark})
      : super(repaint: Ui.tick);

  @override
  void paint(Canvas canvas, Size size) {
    if (size.isEmpty) return;
    final nowMs = DateTime.now().microsecondsSinceEpoch;
    rs.removeWhere((r) => nowMs - r.startMs > 2400000);
    final base = math.min(size.width, size.height);
    for (final r in rs) {
      final age = (nowMs - r.startMs) / 1000000.0; // 秒
      if (age < 0 || age > 2.4) continue;
      final p = age / 2.4;
      // 双环：主波 + 落后一点的尾波
      for (var k = 0; k < 2; k++) {
        final pk = (p - k * 0.14).clamp(0.0, 1.0).toDouble();
        if (pk <= 0) continue;
        final radius = 6 + pk * base * 0.62;
        final alpha =
            (1.0 - pk) * (1.0 - pk) * (dark ? 0.34 : 0.62) * r.strength;
        if (alpha <= 0.004) continue;
        canvas.drawCircle(
          r.pos,
          radius,
          Paint()
            ..style = PaintingStyle.stroke
            ..strokeWidth = (1.8 - k * 0.7) * (1.0 - pk * 0.4)
            ..color = (dark ? const Color(0xFF9BE7FF) : Colors.white)
                .withValues(alpha: alpha)
            ..maskFilter = const MaskFilter.blur(BlurStyle.normal, 1.3),
        );
      }
      // 落点高光，按下去那一下最亮
      final coreA = (1.0 - p) * (1.0 - p) * (dark ? 0.30 : 0.55) * r.strength;
      if (coreA > 0.01) {
        canvas.drawCircle(
          r.pos,
          2.2 + (1 - p) * 3.0,
          Paint()..color = Colors.white.withValues(alpha: coreA),
        );
      }
    }
  }

  @override
  bool shouldRepaint(covariant _RipplePainter old) => old.dark != dark;
}

class BreathingGlow extends StatefulWidget {
  final Color color;
  final double size;
  final bool forceOn;

  const BreathingGlow({
    super.key,
    required this.color,
    this.size = 420,
    this.forceOn = false,
  });

  @override
  State<BreathingGlow> createState() => _BreathingGlowState();
}

class _BreathingGlowState extends State<BreathingGlow> {
  @override
  Widget build(BuildContext context) {
    if (!widget.forceOn && !Ui.visible('breathing')) {
      return const SizedBox.shrink();
    }
    // RepaintBoundary 包住：呼吸光每帧自己重绘，不能把整页带着一起重绘。
    // 之前缺这层，两个光斑每帧驱动整个 Stack 重新布局 + 重绘 ——
    // 这是「动画发涩、玻璃显得糙」的直接原因。
    return IgnorePointer(
      child: RepaintBoundary(
        child: AnimatedBuilder(
          animation: Listenable.merge([Ui.tick, Ui.level('breathing')]),
          builder: (_, __) {
            // 6.5 秒一个来回，幅度收到 0.94→1.06、透明度 0.10→0.24。
            // 之前是 4.6 秒、0.88→1.10、0.16→0.40 —— 更像手电筒在闪，
            // 不像玻璃内部的光在慢慢呼吸。
            final raw = (Ui.tick.value / 6.5) % 1;
            final half = raw <= 0.5 ? raw * 2 : (1.0 - raw) * 2;
            final t = Curves.easeInOutSine.transform(half);
            final scale = 0.94 + 0.12 * t;
            final fade = widget.forceOn ? 1.0 : Ui.alpha('breathing');
            final opacity = (0.10 + 0.14 * t) * fade;
            // 不再套 Opacity：Opacity 每帧都要开一层离屏合成（saveLayer），
            // 420px 的光斑叠两个就明显吃 GPU。直接把透明度乘进渐变色，
            // 视觉完全一样，但少了两层全屏合成。
            return Transform.scale(
              scale: scale,
              child: Container(
                width: widget.size,
                height: widget.size,
                decoration: BoxDecoration(
                  shape: BoxShape.circle,
                  gradient: RadialGradient(
                    colors: [
                      widget.color.withValues(alpha: 0.50 * opacity),
                      widget.color.withValues(alpha: 0.15 * opacity),
                      widget.color.withValues(alpha: 0.0),
                    ],
                    stops: const [0.0, 0.42, 1.0],
                  ),
                ),
              ),
            );
          },
        ),
      ),
    );
  }
}

/// 背景光斑：开启「光斑漂浮」时缓慢正弦漂移，关闭则完全静止
class FloatingBlob extends StatefulWidget {
  final Color color;
  final double size;
  final double phase;
  const FloatingBlob({
    super.key,
    required this.color,
    required this.size,
    this.phase = 0,
  });

  @override
  State<FloatingBlob> createState() => _FloatingBlobState();
}

class _FloatingBlobState extends State<FloatingBlob> {
  @override
  Widget build(BuildContext context) {
    if (!Ui.isOn('blobs')) {
      return LiquidBlob(color: widget.color, size: widget.size);
    }
    return AnimatedBuilder(
      animation: Ui.tick,
      builder: (_, child) {
        final t = (Ui.tick.value / 20) * math.pi * 2 + widget.phase;
        return Transform.translate(
          offset: Offset(math.sin(t) * 22, math.cos(t * 1.2) * 16),
          child: child,
        );
      },
      child: LiquidBlob(color: widget.color, size: widget.size),
    );
  }
}

/// 背景动态流光：三条缓慢漂移的彩色光带，跟随动态取色的 seed。
/// 只挂 Ui.tick 重绘，不重建任何 widget；关掉 aurora 开关后整层不挂载。
class AuroraFlow extends StatelessWidget {
  const AuroraFlow({super.key});

  @override
  Widget build(BuildContext context) {
    final dark = Theme.of(context).brightness == Brightness.dark;
    return RepaintBoundary(
      child: CustomPaint(painter: _AuroraPainter(dark: dark)),
    );
  }
}

class _AuroraPainter extends CustomPainter {
  _AuroraPainter({required this.dark}) : super(repaint: Ui.tick);
  final bool dark;

  @override
  void paint(Canvas canvas, Size size) {
    final t = Ui.tick.value;
    final base = AppTheme.seed;
    final colors = [
      base,
      Color.lerp(base, const Color(0xFFFF4FD8), 0.55)!,
      Color.lerp(base, const Color(0xFF53FFD0), 0.50)!,
    ];
    for (var i = 0; i < 3; i++) {
      final phase = t * (0.10 + i * 0.035) + i * 2.3;
      final y = size.height * (0.12 + i * 0.26) +
          math.sin(phase) * size.height * 0.12;
      final rect = Rect.fromLTWH(
        -size.width * 0.25,
        y,
        size.width * 1.5,
        size.height * 0.30,
      );
      final shader = LinearGradient(
        begin: Alignment.centerLeft,
        end: Alignment.centerRight,
        colors: [
          Colors.transparent,
          colors[i].withValues(alpha: dark ? 0.11 : 0.065),
          Colors.transparent,
        ],
        stops: const [0.0, 0.52, 1.0],
      ).createShader(rect);
      final paint = Paint()
        ..shader = shader
        ..blendMode = BlendMode.plus;
      canvas.save();
      canvas.translate(math.sin(phase * 0.7) * size.width * 0.07, 0);
      canvas.drawRRect(
        RRect.fromRectAndRadius(rect, Radius.circular(size.height * 0.18)),
        paint,
      );
      canvas.restore();
    }
  }

  @override
  bool shouldRepaint(covariant _AuroraPainter old) => old.dark != dark;
}

/// 统一风格的确认 / 提示弹窗
class QDialog extends StatelessWidget {
  final IconData icon;
  final String title;
  final String body;
  final String okText;
  final String? cancelText;
  final Widget? child;
  final VoidCallback? onOk;

  /// 把主按钮和次按钮左右对调。
  /// 退出确认框用得上：用户要求「仍然退出」在左、「继续保护」在右。
  final bool swapActions;

  const QDialog({
    super.key,
    required this.icon,
    required this.title,
    required this.body,
    this.okText = '好',
    this.cancelText,
    this.child,
    this.onOk,
    this.swapActions = false,
  });

  Widget _okButton(BuildContext context) => LiquidButton(
        text: okText,
        onTap: () {
          if (onOk != null) {
            onOk!();
          } else {
            Navigator.of(context).pop(true);
          }
        },
      );

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    return Center(
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 420),
        child: LiquidGlass(
          radius: 24,
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  Icon(icon, size: 22, color: const Color(0xFF2F7BFF)),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Text(
                      title,
                      style: const TextStyle(
                        fontSize: 17,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 12),
              Text(
                body,
                style: TextStyle(
                  fontSize: 12.5,
                  height: 1.65,
                  color: isDark ? Colors.white70 : Colors.black87,
                ),
              ),
              if (child != null) child!,
              const SizedBox(height: 20),
              Row(
                mainAxisAlignment: MainAxisAlignment.end,
                children: [
                  if (swapActions) ...[
                    _okButton(context),
                    if (cancelText != null) ...[
                      const SizedBox(width: 6),
                      TextButton(
                        onPressed: () => Navigator.of(context).pop(false),
                        child: Text(cancelText!),
                      ),
                    ],
                  ] else ...[
                    if (cancelText != null) ...[
                      TextButton(
                        onPressed: () => Navigator.of(context).pop(false),
                        child: Text(cancelText!),
                      ),
                      const SizedBox(width: 6),
                    ],
                    _okButton(context),
                  ],
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }
}
