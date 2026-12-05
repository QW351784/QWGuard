import 'dart:async';
import 'dart:ui' show PlatformDispatcher;

import 'package:flutter/material.dart';

import 'bridge.dart';

/// 一项动画开关的定义
class AnimDef {
  final String key;
  final String zh;
  final String en;
  final bool defaultOn;
  const AnimDef(this.key, this.zh, this.en, {this.defaultOn = true});
}

/// 带淡出包络的动画开关。
///
/// 用户把某一项关掉时，效果不是立刻消失，而是在 700ms 内把 level 从 1 走到 0；
/// 渲染层读 level 做透明度，等走完 0 才真正卸载。重新打开则反向淡入。
class AnimToggle extends ValueNotifier<bool> {
  AnimToggle(bool value) : super(value) {
    level.value = value ? 1 : 0;
  }

  final ValueNotifier<double> level = ValueNotifier<double>(1);
  static const _fadeMs = 700;
  Timer? _timer;

  /// 启动时恢复配置用：不播淡入，直接到位。
  void setNow(bool v) {
    _timer?.cancel();
    _timer = null;
    super.value = v;
    level.value = v ? 1 : 0;
  }

  @override
  set value(bool v) {
    if (v == super.value) return;
    super.value = v;
    _run(v ? 1.0 : 0.0);
  }

  void _run(double target) {
    final from = level.value;
    if ((from - target).abs() < 0.01) {
      level.value = target;
      return;
    }
    final sw = Stopwatch()..start();
    _timer?.cancel();
    _timer = Timer.periodic(const Duration(milliseconds: 16), (t) {
      final e = (sw.elapsedMilliseconds / _fadeMs).clamp(0.0, 1.0);
      final k = Curves.easeInOutCubic.transform(e);
      level.value = from + (target - from) * k;
      if (e >= 1) {
        t.cancel();
        _timer = null;
        level.value = target;
      }
    });
  }

  @override
  void dispose() {
    _timer?.cancel();
    level.dispose();
    super.dispose();
  }
}

/// 帧时钟：ValueNotifier 的 hasListeners 是 protected，外部拿不到。
/// 这里显式暴露一个只读的 anyListener，让 30fps 全局定时器在没有动画
/// 订阅者时直接跳过赋值，省掉每秒 30 次无意义的 notify 广播。
class FrameTick extends ValueNotifier<double> {
  FrameTick(super.value);

  bool get anyListener => hasListeners;
}

/// 全局 UI 状态
/// 动画默认全部开启，只有用户明确要求默认关闭的（悬浮窗）才关
class Ui {
  /// 当前主题：设置页改它，ToolboxApp 监听后切 MaterialApp.themeMode。
  /// 智能档会在 06:00 / 18:00 由 ToolboxApp 的定时器重算。
  static final theme = ValueNotifier<ThemeOption>(ThemeOption.system);

// 默认只开不烧 GPU 的项（材质、Dock、页面切换、按钮回弹）。
// blur、粒子、水纹、光斑、扫光、光追都按帧重绘整屏，默认关闭，用户可逐项开。
  static const List<AnimDef> anims = [
    AnimDef('glass', '液态玻璃材质', 'Liquid glass'),
    AnimDef('blur', '实时模糊', 'Live blur', defaultOn: false),
    AnimDef('refraction', '光影折射', 'Refraction', defaultOn: true),
    AnimDef('raytrace', '光追反射', 'Ray tracing', defaultOn: false),
    AnimDef('water', '水纹动画', 'Water ripple', defaultOn: false),
    AnimDef('sweep', '折射扫光带', 'Light sweep', defaultOn: false),
    AnimDef('particles', '粒子特效', 'Particles', defaultOn: false),
    AnimDef('blobs', '背景光斑漂浮', 'Floating blobs', defaultOn: false),
    AnimDef('dockSpring', 'Dock 弹簧动画', 'Dock spring'),
    AnimDef('dockGlass', 'Dock 玻璃效果', 'Dock glass'),
    AnimDef('pageTransition', '页面切换动画', 'Page transition'),
    AnimDef('buttonPress', '按钮按压回弹', 'Button press'),
    AnimDef('cardEntrance', '卡片入场动画', 'Card entrance'),
    // 呼吸型动态光效：软件内默认开启、可以手动关闭；安装/卸载过程中强制开启（那边没有开关）
    AnimDef('breathing', '呼吸型动态光效', 'Breathing glow', defaultOn: false),
    AnimDef('glow', '辉光动画', 'Glow', defaultOn: false),
    AnimDef('aurora', '背景动态流光', 'Aurora flow', defaultOn: false),
  ];

  static final Map<String, AnimToggle> _map = {
    for (final a in anims) a.key: AnimToggle(a.defaultOn),
  };
  static final AnimToggle _fallback = AnimToggle(true);
  static final ValueNotifier<double> _fallbackLevel = ValueNotifier<double>(1);

  static ValueNotifier<bool> on(String key) => _map[key] ?? _fallback;
  static bool isOn(String key) => _map[key]?.value ?? true;

  /// 淡出进度：1 = 全量，0 = 完全关闭。
  static ValueNotifier<double> level(String key) =>
      _map[key]?.level ?? _fallbackLevel;
  static double alpha(String key) => level(key).value;

  /// 正在淡出时仍要保留这层，直到 alpha 归零。
  static bool visible(String key) => isOn(key) || alpha(key) > 0;

  /// 兼容旧调用
  static ValueNotifier<bool> get glass => on('glass');
  static ValueNotifier<bool> get particles => on('particles');
  static ValueNotifier<bool> get realtimeBlur => on('blur');
  static ValueNotifier<bool> get refraction => on('refraction');

  /// 悬浮窗：默认关闭（用户明确要求）
  static final floating = ValueNotifier<bool>(false);
  static final floatMetrics = ValueNotifier<Set<String>>({'cpu', 'mem', 'gpu'});

  /// 材质风格：
  /// - auto（默认，混搭）：控件用液态玻璃，窗口背景用 Win11 云母
  /// - mica：全部走云母
  /// - aero：Win7 Aero 那种薄雾玻璃
  /// - glass：全部液态玻璃
  /// - solid：纯色最省性能
  static final material = ValueNotifier<String>('auto');

  /// 全局动画时钟：单调递增的秒数（不回绕）。
  /// 全窗口只留这一个 Ticker，画笔用 `super(repaint: Ui.tick)` 订阅它——
  /// 只走重绘、不走 widget 重建；几十个玻璃控件叠加时也不会各开一个 vsync。
  static final FrameTick tick = FrameTick(0);

  /// 上一帧总耗时（毫秒）：Shell 的帧回调写入，设置页显示实时流畅度
  static final ValueNotifier<double> frameMs = ValueNotifier<double>(0);

  /// 鸿蒙式光感粒子：不是常驻轨道，而是操作触发一次爆发。
  /// burstSeq 每加一就喷一簇，burstAt 是指针位置（窗口坐标）。
  static final ValueNotifier<int> burstSeq = ValueNotifier<int>(0);
  static final ValueNotifier<Offset> burstAt =
      ValueNotifier<Offset>(Offset.zero);
  static void burst(Offset p) {
    burstAt.value = p;
    burstSeq.value++;
  }

  /// 澎湃 OS 4 回弹曲线
  /// 澎湃 OS 4 的 Q 弹曲线：带明显过冲再回落，按下去像果冻
  static const spring = Cubic(0.34, 1.56, 0.64, 1.0);
  static const soft = Cubic(0.22, 1.0, 0.36, 1.0);

  /// 系统级“减少动态效果”（Windows 设置 → 辅助功能 → 视觉效果 → 动画效果）。
  /// 这不是本软件的开关，是用户的系统偏好：开了以后所有动画都该直接到位，
  /// 既尊重晕动症用户，也顺手省掉一份无意义的逐帧重绘。
  static bool get reduceMotion =>
      PlatformDispatcher.instance.accessibilityFeatures.disableAnimations;

  /// 按开关返回时长：关掉即 0，等于瞬间完成
  static Duration dur(String key, int ms) =>
      (isOn(key) && !reduceMotion) ? Duration(milliseconds: ms) : Duration.zero;

  static Curve curve(String key) =>
      (isOn(key) && !reduceMotion) ? spring : Curves.linear;

  /// 有按帧动画才启动全局时钟；都关掉时一帧都不出。
  static const List<String> _perFrameKeys = [
    'blur',
    // refraction 是静态镜面边 + 鼠标跟随，不订阅 Ui.tick，不算逐帧动画。
    'raytrace',
    'water',
    'sweep',
    'particles',
    'blobs',
    'breathing',
    'glow',
    'aurora',
  ];

  static bool get perFrameActive {
    // 系统要求减少动态效果时，一个逐帧动画都不该跑
    if (reduceMotion) return false;
    for (final k in _perFrameKeys) {
      if (_map[k]?.value ?? false) return true;
    }
    return false;
  }
}
