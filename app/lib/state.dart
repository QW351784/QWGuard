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

/// 全局 UI 状态
/// 动画默认全部开启，只有用户明确要求默认关闭的（悬浮窗）才关
class Ui {
  /// 系统输出声音的峰值电平（0.0~1.0），律动光效用。
  /// 只有动画开关里打开「音频律动」才有值，其余时候恒为 0。
  static final audio = ValueNotifier<double>(0);

  /// 当前主题：设置页改它，ToolboxApp 监听后切 MaterialApp.themeMode。
  /// 智能档会在 06:00 / 18:00 由 ToolboxApp 的定时器重算。
  static final theme = ValueNotifier<ThemeOption>(ThemeOption.system);

  // 默认全部开启，但开启不等于「每帧整屏重绘」：
  // - 只有 aurora / blobs / glow / raytrace / sweep 需要持续出帧，走全局时钟。
  //   主程序的全局时钟是 160ms 一帧（6.25fps）：这几种光效的周期都在 8 秒以上
  //   （极光 62s、光斑 20s、光追 9s、扫光带 8s），160ms 一帧肉眼看不出卡顿，
  //   换来的是空闲时几十个 painter 不再一起按 60fps 刷。
  //   安装向导有自己独立的 33ms 时钟，那边的扫光带/光追按 30fps 走。
  // - blur / refraction / particles / water 是事件或静态效果，不常驻推帧；
  // - 小卡片不挂 BackdropFilter、折射和光追，只保留渐变 + 描边。
  // 这样全开观感保留，空闲 GPU 不再被几十个 painter 一起拖住。
  static const List<AnimDef> anims = [
    AnimDef('glass', 'QM 玻璃材质', 'QM glass'),
    AnimDef('blur', '实时模糊', 'Live blur'),
    AnimDef('refraction', '光影折射', 'Refraction'),
    AnimDef('raytrace', '光追反射', 'Ray tracing'),
    AnimDef('water', '水纹动画', 'Water ripple'),
    AnimDef('sweep', '折射扫光带', 'Light sweep'),
    AnimDef('particles', '粒子特效', 'Particles'),
    AnimDef('blobs', '背景光斑漂浮', 'Floating blobs'),
    AnimDef('dockSpring', 'Dock 弹簧动画', 'Dock spring'),
    AnimDef('dockGlass', 'Dock 玻璃效果', 'Dock glass'),
    AnimDef('pageTransition', '页面切换动画', 'Page transition'),
    AnimDef('buttonPress', '按钮按压回弹', 'Button press'),
    AnimDef('cardEntrance', '卡片入场动画', 'Card entrance'),
    // 呼吸型动态光效：软件内默认开启、可以手动关闭；安装/卸载过程中强制开启（那边没有开关）
    AnimDef('breathing', '呼吸型动态光效', 'Breathing glow'),
    AnimDef('glow', '辉光动画', 'Glow'),
    AnimDef('aurora', '背景动态流光', 'Aurora flow'),
    // 火绒式律动：跟着系统输出的声音跳，默认关（不是所有人都想要屏在跳）
    AnimDef('audioglow', '音频律动光效', 'Audio-reactive glow', defaultOn: false),
  ];

  static final Map<String, ValueNotifier<bool>> _map = {
    for (final a in anims) a.key: ValueNotifier<bool>(a.defaultOn),
  };

  static ValueNotifier<bool> on(String key) =>
      _map[key] ?? ValueNotifier<bool>(true);
  /// 自定义字体：空字符串 = 跟随系统/内置 NotoSansSC。
  /// 用户在设置里导入一个 .ttf/.otf 后，main.dart 会把它注册成 'QwCustomFont'。
  static final fontPath = ValueNotifier<String>('');

  /// 低占用模式：一键关掉所有吃 GPU 的模糊/光效，并把全局时钟降到 5fps。
  /// 用户要的是「资源压缩」而不是「把功能砍掉」，所以这里只是开关聚合，
  /// 单项动画的勾选状态保持不变，关掉低占用模式还能原样回来。
  static final lowGpu = ValueNotifier<bool>(false);

  /// 低占用模式下强制关闭的效果
  static const List<String> _heavyKeys = [
    'blur',
    'refraction',
    'raytrace',
    'water',
    'sweep',
    'particles',
    'blobs',
    'aurora',
    'glow',
    'breathing',
    'audioglow',
  ];

  static bool isOn(String key) {
    if (lowGpu.value && _heavyKeys.contains(key)) return false;
    return _map[key]?.value ?? true;
  }

  /// 兼容旧调用
  static ValueNotifier<bool> get glass => on('glass');
  static ValueNotifier<bool> get particles => on('particles');
  static ValueNotifier<bool> get realtimeBlur => on('blur');
  static ValueNotifier<bool> get refraction => on('refraction');

  /// 悬浮窗：默认关闭（用户明确要求）
  static final floating = ValueNotifier<bool>(false);
  static final floatMetrics = ValueNotifier<Set<String>>({
    'cpu',
    'mem',
    'gpu',
    'npu',
    'temp',
  });

  /// 材质风格：
  /// - auto（默认，混搭）：控件用液态玻璃，窗口背景用 Win11 云母
  /// - mica：全部走云母
  /// - aero：Win7 Aero 那种薄雾玻璃
  /// - glass：全部液态玻璃
  /// - solid：纯色最省性能
  static final material = ValueNotifier<String>('glass');

  /// 全局动画时钟：单调递增的秒数（不回绕）。
  /// 全窗口只留这一个 Ticker，画笔用 `super(repaint: Ui.tick)` 订阅它——
  /// 只走重绘、不走 widget 重建；几十个玻璃控件叠加时也不会各开一个 vsync。
  static final ValueNotifier<double> tick = ValueNotifier<double>(0);

  /// 慢速时钟：极光（62 秒一个周期）和背景光斑（20 秒）用。
  /// 这两种每帧只移动 1~2 像素，160ms 一帧已经过度刷新；降到 320ms 后
  /// 每帧位移约 3px，而且是柔光边缘，肉眼看不出差别，填充开销直接减半。
  /// 辉光（3 秒周期）呼吸感强，仍走上面的快时钟。
  static final ValueNotifier<double> tickSlow = ValueNotifier<double>(0);

  /// 是否进入「静止省电」：用户 2 秒没操作就把全局时钟停掉，
  /// 让 4060/3060 这类笔记本空闲时从 20% GPU 掉到 1~2%。
  /// 指针按下、切页、窗口恢复时再唤醒。
  static final ValueNotifier<bool> idle = ValueNotifier<bool>(false);

  /// 上一帧总耗时（毫秒）：Shell 的帧回调写入，设置页显示实时流畅度
  static final ValueNotifier<double> frameMs = ValueNotifier<double>(0);

  /// 鸿蒙式光感粒子：不是常驻轨道，而是操作触发一次爆发。
  /// 拖动光粒：指针移动时限频推送，ParticleLayer 画成跟随指尖的短拖尾。
  static final ValueNotifier<Offset> trailAt = ValueNotifier<Offset>(
    Offset.zero,
  );
  static final ValueNotifier<int> trailSeq = ValueNotifier<int>(0);
  static int _lastTrailMs = 0;
  static void trail(Offset p) {
    final now = DateTime.now().millisecondsSinceEpoch;
    if (now - _lastTrailMs < 28) return; // ~36 个/秒，够顺滑又不刷爆
    _lastTrailMs = now;
    trailAt.value = p;
    trailSeq.value++;
  }

  /// burstSeq 每加一就喷一簇，burstAt 是指针位置（窗口坐标）。
  static final ValueNotifier<int> burstSeq = ValueNotifier<int>(0);
  static final ValueNotifier<Offset> burstAt = ValueNotifier<Offset>(
    Offset.zero,
  );

  /// 全局 U 盘插拔事件：Shell 每 3 秒枚举一次可移动盘，发现新盘后把盘符
  /// 写进这里；查杀页即使还没被创建也能收到，自动跳到查杀页并弹选择窗。
  static final ValueNotifier<String?> usbRequest = ValueNotifier<String?>(null);
  static void burst(Offset p) {
    burstAt.value = p;
    burstSeq.value++;
  }

  /// 澎湃 OS 4 回弹曲线
  /// 澎湃 OS 4 的 Q 弹曲线：带明显过冲再回落，按下去像果冻
  static const spring = Cubic(0.34, 1.56, 0.64, 1.0);
  static const soft = Cubic(0.22, 1.0, 0.36, 1.0);

  /// 按开关返回时长：关掉即 0，等于瞬间完成
  static Duration dur(String key, int ms) =>
      isOn(key) ? Duration(milliseconds: ms) : Duration.zero;

  static Curve curve(String key) => isOn(key) ? spring : Curves.linear;

  /// 是否有「需要按帧驱动」的动画还开着。
  /// 这些关掉之后，没有任何 painter 需要 60fps 刷新，全局时钟就该停下来：
  /// 否则 repaint: Ui.tick 仍然每 16ms 触发一次整窗重绘，动画关了也照样烧 GPU。
  /// 注意这里不含 glass / dockGlass / pageTransition 等一次性或静态项，
  /// 它们不需要持续出帧。
  static const List<String> _perFrameKeys = [
    'raytrace',
    'blobs',
    'glow',
    'aurora',
  ];

  static bool get perFrameActive {
    if (lowGpu.value) return false;
    for (final k in _perFrameKeys) {
      if (_map[k]?.value ?? false) return true;
    }
    return false;
  }

  /// 慢速时钟有没有人听（极光/光斑开着就会听）。
  /// 主程序的定时器据此决定要不要顺带推进慢时钟。
  static bool get slowActive {
    if (lowGpu.value) return false;
    return (_map['aurora']?.value ?? false) ||
        (_map['blobs']?.value ?? false);
  }
}
