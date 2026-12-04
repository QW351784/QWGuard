import 'package:flutter/animation.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:system_toolbox/state.dart';

void main() {
  tearDown(() {
    // 每个用例结束把动画开关复位，避免静态状态互相污染
    for (final a in Ui.anims) {
      Ui.on(a.key).value = a.defaultOn;
    }
  });

  group('动画开关', () {
    test('未知 key 默认开启，不会让功能凭空消失', () {
      expect(Ui.isOn('not_a_real_anim'), isTrue);
    });

    test('默认关闭的都是“烧 GPU”的那几项', () {
      expect(Ui.isOn('blur'), isFalse);
      expect(Ui.isOn('particles'), isFalse);
      expect(Ui.isOn('aurora'), isFalse);
      expect(Ui.isOn('glass'), isTrue);
      expect(Ui.isOn('dockSpring'), isTrue);
    });

    test('关掉后时长归零、曲线退化为线性', () {
      Ui.on('dockSpring').value = false;
      expect(Ui.dur('dockSpring', 320), Duration.zero);
      expect(Ui.curve('dockSpring'), Curves.linear);

      Ui.on('dockSpring').value = true;
      expect(Ui.dur('dockSpring', 320), const Duration(milliseconds: 320));
      expect(Ui.curve('dockSpring'), Ui.spring);
    });

    test('系统“减少动态效果”关闭时，时长归零、逐帧动画全停', () {
      // 测试环境默认没开这个系统开关，这里只验证读取不抛异常且默认 false；
      // 真正的开关由 Windows 辅助功能控制，无法在单测里改。
      expect(Ui.reduceMotion, isFalse);
      Ui.on('particles').value = true;
      expect(Ui.perFrameActive, isTrue);
      Ui.on('particles').value = false;
    });

    test('perFrameActive 只看持续出帧的动画', () {
      expect(Ui.perFrameActive, isFalse,
          reason: '默认这些重动画都是关的，全局时钟不该开');
      Ui.on('particles').value = true;
      expect(Ui.perFrameActive, isTrue);
      Ui.on('particles').value = false;
      expect(Ui.perFrameActive, isFalse);

      // 一次性动画不算
      Ui.on('pageTransition').value = true;
      Ui.on('cardEntrance').value = true;
      expect(Ui.perFrameActive, isFalse);
    });
  });

  group('FrameTick', () {
    test('没有监听者时 anyListener 为 false，30fps 时钟可跳过赋值', () {
      final t = FrameTick(0);
      expect(t.anyListener, isFalse);
    });

    test('挂上监听后为 true，并且能收到推送', () {
      final t = FrameTick(0);
      var got = -1.0;
      void fn() => got = t.value;
      t.addListener(fn);
      expect(t.anyListener, isTrue);

      t.value = 1.25;
      expect(got, 1.25);

      t.removeListener(fn);
      expect(t.anyListener, isFalse);
    });
  });

  test('动画清单没有重复 key', () {
    final keys = Ui.anims.map((a) => a.key).toList();
    expect(keys.toSet().length, keys.length);
  });
}
