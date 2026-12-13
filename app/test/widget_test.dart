import 'package:flutter_test/flutter_test.dart';

import 'package:system_toolbox/state.dart';

void main() {
  test('动画默认全开且静止时钟可停', () {
    expect(Ui.anims, isNotEmpty);
    expect(Ui.isOn('glass'), isTrue);
    Ui.idle.value = true;
    expect(Ui.idle.value, isTrue);
    Ui.idle.value = false;
  });
}
