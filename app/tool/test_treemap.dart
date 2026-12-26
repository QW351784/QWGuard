// ignore_for_file: avoid_relative_lib_imports, avoid_print
// 纯 Dart 回归测试：磁盘分析树状图（treemap）布局算法，不依赖 Flutter 运行时。
import 'dart:math' as math;

import '../lib/treemap.dart';

void expectTrue(bool ok, String label) {
  if (!ok) throw StateError('FAIL: $label');
}

void expectEq(Object? got, Object? want, String label) {
  if (got != want) throw StateError('$label: expected <$want>, got <$got>');
}

bool close(double a, double b, [double eps = 1e-6]) => (a - b).abs() <= eps;

void main() {
  expectEq(squarify(const [], 100, 100).length, 0, 'empty input');
  expectEq(squarify(const [0, -1, double.nan], 100, 100).length, 0, 'invalid values');
  expectEq(squarify(const [1, 2], 0, 100).length, 0, 'zero width');
  expectEq(squarify(const [1, 2], 100, 0).length, 0, 'zero height');

  const values = [60.0, 25.0, 10.0, 5.0, 0.0, 3.0];
  const width = 320.0;
  const height = 180.0;
  final rects = squarify(values, width, height);
  expectEq(rects.map((r) => r.index).join(','), '0,1,2,3,5', 'keeps original indices, skips zero');

  double totalArea = 0;
  double ratio = 0;
  for (final r in rects) {
    expectTrue(r.width > 0 && r.height > 0, 'positive tile');
    expectTrue(r.left >= -1e-6 && r.top >= -1e-6, 'tile origin in bounds');
    expectTrue(r.left + r.width <= width + 1e-6, 'tile right in bounds');
    expectTrue(r.top + r.height <= height + 1e-6, 'tile bottom in bounds');
    totalArea += r.area;
    final expectedRatio = r.area / values[r.index];
    if (ratio == 0) {
      ratio = expectedRatio;
    } else {
      expectTrue(close(expectedRatio, ratio, ratio * 1e-6), 'tile area proportional');
    }
  }
  expectTrue(close(totalArea, width * height, width * height * 1e-6), 'fills full area');

  for (int a = 0; a < rects.length; a++) {
    for (int b = a + 1; b < rects.length; b++) {
      final overlapW = math.min(rects[a].left + rects[a].width, rects[b].left + rects[b].width) -
          math.max(rects[a].left, rects[b].left);
      final overlapH = math.min(rects[a].top + rects[a].height, rects[b].top + rects[b].height) -
          math.max(rects[a].top, rects[b].top);
      expectTrue(!(overlapW > 0 && overlapH > 0), 'no overlap between tiles');
    }
  }

  final dominant = squarify([1, 10000, 1], 200, 100);
  expectEq(dominant.map((r) => r.index).join(','), '0,1,2', 'dominant keeps all indices');
  final big = dominant.firstWhere((r) => r.index == 1);
  expectTrue(close(big.area, 200 * 100 * 10000 / 10002, 1.0), 'dominant area proportional');
  for (final r in dominant) {
    expectTrue(r.width.isFinite && r.height.isFinite, 'finite tile bounds');
  }
  print('Treemap test OK: 3 groups of pure-Dart layout assertions');
}
