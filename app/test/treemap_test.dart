import 'dart:math' as math;

import 'package:flutter_test/flutter_test.dart';
import 'package:system_toolbox/treemap.dart';

void main() {
  test('squarify handles empty and invalid input', () {
    expect(squarify(const [], 100, 100), isEmpty);
    expect(squarify([0, -1, double.nan], 100, 100), isEmpty);
    expect(squarify([1, 2], 0, 100), isEmpty);
  });

  test('squarify tiles bounds proportionally without overlap', () {
    const values = [60.0, 25.0, 10.0, 5.0, 0.0, 3.0];
    const width = 320.0;
    const height = 180.0;
    final rects = squarify(values, width, height);
    // 原输入顺序返回，0 权重项不产生矩形
    expect(rects.map((r) => r.index).toList(), [0, 1, 2, 3, 5]);

    double totalArea = 0;
    double ratio = 0;
    for (final r in rects) {
      expect(r.width, greaterThan(0));
      expect(r.height, greaterThan(0));
      expect(r.left, greaterThanOrEqualTo(-1e-6));
      expect(r.top, greaterThanOrEqualTo(-1e-6));
      expect(r.left + r.width, lessThanOrEqualTo(width + 1e-6));
      expect(r.top + r.height, lessThanOrEqualTo(height + 1e-6));
      totalArea += r.area;
      final expectedRatio = r.area / values[r.index];
      if (ratio == 0) {
        ratio = expectedRatio;
      } else {
        expect(expectedRatio, closeTo(ratio, ratio * 1e-6));
      }
    }
    expect(totalArea, closeTo(width * height, width * height * 1e-6));

    for (int a = 0; a < rects.length; a++) {
      for (int b = a + 1; b < rects.length; b++) {
        final overlapW = math.min(rects[a].left + rects[a].width,
                rects[b].left + rects[b].width) -
            math.max(rects[a].left, rects[b].left);
        final overlapH = math.min(rects[a].top + rects[a].height,
                rects[b].top + rects[b].height) -
            math.max(rects[a].top, rects[b].top);
        if (overlapW > 0 && overlapH > 0) {
          expect(overlapW * overlapH, lessThan(1e-6), reason: '矩形不能重叠');
        }
      }
    }
  });

  test('squarify keeps original indices and handles a dominant item', () {
    final rects = squarify([1, 10000, 1], 200, 100);
    expect(rects.map((r) => r.index).toList(), [0, 1, 2]);
    final big = rects.firstWhere((r) => r.index == 1);
    expect(big.area, closeTo(200 * 100 * 10000 / 10002, 1.0));
    for (final r in rects) {
      expect(r.width.isFinite && r.height.isFinite, isTrue);
    }
  });
}