import 'dart:math' as math;

/// 树状图（treemap）里的一个矩形，`index` 对应输入 `values` 的下标。
class TreemapRect {
  final int index;
  final double left;
  final double top;
  final double width;
  final double height;

  const TreemapRect({
    required this.index,
    required this.left,
    required this.top,
    required this.width,
    required this.height,
  });

  double get area => width * height;

  @override
  String toString() =>
      'TreemapRect(index: $index, left: $left, top: $top, width: $width, height: $height)';
}

class _Entry {
  final int index;
  final double area;
  const _Entry(this.index, this.area);
}

double _sumAreas(List<_Entry> row) =>
    row.fold<double>(0, (sum, e) => sum + e.area);

/// 最差宽高比：越小越接近正方形。
double _worstAspect(List<_Entry> row, double side) {
  if (row.isEmpty || side <= 0) return double.infinity;
  double sum = 0;
  double maxA = 0;
  double minA = double.infinity;
  for (final e in row) {
    sum += e.area;
    if (e.area > maxA) maxA = e.area;
    if (e.area < minA) minA = e.area;
  }
  if (sum <= 0 || minA <= 0) return double.infinity;
  final s2 = side * side;
  final sum2 = sum * sum;
  return math.max(s2 * maxA / sum2, sum2 / (s2 * minA));
}

/// 经典 squarified treemap（Bruls/Huizing/van Wijk）。
///
/// 输入为各块权重（如目录体积），返回的矩形平铺满 `[0,width] × [0,height]`，
/// 面积与权重成正比；权重 <= 0 或非有限值的项不产生矩形。
List<TreemapRect> squarify(List<double> values, double width, double height) {
  if (values.isEmpty || width <= 0 || height <= 0 || !width.isFinite || !height.isFinite) {
    return const [];
  }
  final positive = <_Entry>[];
  double total = 0;
  for (int i = 0; i < values.length; i++) {
    final v = values[i];
    if (v.isFinite && v > 0) {
      positive.add(_Entry(i, v));
      total += v;
    }
  }
  if (positive.isEmpty || total <= 0) return const [];

  // 稳定按权重降序，权重大的先排，布局更规整。
  positive.sort((a, b) {
    final c = b.area.compareTo(a.area);
    return c != 0 ? c : a.index.compareTo(b.index);
  });
  final scale = width * height / total;
  final entries = [for (final e in positive) _Entry(e.index, e.area * scale)];

  final out = <TreemapRect>[];
  double x = 0;
  double y = 0;
  double w = width;
  double h = height;
  int i = 0;
  final row = <_Entry>[];
  while (i < entries.length) {
    final shortSide = math.min(w, h);
    final next = entries[i];
    if (row.isEmpty) {
      row.add(next);
      i++;
      continue;
    }
    final currentWorst = _worstAspect(row, shortSide);
    final withNext = [...row, next];
    final nextWorst = _worstAspect(withNext, shortSide);
    if (nextWorst <= currentWorst) {
      row.add(next);
      i++;
      continue;
    }
    _layoutRow(row, x, y, w, h, out);
    final rowArea = _sumAreas(row);
    if (w >= h) {
      final stripW = math.min(w, rowArea / h);
      x += stripW;
      w = math.max(0, w - stripW);
    } else {
      final stripH = math.min(h, rowArea / w);
      y += stripH;
      h = math.max(0, h - stripH);
    }
    row.clear();
  }
  if (row.isNotEmpty && w > 0 && h > 0) {
    _layoutRow(row, x, y, w, h, out);
  }
  // 按原输入顺序返回，方便调用方直接用 rect.index 关联数据。
  out.sort((a, b) => a.index.compareTo(b.index));
  return out;
}

void _layoutRow(List<_Entry> row, double x, double y, double w, double h, List<TreemapRect> out) {
  final rowArea = _sumAreas(row);
  if (rowArea <= 0 || w <= 0 || h <= 0) return;
  if (w >= h) {
    // 短边是高：在左侧放一列。
    final stripW = math.min(w, rowArea / h);
    double cy = y;
    for (int k = 0; k < row.length; k++) {
      final e = row[k];
      final isLast = k == row.length - 1;
      final rh = isLast ? math.max(0.0, y + h - cy) : (stripW > 0 ? e.area / stripW : 0.0);
      final clampedH = math.min(rh, math.max(0.0, y + h - cy));
      out.add(TreemapRect(index: e.index, left: x, top: cy, width: stripW, height: clampedH));
      cy += clampedH;
    }
  } else {
    // 短边是宽：在顶部放一行。
    final stripH = math.min(h, rowArea / w);
    double cx = x;
    for (int k = 0; k < row.length; k++) {
      final e = row[k];
      final isLast = k == row.length - 1;
      final rw = isLast ? math.max(0.0, x + w - cx) : (stripH > 0 ? e.area / stripH : 0.0);
      final clampedW = math.min(rw, math.max(0.0, x + w - cx));
      out.add(TreemapRect(index: e.index, left: cx, top: y, width: clampedW, height: stripH));
      cx += clampedW;
    }
  }
}