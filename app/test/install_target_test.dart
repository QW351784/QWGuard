import 'package:flutter_test/flutter_test.dart';
import 'package:system_toolbox/install_target.dart';

void main() {
  group('安装目录推导（Windows 分隔符）', () {
    test('盘符根下面补一层 QWGuard', () {
      expect(resolveInstallDir(r'D:\', separator: r'\'), r'D:\QWGuard');
      expect(resolveInstallDir(r'D:', separator: r'\'), r'D:\QWGuard');
    });

    test('已经是 QWGuard 目录就不再套一层', () {
      expect(resolveInstallDir(r'D:\QWGuard', separator: r'\'), r'D:\QWGuard');
      expect(resolveInstallDir(r'D:\QWGuard\', separator: r'\'), r'D:\QWGuard\');
      // 大小写混写也要认出来（Windows 路径不区分大小写）
      expect(resolveInstallDir(r'd:\qwguard', separator: r'\'), r'd:\qwguard');
    });

    test('普通目录下补一层', () {
      expect(
        resolveInstallDir(r'C:\Program Files', separator: r'\'),
        r'C:\Program Files\QWGuard',
      );
      expect(
        resolveInstallDir(r'C:\Program Files\', separator: r'\'),
        r'C:\Program Files\QWGuard',
      );
    });

    test('卸载时不再补目录', () {
      expect(
        resolveInstallDir(r'D:\', separator: r'\', uninstall: true),
        r'D:\',
      );
      expect(
        resolveInstallDir(r'D:\QWGuard', separator: r'\', uninstall: true),
        r'D:\QWGuard',
      );
    });
  });

  group('安装目录推导（POSIX 分隔符）', () {
    test('斜杠路径同样处理', () {
      expect(resolveInstallDir('/opt', separator: '/'), '/opt/QWGuard');
      expect(resolveInstallDir('/opt/', separator: '/'), '/opt/QWGuard');
      expect(resolveInstallDir('/opt/QWGuard', separator: '/'), '/opt/QWGuard');
    });

    test('混合分隔符也认', () {
      expect(
        resolveInstallDir(r'D:/QWGuard/', separator: r'\'),
        r'D:/QWGuard/',
      );
    });
  });

  test('空串原样返回，交给上层回退到 Program Files', () {
    expect(resolveInstallDir('', separator: r'\'), '');
    expect(resolveInstallDir('   ', separator: r'\'), '');
  });
}
