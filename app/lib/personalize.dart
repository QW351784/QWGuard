import 'dart:convert';
import 'dart:ffi' as ffi;
import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';
import 'dart:ui' as ui;

import 'package:ffi/ffi.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:tray_manager/legacy.dart';
import 'package:window_manager/window_manager.dart';

/// 设置里的“换图标 / 换启动音效”都落在这里：
/// - 用户文件（原图、音效）只写 %APPDATA%\QWGuard，不覆盖安装目录里的原始资源；
/// - 窗口图标要由 window_manager 从 data/flutter_assets 读，所以额外放一份 custom_icon.ico；
/// - 托盘直接吃绝对路径；快捷方式用 WScript.Shell 改 IconLocation。
class Personalize {
  static const iconPref = 'ui_custom_icon';
  static const soundPref = 'boot_sound_path';
  static const soundOnPref = 'boot_sound_on';

  static String get _sep => Platform.pathSeparator;

  static Directory get dataDir {
    final base = Platform.environment['APPDATA'] ??
        Platform.environment['HOME'] ??
        Directory.systemTemp.path;
    final d = Directory('$base${_sep}QWGuard');
    if (!d.existsSync()) d.createSync(recursive: true);
    return d;
  }

  static String get _exeDir => File(Platform.resolvedExecutable).parent.path;

  static String get customIconFile => '${dataDir.path}${_sep}custom_icon.ico';

  static String get _assetIconFile =>
      '$_exeDir${_sep}data${_sep}flutter_assets${_sep}assets${_sep}custom_icon.ico';

  static String get defaultTrayIcon =>
      '$_exeDir${_sep}data${_sep}flutter_assets${_sep}assets${_sep}tray.ico';

  static String get _exePath => Platform.resolvedExecutable;

  static Future<String?> savedIconPath() async {
    final sp = await SharedPreferences.getInstance();
    final p = sp.getString(iconPref);
    if (p == null || p.isEmpty || !File(p).existsSync()) return null;
    return p;
  }

  /// 选本地图片。没有 file_picker 依赖，直接调 Windows 自带的打开文件对话框。
  static Future<String?> pickIcon() => _pickFile(
        '选择软件图标',
        '图标图片 (*.ico;*.png;*.jpg;*.jpeg)|*.ico;*.png;*.jpg;*.jpeg',
      );

  static Future<String?> pickSound() => _pickFile(
        '选择启动音效',
        '音频文件 (*.wav;*.mp3)|*.wav;*.mp3',
      );

  static Future<String?> _pickFile(String title, String filter) async {
    if (!Platform.isWindows) return null;
    final script = '''
[Console]::OutputEncoding = [Text.Encoding]::UTF8
Add-Type -AssemblyName System.Windows.Forms
\$d = New-Object System.Windows.Forms.OpenFileDialog
\$d.Title = ${_psQuote(title)}
\$d.Filter = ${_psQuote(filter)}
\$d.Multiselect = \$false
if (\$d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
  Write-Output \$d.FileName
}
''';
    final out = await _runPowerShell(script);
    for (final line in out.split(RegExp(r'\r?\n')).reversed) {
      final p = line.trim();
      if (p.isNotEmpty && File(p).existsSync()) return p;
    }
    return null;
  }

  /// 选择要清理的目录。系统清理页长按“指定位置清理”会走这里。
  static Future<String?> pickFolder({String title = '选择要清理的目录'}) async {
    if (!Platform.isWindows) return null;
    final script = '''
[Console]::OutputEncoding = [Text.Encoding]::UTF8
Add-Type -AssemblyName System.Windows.Forms
\$d = New-Object System.Windows.Forms.FolderBrowserDialog
\$d.Description = ${_psQuote(title)}
\$d.ShowNewFolderButton = \$false
if (\$d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
  Write-Output \$d.SelectedPath
}
''';
    final out = await _runPowerShell(script);
    for (final line in out.split(RegExp(r'\r?\n')).reversed) {
      final p = line.trim();
      if (p.isNotEmpty && Directory(p).existsSync()) return p;
    }
    return null;
  }

  /// 应用自定义图标：转 ICO、落盘、换窗口/托盘图标、改快捷方式。
  static Future<String> applyIcon(String source) async {
    final raw = await File(source).readAsBytes();
    final ico = _looksLikeIco(raw) ? raw : await _toIco(raw);
    await File(customIconFile).writeAsBytes(ico, flush: true);

    // window_manager 只认 data/flutter_assets 下的资源路径；复制失败就只换
    // 托盘和快捷方式，窗口图标保持原样，不让整个操作报错。
    try {
      final f = File(_assetIconFile);
      await f.parent.create(recursive: true);
      await f.writeAsBytes(ico, flush: true);
    } catch (_) {}

    final sp = await SharedPreferences.getInstance();
    await sp.setString(iconPref, customIconFile);

    if (Platform.isWindows) {
      try {
        await windowManager.setIcon('assets/custom_icon.ico');
      } catch (_) {}
      try {
        await trayManager.setIcon(customIconFile);
      } catch (_) {}
      await _updateShortcuts(customIconFile);
    }
    return customIconFile;
  }

  /// 启动时把上次保存的图标重新挂上（window_manager 不会持久化）。
  static Future<void> applySavedIcon() async {
    final p = await savedIconPath();
    if (p == null || !Platform.isWindows) return;
    try {
      final bytes = await File(p).readAsBytes();
      final f = File(_assetIconFile);
      await f.parent.create(recursive: true);
      await f.writeAsBytes(bytes, flush: true);
    } catch (_) {}
    try {
      await windowManager.setIcon('assets/custom_icon.ico');
    } catch (_) {}
    try {
      await trayManager.setIcon(p);
    } catch (_) {}
  }

  /// 恢复内置图标：窗口、托盘、快捷方式一起还原。
  static Future<void> restoreIcon() async {
    final sp = await SharedPreferences.getInstance();
    await sp.remove(iconPref);
    try {
      await File(customIconFile).delete();
    } catch (_) {}
    if (!Platform.isWindows) return;
    try {
      await windowManager.setIcon('assets/tray.ico');
    } catch (_) {}
    try {
      await trayManager.setIcon(defaultTrayIcon);
    } catch (_) {}
    await _updateShortcuts(_exePath);
  }

  static bool _looksLikeIco(Uint8List b) =>
      b.length > 6 && b[0] == 0 && b[1] == 0 && b[2] == 1 && b[3] == 0;

  /// 把任意常见图片缩成多尺寸 ICO（PNG 压缩条目，Vista 以后原生支持）。
  static Future<Uint8List> _toIco(Uint8List bytes) async {
    final codec = await ui.instantiateImageCodec(bytes);
    final frame = await codec.getNextFrame();
    final src = frame.image;
    final side = math.min(src.width, src.height).toDouble();
    final srcRect = ui.Rect.fromLTWH(
      (src.width - side) / 2,
      (src.height - side) / 2,
      side,
      side,
    );

    const sizes = [16, 24, 32, 48, 64, 128, 256];
    final pngs = <Uint8List>[];
    for (final s in sizes) {
      final recorder = ui.PictureRecorder();
      final canvas = ui.Canvas(recorder);
      canvas.drawImageRect(
        src,
        srcRect,
        ui.Rect.fromLTWH(0, 0, s.toDouble(), s.toDouble()),
        ui.Paint()..filterQuality = ui.FilterQuality.high,
      );
      final pic = recorder.endRecording();
      final img = await pic.toImage(s, s);
      final data = await img.toByteData(format: ui.ImageByteFormat.png);
      if (data != null) pngs.add(data.buffer.asUint8List());
      img.dispose();
      pic.dispose();
    }
    src.dispose();
    if (pngs.isEmpty) throw StateError('图片解码失败');

    final head = ByteData(6 + 16 * pngs.length);
    head.setUint16(0, 0, Endian.little);
    head.setUint16(2, 1, Endian.little);
    head.setUint16(4, pngs.length, Endian.little);
    var offset = 6 + 16 * pngs.length;
    for (var i = 0; i < pngs.length; i++) {
      final n = sizes[i];
      final p = 6 + 16 * i;
      head.setUint8(p, n >= 256 ? 0 : n);
      head.setUint8(p + 1, n >= 256 ? 0 : n);
      head.setUint8(p + 2, 0);
      head.setUint8(p + 3, 0);
      head.setUint16(p + 4, 1, Endian.little);
      head.setUint16(p + 6, 32, Endian.little);
      head.setUint32(p + 8, pngs[i].length, Endian.little);
      head.setUint32(p + 12, offset, Endian.little);
      offset += pngs[i].length;
    }
    final out = BytesBuilder();
    out.add(head.buffer.asUint8List());
    for (final p in pngs) {
      out.add(p);
    }
    return out.toBytes();
  }

  /// 改桌面 / 开始菜单快捷方式的图标；只找安装器固定的快捷方式名。
  static Future<void> _updateShortcuts(String iconTarget) async {
    if (!Platform.isWindows) return;
    final script = '''
[Console]::OutputEncoding = [Text.Encoding]::UTF8
\$icon = ${_psQuote(iconTarget)}
\$name = 'QW 安全电脑管家.lnk'
\$dirs = @(
  [Environment]::GetFolderPath('Desktop'),
  (Join-Path \$env:APPDATA 'Microsoft\\Windows\\Start Menu\\Programs')
)
foreach (\$d in \$dirs) {
  \$lnk = Join-Path \$d \$name
  if (Test-Path \$lnk) {
    \$s = (New-Object -ComObject WScript.Shell).CreateShortcut(\$lnk)
    \$s.IconLocation = "\$icon,0"
    \$s.Save()
  }
}
''';
    await _runPowerShell(script);
  }

  static String _psQuote(String s) => "'${s.replaceAll("'", "''")}'";

  static Future<String> _runPowerShell(String script) async {
    if (!Platform.isWindows) return '';
    try {
      final r = await Process.run(
        'powershell',
        [
          '-NoProfile',
          '-NonInteractive',
          '-WindowStyle',
          'Hidden',
          '-STA',
          '-EncodedCommand',
          _utf16leBase64(script),
        ],
        stdoutEncoding: utf8,
        stderrEncoding: utf8,
      );
      return r.stdout.toString();
    } catch (_) {
      return '';
    }
  }

  static String _utf16leBase64(String s) {
    final b = BytesBuilder();
    for (final u in s.codeUnits) {
      b.addByte(u & 0xff);
      b.addByte((u >> 8) & 0xff);
    }
    return base64Encode(b.toBytes());
  }
}

/// 图标入口的薄包装，设置页和 main 只依赖这个名字。
class IconService {
  static Future<String?> savedIconPath() => Personalize.savedIconPath();
  static Future<void> applySavedIcon() => Personalize.applySavedIcon();
  static Future<String> applyIcon(String source) =>
      Personalize.applyIcon(source);
  static Future<void> restoreIcon() => Personalize.restoreIcon();
}

/// 启动音效：优先用户选的，其次系统自带文件；都没有就静音，
/// 不退回 MessageBeep，避免“系统没文件还硬响一声”。
class BootSound {
  static ffi.DynamicLibrary? _winmm;

  static Future<bool> enabled() async {
    final sp = await SharedPreferences.getInstance();
    return sp.getBool(Personalize.soundOnPref) ?? true;
  }

  static Future<String?> customPath() async {
    final sp = await SharedPreferences.getInstance();
    final p = sp.getString(Personalize.soundPref);
    if (p == null || p.isEmpty || !File(p).existsSync()) return null;
    return p;
  }

  static Future<String?> systemPath() async {
    if (!Platform.isWindows) return null;
    final win = Platform.environment['WINDIR'] ?? r'C:\Windows';
    final candidates = [
      '$win${Platform.pathSeparator}Media${Platform.pathSeparator}Windows Startup.wav',
      '$win${Platform.pathSeparator}Media${Platform.pathSeparator}Windows Logon.wav',
      '$win${Platform.pathSeparator}Media${Platform.pathSeparator}Windows Background.wav',
    ];
    for (final p in candidates) {
      if (File(p).existsSync()) return p;
    }
    return null;
  }

  static Future<String?> effectivePath() async =>
      await customPath() ?? await systemPath();

  static Future<void> playStartup() async {
    if (!await enabled()) return;
    final p = await effectivePath();
    if (p == null) return;
    await playFile(p);
  }

  static Future<void> previewEffective() async {
    final p = await effectivePath();
    if (p == null) return;
    await playFile(p);
  }

  static Future<void> playFile(String path) async {
    if (!Platform.isWindows || !File(path).existsSync()) return;
    if (path.toLowerCase().endsWith('.wav')) {
      _playWav(path);
      return;
    }
    await _playMedia(path);
  }

  static Future<String> importFile(String source) async {
    final ext = source.contains('.')
        ? source.substring(source.lastIndexOf('.')).toLowerCase()
        : '.wav';
    final dst =
        '${Personalize.dataDir.path}${Platform.pathSeparator}boot_sound$ext';
    // 用户第二次选的可能就是上次复制进来的那一份，copy 到自身会抛异常。
    if (File(source).absolute.path != File(dst).absolute.path) {
      await File(source).copy(dst);
    }
    // 换格式时清掉上一份，不然 APPDATA 里会越积越多。
    for (final old in ['.wav', '.mp3']) {
      final f = File(
          '${Personalize.dataDir.path}${Platform.pathSeparator}boot_sound$old');
      if (f.path != dst && f.existsSync()) {
        try {
          await f.delete();
        } catch (_) {}
      }
    }
    final sp = await SharedPreferences.getInstance();
    await sp.setString(Personalize.soundPref, dst);
    return dst;
  }

  static Future<void> reset() async {
    final sp = await SharedPreferences.getInstance();
    await sp.remove(Personalize.soundPref);
    for (final ext in ['.wav', '.mp3']) {
      final f = File(
          '${Personalize.dataDir.path}${Platform.pathSeparator}boot_sound$ext');
      if (f.existsSync()) {
        try {
          await f.delete();
        } catch (_) {}
      }
    }
  }

  static void _playWav(String path) {
    try {
      final lib = _winmm ??= ffi.DynamicLibrary.open('winmm.dll');
      final fn = lib.lookupFunction<
          ffi.Int32 Function(ffi.Pointer<Utf16>, ffi.IntPtr, ffi.Uint32),
          int Function(ffi.Pointer<Utf16>, int, int)>('PlaySoundW');
      final p = path.toNativeUtf16();
      try {
        // SND_FILENAME | SND_ASYNC | SND_NODEFAULT
        fn(p, 0, 0x00020000 | 0x0001 | 0x0002);
      } finally {
        calloc.free(p);
      }
    } catch (_) {}
  }

  /// WPF MediaPlayer 支持 mp3/wav；进程隐藏，放完自己退出。
  static Future<void> _playMedia(String path) async {
    final script = '''
[Console]::OutputEncoding = [Text.Encoding]::UTF8
Add-Type -AssemblyName PresentationCore
\$p = New-Object System.Windows.Media.MediaPlayer
\$p.Open([System.Uri]::new(${Personalize._psQuote(path)}))
\$p.Play()
Start-Sleep -Milliseconds 9000
\$p.Close()
''';
    try {
      await Process.start(
        'powershell',
        [
          '-NoProfile',
          '-NonInteractive',
          '-WindowStyle',
          'Hidden',
          '-EncodedCommand',
          Personalize._utf16leBase64(script),
        ],
        mode: ProcessStartMode.detached,
      );
    } catch (_) {}
  }
}
