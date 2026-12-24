// 纯 Dart 回归测试：不依赖 Flutter 运行时，可在 CI 中直接 dart run。
import 'dart:convert';

import '../app/lib/i18n.dart';
import '../app/lib/native_i18n.dart';

void expectEq(Object? got, Object? want, String label) {
  if (got != want) {
    throw StateError('$label: expected <$want>, got <$got>');
  }
}

void main() {
  final cases = <String, Map<String, String>>{
    '写入失败: 拒绝访问': {
      'en': 'Write failed: 拒绝访问',
      'ja': '書き込みに失敗しました: 拒绝访问',
      'ko': '쓰기 실패: 拒绝访问',
      'hant': '寫入失敗: 拒絕訪問',
    },
    '最多 12 个拦截 IP': {
      'en': 'Up to 12 blocked IPs',
      'ja': 'ブロックできる IP は最大 12 件',
      'ko': '차단 가능한 IP 최대 12개',
      'hant': '最多 12 個攔截 IP',
    },
    '文件校验不通过：a.dll\n期望 11\n实际 22': {
      'en': 'File verification failed: a.dll\nExpected 11\nActual 22',
      'ja': 'ファイル検証に失敗しました: a.dll\n期待値 11\n実際値 22',
      'ko': '파일 검증 실패: a.dll\n예상 11\n실제 22',
      'hant': '文件校驗不通過：a.dll\n期望 11\n實際 22',
    },
    '摄像头访问': {
      'en': 'Camera access',
      'ja': 'カメラへのアクセス',
      'ko': '카메라 접근',
      'hant': '攝像頭訪問',
    },
    '备份失败，未修改原文件': {
      'en': 'Backup failed; the original file was not modified',
      'ja': 'バックアップに失敗したため、元ファイルは変更されていません',
      'ko': '백업 실패, 원본 파일은 수정되지 않았습니다',
      'hant': '備份失敗，未修改原文件',
    },
    '系统概览': {
      'en': 'System overview',
      'ja': 'システム概要',
      'ko': '시스템 개요',
      'hant': '系統概覽',
    },
    'Chrome 缓存': {
      'en': 'Chrome cache',
      'ja': 'Chrome キャッシュ',
      'ko': 'Chrome 캐시',
      'hant': 'Chrome 緩存',
    },
    '高风险，请立即检查': {
      'en': 'High risk; check immediately',
      'ja': '高リスクです。直ちに確認してください',
      'ko': '고위험, 즉시 확인 필요',
      'hant': '高風險，請立即檢查',
    },
    '未发现 IFEO Debugger 劫持': {
      'en': 'No IFEO Debugger hijacking found',
      'ja': 'IFEO Debugger の乗っ取りは見つかりませんでした',
      'ko': 'IFEO Debugger 하이재킹이 발견되지 않았습니다',
      'hant': '未發現 IFEO Debugger 劫持',
    },
    'MBR 引导代码修复完成（先备份后修复）': {
      'en': 'MBR boot code repaired (backed up first)',
      'ja': 'MBR ブート コードを修復しました（先にバックアップ済み）',
      'ko': 'MBR 부트 코드 복구 완료(먼저 백업 후 복구)',
      'hant': 'MBR 引導代碼修復完成（先備份後修復）',
    },
    '[防护] 后台查杀完成，命中 3 项': {
      'en': '[防护] Background scan complete: 3 hits',
      'ja': '[防护] バックグラウンドスキャン完了: 3 件検出',
      'ko': '[防护] 백그라운드 검사 완료: 3건 검출',
      'hant': '[防護] 後臺查殺完成，命中 3 項',
    },
    '修复完成：评分 60 → 90，备份位于 C:\\bak': {
      'en': 'Repair complete: score 60 → 90, backup at C:\\bak',
      'ja': '修復完了: スコア 60 → 90、バックアップ: C:\\bak',
      'ko': '복구 완료: 점수 60 → 90, 백업 위치 C:\\bak',
      'hant': '修復完成：評分 60 → 90，備份位於 C:\\bak',
    },
    '扫描 126 个文件，未发现威胁': {
      'en': 'Scanned 126 files; no threats found',
      'ja': '126 ファイルをスキャンしましたが、脅威は見つかりませんでした',
      'ko': '파일 126개 검사, 위협 없음',
      'hant': '掃描 126 個文件，未發現威脅',
    },
    '超时（30s）已终止': {
      'en': 'Timed out after 30s; terminated',
      'ja': 'タイムアウト（30 秒）により終了しました',
      'ko': '시간 초과(30초)로 종료했습니다',
      'hant': '超時（30s）已終止',
    },
    '在线名称规则太少: 12': {
      'en': 'Too few online name rules: 12',
      'ja': 'オンライン名前ルールが少なすぎます: 12',
      'ko': '온라인 이름 규칙이 너무 적습니다: 12',
      'hant': '在線名稱規則太少: 12',
    },
  };

  for (final lang in ['en', 'ja', 'ko', 'hant']) {
    I18n.lang = lang;
    cases.forEach((zh, expected) {
      final out = NativeI18n.decode(jsonEncode({
        'ok': false,
        'message': zh,
        'nested': {
          'detail': '路径不存在：C:\\x',
          'items': ['未知工具: foo'],
          'steps': [
            {'name': '写入驱动文件', 'detail': '10 个受保护目录'},
          ],
        },
      }));
      expectEq(out['message'], expected[lang], '$lang message');
      if (lang == 'en') {
        expectEq(out['nested']['detail'], 'Path does not exist: C:\\x', 'en nested detail');
        expectEq(out['nested']['items'][0], 'Unknown tool: foo', 'en list message');
        expectEq(out['nested']['steps'][0]['name'], 'Write driver file', 'en step name');
      }
    });
  }
  I18n.lang = 'en';
  expectEq(I18n.t('磁盘'), 'Disk', 'en value alias 磁盘');
  expectEq(I18n.t('隔离库'), 'Quarantine', 'en value alias 隔离库');
  I18n.lang = 'ja';
  expectEq(I18n.t('磁盘'), 'ディスク', 'ja value alias 磁盘');
  I18n.lang = 'ko';
  expectEq(I18n.t('隔离库'), '격리소', 'ko value alias 隔离库');
  // 多行/反斜杠词条回归：key 必须与界面传入的真实换行、单反斜杠路径一致。
  const shred = '把要粉碎的文件或文件夹路径粘进来，一行一个。';
  const restart = '部分改动重启后完全生效。';
  const winPath = '例如 C:\\Users\\me\\Downloads';
  const autoLinux = '开机登录后自动拉起后台防护：在 ~/.config/autostart 写一个 QWGuard 启动项。';
  const gpuKey = '  · {name}（{brand}，{vram} MB）';
  I18n.lang = 'en';
  expectEq(I18n.t(shred), 'Paste file or folder paths to shred, one per line.', 'en shred');
  expectEq(I18n.t(restart), 'Some changes take full effect after a restart.', 'en restart');
  expectEq(I18n.t(winPath), 'e.g. C:\\Users\\me\\Downloads', 'en winPath');
  expectEq(I18n.t(autoLinux), 'Start background protection automatically after sign-in: writes a QWGuard autostart entry to ~/.config/autostart.', 'en autostart linux');
  expectEq(I18n.ts(gpuKey, {'name': 'RTX 4090', 'brand': 'NVIDIA', 'vram': '24576'}), '  · RTX 4090 (NVIDIA, 24576 MB)', 'en gpu line');
  final vuln = I18n.ts('通过 {pass} · 警告 {warn} · 高危 {fail}\n\n{lines}', {'pass': '1', 'warn': '2', 'fail': '3', 'lines': 'line1\nline2'});
  expectEq(vuln, 'Pass 1 · Warn 2 · High risk 3\n\nline1\nline2', 'en multiline key');
  if (vuln.contains(r'\n')) throw StateError('en multiline contains literal backslash-n');
  I18n.lang = 'ja';
  expectEq(I18n.t(shred), '削除するファイルまたはフォルダのパスを 1 行に 1 つ貼り付けてください。', 'ja shred');
  expectEq(I18n.t(restart), '一部の変更は再起動後に完全に反映されます。', 'ja restart');
  expectEq(I18n.t(winPath), '例：C:\\Users\\me\\Downloads', 'ja winPath');
  expectEq(I18n.ts(gpuKey, {'name': 'RTX 4090', 'brand': 'NVIDIA', 'vram': '24576'}), '  · RTX 4090（NVIDIA、24576 MB）', 'ja gpu line');
  I18n.lang = 'ko';
  expectEq(I18n.t(shred), '삭제할 파일 또는 폴더 경로를 한 줄에 하나씩 붙여넣으세요.', 'ko shred');
  expectEq(I18n.t(restart), '일부 변경 사항은 재시작 후 완전히 적용됩니다.', 'ko restart');
  expectEq(I18n.t(winPath), '예: C:\\Users\\me\\Downloads', 'ko winPath');
  expectEq(I18n.ts(gpuKey, {'name': 'RTX 4090', 'brand': 'NVIDIA', 'vram': '24576'}), '  · RTX 4090 (NVIDIA, VRAM 24576 MB)', 'ko gpu line');
  I18n.lang = 'hant';
  if (I18n.t(restart) == restart) throw StateError('hant restart not converted');
  I18n.lang = 'zh';
  print('NativeI18n test OK: ${cases.length} cases × 4 languages + value aliases + multiline/path regressions');
}
