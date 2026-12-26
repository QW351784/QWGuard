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
  // Rust 后端新增的静态消息与动态模板回归。
  final backendCases = <String, Map<String, String>>{
    '在 Windows 安全中心 > 设备安全性 > 内核隔离中开启内存完整性': {
      'en': 'Turn on Memory integrity under Windows Security > Device security > Core isolation',
      'ja': 'Windows セキュリティ > デバイス セキュリティ > コア分離でメモリ整合性を有効にしてください',
      'ko': 'Windows 보안 > 장치 보안 > 코어 격리에서 메모리 무결성을 켜세요',
    },
    '推荐安装位置': {'en': 'Recommended install location', 'ja': '推奨インストール先', 'ko': '권장 설치 위치'},
    '全盘清理': {'en': 'Full cleanup', 'ja': 'フル クリーンアップ', 'ko': '전체 정리'},
    '已彻底删除': {'en': 'Permanently deleted', 'ja': '完全に削除しました', 'ko': '영구 삭제 완료'},
    '隔离库已清空': {'en': 'Quarantine emptied', 'ja': '隔離庫を空にしました', 'ko': '격리소를 비웠습니다'},
    '只支持 http(s) 链接': {'en': 'Only http(s) links are supported', 'ja': 'http(s) リンクのみ対応しています', 'ko': 'http(s) 링크만 지원합니다'},
    '安装完成': {'en': 'Installation complete', 'ja': 'インストール完了', 'ko': '설치 완료'},
    '确认扩展来源，不认识的可在 Internet 选项 > 程序 > 管理加载项中禁用': {
      'en': 'Verify the extension source; disable unknown items in Internet Options > Programs > Manage add-ons',
      'ja': '拡張機能の提供元を確認し、不明なものはインターネット オプション > プログラム > アドオンの管理で無効にしてください',
      'ko': '확장 프로그램 출처를 확인하고 모르는 항목은 인터넷 옵션 > 프로그램 > 추가 기능 관리에서 사용 안 함으로 설정하세요',
    },
    '权重变了: rule-7': {'en': 'Weights changed: rule-7', 'ja': '重みが変更されました: rule-7', 'ko': '가중치가 변경되었습니다: rule-7'},
    'Windows 构建 7601 过旧': {'en': 'Windows build 7601 is too old', 'ja': 'Windows ビルド 7601 は古すぎます', 'ko': 'Windows 빌드 7601이(가) 너무 오래되었습니다'},
    'Windows 构建 10240 已停止支持': {'en': 'Windows build 10240 is no longer supported', 'ja': 'Windows ビルド 10240 はサポート終了です', 'ko': 'Windows 빌드 10240은(는) 더 이상 지원되지 않습니다'},
    '最近补丁 KB5034441 已 120 天': {'en': 'Latest patch KB5034441 was installed 120 days ago', 'ja': '最新パッチ KB5034441 は 120 日前に適用されました', 'ko': '최신 패치 KB5034441이(가) 120일 전에 설치되었습니다'},
    '最近补丁 KB5034441，5 天前': {'en': 'Latest patch KB5034441, 5 days ago', 'ja': '最新パッチ KB5034441、5 日前', 'ko': '최신 패치 KB5034441, 5일 전'},
    'reg.exe exit 5/2，可能需要管理员权限': {'en': 'reg.exe exit 5/2; administrator privileges may be required', 'ja': 'reg.exe exit 5/2。管理者権限が必要な可能性があります', 'ko': 'reg.exe exit 5/2, 관리자 권한이 필요할 수 있습니다'},
    '已启用启动项': {'en': 'Startup item enabled', 'ja': 'スタートアップ項目を有効にしました', 'ko': '시작 항목을 활성화했습니다'},
    '已禁用启动项': {'en': 'Startup item disabled', 'ja': 'スタートアップ項目を無効にしました', 'ko': '시작 항목을 비활성화했습니다'},
    '未找到该启动项，请刷新后重试': {'en': 'Startup item not found; refresh and try again', 'ja': '該当するスタートアップ項目が見つかりません。更新して再試行してください', 'ko': '시작 항목을 찾을 수 없습니다. 새로고침 후 다시 시도하세요'},
    '系统级启动项仅支持查看，请在系统设置中修改': {'en': 'System-level startup items are view-only; change them in system settings', 'ja': 'システムレベルのスタートアップ項目は表示のみです。システム設定で変更してください', 'ko': '시스템 수준 시작 항목은 보기만 가능하며 시스템 설정에서 변경하세요'},
    '进程列表读取完成': {'en': 'Process list loaded', 'ja': 'プロセス一覧を読み込みました', 'ko': '프로세스 목록을 불러왔습니다'},
    '受保护的系统/自身进程，禁止结束': {'en': 'Protected system/self process cannot be ended', 'ja': '保護されたシステム/自身のプロセスは終了できません', 'ko': '보호된 시스템/자기 프로세스는 종료할 수 없습니다'},
    '结束进程失败（可能需要管理员权限）': {'en': 'Failed to end process (administrator privileges may be required)', 'ja': 'プロセスの終了に失敗しました（管理者権限が必要な場合があります）', 'ko': '프로세스 종료 실패(관리자 권한이 필요할 수 있음)'},
    '磁盘分析完成': {'en': 'Disk analysis complete', 'ja': 'ディスク分析完了', 'ko': '디스크 분석 완료'},
    '网络诊断完成': {'en': 'Network diagnostics complete', 'ja': 'ネットワーク診断完了', 'ko': '네트워크 진단 완료'},
    '注册表扫描完成：发现 3 个无效项': {'en': 'Registry scan complete: 3 invalid entries found', 'ja': 'レジストリのスキャン完了：無効な項目が 3 件見つかりました', 'ko': '레지스트리 검사 완료: 잘못된 항목 3개 발견'},
    '注册表清理完成：删除 2 项，失败 1 项': {'en': 'Registry cleanup complete: 2 deleted, 1 failed', 'ja': 'レジストリ清掃完了：2 件削除、1 件失敗', 'ko': '레지스트리 정리 완료: 2개 삭제, 1개 실패'},
    '注册表清理完成：删除 2 项': {'en': 'Registry cleanup complete: 2 deleted', 'ja': 'レジストリ清掃完了：2 件削除', 'ko': '레지스트리 정리 완료: 2개 삭제'},
    '无法启用：foo.desktop 已存在': {'en': 'Cannot enable: foo.desktop already exists', 'ja': '有効化できません：foo.desktop がすでに存在します', 'ko': '활성화할 수 없음: foo.desktop이(가) 이미 존재합니다'},
    '仅支持 Windows': {'en': 'Windows only', 'ja': 'Windows のみ対応', 'ko': 'Windows만 지원'},
    '目标主机格式无效': {'en': 'Invalid target host format', 'ja': '対象ホストの形式が無効です', 'ko': '대상 호스트 형식이 유효하지 않습니다'},
    '端口必须在 1-65535 之间': {'en': 'Port must be between 1 and 65535', 'ja': 'ポートは 1～65535 の範囲で指定してください', 'ko': '포트는 1-65535 사이여야 합니다'},
    '备份 .reg 失败，未删除': {'en': 'Failed to back up the .reg file; nothing was deleted', 'ja': '.reg のバックアップに失敗したため削除しませんでした', 'ko': '.reg 백업에 실패하여 삭제하지 않았습니다'},
    '启动项指向的程序不存在': {'en': 'Program pointed to by startup entry does not exist', 'ja': 'スタートアップ項目が指すプログラムが存在しません', 'ko': '시작 항목이 가리키는 프로그램이 없습니다'},
    'App Paths 指向的路径不存在': {'en': 'Path pointed to by App Paths does not exist', 'ja': 'App Paths が指すパスが存在しません', 'ko': 'App Paths가 가리키는 경로가 없습니다'},
    'DNS 解析超时': {'en': 'DNS lookup timed out', 'ja': 'DNS 解決がタイムアウトしました', 'ko': 'DNS 조회 시간 초과'},
    '调用 reg 失败：exit 5': {'en': 'Failed to call reg: exit 5', 'ja': 'reg の呼び出しに失敗しました：exit 5', 'ko': 'reg 호출 실패: exit 5'},
    '地址无效：1.2.3.4:443': {'en': 'Invalid address: 1.2.3.4:443', 'ja': 'アドレスが無効です：1.2.3.4:443', 'ko': '주소가 유효하지 않습니다: 1.2.3.4:443'},
  };
  for (final lang in ['en', 'ja', 'ko']) {
    I18n.lang = lang;
    backendCases.forEach((zh, expected) {
      expectEq(NativeI18n.tr(zh), expected[lang], '$lang backend: $zh');
    });
  }
  // 新工具 UI 动态文案占位符回归。
  const startupSummary = '共 {total} 项：高风险 {high}，中风险 {medium}，已禁用 {disabled}，可管理 {manageable}';
  final startupVars = {'total': '12', 'high': '3', 'medium': '4', 'disabled': '2', 'manageable': '6'};
  I18n.lang = 'en';
  expectEq(I18n.ts(startupSummary, startupVars),
      '12 items: 3 high risk, 4 medium risk, 2 disabled, 6 manageable', 'en startup summary');
  I18n.lang = 'ja';
  expectEq(I18n.ts(startupSummary, startupVars),
      '合計 12 項目：高リスク 3、中リスク 4、無効 2、管理可能 6', 'ja startup summary');
  I18n.lang = 'ko';
  expectEq(I18n.ts(startupSummary, startupVars),
      '총 12개 항목: 고위험 3, 중위험 4, 비활성 2, 관리 가능 6', 'ko startup summary');
  I18n.lang = 'zh';
  print('NativeI18n test OK: ${cases.length} cases × 4 languages + value aliases + multiline/path regressions + ${backendCases.length} backend cases');
}
