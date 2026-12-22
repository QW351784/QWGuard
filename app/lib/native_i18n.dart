import 'dart:convert';

import 'i18n.dart';

/// Rust 后端返回的 message/detail/note 等字段本地化层。
///
/// 后端 FFI 暂不接收 locale 参数，这里在 JSON 解码入口统一做后处理：
/// 1. 静态短消息查表（覆盖 fail/ok 返回的主要提示）；
/// 2. 已有 UI 词条表 `I18n.t` 兜底；
/// 3. 繁体走字符映射，简体原样返回。
/// 未知动态消息保持原文，待后续在后端/词条表中继续补齐。
class NativeI18n {
  static const Map<String, List<String>> _messages = {
    '参数为空': ['Parameter is empty', 'パラメータが空です', '매개변수가 비어 있습니다'],
    '仅支持 Windows': ['Windows only', 'Windows のみ対応', 'Windows만 지원'],
    '内核防护目前仅支持 Windows': ['Kernel protection currently supports Windows only', 'カーネル保護は現在 Windows のみ対応しています', '커널 보호는 현재 Windows만 지원합니다'],
    '目标路径不存在': ['Target path does not exist', '対象パスが存在しません', '대상 경로가 존재하지 않습니다'],
    '未知操作': ['Unknown operation', '不明な操作', '알 수 없는 작업'],
    '音量已设置': ['Volume set', '音量を設定しました', '음량을 설정했습니다'],
    '非 Windows': ['Not Windows', 'Windows 以外', 'Windows가 아님'],
    '配置值过长': ['Configuration value is too long', '設定値が長すぎます', '설정 값이 너무 깁니다'],
    '模式为空': ['Mode is empty', 'モードが空です', '모드가 비어 있습니다'],
    '路径不存在': ['Path does not exist', 'パスが存在しません', '경로가 존재하지 않습니다'],
    '请求为空': ['Request is empty', 'リクエストが空です', '요청이 비어 있습니다'],
    '请求解析失败': ['Failed to parse request', 'リクエストの解析に失敗しました', '요청 구문 분석 실패'],
    '缺少备份目录': ['Backup directory is missing', 'バックアップディレクトリがありません', '백업 디렉터리가 없습니다'],
    '请输入文件路径': ['Please enter a file path', 'ファイルパスを入力してください', '파일 경로를 입력하세요'],
    '资源压缩完成': ['Resource compression complete', 'リソース圧縮が完了しました', '리소스 압축 완료'],
    '多核调度已应用': ['Multi-core scheduling applied', 'マルチコアスケジューリングを適用しました', '멀티코어 스케줄링 적용 완료'],
    '多 GPU 调度方案已生成': ['Multi-GPU schedule generated', 'マルチ GPU スケジュールを生成しました', '멀티 GPU 일정 생성 완료'],
    '当前平台不支持': ['Current platform does not support this', '現在のプラットフォームでは対応していません', '현재 플랫폼은 지원하지 않습니다'],
    '亮度已设置': ['Brightness set', '明るさを設定しました', '밝기를 설정했습니다'],
    '内核 WFP 拦截列表': ['Kernel WFP block list', 'カーネル WFP ブロックリスト', '커널 WFP 차단 목록'],
    '隔离项编号不合法': ['Invalid quarantine item ID', '隔離項目の番号が無効です', '격리 항목 번호가 잘못되었습니다'],
    '隔离库里没有这一项': ['This item is not in quarantine', '隔離ライブラリにこの項目はありません', '격리 보관함에 이 항목이 없습니다'],
    '密码为空': ['Password is empty', 'パスワードが空です', '비밀번호가 비어 있습니다'],
    '标题为空': ['Title is empty', 'タイトルが空です', '제목이 비어 있습니다'],
    '设置': ['Settings', '設定', '설정'],
    '不允许修改这个配置项': ['This setting cannot be changed', 'この設定項目は変更できません', '이 설정 항목은 변경할 수 없습니다'],
    '自启动列表': ['Startup items', '自動起動の一覧', '시작 프로그램 목록'],
    '注册表操作失败（可能需要权限）': ['Registry operation failed (administrator rights may be required)', 'レジストリ操作に失敗しました（管理者権限が必要な場合があります）', '레지스트리 작업 실패(관리자 권한이 필요할 수 있음)'],
    '已关闭自启动': ['Startup disabled', '自動起動を無効にしました', '시작 프로그램을 비활성화했습니다'],
    '未找到可用磁盘': ['No available disk found', '利用可能なディスクが見つかりません', '사용 가능한 디스크를 찾을 수 없습니다'],
    '未配置 GitHub 仓库': ['No GitHub repository configured', 'GitHub リポジトリが設定されていません', 'GitHub 저장소가 설정되지 않았습니다'],
    '更新地址不在允许的 GitHub 域名内': ['Update URL is not on an allowed GitHub domain', '更新 URL が許可された GitHub ドメインではありません', '업데이트 주소가 허용된 GitHub 도메인이 아닙니다'],
    '保存路径为空': ['Save path is empty', '保存先が空です', '저장 경로가 비어 있습니다'],
    '自动更新仅在 Windows 上可用': ['Auto-update is only available on Windows', '自動更新は Windows でのみ利用できます', '자동 업데이트는 Windows에서만 사용할 수 있습니다'],
    '下载的安装包不完整': ['Downloaded installer is incomplete', 'ダウンロードしたインストーラーが不完全です', '다운로드한 설치 파일이 불완전합니다'],
    '不能把盘符根目录加入白名单': ['Cannot add a drive root to the whitelist', 'ドライブのルートをホワイトリストに追加できません', '드라이브 루트를 화이트리스트에 추가할 수 없습니다'],
    '出于系统安全考虑，不能信任整个系统目录；请只信任具体程序或用户目录': ['For system security, the whole system directory cannot be trusted; trust only specific programs or user folders', 'システムの安全上、システムディレクトリ全体は信頼できません。特定のプログラムまたはユーザーフォルダのみ信頼してください', '시스템 보안을 위해 시스템 디렉터리 전체는 신뢰할 수 없습니다. 특정 프로그램이나 사용자 폴더만 신뢰하세요'],
    '白名单': ['Whitelist', 'ホワイトリスト', '화이트리스트'],
    '目录不存在': ['Directory does not exist', 'ディレクトリが存在しません', '디렉터리가 존재하지 않습니다'],
    '没有找到可扫描的磁盘': ['No disk available to scan', 'スキャン可能なディスクが見つかりません', '검사할 수 있는 디스크를 찾을 수 없습니다'],
    '防御体检完成': ['Defense checkup complete', '防御診断が完了しました', '방어 점검 완료'],
    '已请求停止': ['Stop requested', '停止を要求しました', '중지 요청됨'],
    '未检测到显卡': ['No graphics adapter detected', 'グラフィックアダプターが検出されませんでした', '그래픽 어댑터가 감지되지 않았습니다'],
    '未知模式': ['Unknown mode', '不明なモード', '알 수 없는 모드'],
    '写入注册表失败（可能需要权限）': ['Failed to write registry (administrator rights may be required)', 'レジストリへの書き込みに失敗しました（管理者権限が必要な場合があります）', '레지스트리 쓰기 실패(관리자 권한이 필요할 수 있음)'],
    '安装源目录不存在': ['Installation source directory does not exist', 'インストール元ディレクトリが存在しません', '설치 원본 디렉터리가 존재하지 않습니다'],
    '安装流程仅支持 Windows': ['Installation is only supported on Windows', 'インストールは Windows のみ対応しています', '설치는 Windows만 지원합니다'],
    '安装路径必须是绝对路径': ['Installation path must be absolute', 'インストールパスは絶対パスである必要があります', '설치 경로는 절대 경로여야 합니다'],
    '安装目标已存在但不是目录': ['Installation target exists but is not a directory', 'インストール先は存在しますがディレクトリではありません', '설치 대상이 존재하지만 폴더가 아닙니다'],
    '安装路径不能包含 ..': ['Installation path must not contain ..', 'インストールパスに .. は使用できません', '설치 경로에 ..를 포함할 수 없습니다'],
    '不能装到盘符根目录': ['Cannot install to a drive root', 'ドライブのルートにはインストールできません', '드라이브 루트에는 설치할 수 없습니다'],
    '不能安装到系统目录': ['Cannot install into a system directory', 'システムディレクトリにはインストールできません', '시스템 디렉터리에는 설치할 수 없습니다'],
    '安装路径解析后落在系统目录，已拒绝': ['Resolved installation path falls inside a system directory; rejected', '解決後のインストールパスがシステムディレクトリ内にあるため拒否しました', '확인된 설치 경로가 시스템 디렉터리 안에 있어 거부했습니다'],
    '卸载流程仅支持 Windows': ['Uninstall is only supported on Windows', 'アンインストールは Windows のみ対応しています', '제거는 Windows만 지원합니다'],
    '目标不是本程序的安装目录，已拒绝卸载': ['Target is not this program\'s installation directory; uninstall rejected', '対象がこのプログラムのインストールディレクトリではないため、アンインストールを拒否しました', '대상이 이 프로그램의 설치 디렉터리가 아니어서 제거를 거부했습니다'],
    '系统主题': ['System theme', 'システムテーマ', '시스템 테마'],
    '内部错误：已拦截，未崩溃': ['Internal error intercepted; app did not crash', '内部エラーを捕捉しました。クラッシュはしていません', '내부 오류를 차단했습니다. 앱은 종료되지 않았습니다'],
    '未知工具': ['Unknown tool', '不明なツール', '알 수 없는 도구'],
    '本机未安装该工具': ['This tool is not installed on this PC', 'このツールは本機にインストールされていません', '이 도구는 이 PC에 설치되어 있지 않습니다'],
    '已启动': ['Started', '起動しました', '시작됨'],
    '规则库状态': ['Rule database status', 'ルールデータベースの状態', '규칙 데이터베이스 상태'],
    '非 Windows 平台不支持': ['Not supported on non-Windows platforms', 'Windows 以外のプラットフォームでは非対応です', '비Windows 플랫폼에서는 지원하지 않습니다'],
    'PCIe 链路读取完成': ['PCIe link read complete', 'PCIe リンク情報を読み取りました', 'PCIe 링크 정보 읽기 완료'],
    'PCIe 链路仅支持 Windows': ['PCIe links are only supported on Windows', 'PCIe リンクは Windows のみ対応しています', 'PCIe 링크는 Windows만 지원합니다'],
    'SMART 读取完成': ['SMART read complete', 'SMART の読み取りが完了しました', 'SMART 읽기 완료'],
    'SMART 仅支持 Windows': ['SMART is only supported on Windows', 'SMART は Windows のみ対応しています', 'SMART는 Windows만 지원합니다'],
    '未找到 nvml.dll（未安装 NVIDIA 驱动）': ['nvml.dll not found (NVIDIA driver not installed)', 'nvml.dll が見つかりません（NVIDIA ドライバー未インストール）', 'nvml.dll을 찾을 수 없습니다(NVIDIA 드라이버 미설치)'],
    'nvmlInit_v2 未导出': ['nvmlInit_v2 is not exported', 'nvmlInit_v2 がエクスポートされていません', 'nvmlInit_v2가 내보내지지 않았습니다'],
    'NVML 初始化失败': ['NVML initialization failed', 'NVML の初期化に失敗しました', 'NVML 초기화 실패'],
    'NVML 缺少必要符号（驱动过旧）': ['NVML is missing required symbols (driver too old)', 'NVML に必要なシンボルがありません（ドライバーが古い）', 'NVML에 필요한 기호가 없습니다(드라이버가 오래됨)'],
    'NVML 未枚举到 GPU': ['NVML enumerated no GPUs', 'NVML が GPU を列挙できませんでした', 'NVML이 GPU를 열거하지 못했습니다'],
    '显存明细仅支持 Windows': ['VRAM details are only supported on Windows', 'VRAM の詳細は Windows のみ対応しています', 'VRAM 상세 정보는 Windows만 지원합니다'],
    '驱动备份仅支持 Windows': ['Driver backup is only supported on Windows', 'ドライバーのバックアップは Windows のみ対応しています', '드라이버 백업은 Windows만 지원합니다'],
    '备份目录不存在': ['Backup directory does not exist', 'バックアップディレクトリが存在しません', '백업 디렉터리가 존재하지 않습니다'],
    '驱动还原仅支持 Windows': ['Driver restore is only supported on Windows', 'ドライバーの復元は Windows のみ対応しています', '드라이버 복원은 Windows만 지원합니다'],
    '当前系统不支持安全体检': ['Security checkup is not supported on this system', '現在のシステムはセキュリティ診断に対応していません', '현재 시스템은 보안 점검을 지원하지 않습니다'],
    '写入注册表失败（可能需要管理员）': ['Failed to write registry (administrator rights may be required)', 'レジストリへの書き込みに失敗しました（管理者権限が必要な場合があります）', '레지스트리 쓰기 실패(관리자 권한이 필요할 수 있음)'],
    'gsettings 执行失败': ['gsettings execution failed', 'gsettings の実行に失敗しました', 'gsettings 실행 실패'],
    'defaults 执行失败': ['defaults execution failed', 'defaults の実行に失敗しました', 'defaults 실행 실패'],
    '驱动检测仅支持 Windows': ['Driver check is only supported on Windows', 'ドライバー確認は Windows のみ対応しています', '드라이버 확인은 Windows만 지원합니다'],
    '内存检测仅支持 Windows': ['Memory check is only supported on Windows', 'メモリ診断は Windows のみ対応しています', '메모리 검사는 Windows만 지원합니다'],
    '缺少盘符': ['Drive letter is missing', 'ドライブ文字がありません', '드라이브 문자가 없습니다'],
    'U 盘查杀仅支持 Windows': ['USB scanning is only supported on Windows', 'U 盤スキャンは Windows のみ対応しています', 'USB 검사는 Windows만 지원합니다'],
    '自动文档快照完成': ['Automatic document snapshot complete', 'ドキュメントの自動スナップショットが完了しました', '문서 자동 스냅샷 완료'],
    '自动文档快照失败': ['Automatic document snapshot failed', 'ドキュメントの自動スナップショットに失敗しました', '문서 자동 스냅샷 실패'],
    '实时行为拦截已开启': ['Real-time behavior blocking enabled', 'リアルタイム動作ブロックを有効にしました', '실시간 행위 차단 활성화됨'],
    '实时行为拦截已关闭': ['Real-time behavior blocking disabled', 'リアルタイム動作ブロックを無効にしました', '실시간 행위 차단 비활성화됨'],
    '文档自动快照已开启（每 6 小时最多一次）': ['Automatic document snapshots enabled (at most once every 6 hours)', 'ドキュメントの自動スナップショットを有効にしました（6 時間に最大 1 回）', '문서 자동 스냅샷 활성화됨(6시간에 최대 1회)'],
    '文档自动快照已关闭': ['Automatic document snapshots disabled', 'ドキュメントの自動スナップショットを無効にしました', '문서 자동 스냅샷 비활성화됨'],
    'YARA 规则导入完成': ['YARA rules imported', 'YARA ルールのインポートが完了しました', 'YARA 규칙 가져오기 완료'],
    '清理规则状态': ['Cleanup rule status', 'クリーンアップルールの状態', '정리 규칙 상태'],
    '云查杀缓存已清除': ['Cloud scan cache cleared', 'クラウドスキャンのキャッシュを削除しました', '클라우드 검사 캐시 삭제 완료'],
    '在线更新完成': ['Online update complete', 'オンライン更新が完了しました', '온라인 업데이트 완료'],
    '多核调度已应用（多处理器组）': ['Multi-core scheduling applied (processor groups)', 'マルチコアスケジューリングを適用しました（プロセッサグループ）', '멀티코어 스케줄링 적용 완료(프로세서 그룹)'],
    'GPU 降耗已应用': ['GPU power saving applied', 'GPU 省電力を適用しました', 'GPU 절전 적용 완료'],
    'GPU 降耗已应用（非 Windows 平台不修改系统显卡偏好）': ['GPU power saving applied (non-Windows platforms do not change system GPU preferences)', 'GPU 省電力を適用しました（Windows 以外ではシステムの GPU 設定を変更しません）', 'GPU 절전 적용 완료(비Windows 플랫폼은 시스템 GPU 설정을 변경하지 않음)'],
    '设置音量失败': ['Failed to set volume', '音量の設定に失敗しました', '음량 설정 실패'],
    '未找到 amixer/pactl，无法设置音量': ['amixer/pactl not found; cannot set volume', 'amixer/pactl が見つからないため音量を設定できません', 'amixer/pactl을 찾을 수 없어 음량을 설정할 수 없습니다'],
    'osascript 设置音量失败': ['osascript failed to set volume', 'osascript での音量設定に失敗しました', 'osascript 음량 설정 실패'],
    '可能为外接显示器，不支持 WMI 亮度': ['External monitors may not support WMI brightness', '外付けモニターは WMI の明るさ制御に対応していない場合があります', '외부 모니터는 WMI 밝기 제어를 지원하지 않을 수 있습니다'],
    '无法写入 /sys/class/backlight（无权限或设备不支持）': ['Cannot write to /sys/class/backlight (no permission or unsupported device)', '/sys/class/backlight に書き込めません（権限不足または非対応デバイス）', '/sys/class/backlight에 쓸 수 없습니다(권한 부족 또는 지원되지 않는 장치)'],
    'macOS 未接入亮度控制接口': ['Brightness control is not wired up on macOS', 'macOS には明るさ制御インターフェースが接続されていません', 'macOS에는 밝기 제어 인터페이스가 연결되지 않았습니다'],
    '文件级 HIPS 驱动在线': ['File-level HIPS driver is online', 'ファイルレベル HIPS ドライバーはオンラインです', '파일 수준 HIPS 드라이버 온라인'],
    '文件级 HIPS 驱动未加载': ['File-level HIPS driver is not loaded', 'ファイルレベル HIPS ドライバーは未ロードです', '파일 수준 HIPS 드라이버가 로드되지 않았습니다'],
    '文件级 HIPS 规则已保存（驱动未加载，安装并开启驱动后生效）': ['File-level HIPS rules saved (take effect after installing and enabling the driver)', 'ファイルレベル HIPS ルールを保存しました（ドライバーをインストールして有効化すると反映されます）', '파일 수준 HIPS 규칙 저장됨(드라이버 설치 및 활성화 후 적용)'],
    '文件级 HIPS 规则已生效': ['File-level HIPS rules are active', 'ファイルレベル HIPS ルールが有効になりました', '파일 수준 HIPS 규칙이 적용되었습니다'],
    '文件级 HIPS 已保存（当前未启用）': ['File-level HIPS saved (currently disabled)', 'ファイルレベル HIPS を保存しました（現在は無効）', '파일 수준 HIPS 저장됨(현재 비활성)'],
    '写入 qwguard_fs.sys 失败（需要管理员权限）': ['Failed to write qwguard_fs.sys (administrator rights required)', 'qwguard_fs.sys の書き込みに失敗しました（管理者権限が必要）', 'qwguard_fs.sys 쓰기 실패(관리자 권한 필요)'],
    '文件级 HIPS 驱动加载失败（可能未开启测试签名或被安全策略拦截）': ['File-level HIPS driver failed to load (test signing may be off or blocked by security policy)', 'ファイルレベル HIPS ドライバーのロードに失敗しました（テスト署名が無効かセキュリティポリシーによりブロックされた可能性）', '파일 수준 HIPS 드라이버 로드 실패(테스트 서명이 꺼져 있거나 보안 정책에 차단되었을 수 있음)'],
    '文件级 HIPS 驱动已安装并加载': ['File-level HIPS driver installed and loaded', 'ファイルレベル HIPS ドライバーをインストールしてロードしました', '파일 수준 HIPS 드라이버 설치 및 로드 완료'],
    '文件级 HIPS 驱动已卸载': ['File-level HIPS driver unloaded', 'ファイルレベル HIPS ドライバーをアンロードしました', '파일 수준 HIPS 드라이버 언로드 완료'],
    '内核 WFP 驱动在线': ['Kernel WFP driver is online', 'カーネル WFP ドライバーはオンラインです', '커널 WFP 드라이버 온라인'],
    '内核 WFP 驱动未加载': ['Kernel WFP driver is not loaded', 'カーネル WFP ドライバーは未ロードです', '커널 WFP 드라이버가 로드되지 않았습니다'],
    '内核 WFP 拦截列表已生效': ['Kernel WFP block list is active', 'カーネル WFP ブロックリストが有効になりました', '커널 WFP 차단 목록이 적용되었습니다'],
    '拦截列表已保存（内核 WFP 驱动未加载，安装并加载后生效）': ['Block list saved (take effect after installing and loading the kernel WFP driver)', 'ブロックリストを保存しました（カーネル WFP ドライバーをインストールしてロードすると反映されます）', '차단 목록 저장됨(커널 WFP 드라이버 설치 및 로드 후 적용)'],
    '写入 qwguard_wfp.sys 失败（需要管理员权限）': ['Failed to write qwguard_wfp.sys (administrator rights required)', 'qwguard_wfp.sys の書き込みに失敗しました（管理者権限が必要）', 'qwguard_wfp.sys 쓰기 실패(관리자 권한 필요)'],
    '内核 WFP 驱动加载失败（可能未开启测试签名或被安全策略拦截）': ['Kernel WFP driver failed to load (test signing may be off or blocked by security policy)', 'カーネル WFP ドライバーのロードに失敗しました（テスト署名が無効かセキュリティポリシーによりブロックされた可能性）', '커널 WFP 드라이버 로드 실패(테스트 서명이 꺼져 있거나 보안 정책에 차단되었을 수 있음)'],
    '内核 WFP 驱动已安装并加载': ['Kernel WFP driver installed and loaded', 'カーネル WFP ドライバーをインストールしてロードしました', '커널 WFP 드라이버 설치 및 로드 완료'],
    '内核 WFP 驱动已卸载': ['Kernel WFP driver unloaded', 'カーネル WFP ドライバーをアンロードしました', '커널 WFP 드라이버 언로드 완료'],
    'ELAM 驱动在线': ['ELAM driver is online', 'ELAM ドライバーはオンラインです', 'ELAM 드라이버 온라인'],
    'ELAM 驱动文件已安装，重启后由启动管理器尝试加载': ['ELAM driver file installed; the boot manager will try to load it on next restart', 'ELAM ドライバーファイルをインストールしました。次回再起動時にブートマネージャーがロードを試みます', 'ELAM 드라이버 파일 설치됨. 다음 재시작 시 부트 관리자가 로드를 시도합니다'],
    'ELAM 驱动未安装': ['ELAM driver is not installed', 'ELAM ドライバーは未インストールです', 'ELAM 드라이버가 설치되지 않았습니다'],
    '写入 qwguard_elam.sys 失败（需要管理员权限）': ['Failed to write qwguard_elam.sys (administrator rights required)', 'qwguard_elam.sys の書き込みに失敗しました（管理者権限が必要）', 'qwguard_elam.sys 쓰기 실패(관리자 권한 필요)'],
    'ELAM 驱动已登记为 boot 服务，重启后生效（需 ELAM 签名或测试签名环境）': ['ELAM driver registered as a boot service; takes effect after restart (requires ELAM signing or test-signing environment)', 'ELAM ドライバーを boot サービスとして登録しました。再起動後に有効（ELAM 署名またはテスト署名環境が必要）', 'ELAM 드라이버를 부팅 서비스로 등록했습니다. 재시작 후 적용(ELAM 서명 또는 테스트 서명 환경 필요)'],
    'ELAM 驱动已卸载（重启后不再加载）': ['ELAM driver unloaded (will not load after restart)', 'ELAM ドライバーをアンロードしました（再起動後はロードされません）', 'ELAM 드라이버 언로드 완료(재시작 후 로드되지 않음)'],
    '读取内核事件完成': ['Kernel events read complete', 'カーネルイベントの読み取りが完了しました', '커널 이벤트 읽기 완료'],
    '内核拦截名单已更新': ['Kernel block list updated', 'カーネルブロックリストを更新しました', '커널 차단 목록 업데이트 완료'],
    '内核注册表防护已开启': ['Kernel registry protection enabled', 'カーネルレジストリ保護を有効にしました', '커널 레지스트리 보호 활성화됨'],
    '内核注册表防护已关闭': ['Kernel registry protection disabled', 'カーネルレジストリ保護を無効にしました', '커널 레지스트리 보호 비활성화됨'],
    '内核事件已清空': ['Kernel events cleared', 'カーネルイベントをクリアしました', '커널 이벤트 지우기 완료'],
    '已启用内核自我保护': ['Kernel self-protection enabled', 'カーネル自己保護を有効にしました', '커널 자체 보호 활성화됨'],
    '安装内核驱动失败': ['Failed to install kernel driver', 'カーネルドライバーのインストールに失敗しました', '커널 드라이버 설치 실패'],
    '内核驱动安装成功': ['Kernel driver installed successfully', 'カーネルドライバーのインストールに成功しました', '커널 드라이버 설치 성공'],
    '内核驱动未能加载': ['Kernel driver failed to load', 'カーネルドライバーをロードできませんでした', '커널 드라이버를 로드하지 못했습니다'],
    '内核驱动已卸载': ['Kernel driver unloaded', 'カーネルドライバーをアンロードしました', '커널 드라이버 언로드 완료'],
    '弹窗拦截仅支持 Windows': ['Popup blocking is only supported on Windows', 'ポップアップブロックは Windows のみ対応しています', '팝업 차단은 Windows만 지원합니다'],
    '路径为空': ['Path is empty', 'パスが空です', '경로가 비어 있습니다'],
    '文件不存在': ['File does not exist', 'ファイルが存在しません', '파일이 존재하지 않습니다'],
    '只能隔离单个文件，目录不能直接隔离': ['Only single files can be quarantined; directories cannot', '隔離できるのは単一ファイルのみです。ディレクトリは直接隔離できません', '단일 파일만 격리할 수 있으며 폴더는 직접 격리할 수 없습니다'],
    '符号链接不隔离': ['Symbolic links are not quarantined', 'シンボリックリンクは隔離されません', '심볼릭 링크는 격리하지 않습니다'],
    '隔离文件已丢失，无法恢复': ['Quarantined file is missing and cannot be restored', '隔離ファイルが見つからないため復元できません', '격리 파일이 사라져 복원할 수 없습니다'],
    'mode 只能是 vc / dx / all': ['mode can only be vc / dx / all', 'mode は vc / dx / all のみ指定できます', 'mode는 vc / dx / all만 가능합니다'],
    '已经在修了，等这一轮跑完': ['Already repairing; wait for this round to finish', 'すでに修復中です。このラウンドが終わるまでお待ちください', '이미 복구 중입니다. 이번 작업이 끝날 때까지 기다리세요'],
    '没找到 VisualCppRedist AIO，请确认安装完整': ['VisualCppRedist AIO not found; check that the installation is complete', 'VisualCppRedist AIO が見つかりません。インストールが完全か確認してください', 'VisualCppRedist AIO를 찾을 수 없습니다. 설치가 완전한지 확인하세요'],
    '没找到 DirectX 修复工具，请确认安装完整': ['DirectX repair tool not found; check that the installation is complete', 'DirectX 修復ツールが見つかりません。インストールが完全か確認してください', 'DirectX 복구 도구를 찾을 수 없습니다. 설치가 완전한지 확인하세요'],
    '密码至少 3 位（数字、字母都算一位）': ['Password must be at least 3 characters (digits and letters each count as one)', 'パスワードは 3 文字以上にしてください（数字・英字とも 1 文字として数えます）', '비밀번호는 최소 3자 이상이어야 합니다(숫자와 문자 모두 1자로 계산)'],
    '修改密码前需要先验证旧密码': ['Verify the old password before changing it', 'パスワードを変更する前に旧パスワードを確認してください', '비밀번호를 변경하기 전에 이전 비밀번호를 확인하세요'],
    '密码错误次数过多，请 60 秒后再试': ['Too many wrong passwords; try again in 60 seconds', 'パスワードの誤りが多すぎます。60 秒後にもう一度お試しください', '비밀번호 오류가 너무 많습니다. 60초 후에 다시 시도하세요'],
    '验证通过': ['Verification passed', '認証に成功しました', '인증 통과'],
    '密码错误次数过多，已锁定 60 秒': ['Too many wrong passwords; locked for 60 seconds', 'パスワードの誤りが多すぎるため 60 秒間ロックしました', '비밀번호 오류가 너무 많아 60초 동안 잠겼습니다'],
    '密码错误': ['Incorrect password', 'パスワードが間違っています', '비밀번호가 잘못되었습니다'],
    '尚未设置密码': ['No password has been set', 'パスワードはまだ設定されていません', '아직 비밀번호가 설정되지 않았습니다'],
    '关闭密码保护前需要先验证密码': ['Verify the password before turning off password protection', 'パスワード保護を解除する前にパスワードを確認してください', '비밀번호 보호를 끄기 전에 비밀번호를 확인하세요'],
    '密码保护已关闭': ['Password protection disabled', 'パスワード保護を解除しました', '비밀번호 보호가 해제되었습니다'],
    '不支持的配置项或值不合法': ['Unsupported setting or invalid value', '未対応の設定項目、または値が無効です', '지원되지 않는 설정 항목이거나 값이 잘못되었습니다'],
    '空闲状态': ['Idle', 'アイドル状態', '유휴 상태'],
    '后台任务已在运行': ['A background task is already running', 'バックグラウンドタスクがすでに実行中です', '백그라운드 작업이 이미 실행 중입니다'],
    '后台任务已启动': ['Background task started', 'バックグラウンドタスクを開始しました', '백그라운드 작업 시작됨'],
    '后台任务已停止': ['Background task stopped', 'バックグラウンドタスクを停止しました', '백그라운드 작업 중지됨'],
    '注册表写入失败（需要管理员权限）': ['Failed to write registry (administrator rights required)', 'レジストリへの書き込みに失敗しました（管理者権限が必要）', '레지스트리 쓰기 실패(관리자 권한 필요)'],
    '注册表写入失败': ['Failed to write registry', 'レジストリへの書き込みに失敗しました', '레지스트리 쓰기 실패'],
    '路径列表解析失败': ['Failed to parse path list', 'パスリストの解析に失敗しました', '경로 목록 구문 분석 실패'],
    '没有选中任何文件': ['No files selected', 'ファイルが選択されていません', '선택된 파일이 없습니다'],
    '断网修复仅支持 Windows': ['Network repair is only supported on Windows', 'ネットワーク修復は Windows のみ対応しています', '네트워크 복구는 Windows만 지원합니다'],
    '漏洞扫描当前仅支持 Windows': ['Vulnerability scan currently supports Windows only', '脆弱性スキャンは現在 Windows のみ対応しています', '취약점 검사는 현재 Windows만 지원합니다'],
    'MBR 已备份': ['MBR backed up', 'MBR をバックアップしました', 'MBR 백업 완료'],
    'MBR 修复仅支持 Windows': ['MBR repair is only supported on Windows', 'MBR 修復は Windows のみ対応しています', 'MBR 복구는 Windows만 지원합니다'],
    '文件关联修复仅支持 Windows': ['File association repair is only supported on Windows', 'ファイル関連付けの修復は Windows のみ対応しています', '파일 연결 복구는 Windows만 지원합니다'],
    '图标与壁纸修复仅支持 Windows': ['Icon and wallpaper repair is only supported on Windows', 'アイコンと壁紙の修復は Windows のみ対応しています', '아이콘 및 배경 화면 복구는 Windows만 지원합니다'],
    '自动垃圾扫描完成': ['Automatic junk scan complete', 'ジャンクファイルの自動スキャンが完了しました', '자동 정크 검사 완료'],
    'DNS 最多设置 3 个地址': ['DNS supports at most 3 addresses', 'DNS は最大 3 個のアドレスまで設定できます', 'DNS는 최대 3개 주소까지 설정할 수 있습니다'],
    'DNS 优化仅支持 Windows': ['DNS optimization is only supported on Windows', 'DNS 最適化は Windows のみ対応しています', 'DNS 최적화는 Windows만 지원합니다'],
    '没有可结束的进程（已跳过系统进程与自身）': ['No processes to terminate (system processes and the app itself were skipped)', '終了できるプロセスはありません（システムプロセスと自身はスキップされました）', '종료할 프로세스가 없습니다(시스템 프로세스와 자신은 건너뜀)'],
    '无法获取用户目录': ['Cannot determine the user directory', 'ユーザーディレクトリを取得できません', '사용자 디렉터리를 가져올 수 없습니다'],
    '还没有文档备份': ['No document backup yet', 'ドキュメントのバックアップはまだありません', '아직 문서 백업이 없습니다'],
    '没有找到带 manifest.json 的文档备份': ['No document backup containing manifest.json was found', 'manifest.json を含むドキュメントバックアップが見つかりません', 'manifest.json이 포함된 문서 백업을 찾을 수 없습니다'],
    '读取备份清单失败': ['Failed to read the backup manifest', 'バックアップマニフェストの読み取りに失敗しました', '백업 매니페스트 읽기 실패'],
    '请输入程序路径或 IP 地址': ['Please enter a program path or IP address', 'プログラムパスまたは IP アドレスを入力してください', '프로그램 경로 또는 IP 주소를 입력하세요'],
    '未知错误（需要管理员权限）': ['Unknown error (administrator rights required)', '不明なエラー（管理者権限が必要）', '알 수 없는 오류(관리자 권한 필요)'],
    '安装状态': ['Installation status', 'インストール状態', '설치 상태'],
    '已置顶': ['Pinned on top', '常に最前面に固定しました', '항상 위에 고정됨'],
    '置顶失败': ['Failed to pin on top', '最前面への固定に失敗しました', '항상 위에 고정 실패'],
    '未找到目标窗口': ['Target window not found', '対象のウィンドウが見つかりません', '대상 창을 찾을 수 없습니다'],
    '未找到窗口': ['Window not found', 'ウィンドウが見つかりません', '창을 찾을 수 없습니다'],
  };

  static const Set<String> _translatableFields = {
    'message',
    'detail',
    'note',
    'error',
    'reason',
    'verdict',
    'conclusion',
    'advice',
    'title',
  };

  static int get _langIndex => switch (I18n.lang) {
        'en' => 0,
        'ja' => 1,
        'ko' => 2,
        _ => -1,
      };

  // 动态消息模板：按正则捕获参数，再按语言拼接。
  static final List<(RegExp, List<String>)> _templates = [
    (RegExp(r'^最多 (\d+) 个拦截 IP$'), [
      'Up to {1} blocked IPs',
      'ブロックできる IP は最大 {1} 件',
      '차단 가능한 IP 최대 {1}개',
    ]),
    (RegExp(r'^写入失败[:：]\s*(.+)$'), [
      'Write failed: {1}',
      '書き込みに失敗しました: {1}',
      '쓰기 실패: {1}',
    ]),
    (RegExp(r'^路径不存在[:：]\s*(.+)$'), [
      'Path does not exist: {1}',
      'パスが存在しません: {1}',
      '경로가 존재하지 않습니다: {1}',
    ]),
    (RegExp(r'^无效 IPv4 地址[:：]\s*(.+)$'), [
      'Invalid IPv4 address: {1}',
      '無効な IPv4 アドレス: {1}',
      '잘못된 IPv4 주소: {1}',
    ]),
    (RegExp(r'^调用 PowerShell 失败[:：]\s*(.+)$'), [
      'Failed to call PowerShell: {1}',
      'PowerShell の呼び出しに失敗しました: {1}',
      'PowerShell 호출 실패: {1}',
    ]),
    (RegExp(r'^调用火绒失败[:：]\s*(.+)$'), [
      'Failed to call Huorong: {1}',
      'Huorong の呼び出しに失敗しました: {1}',
      'Huorong 호출 실패: {1}',
    ]),
    (RegExp(r'^安装文件完整性校验失败[:：]\s*(.+)$'), [
      'Installer integrity check failed: {1}',
      'インストーラーの整合性チェックに失敗しました: {1}',
      '설치 파일 무결성 검사 실패: {1}',
    ]),
    (RegExp(r'^数字签名校验失败（状态 (.+)）：(.+)$'), [
      'Digital signature check failed (status {1}): {2}',
      'デジタル署名の検証に失敗しました（状態 {1}）: {2}',
      '디지털 서명 검증 실패(상태 {1}): {2}',
    ]),
    (RegExp(r'^安装后文件校验失败[:：]\s*(.+?)。.*$'), [
      'Post-install file check failed: {1}. The file may have been modified by another program; please reinstall.',
      'インストール後のファイルチェックに失敗しました: {1}。他のプログラムにより変更された可能性があります。再インストールしてください。',
      '설치 후 파일 검사 실패: {1}. 다른 프로그램이 파일을 변경했을 수 있으니 다시 설치하세요.',
    ]),
    (RegExp(r'^渲染后端配置写入失败[:：]\s*(.+)$'), [
      'Failed to write render backend config: {1}',
      'レンダーバックエンド設定の書き込みに失敗しました: {1}',
      '렌더 백엔드 설정 쓰기 실패: {1}',
    ]),
    (RegExp(r'^启动失败[:：]\s*(.+)$'), [
      'Failed to start: {1}',
      '起動に失敗しました: {1}',
      '시작 실패: {1}',
    ]),
    (RegExp(r'^PCIe 查询失败[:：]\s*(.+)$'), [
      'PCIe query failed: {1}',
      'PCIe の取得に失敗しました: {1}',
      'PCIe 조회 실패: {1}',
    ]),
    (RegExp(r'^SMART 查询失败[:：]\s*(.+)$'), [
      'SMART query failed: {1}',
      'SMART の取得に失敗しました: {1}',
      'SMART 조회 실패: {1}',
    ]),
    (RegExp(r'^pnputil 失败[:：]\s*(.+)$'), [
      'pnputil failed: {1}',
      'pnputil に失敗しました: {1}',
      'pnputil 실패: {1}',
    ]),
    (RegExp(r'^无法执行 pnputil[:：]\s*(.+)$'), [
      'Cannot run pnputil: {1}',
      'pnputil を実行できません: {1}',
      'pnputil을 실행할 수 없습니다: {1}',
    ]),
    (RegExp(r'^安全体检失败[:：]\s*(.+)$'), [
      'Security checkup failed: {1}',
      'セキュリティ診断に失敗しました: {1}',
      '보안 점검 실패: {1}',
    ]),
    (RegExp(r'^驱动枚举失败[:：]\s*(.+)$'), [
      'Driver enumeration failed: {1}',
      'ドライバーの列挙に失敗しました: {1}',
      '드라이버 열거 실패: {1}',
    ]),
    (RegExp(r'^内存读取失败[:：]\s*(.+)$'), [
      'Memory read failed: {1}',
      'メモリの読み取りに失敗しました: {1}',
      '메모리 읽기 실패: {1}',
    ]),
    (RegExp(r'^路径不可读[:：]\s*(.+)$'), [
      'Path is unreadable: {1}',
      'パスを読み取れません: {1}',
      '경로를 읽을 수 없습니다: {1}',
    ]),
    (RegExp(r'^资源压缩失败[:：]\s*(.+)$'), [
      'Resource compression failed: {1}',
      'リソース圧縮に失敗しました: {1}',
      '리소스 압축 실패: {1}',
    ]),
    (RegExp(r'^GPU 降耗失败[:：]\s*(.+)$'), [
      'GPU power saving failed: {1}',
      'GPU 省電力の適用に失敗しました: {1}',
      'GPU 절전 적용 실패: {1}',
    ]),
    (RegExp(r'^多 GPU 调度失败[:：]\s*(.+)$'), [
      'Multi-GPU scheduling failed: {1}',
      'マルチ GPU スケジューリングに失敗しました: {1}',
      '멀티 GPU 스케줄링 실패: {1}',
    ]),
    (RegExp(r'^亮度设置失败[:：]\s*(.+)$'), [
      'Failed to set brightness: {1}',
      '明るさの設定に失敗しました: {1}',
      '밝기 설정 실패: {1}',
    ]),
    (RegExp(r'^读取文件级 HIPS 状态失败[:：]\s*(.+)$'), [
      'Failed to read file-level HIPS status: {1}',
      'ファイルレベル HIPS 状態の読み取りに失敗しました: {1}',
      '파일 수준 HIPS 상태 읽기 실패: {1}',
    ]),
    (RegExp(r'^无效的保护路径[:：]\s*(.+)$'), [
      'Invalid protected path: {1}',
      '無効な保護パス: {1}',
      '잘못된 보호 경로: {1}',
    ]),
    (RegExp(r'^读取 WFP 驱动状态失败[:：]\s*(.+)$'), [
      'Failed to read WFP driver status: {1}',
      'WFP ドライバー状態の読み取りに失敗しました: {1}',
      'WFP 드라이버 상태 읽기 실패: {1}',
    ]),
    (RegExp(r'^读取 ELAM 驱动状态失败[:：]\s*(.+)$'), [
      'Failed to read ELAM driver status: {1}',
      'ELAM ドライバー状態の読み取りに失敗しました: {1}',
      'ELAM 드라이버 상태 읽기 실패: {1}',
    ]),
    (RegExp(r'^登记 ELAM 服务失败[:：]\s*(.+)$'), [
      'Failed to register ELAM service: {1}',
      'ELAM サービスの登録に失敗しました: {1}',
      'ELAM 서비스 등록 실패: {1}',
    ]),
    (RegExp(r'^设置内核注册表防护失败[:：]\s*(.+?)（需要内核驱动 1\.2\.0）$'), [
      'Failed to set kernel registry protection: {1} (kernel driver 1.2.0 required)',
      'カーネルレジストリ保護の設定に失敗しました: {1}（カーネルドライバー 1.2.0 が必要）',
      '커널 레지스트리 보호 설정 실패: {1}(커널 드라이버 1.2.0 필요)',
    ]),
    (RegExp(r'^启用自我保护失败[:：]\s*(.+)$'), [
      'Failed to enable self-protection: {1}',
      '自己保護の有効化に失敗しました: {1}',
      '자체 보호 활성화 실패: {1}',
    ]),
    (RegExp(r'^写入隔离区失败[:：]\s*(.+)$'), [
      'Failed to write quarantine: {1}',
      '隔離領域への書き込みに失敗しました: {1}',
      '격리 영역 쓰기 실패: {1}',
    ]),
    (RegExp(r'^隔离后删原文件失败（(.+?)）[:：]\s*(.+)$'), [
      'Failed to delete original after quarantine ({1}): {2}',
      '隔離後の元ファイル削除に失敗しました（{1}）: {2}',
      '격리 후 원본 삭제 실패({1}): {2}',
    ]),
    (RegExp(r'^恢复失败[:：]\s*(.+)$'), [
      'Restore failed: {1}',
      '復元に失敗しました: {1}',
      '복원 실패: {1}',
    ]),
    (RegExp(r'^漏洞扫描失败[:：]\s*(.+)$'), [
      'Vulnerability scan failed: {1}',
      '脆弱性スキャンに失敗しました: {1}',
      '취약점 검사 실패: {1}',
    ]),
    (RegExp(r'^修复前备份失败，已中止[:：]\s*(.+)$'), [
      'Pre-repair backup failed; aborted: {1}',
      '修復前のバックアップに失敗したため中止しました: {1}',
      '복구 전 백업 실패로 중단됨: {1}',
    ]),
    (RegExp(r'^不是有效的 DNS 服务器地址[:：]\s*(.+)$'), [
      'Not a valid DNS server address: {1}',
      '有効な DNS サーバーアドレスではありません: {1}',
      '유효한 DNS 서버 주소가 아닙니다: {1}',
    ]),
    (RegExp(r'^创建备份目录失败[:：]\s*(.+)$'), [
      'Failed to create backup directory: {1}',
      'バックアップディレクトリの作成に失敗しました: {1}',
      '백업 디렉터리 생성 실패: {1}',
    ]),
    (RegExp(r'^防火墙规则操作失败[:：]\s*(.+)$'), [
      'Firewall rule operation failed: {1}',
      'ファイアウォールルールの操作に失敗しました: {1}',
      '방화벽 규칙 작업 실패: {1}',
    ]),
    (RegExp(r'^解析结果失败[:：]\s*(.+)$'), [
      'Failed to parse result: {1}',
      '結果の解析に失敗しました: {1}',
      '결과 구문 분석 실패: {1}',
    ]),
  ];

  static String tr(String s) {
    if (I18n.lang == 'zh') return s;
    if (I18n.lang == 'hant') return I18n.t(s);
    final idx = _langIndex;
    final row = _messages[s];
    if (row != null) return row[idx];
    for (final (pattern, templates) in _templates) {
      final m = pattern.firstMatch(s);
      if (m == null) continue;
      return templates[idx].replaceAllMapped(
        RegExp(r'\{(\d+)\}'),
        (x) => m.group(int.parse(x.group(1)!)) ?? '',
      );
    }
    return I18n.t(s);
  }

  static dynamic _walk(dynamic value) {
    if (value is Map) {
      final out = <String, dynamic>{};
      value.forEach((key, val) {
        if (key is String &&
            _translatableFields.contains(key) &&
            val is String &&
            val.isNotEmpty) {
          out[key] = tr(val);
        } else {
          out[key] = _walk(val);
        }
      });
      return out;
    }
    if (value is List) return value.map(_walk).toList();
    return value;
  }

  /// 统一解码 FFI 返回的 JSON，并本地化展示字段。
  static Map<String, dynamic> decode(String text) {
    final raw = jsonDecode(text) as Map<String, dynamic>;
    if (I18n.lang == 'zh') return raw;
    return _walk(raw) as Map<String, dynamic>;
  }
}
