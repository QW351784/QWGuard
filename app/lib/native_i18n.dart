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

    '未找到可用 GPU 适配器': ['No available GPU adapter found', '利用可能な GPU アダプターが見つかりません', '사용 가능한 GPU 어댑터를 찾을 수 없습니다'],
    '当前平台无法直接读取 SPD；已返回系统内存总量，Windows 版可读 SMBIOS/SPD 字段': ['This platform cannot read SPD directly; total system memory is returned. The Windows version can read SMBIOS/SPD fields.', 'このプラットフォームでは SPD を直接読み取れません。システムメモリ総量を返しました。Windows 版では SMBIOS/SPD フィールドを読み取れます', '이 플랫폼에서는 SPD를 직접 읽을 수 없습니다. 시스템 메모리 총량을 반환했습니다. Windows 버전은 SMBIOS/SPD 필드를 읽을 수 있습니다'],
    '云查杀未启用': ['Cloud scanning is disabled', 'クラウドスキャンは無効です', '클라우드 검사가 비활성화됨'],
    '云查杀已开启，但接口地址或 API Key 未配置': ['Cloud scanning is enabled, but the endpoint or API key is not configured', 'クラウドスキャンは有効ですが、エンドポイントまたは API キーが設定されていません', '클라우드 검사는 활성화되었지만 엔드포인트 또는 API 키가 설정되지 않았습니다'],
    '云查杀范围已设为关闭': ['Cloud scan scope set to off', 'クラウドスキャン範囲をオフに設定しました', '클라우드 검사 범위가 꺼짐으로 설정됨'],
    '没有需要云查杀的文件': ['No files require cloud scanning', 'クラウドスキャンが必要なファイルはありません', '클라우드 검사가 필요한 파일이 없습니다'],
    '已取消，未执行云查杀': ['Cancelled; cloud scan was not run', 'キャンセルされたため、クラウドスキャンは実行されませんでした', '취소되어 클라우드 검사를 실행하지 않았습니다'],
    '已停用：MpCmdRun 单次调用 5~15 秒，放进自动扫描会把快速查杀拖成十几分钟': ['Disabled: each MpCmdRun call takes 5–15 seconds and would turn a quick scan into 10+ minutes in automatic scans', '無効化済み: MpCmdRun の 1 回の呼び出しに 5～15 秒かかり、自動スキャンに含めるとクイックスキャンが十数分に延びるため', '비활성화됨: MpCmdRun 호출 한 번에 5~15초가 걸려 자동 검사에 넣으면 빠른 검사가 10여 분으로 늘어납니다'],
    'ARM64 虚拟化由系统固件管理；允许网络驱动器与云查杀开关': ['ARM64 virtualization is managed by system firmware; network drives and cloud scan switches are allowed', 'ARM64 の仮想化はシステムファームウェアが管理します。ネットワークドライブとクラウドスキャンのスイッチは許可されています', 'ARM64 가상화는 시스템 펌웨어가 관리합니다. 네트워크 드라이브 및 클라우드 검사 스위치 허용'],
    '当前架构不支持探测硬件虚拟化': ['Hardware virtualization detection is not supported on this architecture', '現在のアーキテクチャではハードウェア仮想化の検出に対応していません', '현재 아키텍처는 하드웨어 가상화 감지를 지원하지 않습니다'],
    '重启本程序后生效；若显卡驱动有自己的游戏/程序配置，以其为准': ['Takes effect after restarting the app; if the GPU driver has its own game/program profile, that profile takes precedence', '本アプリの再起動後に有効になります。グラフィックドライバーに独自のゲーム/プログラム設定がある場合は、そちらが優先されます', '앱을 다시 시작한 후 적용됩니다. 그래픽 드라이버에 자체 게임/프로그램 설정이 있으면 그 설정이 우선합니다'],
    '本机不是 Windows，无法设置 DXGI 偏好': ['This PC is not running Windows; cannot set DXGI preferences', 'この PC は Windows ではないため、DXGI 設定を変更できません', '이 PC는 Windows가 아니므로 DXGI 환경 설정을 할 수 없습니다'],
    '已把目标路径交给火绒去扫，扫描进度和结论请以火绒界面为准': ['The target path was sent to Huorong for scanning; check the Huorong UI for progress and results', '対象パスを Huorong に渡してスキャンしました。進行状況と結果は Huorong の画面で確認してください', '대상 경로를 Huorong에 전달해 검사를 의뢰했습니다. 진행 상태와 결과는 Huorong 화면을 확인하세요'],
    '运行期间安装目录内的 exe/dll 无法被删除或改名；官方卸载器会先结束进程再清理': ['While running, exe/dll files in the install directory cannot be deleted or renamed; the official uninstaller ends the process before cleanup', '実行中はインストールディレクトリ内の exe/dll を削除または名前変更できません。公式アンインストーラーはプロセスを終了してから削除します', '실행 중에는 설치 디렉터리의 exe/dll을 삭제하거나 이름을 바꿀 수 없습니다. 공식 제거 프로그램은 프로세스를 종료한 후 정리합니다'],
    '位宽/带宽来自 NVML；A 卡与核显暂不支持': ['Bus width/bandwidth comes from NVML; AMD cards and integrated GPUs are not yet supported', 'バス幅/帯域幅は NVML から取得しています。AMD カードと内蔵 GPU はまだ対応していません', '버스 폭/대역폭은 NVML에서 가져옵니다. AMD 카드와 내장 GPU는 아직 지원하지 않습니다'],
    '哈希比对依赖安装目录的 manifest.json；源码版没有清单时只做签名与自身哈希显示': ['Hash comparison relies on manifest.json in the install directory; source builds without a manifest only show signatures and their own hashes', 'ハッシュ照合はインストールディレクトリの manifest.json に依存します。マニフェストがないソース版では署名と自身のハッシュ表示のみ行います', '해시 비교는 설치 디렉터리의 manifest.json에 의존합니다. 매니페스트가 없는 소스 빌드는 서명과 자체 해시 표시만 수행합니다'],
    '官方判定按厂商白名单，签名读 IsSigned；不等于逐文件验证签名链': ['The official verdict uses a vendor allowlist and reads IsSigned; this is not per-file signature-chain verification', '公式判定はベンダーホワイトリストと IsSigned の読み取りによるもので、ファイルごとの署名チェーン検証ではありません', '공식 판정은 제조사 허용 목록과 IsSigned 읽기를 사용하며, 파일별 서명 체인 검증은 아닙니다'],
    '内存完整性关闭会影响内核防护强度；硬件颗粒健康需跑 MemTest 或 Windows 内存诊断': ['Disabling memory integrity weakens kernel protection; test hardware memory health with MemTest or Windows Memory Diagnostic', 'メモリ整合性を無効にするとカーネル保護の強度が下がります。メモリハードウェアの状態は MemTest または Windows メモリ診断で確認してください', '메모리 무결성을 끄면 커널 보호 강도가 약해집니다. 메모리 하드웨어 상태는 MemTest 또는 Windows 메모리 진단을 실행하세요'],
    '全部在本地计算，路径与哈希不会上传': ['Everything is computed locally; paths and hashes are not uploaded', 'すべてローカルで計算され、パスとハッシュはアップロードされません', '모두 로컬에서 계산되며 경로와 해시는 업로드되지 않습니다'],
    'Windows 原生 6 档进程优先级；主程序默认 High（第 2 档）': ['Native Windows 6-level process priority; the main app defaults to High (level 2)', 'Windows 標準の 6 段階プロセス優先度。メインプロセスは既定で High（第 2 段階）です', 'Windows 기본 6단계 프로세스 우선순위. 기본 앱은 High(2단계)입니다'],
    '非 Windows 平台不提供 6 档进程优先级': ['The 6-level process priority is not available on non-Windows platforms', 'Windows 以外では 6 段階のプロセス優先度は提供されません', '비Windows 플랫폼에서는 6단계 프로세스 우선순위를 제공하지 않습니다'],
    '非 Windows 平台仅检测 GPU；进程优先级由多核调度/资源压缩处理': ['Non-Windows platforms only detect the GPU; process priority is handled by multi-core scheduling/resource compression', 'Windows 以外では GPU 検出のみ行います。プロセス優先度はマルチコアスケジューリング/リソース圧縮で処理します', '비Windows 플랫폼은 GPU 감지만 수행합니다. 프로세스 우선순위는 멀티코어 스케줄링/리소스 압축에서 처리합니다'],
    '正式加载需要微软 ELAM 证书签名与启动审核；测试自签名仅在开启测试签名的测试环境有效': ['Production loading requires a Microsoft ELAM certificate signature and boot review; test self-signing only works in test environments with test signing enabled', '正式なロードには Microsoft ELAM 証明書署名と起動時の審査が必要です。テスト用自己署名はテスト署名を有効にしたテスト環境でのみ有効です', '정식 로드에는 Microsoft ELAM 인증서 서명과 부팅 검토가 필요합니다. 테스트 자체 서명은 테스트 서명이 설정된 테스트 환경에서만 유효합니다'],
    'ELAM 必须在 boot 阶段加载，正式版需微软 ELAM 证书签名；未签名/仅测试签名时系统可能拒绝加载': ['ELAM must load during boot and requires a Microsoft ELAM certificate signature in production; the system may refuse unsigned or test-signed drivers', 'ELAM は boot 段階でロードする必要があり、正式版には Microsoft ELAM 証明書署名が必要です。未署名/テスト署名のみの場合はシステムがロードを拒否する可能性があります', 'ELAM은 부팅 단계에서 로드되어야 하며 정식 버전에는 Microsoft ELAM 인증서 서명이 필요합니다. 서명되지 않았거나 테스트 서명만 있는 경우 시스템이 로드를 거부할 수 있습니다'],
    'bootrec /fixmbr 只重写主引导记录引导代码，不改分区表；若无法启动请使用 Windows 安装介质修复': ['bootrec /fixmbr only rewrites the boot code in the MBR and does not change the partition table; if the system cannot boot, repair it with Windows installation media', 'bootrec /fixmbr は MBR のブートコードのみを書き換え、パーティションテーブルは変更しません。起動できない場合は Windows インストールメディアで修復してください', 'bootrec /fixmbr는 MBR 부트 코드만 다시 쓰며 파티션 테이블은 변경하지 않습니다. 부팅할 수 없으면 Windows 설치 미디어로 복구하세요'],
    '仅修复 PE 覆盖层中嵌入可执行体的候选文件，原文件完整备份；写入型感染需重新安装或从干净来源恢复': ['Only repairs candidate files with embedded executables in the PE overlay, with a full backup of the original; file-infecting malware requires reinstallation or restoration from a clean source', 'PE オーバーレイに実行ファイルが埋め込まれた候補のみ修復し、元ファイルを完全バックアップします。書き込み型感染は再インストールまたはクリーンなソースからの復元が必要です', 'PE 오버레이에 실행 파일이 삽입된 후보 파일만 복구하며 원본은 전체 백업합니다. 기록형 감염은 재설치하거나 깨끗한 소스에서 복원해야 합니다'],
    '只读扫描：命中项可能来自便携软件或安装残留，请核对路径来源后处理': ['Read-only scan: hits may come from portable software or leftover installs; verify the path before acting', '読み取り専用スキャン: 検出項目はポータブルソフトやインストール残骸の可能性があります。パスを確認してから処理してください', '읽기 전용 검사: 검출 항목은 포터블 소프트웨어나 설치 잔여물일 수 있으니 경로를 확인한 후 처리하세요'],
    '仅强制结束了含临时/下载目录模块的进程；如为正常便携软件请重新打开，反复注入请全盘查杀': ['Only force-ended processes with modules in temp/download directories; reopen normal portable apps, and run a full scan if injection recurs', '一時/ダウンロードディレクトリのモジュールを含むプロセスのみ強制終了しました。正常なポータブルソフトなら再度開き、注入が繰り返される場合は全体スキャンしてください', '임시/다운로드 디렉터리 모듈이 있는 프로세스만 강제 종료했습니다. 정상 포터블 앱은 다시 열고 주입이 반복되면 전체 검사를 실행하세요'],
    '已备份桌面/文档/图片中的常见文档，单个≤20MB、总量≤512MB；可在工具箱「文档快照恢复」中从最新备份还原': ['Backed up common documents from Desktop/Documents/Pictures, up to 20 MB each and 512 MB total; restore from the latest backup in Toolbox → “Document Snapshot Restore”', 'デスクトップ/ドキュメント/ピクチャの一般的なドキュメントをバックアップしました（1 件最大 20MB、合計最大 512MB）。ツールボックスの「ドキュメントスナップショット復元」から最新バックアップを復元できます', '바탕 화면/문서/사진의 일반 문서를 백업했습니다(개별 최대 20MB, 전체 최대 512MB). 도구 상자의 “문서 스냅샷 복원”에서 최신 백업을 복원할 수 있습니다'],
    '已按最新备份清单覆盖还原；如原文件已改名/移动会按原路径重建': ['Restored from the latest backup manifest; files that were renamed/moved are recreated at their original paths', '最新のバックアップマニフェストに従って上書き復元しました。名前変更/移動されたファイルは元のパスに再作成されます', '최신 백업 매니페스트에 따라 덮어쓰기 복원했습니다. 이름이 바뀌거나 이동된 파일은 원래 경로에 다시 생성됩니다'],
    '只读查杀，未自动删除；如命中需人工确认后处理': ['Read-only scan; nothing was deleted automatically; confirm any hits before handling', '読み取り専用スキャンのため自動削除していません。検出項目は手動確認後に処理してください', '읽기 전용 검사로 자동 삭제하지 않았습니다. 검출 항목은 수동 확인 후 처리하세요'],
    'path 不能为空': ['path cannot be empty', 'path は空にできません', 'path는 비워 둘 수 없습니다'],
    'engine 只支持 signature/heuristic/yara/defender': ['engine supports only signature/heuristic/yara/defender', 'engine は signature/heuristic/yara/defender のみ対応しています', 'engine은 signature/heuristic/yara/defender만 지원합니다'],
    '路径包含非法字符': ['Path contains invalid characters', 'パスに無効な文字が含まれています', '경로에 잘못된 문자가 포함되어 있습니다'],
    '字段来自 SMBIOS 固件表（WMI Win32_PhysicalMemory，即 SPD 的固件映射）；原始 SPD 字节需 SMBus 内核访问': ['Fields come from the SMBIOS firmware table (WMI Win32_PhysicalMemory, the firmware mapping of SPD); raw SPD bytes require SMBus kernel access', 'フィールドは SMBIOS ファームウェアテーブル（WMI Win32_PhysicalMemory、SPD のファームウェアマッピング）から取得しています。生の SPD バイトには SMBus カーネルアクセスが必要です', '필드는 SMBIOS 펌웨어 테이블(WMI Win32_PhysicalMemory, SPD의 펌웨어 매핑)에서 가져옵니다. 원시 SPD 바이트는 SMBus 커널 접근이 필요합니다'],
    '备份失败，未修改原文件': ['Backup failed; the original file was not modified', 'バックアップに失敗したため、元ファイルは変更されていません', '백업 실패, 원본 파일은 수정되지 않았습니다'],
    '摄像头访问': ['Camera access', 'カメラへのアクセス', '카메라 접근'],
    '麦克风访问': ['Microphone access', 'マイクへのアクセス', '마이크 접근'],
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
    (RegExp(r'^网络请求失败[:：]\s*(.+)$'), [
      'Network request failed: {1}',
      'ネットワーク要求に失敗しました: {1}',
      '네트워크 요청 실패: {1}',
    ]),
    (RegExp(r'^读取响应失败[:：]\s*(.+)$'), [
      'Failed to read response: {1}',
      '応答の読み取りに失敗しました: {1}',
      '응답 읽기 실패: {1}',
    ]),
    (RegExp(r'^解析失败[:：]\s*(.+)$'), [
      'Parse failed: {1}',
      '解析に失敗しました: {1}',
      '구문 분석 실패: {1}',
    ]),
    (RegExp(r'^报告生成时间：\s*(.+)$'), [
      'Report generated at: {1}',
      'レポート生成時刻: {1}',
      '보고서 생성 시간: {1}',
    ]),
    (RegExp(r'^读不了规则文件[:：]\s*(.+)$'), [
      'Cannot read rules file: {1}',
      'ルールファイルを読み込めません: {1}',
      '규칙 파일을 읽을 수 없습니다: {1}',
    ]),
    (RegExp(r'^PowerShell 探测失败[:：]\s*(.+)$'), [
      'PowerShell detection failed: {1}',
      'PowerShell の検出に失敗しました: {1}',
      'PowerShell 감지 실패: {1}',
    ]),
    (RegExp(r'^(?:内置 )?YARA (?:规则)?编译失败[:：]\s*(.+)$'), [
      'YARA compilation failed: {1}',
      'YARA のコンパイルに失敗しました: {1}',
      'YARA 컴파일 실패: {1}',
    ]),
    (RegExp(r'^读取类型失败[:：]\s*(.+)$'), [
      'Failed to read type: {1}',
      '種類の読み取りに失敗しました: {1}',
      '유형 읽기 실패: {1}',
    ]),
    (RegExp(r'^安装包内发现符号链接/联接点，已拒绝[:：]\s*(.+)$'), [
      'Symlink/junction found in installer; rejected: {1}',
      'インストーラー内にシンボリックリンク/ジャンクションが見つかったため拒否しました: {1}',
      '설치 파일에 심볼릭 링크/정션을 발견해 거부함: {1}',
    ]),
    (RegExp(r'^(.+)[:：]\s*不存在$'), [
      '{1}: does not exist',
      '{1}: 存在しません',
      '{1}: 존재하지 않습니다',
    ]),
    (RegExp(r'^随机数生成失败[:：]\s*(.+)$'), [
      'Random number generation failed: {1}',
      '乱数の生成に失敗しました: {1}',
      '난수 생성 실패: {1}',
    ]),
    (RegExp(r'^隔离后删原文件失败（可能被占用）[:：]\s*(.+)$'), [
      'Failed to delete original after quarantine (may be in use): {1}',
      '隔離後の元ファイル削除に失敗しました（使用中の可能性）: {1}',
      '격리 후 원본 삭제 실패(사용 중일 수 있음): {1}',
    ]),
    (RegExp(r'^读取 SPD 信息失败[:：]\s*(.+)$'), [
      'Failed to read SPD information: {1}',
      'SPD 情報の読み取りに失敗しました: {1}',
      'SPD 정보 읽기 실패: {1}',
    ]),
    (RegExp(r'^写入报告失败[:：]\s*(.+)$'), [
      'Failed to write report: {1}',
      'レポートの書き込みに失敗しました: {1}',
      '보고서 쓰기 실패: {1}',
    ]),
    (RegExp(r'^采集硬件信息失败[:：]\s*(.+)$'), [
      'Failed to collect hardware information: {1}',
      'ハードウェア情報の収集に失敗しました: {1}',
      '하드웨어 정보 수집 실패: {1}',
    ]),
    (RegExp(r'^读取失败[:：]\s*(.+)$'), [
      'Read failed: {1}',
      '読み取りに失敗しました: {1}',
      '읽기 실패: {1}',
    ]),
    (RegExp(r'^创建规则目录失败[:：]\s*(.+)$'), [
      'Failed to create rules directory: {1}',
      'ルールディレクトリの作成に失敗しました: {1}',
      '규칙 디렉터리 생성 실패: {1}',
    ]),
    (RegExp(r'^写入规则失败[:：]\s*(.+)$'), [
      'Failed to write rules: {1}',
      'ルールの書き込みに失敗しました: {1}',
      '규칙 쓰기 실패: {1}',
    ]),
    (RegExp(r'^私有云返回 HTTP (\d+)$'), [
      'Private cloud returned HTTP {1}',
      'プライベートクラウドから HTTP {1} が返されました',
      '프라이빗 클라우드에서 HTTP {1} 반환',
    ]),
    (RegExp(r'^云查杀返回 HTTP (\d+)$'), [
      'Cloud scan returned HTTP {1}',
      'クラウドスキャンから HTTP {1} が返されました',
      '클라우드 검사에서 HTTP {1} 반환',
    ]),
    (RegExp(r'^计算哈希失败[:：]\s*(.+)$'), [
      'Failed to compute hash: {1}',
      'ハッシュの計算に失敗しました: {1}',
      '해시 계산 실패: {1}',
    ]),
    (RegExp(r'^云查杀查询 (\d+) 个文件，命中 (\d+)，错误 (\d+)$'), [
      'Cloud scan queried {1} files: {2} hits, {3} errors',
      'クラウドスキャンで {1} ファイルを照会、ヒット {2}、エラー {3}',
      '클라우드 검사에서 파일 {1}개 조회, 검출 {2}개, 오류 {3}개',
    ]),
    (RegExp(r'^删除缓存文件失败[:：]\s*(.+)$'), [
      'Failed to delete cache file: {1}',
      'キャッシュファイルの削除に失敗しました: {1}',
      '캐시 파일 삭제 실패: {1}',
    ]),
    (RegExp(r'^HTTP (\d+) 通过$'), [
      'HTTP {1} passed',
      'HTTP {1} 成功',
      'HTTP {1} 통과',
    ]),
    (RegExp(r'^服务返回 HTTP (\d+)$'), [
      'Service returned HTTP {1}',
      'サービスから HTTP {1} が返されました',
      '서비스에서 HTTP {1} 반환',
    ]),
    (RegExp(r'^统一云查杀连接正常[:：]\s*(.+)$'), [
      'Unified cloud scan connection OK: {1}',
      '統合クラウドスキャンの接続は正常です: {1}',
      '통합 클라우드 검사 연결 정상: {1}',
    ]),
    (RegExp(r'^全部失败[:：]\s*(.+)$'), [
      'All failed: {1}',
      'すべて失敗しました: {1}',
      '모두 실패: {1}',
    ]),
    (RegExp(r'^部分可用[:：]\s*(.+?)；失败[:：]\s*(.+)$'), [
      'Partially available: {1}; failed: {2}',
      '一部利用可能: {1}、失敗: {2}',
      '일부 사용 가능: {1}; 실패: {2}',
    ]),
    (RegExp(r'^实时保护=(.+?)，行为监控=(.+?)，篡改保护=(.+)$'), [
      'Real-time protection={1}, behavior monitoring={2}, tamper protection={3}',
      'リアルタイム保護={1}、行動監視={2}、改ざん防止={3}',
      '실시간 보호={1}, 행위 모니터링={2}, 변조 방지={3}',
    ]),
    (RegExp(r'^Defender 病毒库 (\d+) 天前更新$'), [
      'Defender definitions updated {1} days ago',
      'Defender のウイルス定義は {1} 日前に更新されました',
      'Defender 바이러스 정의 {1}일 전 업데이트',
    ]),
    (RegExp(r'^(\d+) 个网络配置均已启用$'), [
      'All {1} network configurations are enabled',
      '{1} 個のネットワーク設定はすべて有効です',
      '네트워크 설정 {1}개 모두 활성화됨',
    ]),
    (RegExp(r'^以下配置未启用[:：]\s*(.+)$'), [
      'Disabled configurations: {1}',
      '無効な設定: {1}',
      '비활성화된 설정: {1}',
    ]),
    (RegExp(r'^当前平台 (.+?) 暂不支持防御状态探测$'), [
      'Defense status detection is not yet supported on platform {1}',
      '現在のプラットフォーム {1} では防御状態の検出に対応していません',
      '현재 플랫폼 {1}에서는 방어 상태 감지를 아직 지원하지 않습니다',
    ]),
    (RegExp(r'^写规则库失败[:：]\s*(.+)$'), [
      'Failed to write rule database: {1}',
      'ルールデータベースの書き込みに失敗しました: {1}',
      '규칙 데이터베이스 쓰기 실패: {1}',
    ]),
    (RegExp(r'^规则文件必须是 UTF-8 文本[:：]\s*(.+)$'), [
      'Rules file must be UTF-8 text: {1}',
      'ルールファイルは UTF-8 テキストである必要があります: {1}',
      '규칙 파일은 UTF-8 텍스트여야 합니다: {1}',
    ]),
    (RegExp(r'^创建自定义规则目录失败[:：]\s*(.+)$'), [
      'Failed to create custom rules directory: {1}',
      'カスタムルールディレクトリの作成に失敗しました: {1}',
      '사용자 지정 규칙 디렉터리 생성 실패: {1}',
    ]),
    (RegExp(r'^保存规则失败[:：]\s*(.+)$'), [
      'Failed to save rules: {1}',
      'ルールの保存に失敗しました: {1}',
      '규칙 저장 실패: {1}',
    ]),
    (RegExp(r'^读不了这个文件[:：]\s*(.+)$'), [
      'Cannot read this file: {1}',
      'このファイルを読み込めません: {1}',
      '이 파일을 읽을 수 없습니다: {1}',
    ]),
    (RegExp(r'^写临时文件失败[:：]\s*(.+)$'), [
      'Failed to write temporary file: {1}',
      '一時ファイルの書き込みに失敗しました: {1}',
      '임시 파일 쓰기 실패: {1}',
    ]),
    (RegExp(r'^下载中断[:：]\s*(.+)$'), [
      'Download interrupted: {1}',
      'ダウンロードが中断されました: {1}',
      '다운로드 중단됨: {1}',
    ]),
    (RegExp(r'^写名称规则失败[:：]\s*(.+)$'), [
      'Failed to write name rules: {1}',
      '名称ルールの書き込みに失敗しました: {1}',
      '이름 규칙 쓰기 실패: {1}',
    ]),
    (RegExp(r'^写在线 YARA 失败[:：]\s*(.+)$'), [
      'Failed to write online YARA rules: {1}',
      'オンライン YARA ルールの書き込みに失敗しました: {1}',
      '온라인 YARA 규칙 쓰기 실패: {1}',
    ]),
    (RegExp(r'^哈希[:：]\s*(.+)$'), [
      'Hash: {1}',
      'ハッシュ: {1}',
      '해시: {1}',
    ]),
    (RegExp(r'^名称规则[:：]\s*(.+)$'), [
      'Name rule: {1}',
      '名称ルール: {1}',
      '이름 규칙: {1}',
    ]),
    (RegExp(r'^信任区复核完成：检查 (\d+) 个文件，未发现威胁$'), [
      'Trusted-area recheck complete: checked {1} files, no threats found',
      '信頼領域の再チェック完了: {1} ファイルを検査、脅威なし',
      '신뢰 영역 재검사 완료: 파일 {1}개 검사, 위협 없음',
    ]),
    (RegExp(r'^信任区复核发现 (\d+) 个可疑文件（已检查 (\d+) 个）$'), [
      'Trusted-area recheck found {1} suspicious files (checked {2})',
      '信頼領域の再チェックで {1} 個の不審なファイルを検出（{2} 個検査）',
      '신뢰 영역 재검사에서 의심 파일 {1}개 발견(검사 {2}개)',
    ]),
    (RegExp(r'^正在枚举目录 · (.+)$'), [
      'Enumerating directories · {1}',
      'ディレクトリを列挙中 · {1}',
      '디렉터리 열거 중 · {1}',
    ]),
    (RegExp(r'^深度复核 · (.+)$'), [
      'Deep recheck · {1}',
      '詳細再チェック · {1}',
      '정밀 재검사 · {1}',
    ]),
    (RegExp(r'^云查杀 · 查询 (\d+) 个文件哈希$'), [
      'Cloud scan · querying hashes for {1} files',
      'クラウドスキャン · {1} ファイルのハッシュを照会',
      '클라우드 검사 · 파일 {1}개 해시 조회',
    ]),
    (RegExp(r'^哈希库比对 (\d+) 个文件，命中 (\d+)$'), [
      'Hash database compared {1} files, {2} hits',
      'ハッシュ DB で {1} ファイルを照合、ヒット {2}',
      '해시 DB로 파일 {1}개 대조, 검출 {2}개',
    ]),
    (RegExp(r'^启发式解析 (\d+) 个文件，可疑 (\d+)$'), [
      'Heuristic analysis parsed {1} files, {2} suspicious',
      'ヒューリスティック解析で {1} ファイルを解析、不審 {2}',
      '휴리스틱 분석으로 파일 {1}개 분석, 의심 {2}개',
    ]),
    (RegExp(r'^YARA 深度复核 (\d+) 个可疑文件，命中 (\d+)$'), [
      'YARA deep recheck of {1} suspicious files, {2} hits',
      'YARA 詳細再チェックで {1} 個の不審ファイルを検査、ヒット {2}',
      'YARA 정밀 재검사로 의심 파일 {1}개 검사, 검출 {2}개',
    ]),
    (RegExp(r'^启动项查杀完成：检查 (\d+) 个启动项，高风险 (\d+) 个、中风险 (\d+) 个，本地引擎命中 (\d+) 个$'), [
      'Startup scan complete: checked {1} items, {2} high risk, {3} medium risk, {4} local engine hits',
      'スタートアップスキャン完了: {1} 項目を検査、高リスク {2}、中リスク {3}、ローカルエンジン検出 {4}',
      '시작 프로그램 검사 완료: 항목 {1}개 검사, 고위험 {2}개, 중위험 {3}개, 로컬 엔진 검출 {4}개',
    ]),
    (RegExp(r'^本机没有 (.+?) 显卡，无法切换$'), [
      'No {1} GPU on this PC; cannot switch',
      'この PC には {1} グラフィックカードがないため切り替えられません',
      '이 PC에는 {1} 그래픽 카드가 없어 전환할 수 없습니다',
    ]),
    (RegExp(r'^GPU 设备初始化失败[:：]\s*(.+)$'), [
      'GPU device initialization failed: {1}',
      'GPU デバイスの初期化に失敗しました: {1}',
      'GPU 장치 초기화 실패: {1}',
    ]),
    (RegExp(r'^文件超过 GPU 单次扫描上限 (\d+) MB$'), [
      'File exceeds the GPU single-scan limit of {1} MB',
      'ファイルが GPU の 1 回のスキャン上限 {1} MB を超えています',
      '파일이 GPU 1회 검사 한도 {1}MB를 초과했습니다',
    ]),
    (RegExp(r'^PowerShell 无法启动[:：]\s*(.+)$'), [
      'Cannot start PowerShell: {1}',
      'PowerShell を起動できません: {1}',
      'PowerShell을 시작할 수 없습니다: {1}',
    ]),
    (RegExp(r'^PowerShell 输出读取失败[:：]\s*(.+)$'), [
      'Failed to read PowerShell output: {1}',
      'PowerShell の出力読み取りに失敗しました: {1}',
      'PowerShell 출력 읽기 실패: {1}',
    ]),
    (RegExp(r'^PowerShell 等待失败[:：]\s*(.+)$'), [
      'Failed waiting for PowerShell: {1}',
      'PowerShell の待機に失敗しました: {1}',
      'PowerShell 대기 실패: {1}',
    ]),
    (RegExp(r'^读取目录失败[:：]\s*(.+)$'), [
      'Failed to read directory: {1}',
      'ディレクトリの読み取りに失敗しました: {1}',
      '디렉터리 읽기 실패: {1}',
    ]),
    (RegExp(r'^读取目录项失败[:：]\s*(.+)$'), [
      'Failed to read directory entry: {1}',
      'ディレクトリ項目の読み取りに失敗しました: {1}',
      '디렉터리 항목 읽기 실패: {1}',
    ]),
    (RegExp(r'^安装文件缺失[:：]\s*(.+)$'), [
      'Installation file missing: {1}',
      'インストールファイルがありません: {1}',
      '설치 파일 누락: {1}',
    ]),
    (RegExp(r'^读取 (.+?) 失败[:：]\s*(.+)$'), [
      'Failed to read {1}: {2}',
      '{1} の読み取りに失敗しました: {2}',
      '{1} 읽기 실패: {2}',
    ]),
    (RegExp(r'^签名检测无法执行[:：]\s*(.+)$'), [
      'Signature check cannot run: {1}',
      '署名チェックを実行できません: {1}',
      '서명 검사를 실행할 수 없습니다: {1}',
    ]),
    (RegExp(r'^签名检测未执行[:：]\s*(.+)$'), [
      'Signature check did not run: {1}',
      '署名チェックが実行されませんでした: {1}',
      '서명 검사가 실행되지 않았습니다: {1}',
    ]),
    (RegExp(r'^开始菜单快捷方式失败[:：]\s*(.+)$'), [
      'Start menu shortcut failed: {1}',
      'スタートメニューのショートカット作成に失敗しました: {1}',
      '시작 메뉴 바로 가기 실패: {1}',
    ]),
    (RegExp(r'^引擎调用失败[:：]\s*(.+)$'), [
      'Engine call failed: {1}',
      'エンジンの呼び出しに失敗しました: {1}',
      '엔진 호출 실패: {1}',
    ]),
    (RegExp(r'^防火墙 (\d+) 档未开启$'), [
      'Firewall profile {1} is not enabled',
      'ファイアウォール プロファイル {1} が有効ではありません',
      '방화벽 프로필 {1}이(가) 비활성화됨',
    ]),
    (RegExp(r'^病毒库已 (\d+) 天未更新$'), [
      'Virus definitions have not been updated for {1} days',
      'ウイルス定義が {1} 日間更新されていません',
      '바이러스 정의가 {1}일 동안 업데이트되지 않음',
    ]),
    (RegExp(r'^厂商不在官方白名单（(.+?)）$'), [
      'Vendor is not on the official allowlist ({1})',
      'ベンダーが公式ホワイトリストにありません（{1}）',
      '제조사가 공식 허용 목록에 없습니다({1})',
    ]),
    (RegExp(r'^发现 autorun\.inf[:：]\s*(.+)$'), [
      'autorun.inf found: {1}',
      'autorun.inf を検出: {1}',
      'autorun.inf 발견: {1}',
    ]),
    (RegExp(r'^文件名命中规则[:：]?\s*(.+)$'), [
      'File name matched rule: {1}',
      'ファイル名がルールに一致: {1}',
      '파일 이름이 규칙과 일치: {1}',
    ]),
    (RegExp(r'^哈希命中内置黑名单[:：]\s*(.+)$'), [
      'Hash matched built-in blocklist: {1}',
      'ハッシュが組み込みブラックリストに一致: {1}',
      '해시가 내장 차단 목록과 일치: {1}',
    ]),
    (RegExp(r'^启发式判定可疑（(.+?) 分，阈值 6）$'), [
      'Heuristic verdict: suspicious ({1} points, threshold 6)',
      'ヒューリスティック判定: 不審（{1} 点、しきい値 6）',
      '휴리스틱 판정: 의심({1}점, 임계값 6)',
    ]),
    (RegExp(r'^弱信号 (.+?) 分，未达阈值$'), [
      'Weak signal: {1} points, below threshold',
      '弱いシグナル: {1} 点、しきい値未満',
      '약한 신호: {1}점, 임계값 미만',
    ]),
    (RegExp(r'^扫描 (\d+) 个文件，未发现可疑$'), [
      'Scanned {1} files; nothing suspicious found',
      '{1} ファイルをスキャンしましたが、不審なものは見つかりませんでした',
      '파일 {1}개 검사, 의심 항목 없음',
    ]),
    (RegExp(r'^扫描 (\d+) 个文件，未发现威胁$'), [
      'Scanned {1} files; no threats found',
      '{1} ファイルをスキャンしましたが、脅威は見つかりませんでした',
      '파일 {1}개 검사, 위협 없음',
    ]),
    (RegExp(r'^发现 (\d+) 个可疑文件$'), [
      'Found {1} suspicious files',
      '不審なファイルが {1} 個見つかりました',
      '의심 파일 {1}개 발견',
    ]),
    (RegExp(r'^启动项检查完成：共 (\d+) 项，高风险 (\d+)，中风险 (\d+)$'), [
      'Startup check complete: {1} items total, {2} high risk, {3} medium risk',
      'スタートアップ検査完了: 合計 {1} 項目、高リスク {2}、中リスク {3}',
      '시작 프로그램 검사 완료: 총 {1}개, 고위험 {2}개, 중위험 {3}개',
    ]),
    (RegExp(r'^系统体检完成：风险 (\d+) 项，注意 (\d+) 项，正常 (\d+) 项$'), [
      'System checkup complete: {1} risks, {2} warnings, {3} normal',
      'システム診断完了: リスク {1} 件、注意 {2} 件、正常 {3} 件',
      '시스템 점검 완료: 위험 {1}개, 주의 {2}개, 정상 {3}개',
    ]),
    (RegExp(r'^修复完成：评分 (\d+) → (\d+)，备份位于 (.+)$'), [
      'Repair complete: score {1} → {2}, backup at {3}',
      '修復完了: スコア {1} → {2}、バックアップ: {3}',
      '복구 완료: 점수 {1} → {2}, 백업 위치 {3}',
    ]),
    (RegExp(r'^下发保护规则失败[:：]\s*(.+)$'), [
      'Failed to apply protection rules: {1}',
      '保護ルールの適用に失敗しました: {1}',
      '보호 규칙 적용 실패: {1}',
    ]),
    (RegExp(r'^设置开关失败[:：]\s*(.+)$'), [
      'Failed to change switch: {1}',
      'スイッチの設定に失敗しました: {1}',
      '스위치 설정 실패: {1}',
    ]),
    (RegExp(r'^(\d+) 个受保护目录$'), [
      '{1} protected directories',
      '保護ディレクトリ {1} 個',
      '보호 디렉터리 {1}개',
    ]),
    (RegExp(r'^(\d+) 个拦截 IP$'), [
      '{1} blocked IPs',
      'ブロック中の IP {1} 件',
      '차단된 IP {1}개',
    ]),
    (RegExp(r'^DeviceIoControl 失败（错误码 (\d+)）$'), [
      'DeviceIoControl failed (error code {1})',
      'DeviceIoControl に失敗しました（エラーコード {1}）',
      'DeviceIoControl 실패(오류 코드 {1})',
    ]),
    (RegExp(r'^写入失败（需要管理员权限）[:：]\s*(.+)$'), [
      'Write failed (administrator rights required): {1}',
      '書き込みに失敗しました（管理者権限が必要）: {1}',
      '쓰기 실패(관리자 권한 필요): {1}',
    ]),
    (RegExp(r'^已保护当前进程 PID (\d+)（终止/写入内存句柄被剥离）$'), [
      'Protected current process PID {1} (terminate/write-memory handles stripped)',
      '現在のプロセス PID {1} を保護しました（終了/メモリ書き込みハンドルを剥奪）',
      '현재 프로세스 PID {1} 보호됨(종료/메모리 쓰기 핸들 제거)',
    ]),
    (RegExp(r'^驱动已加载但自我保护回调不可用[:：]\s*(.+)$'), [
      'Driver loaded but self-protection callback is unavailable: {1}',
      'ドライバーはロードされましたが、自己保護コールバックを利用できません: {1}',
      '드라이버는 로드되었지만 자체 보호 콜백을 사용할 수 없습니다: {1}',
    ]),
    (RegExp(r'^GPU 加速查杀完成：扫描 (.+?) 个文件，候选 (.+?) 个，确认威胁 (.+?) 个$'), [
      'GPU-accelerated scan complete: scanned {1} files, {2} candidates, {3} confirmed threats',
      'GPU 加速スキャン完了: {1} ファイルをスキャン、候補 {2}、確定脅威 {3}',
      'GPU 가속 검사 완료: 파일 {1}개 검사, 후보 {2}개, 확정 위협 {3}개',
    ]),
    (RegExp(r'^发现 (.+?) 张 GPU（独显 (.+?) / 核显 (.+?)），支持后端[:：]\s*(.+)$'), [
      'Found {1} GPUs ({2} discrete / {3} integrated), supported backends: {4}',
      '{1} 個の GPU を検出（外付け {2} / 内蔵 {3}）、対応バックエンド: {4}',
      'GPU {1}개 발견(외장 {2} / 내장 {3}), 지원 백엔드: {4}',
    ]),
    (RegExp(r'^读取到 (\d+) 条内存插槽信息$'), [
      'Read information for {1} memory slots',
      'メモリスロット {1} 件の情報を読み取りました',
      '메모리 슬롯 {1}개 정보를 읽었습니다',
    ]),
    (RegExp(r'^硬件报告已导出[:：]\s*(.+?)（(\d+) 字节）$'), [
      'Hardware report exported: {1} ({2} bytes)',
      'ハードウェアレポートを書き出しました: {1}（{2} バイト）',
      '하드웨어 보고서 내보내기 완료: {1}({2}바이트)',
    ]),
    (RegExp(r'^本地引擎命中 (\d+) 条$'), [
      '{1} local engine hits',
      'ローカルエンジン検出 {1} 件',
      '로컬 엔진 검출 {1}건',
    ]),
    (RegExp(r'^命令执行失败[:：]\s*(.+)$'), [
      'Command execution failed: {1}',
      'コマンドの実行に失敗しました: {1}',
      '명령 실행 실패: {1}',
    ]),
    (RegExp(r'^初始化加密失败[:：]\s*(.+)$'), [
      'Encryption initialization failed: {1}',
      '暗号化の初期化に失敗しました: {1}',
      '암호화 초기화 실패: {1}',
    ]),
    (RegExp(r'^加密失败[:：]\s*(.+)$'), [
      'Encryption failed: {1}',
      '暗号化に失敗しました: {1}',
      '암호화 실패: {1}',
    ]),
    (RegExp(r'^初始化解密失败[:：]\s*(.+)$'), [
      'Decryption initialization failed: {1}',
      '復号の初期化に失敗しました: {1}',
      '복호화 초기화 실패: {1}',
    ]),
    (RegExp(r'^日志打不开[:：]\s*(.+)$'), [
      'Cannot open log: {1}',
      'ログを開けません: {1}',
      '로그를 열 수 없습니다: {1}',
    ]),
    (RegExp(r'^等待失败[:：]\s*(.+)$'), [
      'Wait failed: {1}',
      '待機に失敗しました: {1}',
      '대기 실패: {1}',
    ]),
    (RegExp(r'^运行库补全结束，mode=(.+)$'), [
      'Runtime completion finished, mode={1}',
      'ランタイム補完が完了しました、mode={1}',
      '런타임 보완 완료, mode={1}',
    ]),
    (RegExp(r'^严格模式：执行「(.+?)」前需要先验证密码$'), [
      'Strict mode: verify your password before “{1}”',
      '厳格モード:「{1}」を実行する前にパスワードを確認してください',
      '엄격 모드: “{1}”을 실행하기 전에 비밀번호를 확인해야 합니다',
    ]),
    (RegExp(r'^\[(.+?)\] 后台清理完成，释放 (\d+) 字节，删除 (\d+) 个文件$'), [
      '[{1}] Background cleanup complete: freed {2} bytes, deleted {3} files',
      '[{1}] バックグラウンド整理完了: {2} バイト解放、{3} ファイル削除',
      '[{1}] 백그라운드 정리 완료: {2}바이트 확보, 파일 {3}개 삭제',
    ]),
    (RegExp(r'^\[(.+?)\] 后台查杀完成，命中 (\d+) 项$'), [
      '[{1}] Background scan complete: {2} hits',
      '[{1}] バックグラウンドスキャン完了: {2} 件検出',
      '[{1}] 백그라운드 검사 완료: {2}건 검출',
    ]),
    (RegExp(r'^\[(.+?)\] 手动执行一轮：释放 (\d+) 字节，删除 (\d+) 个文件，命中 (\d+) 项$'), [
      '[{1}] Manual run: freed {2} bytes, deleted {3} files, {4} hits',
      '[{1}] 手動実行: {2} バイト解放、{3} ファイル削除、{4} 件検出',
      '[{1}] 수동 실행: {2}바이트 확보, 파일 {3}개 삭제, {4}건 검출',
    ]),
    (RegExp(r'^关键域名被 hosts 映射（(\d+) 条）[:：]\s*(.+)$'), [
      'Critical domains mapped in hosts ({1}): {2}',
      '重要なドメインが hosts にマッピングされています（{1} 件）: {2}',
      '주요 도메인이 hosts에 매핑됨({1}건): {2}',
    ]),
    (RegExp(r'^hosts 存在 (\d+) 条自定义映射[:：]\s*(.+)$'), [
      'hosts has {1} custom mappings: {2}',
      'hosts にカスタムマッピングが {1} 件あります: {2}',
      'hosts에 사용자 지정 매핑 {1}건 있음: {2}',
    ]),
    (RegExp(r'^hosts 仅包含本机/屏蔽条目 (\d+) 条$'), [
      'hosts contains only {1} localhost/blocked entries',
      'hosts にはローカル/ブロック項目のみ {1} 件あります',
      'hosts에 로컬/차단 항목 {1}건만 있음',
    ]),
    (RegExp(r'^系统代理已启用[:：]\s*(.+)$'), [
      'System proxy enabled: {1}',
      'システムプロキシが有効です: {1}',
      '시스템 프록시 활성화됨: {1}',
    ]),
    (RegExp(r'^发现 Notify 子项[:：]\s*(.+)$'), [
      'Notify subkey entries found: {1}',
      'Notify サブキーを検出: {1}',
      'Notify 하위 키 발견: {1}',
    ]),
    (RegExp(r'^发现可疑 Debugger 劫持[:：]\s*(.+)$'), [
      'Suspicious Debugger hijack found: {1}',
      '不審な Debugger ハイジャックを検出: {1}',
      '의심스러운 Debugger 탈취 발견: {1}',
    ]),
    (RegExp(r'^存在 IFEO Debugger[:：]\s*(.+)$'), [
      'IFEO Debugger present: {1}',
      'IFEO Debugger が存在します: {1}',
      'IFEO Debugger 존재: {1}',
    ]),
    (RegExp(r'^发现 WMI 消费者/绑定[:：]\s*(.+)$'), [
      'WMI consumer/binding found: {1}',
      'WMI コンシューマー/バインドを検出: {1}',
      'WMI 소비자/바인딩 발견: {1}',
    ]),
    (RegExp(r'^存在 WMI 事件过滤器 (\d+) 个但无消费者$'), [
      '{1} WMI event filters exist but no consumers',
      'WMI イベントフィルターが {1} 個ありますが、コンシューマーがありません',
      'WMI 이벤트 필터 {1}개가 있지만 소비자가 없습니다',
    ]),
    (RegExp(r'^存在非系统自检项[:：]\s*(.+)$'), [
      'Non-system self-check entry present: {1}',
      'システム以外の自己検査項目が存在します: {1}',
      '비시스템 자체 검사 항목 존재: {1}',
    ]),
    (RegExp(r'^主页为 (.+)$'), [
      'Homepage is {1}',
      'ホームページは {1} です',
      '홈페이지: {1}',
    ]),
    (RegExp(r'^主页被设为 (.+)$'), [
      'Homepage set to {1}',
      'ホームページが {1} に設定されました',
      '홈페이지가 {1}(으)로 설정됨',
    ]),
    (RegExp(r'^发现被启用的限制策略[:：]\s*(.+)$'), [
      'Enabled restriction policy found: {1}',
      '有効な制限ポリシーを検出: {1}',
      '활성화된 제한 정책 발견: {1}',
    ]),
    (RegExp(r'^发现 (\d+) 个 BHO[:：]\s*(.+)$'), [
      'Found {1} BHOs: {2}',
      'BHO が {1} 個見つかりました: {2}',
      'BHO {1}개 발견: {2}',
    ]),
    (RegExp(r'^发现可疑快捷方式[:：]\s*(.+)$'), [
      'Suspicious shortcut found: {1}',
      '不審なショートカットを検出: {1}',
      '의심스러운 바로 가기 발견: {1}',
    ]),
    (RegExp(r'^发现非系统 LSP[:：]\s*(.+)$'), [
      'Non-system LSP found: {1}',
      'システム以外の LSP を検出: {1}',
      '비시스템 LSP 발견: {1}',
    ]),
    (RegExp(r'^发现浏览器策略[:：]\s*(.+)$'), [
      'Browser policy found: {1}',
      'ブラウザーポリシーを検出: {1}',
      '브라우저 정책 발견: {1}',
    ]),
    (RegExp(r'^发现异常打印机映射[:：]\s*(.+)$'), [
      'Abnormal printer mapping found: {1}',
      '異常なプリンターマッピングを検出: {1}',
      '비정상 프린터 매핑 발견: {1}',
    ]),
    (RegExp(r'^已登记 (\d+) 个打印机/端口映射，未见临时目录路径$'), [
      '{1} printer/port mappings registered; no temp-directory paths found',
      'プリンター/ポートマッピングを {1} 件登録、一時ディレクトリのパスは見つかりませんでした',
      '프린터/포트 매핑 {1}개 등록됨, 임시 디렉터리 경로 없음',
    ]),
    (RegExp(r'^发现 (\d+) 个用户级右键菜单扩展[:：]\s*(.+)$'), [
      'Found {1} user-level context-menu extensions: {2}',
      'ユーザーレベルの右クリックメニュー拡張が {1} 個見つかりました: {2}',
      '사용자 수준 우클릭 메뉴 확장 {1}개 발견: {2}',
    ]),
    (RegExp(r'^仅发现 (\d+) 个系统/软件安装的右键扩展，未发现用户级注入$'), [
      'Found only {1} system/software-installed context-menu extensions; no user-level injection',
      'システム/ソフトウェアがインストールした右クリック拡張が {1} 個のみで、ユーザーレベルの注入は見つかりませんでした',
      '시스템/소프트웨어가 설치한 우클릭 확장 {1}개만 발견됨, 사용자 수준 주입 없음',
    ]),
    (RegExp(r'^NoDriveTypeAutoRun=0x(.+?)，已禁用可移动盘自动运行$'), [
      'NoDriveTypeAutoRun=0x{1}; removable-drive autorun is disabled',
      'NoDriveTypeAutoRun=0x{1}、リムーバブルドライブの自動実行は無効です',
      'NoDriveTypeAutoRun=0x{1}, 이동식 드라이브 자동 실행 비활성화됨',
    ]),
    (RegExp(r'^NoDriveTypeAutoRun=0x(.+?)，可移动盘自动运行未禁用$'), [
      'NoDriveTypeAutoRun=0x{1}; removable-drive autorun is not disabled',
      'NoDriveTypeAutoRun=0x{1}、リムーバブルドライブの自動実行は無効になっていません',
      'NoDriveTypeAutoRun=0x{1}, 이동식 드라이브 자동 실행이 비활성화되지 않음',
    ]),
    (RegExp(r'^摄像头=(.+?)，麦克风=(.+)$'), [
      'Camera={1}, microphone={2}',
      'カメラ={1}、マイク={2}',
      '카메라={1}, 마이크={2}',
    ]),
    (RegExp(r'^已设置[:：]\s*(.+)$'), [
      'Set: {1}',
      '設定しました: {1}',
      '설정됨: {1}',
    ]),
    (RegExp(r'^(.+?) 退出码 (.+)$'), [
      '{1} exit code {2}',
      '{1} 終了コード {2}',
      '{1} 종료 코드 {2}',
    ]),
    (RegExp(r'^读不到 (.+?)[:：]\s*(.+)$'), [
      'Cannot read {1}: {2}',
      '{1} を読み取れません: {2}',
      '{1}을 읽을 수 없습니다: {2}',
    ]),
    (RegExp(r'^打不开（可能被占用）[:：]\s*(.+)$'), [
      'Cannot open (may be in use): {1}',
      '開けません（使用中の可能性）: {1}',
      '열 수 없음(사용 중일 수 있음): {1}',
    ]),
    (RegExp(r'^定位失败[:：]\s*(.+)$'), [
      'Failed to locate: {1}',
      '位置の特定に失敗しました: {1}',
      '위치 찾기 실패: {1}',
    ]),
    (RegExp(r'^删除失败[:：]\s*(.+)$'), [
      'Delete failed: {1}',
      '削除に失敗しました: {1}',
      '삭제 실패: {1}',
    ]),
    (RegExp(r'^(.+?): 目录层级过深，已跳过$'), [
      '{1}: directory nesting too deep; skipped',
      '{1}: ディレクトリ階層が深すぎるためスキップしました',
      '{1}: 디렉터리 깊이가 너무 깊어 건너뜀',
    ]),
    (RegExp(r'^(.+?): 本程序自己的文件，拒绝粉碎$'), [
      '{1}: this app’s own file; refusing to shred',
      '{1}: このアプリ自身のファイルのため完全削除を拒否しました',
      '{1}: 이 앱의 파일이므로 완전 삭제 거부',
    ]),
    (RegExp(r'^(.+?): 被占用且无法解除$'), [
      '{1}: in use and cannot be released',
      '{1}: 使用中で解除できません',
      '{1}: 사용 중이며 해제할 수 없음',
    ]),
    (RegExp(r'^(.+?): 系统关键位置，禁止粉碎$'), [
      '{1}: critical system location; shredding prohibited',
      '{1}: システムの重要な場所のため完全削除は禁止されています',
      '{1}: 시스템 중요 위치이므로 완전 삭제 금지',
    ]),
    (RegExp(r'^打开物理磁盘 0 失败（需要管理员权限）[:：]\s*(.+)$'), [
      'Failed to open physical disk 0 (administrator rights required): {1}',
      '物理ディスク 0 を開けません（管理者権限が必要）: {1}',
      '물리 디스크 0 열기 실패(관리자 권한 필요): {1}',
    ]),
    (RegExp(r'^读取 MBR 失败[:：]\s*(.+)$'), [
      'Failed to read MBR: {1}',
      'MBR の読み取りに失敗しました: {1}',
      'MBR 읽기 실패: {1}',
    ]),
    (RegExp(r'^写入 MBR 备份失败[:：]\s*(.+)$'), [
      'Failed to write MBR backup: {1}',
      'MBR バックアップの書き込みに失敗しました: {1}',
      'MBR 백업 쓰기 실패: {1}',
    ]),
    (RegExp(r'^无法启动 bootrec\.exe[:：]\s*(.+)$'), [
      'Cannot start bootrec.exe: {1}',
      'bootrec.exe を起動できません: {1}',
      'bootrec.exe를 시작할 수 없습니다: {1}',
    ]),
    (RegExp(r'^截断失败[:：]\s*(.+)$'), [
      'Truncation failed: {1}',
      '切り詰めに失敗しました: {1}',
      '잘라내기 실패: {1}',
    ]),
    (RegExp(r'^打开写入失败[:：]\s*(.+)$'), [
      'Failed to open for writing: {1}',
      '書き込み用に開けません: {1}',
      '쓰기용으로 열기 실패: {1}',
    ]),
    (RegExp(r'^反注入扫描：发现 (\d+) 个可疑注入线索，请查看明细$'), [
      'Anti-injection scan: found {1} suspicious injection leads; see details',
      '注入対策スキャン: 不審な注入の手がかりが {1} 件見つかりました。詳細を確認してください',
      '주입 방지 검사: 의심스러운 주입 단서 {1}건 발견, 세부 정보를 확인하세요',
    ]),
    (RegExp(r'^已结束 (\d+) 个可疑进程，失败 (\d+) 个$'), [
      'Terminated {1} suspicious processes, {2} failed',
      '不審なプロセスを {1} 個終了、{2} 個失敗',
      '의심 프로세스 {1}개 종료, {2}개 실패',
    ]),
    (RegExp(r'^文档防勒索备份完成：(\d+) 个文件，(\d+) MB$'), [
      'Document anti-ransomware backup complete: {1} files, {2} MB',
      'ドキュメントのランサムウェア対策バックアップ完了: {1} ファイル、{2} MB',
      '문서 랜섬웨어 방지 백업 완료: 파일 {1}개, {2}MB',
    ]),
    (RegExp(r'^文档快照恢复完成：成功 (\d+) 个，失败 (\d+) 个$'), [
      'Document snapshot restore complete: {1} succeeded, {2} failed',
      'ドキュメントスナップショットの復元完了: 成功 {1} 件、失敗 {2} 件',
      '문서 스냅샷 복원 완료: 성공 {1}개, 실패 {2}개',
    ]),
    (RegExp(r'^U 盘检查完成：清理 (\d+) 个 autorun\.inf$'), [
      'USB check complete: cleaned {1} autorun.inf files',
      'USB チェック完了: autorun.inf を {1} 個削除',
      'USB 검사 완료: autorun.inf {1}개 정리',
    ]),
    (RegExp(r'^U 盘检查：发现 (\d+) 个 autorun\.inf$'), [
      'USB check: found {1} autorun.inf files',
      'USB チェック: autorun.inf を {1} 個検出',
      'USB 검사: autorun.inf {1}개 발견',
    ]),
    (RegExp(r'^已添加出站拦截规则：(.+)$'), [
      'Outbound block rule added: {1}',
      '送信ブロックルールを追加しました: {1}',
      '아웃바운드 차단 규칙 추가됨: {1}',
    ]),
    (RegExp(r'^已解除拦截规则：(.+)（移除 (\d+) 条）$'), [
      'Block rule removed: {1} ({2} removed)',
      'ブロックルールを解除しました: {1}（{2} 件削除）',
      '차단 규칙 해제됨: {1}({2}개 제거)',
    ]),
    (RegExp(r'^缺少 (.+)$'), [
      'Missing {1}',
      '{1} が不足しています',
      '{1} 누락',
    ]),
    (RegExp(r'^JSON 解析失败[:：]\s*(.+)$'), [
      'JSON parse failed: {1}',
      'JSON の解析に失敗しました: {1}',
      'JSON 구문 분석 실패: {1}',
    ]),
    (RegExp(r'^未知方法[:：]\s*(.+)$'), [
      'Unknown method: {1}',
      '不明なメソッド: {1}',
      '알 수 없는 메서드: {1}',
    ]),
    (RegExp(r'^原生层返回无法解析（rc=(.+?)）[:：]\s*(.+)$'), [
      'Cannot parse native response (rc={1}): {2}',
      'ネイティブ層の応答を解析できません（rc={1}）: {2}',
      '네이티브 계층 응답을 구문 분석할 수 없습니다(rc={1}): {2}',
    ]),
    (RegExp(r'^高熵 (.+?) / 疑似加壳或加密$'), [
      'High entropy {1} / likely packed or encrypted',
      '高エントロピー {1} / パックまたは暗号化の疑い',
      '높은 엔트로피 {1} / 패킹 또는 암호화 의심',
    ]),
    (RegExp(r'^高熵 (.+?)（疑似加壳/加密）$'), [
      'High entropy {1} (likely packed/encrypted)',
      '高エントロピー {1}（パック/暗号化の疑い）',
      '높은 엔트로피 {1}(패킹/암호화 의심)',
    ]),
    (RegExp(r'^脚本关键字[:：]\s*(.+)$'), [
      'Script keyword: {1}',
      'スクリプトキーワード: {1}',
      '스크립트 키워드: {1}',
    ]),
    (RegExp(r'^双扩展名伪装[:：]\s*(.+)$'), [
      'Double-extension disguise: {1}',
      '二重拡張子の偽装: {1}',
      '이중 확장자 위장: {1}',
    ]),
    (RegExp(r'^文件名命中[:：]\s*(.+)$'), [
      'File name matched: {1}',
      'ファイル名が一致: {1}',
      '파일 이름 일치: {1}',
    ]),
    (RegExp(r'^哈希库命中[:：]\s*(.+)$'), [
      'Hash database matched: {1}',
      'ハッシュ DB が一致: {1}',
      '해시 DB 일치: {1}',
    ]),
    (RegExp(r'^特征码命中[:：]\s*(.+)$'), [
      'Signature matched: {1}',
      'シグネチャが一致: {1}',
      '시그니처 일치: {1}',
    ]),
    (RegExp(r'^YARA 命中[:：]\s*(.+)$'), [
      'YARA matched: {1}',
      'YARA が一致: {1}',
      'YARA 일치: {1}',
    ]),
    (RegExp(r'^特征[:：]\s*(.+)$'), [
      'Feature: {1}',
      '特徴: {1}',
      '특징: {1}',
    ]),
    (RegExp(r'^(.+?) \| 命令行命中 (.+)$'), [
      '{1} | command line matched {2}',
      '{1} | コマンドラインが一致 {2}',
      '{1} | 명령줄 일치 {2}',
    ]),
    (RegExp(r'^(.+?) \[已自动结束 PID (\d+)\]$'), [
      '{1} [automatically terminated PID {2}]',
      '{1} [PID {2} を自動終了しました]',
      '{1} [PID {2} 자동 종료됨]',
    ]),
    (RegExp(r'^进程 (.+?)\[(.+?)\] 加载 (.+)$'), [
      'Process {1}[{2}] loaded {3}',
      'プロセス {1}[{2}] が {3} をロードしました',
      '프로세스 {1}[{2}]이(가) {3}을(를) 로드함',
    ]),
    (RegExp(r'^60 秒内 (\d+) 个文档被修改$'), [
      '{1} documents modified within 60 seconds',
      '60 秒以内に {1} 個のドキュメントが変更されました',
      '60초 내에 문서 {1}개 수정됨',
    ]),
    (RegExp(r'^（日志过长，只保留尾部）\n([\s\S]+)$'), [
      '(Log too long; keeping only the tail)\n{1}',
      '（ログが長すぎるため末尾のみ表示）\n{1}',
      '(로그가 너무 길어 끝부분만 유지)\n{1}',
    ]),
    (RegExp(r'^跳过旧目录清理：(.+?) 不像本程序安装目录（可能是注册表残留）$'), [
      'Skipping old directory cleanup: {1} does not look like this app’s install directory (possibly a registry leftover)',
      '旧ディレクトリの削除をスキップ: {1} はこのアプリのインストール先ではないようです（レジストリ残骸の可能性）',
      '이전 디렉터리 정리 건너뜀: {1}은(는) 이 앱의 설치 디렉터리가 아닙니다(레지스트리 잔여물일 수 있음)',
    ]),
    (RegExp(r'^读取失败 (.+?)[:：]\s*(.+)$'), [
      'Failed to read {1}: {2}',
      '{1} の読み取りに失敗しました: {2}',
      '{1} 읽기 실패: {2}',
    ]),
    (RegExp(r'^绑定=(.+)$'), [
      'Binding={1}',
      'バインド={1}',
      '바인딩={1}',
    ]),
    (RegExp(r'^用户级 AppInit_DLLs=(.+)$'), [
      'User-level AppInit_DLLs={1}',
      'ユーザーレベル AppInit_DLLs={1}',
      '사용자 수준 AppInit_DLLs={1}',
    ]),
    (RegExp(r'^清理加速分析完成：(\d+) 个文件 / (.+?) MB，全零空洞 (.+?) 字节，重复缓存 (.+?) 字节$'), [
      'Cleanup acceleration analysis complete: {1} files / {2} MB, {3} zero bytes, {4} duplicate-cache bytes',
      '整理加速分析完了: {1} ファイル / {2} MB、全ゼロ領域 {3} バイト、重複キャッシュ {4} バイト',
      '정리 가속 분석 완료: 파일 {1}개 / {2}MB, 전부 0인 영역 {3}바이트, 중복 캐시 {4}바이트',
    ]),
    (RegExp(r'^桌面快捷方式没建成（(.+?)）$'), [
      'Desktop shortcut was not created ({1})',
      'デスクトップショートカットを作成できませんでした（{1}）',
      '바탕 화면 바로 가기를 만들지 못했습니다({1})',
    ]),
    (RegExp(r'^校验清单里的路径不合法[:：]\s*(.+)$'), [
      'Invalid path in verification manifest: {1}',
      '検証マニフェストのパスが無効です: {1}',
      '검증 매니페스트의 경로가 잘못되었습니다: {1}',
    ]),
    (RegExp(r'^校验清单里 (.+?) 缺少 sha256$'), [
      'Verification manifest entry {1} is missing sha256',
      '検証マニフェストの {1} に sha256 がありません',
      '검증 매니페스트의 {1}에 sha256이 없습니다',
    ]),
    (RegExp(r'^校验清单格式损坏[:：]\s*(.+)$'), [
      'Verification manifest is malformed: {1}',
      '検証マニフェストの形式が壊れています: {1}',
      '검증 매니페스트 형식이 손상되었습니다: {1}',
    ]),
    (RegExp(r'^本安装程序缺少校验清单 manifest\.json（(.+?)）$'), [
      'This installer is missing its verification manifest manifest.json ({1})',
      'このインストーラーには検証マニフェスト manifest.json がありません（{1}）',
      '이 설치 프로그램에 검증 매니페스트 manifest.json이 없습니다({1})',
    ]),
    (RegExp(r'^未知工具[:：]\s*(.+)$'), [
      'Unknown tool: {1}',
      '不明なツール: {1}',
      '알 수 없는 도구: {1}',
    ]),
    (RegExp(r'^未知优先级：(.+?)（可选 realtime/high/abovenormal/normal/belownormal/idle 或 1-6）$'), [
      'Unknown priority: {1} (use realtime/high/abovenormal/normal/belownormal/idle or 1-6)',
      '不明な優先度: {1}（realtime/high/abovenormal/normal/belownormal/idle または 1-6 を指定）',
      '알 수 없는 우선순위: {1}(realtime/high/abovenormal/normal/belownormal/idle 또는 1-6 선택)',
    ]),
    (RegExp(r'^文档防勒索备份完成：(\d+) 个文件，(.+?) MB$'), [
      'Document anti-ransomware backup complete: {1} files, {2} MB',
      'ドキュメントのランサムウェア対策バックアップ完了: {1} ファイル、{2} MB',
      '문서 랜섬웨어 방지 백업 완료: 파일 {1}개, {2}MB',
    ]),
    (RegExp(r'^文件校验不通过：(.+?)\n期望 (.+?)\n实际 (.+)$'), [
      'File verification failed: {1}\nExpected {2}\nActual {3}',
      'ファイル検証に失敗しました: {1}\n期待値 {2}\n実際値 {3}',
      '파일 검증 실패: {1}\n예상 {2}\n실제 {3}',
    ]),
    (RegExp(r'^扩展 (\d+) 个[:：]\s*(.+)$'), [
      '{1} extensions: {2}',
      '拡張 {1} 個: {2}',
      '확장 {1}개: {2}',
    ]),
    (RegExp(r'^工具栏 (\d+) 个[:：]\s*(.+)$'), [
      '{1} toolbars: {2}',
      'ツールバー {1} 個: {2}',
      '도구 모음 {1}개: {2}',
    ]),
    (RegExp(r'^打开 .+? 失败（驱动未安装或未启动，或未开启测试签名）$'), [
      'Failed to open device (driver not installed/running, or test signing is off)',
      'デバイスを開けません（ドライバー未インストール/未起動、またはテスト署名が無効）',
      '장치를 열지 못했습니다(드라이버 미설치/미실행 또는 테스트 서명 꺼짐)',
    ]),
    (RegExp(r'^序列化白名单失败[:：]\s*(.+)$'), [
      'Failed to serialize whitelist: {1}',
      'ホワイトリストのシリアル化に失敗しました: {1}',
      '허용 목록 직렬화 실패: {1}',
    ]),
    (RegExp(r'^下载失败[:：]\s*(.+)$'), [
      'Download failed: {1}',
      'ダウンロードに失敗しました: {1}',
      '다운로드 실패: {1}',
    ]),
    (RegExp(r'^已替换旧版安装目录：(.+?)（用户数据保留）$'), [
      'Replaced older install directory: {1} (user data preserved)',
      '旧インストールディレクトリを置き換えました: {1}（ユーザーデータは保持）',
      '이전 설치 디렉터리를 교체했습니다: {1}(사용자 데이터 유지)',
    ]),
    (RegExp(r'^定位 (.+)$'), [
      'Locate {1}',
      '{1} の場所を特定',
      '위치 찾기: {1}',
    ]),
    (RegExp(r'^安装包里有未登记文件，已拒绝安装：(.+)$'), [
      'Unregistered file in installer; installation rejected: {1}',
      'インストーラーに未登録ファイルがあるため拒否しました: {1}',
      '설치 파일에 등록되지 않은 파일이 있어 설치를 거부했습니다: {1}',
    ]),
    (RegExp(r'^复制失败 (.+?)[:：]\s*(.+)$'), [
      'Failed to copy {1}: {2}',
      '{1} のコピーに失敗しました: {2}',
      '{1} 복사 실패: {2}',
    ]),
    (RegExp(r'^在线 YARA 规则编译失败[:：]\s*(.+)$'), [
      'Online YARA rule compilation failed: {1}',
      'オンライン YARA ルールのコンパイルに失敗しました: {1}',
      '온라인 YARA 규칙 컴파일 실패: {1}',
    ]),
    (RegExp(r'^压力测试完成（(.+?) 秒）：CPU (.+?) GFLOPS，内存 (.+?) GB/s$'), [
      'Stress test complete ({1}s): CPU {2} GFLOPS, memory {3} GB/s',
      'ストレステスト完了（{1} 秒）: CPU {2} GFLOPS、メモリ {3} GB/s',
      '스트레스 테스트 완료({1}초): CPU {2} GFLOPS, 메모리 {3} GB/s',
    ]),
    (RegExp(r'^卸载注册项回读不一致：(.+)$'), [
      'Uninstall registry entry read-back mismatch: {1}',
      'アンインストール登録項目の読み戻しが一致しません: {1}',
      '제거 등록 항목 다시 읽기 불일치: {1}',
    ]),
    (RegExp(r'^卸载注册项写入失败：(.+)$'), [
      'Failed to write uninstall registry entry: {1}',
      'アンインストール登録項目の書き込みに失敗しました: {1}',
      '제거 등록 항목 쓰기 실패: {1}',
    ]),
    (RegExp(r'^创建目录失败 (.+?)[:：]\s*(.+)$'), [
      'Failed to create directory {1}: {2}',
      'ディレクトリ {1} の作成に失敗しました: {2}',
      '디렉터리 {1} 생성 실패: {2}',
    ]),
    (RegExp(r'^写入白名单失败[:：]\s*(.+)$'), [
      'Failed to write whitelist: {1}',
      'ホワイトリストの書き込みに失敗しました: {1}',
      '허용 목록 쓰기 실패: {1}',
    ]),
    (RegExp(r'^(.+?)（(.+?) / 置信 (.+?)）$'), [
      '{1} ({2} / confidence {3})',
      '{1}（{2} / 信頼度 {3}）',
      '{1}({2} / 신뢰도 {3})',
    ]),
    (RegExp(r'^(.+?): 系统关键目录，已拒绝$'), [
      '{1}: critical system directory; rejected',
      '{1}: システムの重要ディレクトリのため拒否しました',
      '{1}: 시스템 중요 디렉터리이므로 거부됨',
    ]),
    (RegExp(r'^(.+?): 删除失败$'), [
      '{1}: deletion failed',
      '{1}: 削除に失敗しました',
      '{1}: 삭제 실패',
    ]),
    (RegExp(r'^(.+?) 缺失$'), [
      '{1} is missing',
      '{1} がありません',
      '{1} 누락',
    ]),
    (RegExp(r'^(.+?) 哈希不符$'), [
      '{1} hash mismatch',
      '{1} のハッシュが一致しません',
      '{1} 해시 불일치',
    ]),
    (RegExp(r'^(.+?)；安全中心杀软：(.+)$'), [
      '{1}; Security Center antivirus: {2}',
      '{1}、セキュリティセンターのウイルス対策: {2}',
      '{1}; 보안 센터 백신: {2}',
    ]),
    (RegExp(r'^(.+?) 清单路径不合法$'), [
      '{1}: invalid manifest path',
      '{1}: マニフェストのパスが無効です',
      '{1}: 매니페스트 경로가 잘못됨',
    ]),
    (RegExp(r'^(.+?)（若为 403 限流，可在设置里填 GitHub Token）$'), [
      '{1} (if rate-limited with 403, add a GitHub Token in Settings)',
      '{1}（403 のレート制限の場合は設定で GitHub Token を入力してください）',
      '{1}(403 속도 제한인 경우 설정에서 GitHub Token을 입력하세요)',
    ]),
    (RegExp(r'^\[(.+?)\] 严格模式已开启，后台自动清理已跳过$'), [
      '[{1}] Strict mode enabled; background auto-cleanup skipped',
      '[{1}] 厳格モードが有効なため、バックグラウンド自動整理をスキップしました',
      '[{1}] 엄격 모드가 활성화되어 백그라운드 자동 정리를 건너뜀',
    ]),
    (RegExp(r'^VirtualizationBasedSecurityStatus=(.+?)，VBS 未运行$'), [
      'VirtualizationBasedSecurityStatus={1}; VBS is not running',
      'VirtualizationBasedSecurityStatus={1}、VBS は実行されていません',
      'VirtualizationBasedSecurityStatus={1}, VBS가 실행되지 않음',
    ]),
    (RegExp(r'^GPU×(.+?)（清理加速）: (.+)$'), [
      'GPU×{1} (cleanup acceleration): {2}',
      'GPU×{1}（整理加速）: {2}',
      'GPU×{1}(정리 가속): {2}',
    ]),
    (RegExp(r'^CPU 并行×(.+?)（清理加速，AVX2 快检(.+?)）$'), [
      'CPU parallel×{1} (cleanup acceleration, AVX2 fast check {2})',
      'CPU 並列×{1}（整理加速、AVX2 高速チェック {2}）',
      'CPU 병렬×{1}(정리 가속, AVX2 빠른 검사 {2})',
    ]),
    (RegExp(r'^all-cores · (.+?) 个处理器组（主进程绑第 0 组 (.+?) 核，扫描/清理线程池按全部 (.+?) 逻辑核并行）$'), [
      'all-cores · {1} processor groups (main process bound to group 0, {2} cores; scan/cleanup pools parallelize across all {3} logical cores)',
      'all-cores · {1} プロセッサグループ（メインプロセスはグループ 0 の {2} コアに固定、スキャン/整理プールは全 {3} 論理コアで並列）',
      'all-cores · 프로세서 그룹 {1}개(메인 프로세스는 그룹 0의 {2}코어에 바인딩, 검사/정리 풀은 전체 논리 코어 {3}개로 병렬)',
    ]),
    (RegExp(r'^(.+?)（磁盘 (.+?)，剩余 (.+?) GB，系统盘）$'), [
      '{1} (Disk {2}, {3} GB free, system drive)',
      '{1}（ディスク {2}、残り {3} GB、システムドライブ）',
      '{1}(디스크 {2}, {3}GB 남음, 시스템 드라이브)',
    ]),
    (RegExp(r'^(.+?)（磁盘 (.+?)，剩余 (.+?) GB）$'), [
      '{1} (Disk {2}, {3} GB free)',
      '{1}（ディスク {2}、残り {3} GB）',
      '{1}(디스크 {2}, {3}GB 남음)',
    ]),
    (RegExp(r'^(.+?)（(.+?) (.+?)，剩余 (.+?) GB，系统盘）$'), [
      '{1} ({2} {3}, {4} GB free, system drive)',
      '{1}（{2} {3}、残り {4} GB、システムドライブ）',
      '{1}({2} {3}, {4}GB 남음, 시스템 드라이브)',
    ]),
    (RegExp(r'^(.+?)（(.+?) (.+?)，剩余 (.+?) GB）$'), [
      '{1} ({2} {3}, {4} GB free)',
      '{1}（{2} {3}、残り {4} GB）',
      '{1}({2} {3}, {4}GB 남음)',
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
    if (value is List) {
      return value.map((e) => e is String ? tr(e) : _walk(e)).toList();
    }
    return value;
  }

  /// 统一解码 FFI 返回的 JSON，并本地化展示字段。
  static Map<String, dynamic> decode(String text) {
    final raw = jsonDecode(text) as Map<String, dynamic>;
    if (I18n.lang == 'zh') return raw;
    return _walk(raw) as Map<String, dynamic>;
  }
}
