import SwiftUI
import AppKit
import Combine
import CToolkit

// MARK: - Core FFI

struct CoreResult: Sendable {
    let ok: Bool
    let message: String
    let raw: String
}

enum Core {
    static let bufferSize = 4 * 1024 * 1024

    static func call(_ body: (UnsafeMutablePointer<UInt8>, Int) -> Int32) -> CoreResult {
        var buf = [UInt8](repeating: 0, count: bufferSize)
        let code = buf.withUnsafeMutableBufferPointer { p in
            body(p.baseAddress!, p.count)
        }
        let end = buf.firstIndex(of: 0) ?? buf.count
        let raw = String(decoding: buf[0..<end], as: UTF8.self)
        guard let data = raw.data(using: .utf8),
              let any = try? JSONSerialization.jsonObject(with: data),
              let obj = any as? [String: Any] else {
            return CoreResult(ok: false, message: "核心返回无法解析（code=\(code)）", raw: raw)
        }
        let ok = (obj["success"] as? Bool) ?? false
        let message = (obj["message"] as? String) ?? "code=\(code)"
        return CoreResult(ok: ok, message: message, raw: raw)
    }

    static func object(_ r: CoreResult) -> [String: Any] {
        guard let d = r.raw.data(using: .utf8),
              let any = try? JSONSerialization.jsonObject(with: d),
              let o = any as? [String: Any] else { return [:] }
        return o
    }

    static func data(_ r: CoreResult) -> [String: Any] {
        object(r)["data"] as? [String: Any] ?? [:]
    }
}

// MARK: - Model

struct InfoItem: Identifiable {
    let id = UUID()
    let key: String
    let value: String
}

struct ToolItem: Identifiable {
    let id: String
    let titleZh: String
    let titleEn: String
    let desc: String

    var titleKey: String {
        switch id {
        case "activity": return "toolActivityTitle"
        case "disk": return "toolDiskUtilTitle"
        case "network": return "toolNetworkSettingsTitle"
        case "storage": return "toolStorageTitle"
        case "selfcheck": return "toolSelfTitle"
        case "shredder": return "toolShredderTitle"
        case "login": return "toolLoginTitle"
        default: return "toolRuntimesTitle"
        }
    }

    var descKey: String {
        switch id {
        case "activity": return "toolActivityDesc"
        case "disk": return "toolDiskUtilDesc"
        case "network": return "toolNetworkSettingsDesc"
        case "storage": return "toolStorageDesc"
        case "selfcheck": return "toolSelf"
        case "shredder": return "toolShredder"
        case "login": return "toolLoginDesc"
        default: return "toolRuntimes"
        }
    }
}

@MainActor
final class AppModel: ObservableObject {
    @Published var lang = "zh"
    @Published var hardware: [InfoItem] = []
    @Published var hardwareStatus = ""
    @Published var cleanStatus = ""
    @Published var cleanPaths: [String] = []
    @Published var cleanBusy = false
    @Published var scanPath = "/System/Applications/Utilities/Terminal.app"
    @Published var scanStatus = ""
    @Published var scanBusy = false
    @Published var toolMessage = ""
    @Published var runtime = ""
    @Published var darkMode: Bool? = nil

    init() {
        lang = Self.detectLanguage()
    }

    private static func detectLanguage() -> String {
        let code = (Locale.preferredLanguages.first ?? "").lowercased()
        if code.hasPrefix("ja") { return "ja" }
        if code.hasPrefix("ko") { return "ko" }
        if code.hasPrefix("zh") {
            if code.contains("hant") || code.contains("-tw") || code.contains("-hk") || code.contains("-mo") {
                return "hant"
            }
            return "zh"
        }
        if code.hasPrefix("en") { return "en" }
        return "zh"
    }

    let tools: [ToolItem] = [
        .init(id: "activity", titleZh: "活动监视器", titleEn: "Activity Monitor", desc: "进程、CPU 与内存占用"),
        .init(id: "disk", titleZh: "磁盘工具", titleEn: "Disk Utility", desc: "磁盘、宗卷与急救"),
        .init(id: "network", titleZh: "网络设置", titleEn: "Network", desc: "网络状态与代理"),
        .init(id: "storage", titleZh: "存储空间", titleEn: "Storage", desc: "查看空间占用"),
        .init(id: "selfcheck", titleZh: "环境自检", titleEn: "Self check", desc: "检查核心与运行环境"),
        .init(id: "shredder", titleZh: "文件粉碎机", titleEn: "File shredder", desc: "三遍覆写，需在完整版选择文件"),
        .init(id: "login", titleZh: "登录项", titleEn: "Login items", desc: "管理开机启动项"),
        .init(id: "runtimes", titleZh: "运行库补全", titleEn: "Runtimes", desc: "查看系统运行组件")
    ]

    private let dict: [String: [String: String]] = [
        "zh": [
            "add": "添加",
            "app": "QW 安全电脑管家",
            "auto": "自动",
            "autostart": "开机自启动",
            "blur": "实时模糊",
            "builtin": "内置引擎",
            "checkUpdate": "立即检查",
            "clean": "系统清理",
            "cleanFile": "未发现威胁",
            "cleanNow": "一键清理",
            "cleanSub": "扫描临时文件、缓存和回收站，确认后再删除。",
            "cleanup": "系统清理",
            "confirm": "确认并进入",
            "cores": "核心数",
            "cpu": "处理器",
            "cpuLoad": "CPU 占用",
            "cpuSchedule": "CPU 调度",
            "cpuTemp": "CPU 温度",
            "dark": "深色模式",
            "discrete": "独显",
            "disk": "磁盘",
            "doClean": "确认清理",
            "empty": "暂无数据",
            "external": "外部工具",
            "floatingWindow": "悬浮窗监控",
            "freeGb": "GB 可用",
            "glass": "液态玻璃",
            "gpu": "显卡",
            "gpuTemp": "显卡温度",
            "graphicsMode": "显卡模式",
            "hasUpdate": "发现新版本",
            "hw": "硬件检测",
            "hwSub": "CPU、内存、显卡、磁盘与温度，一次读全。",
            "infected": "发现威胁",
            "installRec": "推荐安装位置",
            "integrated": "核显",
            "items": "项",
            "language": "语言",
            "launched": "已启动",
            "light": "浅色模式",
            "load": "负载",
            "loading": "正在读取…",
            "mem": "内存",
            "memory": "内存",
            "noUpdate": "已是最新版本",
            "notScanned": "尚未扫描",
            "open": "打开",
            "particles": "粒子特效",
            "path": "扫描路径",
            "pathHint": "文件或目录路径",
            "pickTheme": "请选择界面主题",
            "preview": "预演（不删除）",
            "ready": "就绪",
            "recommendedGpu": "推荐显卡",
            "refresh": "刷新",
            "remove": "移除",
            "runtime": "运行状态",
            "runtimeFix": "运行库补全",
            "scan": "病毒查杀",
            "scanNow": "开始扫描",
            "scanSub": "内置 YARA-X 引擎，可扫描单个文件或目录。",
            "scanning": "正在扫描…",
            "settings": "设置",
            "settingsSub": "主题、语言与运行状态。",
            "shredderHint": "文件粉碎机需要选择具体文件，请在完整版主界面使用。",
            "smart": "智能（白天浅色，夜间深色）",
            "startScan": "开始扫描",
            "system": "跟随系统",
            "temp": "温度",
            "theme": "主题",
            "threads": "多线程",
            "toolActivityDesc": "进程、CPU 与内存占用",
            "toolActivityTitle": "活动监视器",
            "toolArrow": "可逆，再点一次恢复",
            "toolArrowTitle": "去除快捷方式小箭头",
            "toolAutorun": "查看和管理开机启动的程序",
            "toolAutorunTitle": "启动项管理",
            "toolDisk": "哪些目录最占地方",
            "toolDiskTitle": "磁盘分析",
            "toolDiskUtilDesc": "磁盘、宗卷与急救",
            "toolDiskUtilTitle": "磁盘工具",
            "toolExt": "可逆，再点一次隐藏",
            "toolExtTitle": "显示文件后缀",
            "toolLoginDesc": "管理开机启动项",
            "toolLoginTitle": "登录项",
            "toolNetwork": "测连通性、看端口占用",
            "toolNetworkSettingsDesc": "网络状态与代理",
            "toolNetworkSettingsTitle": "网络设置",
            "toolNetworkTitle": "网络诊断",
            "toolProcesses": "看谁在吃 CPU 和内存",
            "toolProcessesTitle": "进程管理",
            "toolRegistry": "清无效项，动手前先备份",
            "toolRegistryTitle": "注册表清理",
            "toolRuntimes": "查 VC++ / DirectX 缺什么，一键补齐",
            "toolRuntimesTitle": "运行库补全",
            "toolSelf": "检查本机环境是否完整",
            "toolSelfTitle": "环境自检",
            "toolShredder": "先解除占用，再三遍覆写",
            "toolShredderTitle": "文件粉碎机",
            "toolStorageDesc": "查看空间占用",
            "toolStorageTitle": "存储空间",
            "tools": "工具合集",
            "toolsSub": "系统维护常用工具，直接调起本机能力。",
            "total": "可清理",
            "update": "检查更新",
            "usbCheck": "U 盘安全检测",
            "welcome": "欢迎使用 QW 安全电脑管家",
            "whitelist": "白名单",
            "wip": "开发中",
        ],
        "hant": [
            "add": "添加",
            "app": "QW 安全電腦管家",
            "auto": "自動",
            "autostart": "開機自啓動",
            "blur": "實時模糊",
            "builtin": "內置引擎",
            "checkUpdate": "立即檢查",
            "clean": "系統清理",
            "cleanFile": "未發現威脅",
            "cleanNow": "一鍵清理",
            "cleanSub": "掃描臨時文件、緩存和回收站，確認後再刪除。",
            "cleanup": "系統清理",
            "confirm": "確認並進入",
            "cores": "核心數",
            "cpu": "處理器",
            "cpuLoad": "CPU 佔用",
            "cpuSchedule": "CPU 調度",
            "cpuTemp": "CPU 溫度",
            "dark": "深色模式",
            "discrete": "獨顯",
            "disk": "磁盤",
            "doClean": "確認清理",
            "empty": "暫無數據",
            "external": "外部工具",
            "floatingWindow": "懸浮窗監控",
            "freeGb": "GB 可用",
            "glass": "液態玻璃",
            "gpu": "顯卡",
            "gpuTemp": "顯卡溫度",
            "graphicsMode": "顯卡模式",
            "hasUpdate": "發現新版本",
            "hw": "硬件檢測",
            "hwSub": "CPU、內存、顯卡、磁盤與溫度，一次讀全。",
            "infected": "發現威脅",
            "installRec": "推薦安裝位置",
            "integrated": "核顯",
            "items": "項",
            "language": "語言",
            "launched": "已啓動",
            "light": "淺色模式",
            "load": "負載",
            "loading": "正在讀取…",
            "mem": "內存",
            "memory": "內存",
            "noUpdate": "已是最新版本",
            "notScanned": "尚未掃描",
            "open": "打開",
            "particles": "粒子特效",
            "path": "掃描路徑",
            "pathHint": "文件或目錄路徑",
            "pickTheme": "請選擇界面主題",
            "preview": "預演（不刪除）",
            "ready": "就緒",
            "recommendedGpu": "推薦顯卡",
            "refresh": "刷新",
            "remove": "移除",
            "runtime": "運行狀態",
            "runtimeFix": "運行庫補全",
            "scan": "病毒查殺",
            "scanNow": "開始掃描",
            "scanSub": "內置 YARA-X 引擎，可掃描單個文件或目錄。",
            "scanning": "正在掃描…",
            "settings": "設置",
            "settingsSub": "主題、語言與運行狀態。",
            "shredderHint": "文件粉碎機需要選擇具體文件，請在完整版主界面使用。",
            "smart": "智能（白天淺色，夜間深色）",
            "startScan": "開始掃描",
            "system": "跟隨系統",
            "temp": "溫度",
            "theme": "主題",
            "threads": "多線程",
            "toolActivityDesc": "進程、CPU 與內存佔用",
            "toolActivityTitle": "活動監視器",
            "toolArrow": "可逆，再點一次恢復",
            "toolArrowTitle": "去除快捷方式小箭頭",
            "toolAutorun": "查看和管理開機啓動的程序",
            "toolAutorunTitle": "啓動項管理",
            "toolDisk": "哪些目錄最佔地方",
            "toolDiskTitle": "磁盤分析",
            "toolDiskUtilDesc": "磁盤、宗卷與急救",
            "toolDiskUtilTitle": "磁盤工具",
            "toolExt": "可逆，再點一次隱藏",
            "toolExtTitle": "顯示文件後綴",
            "toolLoginDesc": "管理開機啓動項",
            "toolLoginTitle": "登錄項",
            "toolNetwork": "測連通性、看端口占用",
            "toolNetworkSettingsDesc": "網絡狀態與代理",
            "toolNetworkSettingsTitle": "網絡設置",
            "toolNetworkTitle": "網絡診斷",
            "toolProcesses": "看誰在喫 CPU 和內存",
            "toolProcessesTitle": "進程管理",
            "toolRegistry": "清無效項，動手前先備份",
            "toolRegistryTitle": "註冊表清理",
            "toolRuntimes": "查 VC++ / DirectX 缺什麼，一鍵補齊",
            "toolRuntimesTitle": "運行庫補全",
            "toolSelf": "檢查本機環境是否完整",
            "toolSelfTitle": "環境自檢",
            "toolShredder": "先解除佔用，再三遍覆寫",
            "toolShredderTitle": "文件粉碎機",
            "toolStorageDesc": "查看空間佔用",
            "toolStorageTitle": "存儲空間",
            "tools": "工具合集",
            "toolsSub": "系統維護常用工具，直接調起本機能力。",
            "total": "可清理",
            "update": "檢查更新",
            "usbCheck": "U 盤安全檢測",
            "welcome": "歡迎使用 QW 安全電腦管家",
            "whitelist": "白名單",
            "wip": "開發中",
        ],
        "en": [
            "add": "Add",
            "app": "QW PC Security Suite",
            "auto": "Auto",
            "autostart": "Run at startup",
            "blur": "Live blur",
            "builtin": "Built-in engines",
            "checkUpdate": "Check now",
            "clean": "Cleanup",
            "cleanFile": "No threat found",
            "cleanNow": "Clean now",
            "cleanSub": "Scan temp files, caches and trash; delete after confirmation.",
            "cleanup": "Cleanup",
            "confirm": "Continue",
            "cores": "Cores",
            "cpu": "CPU",
            "cpuLoad": "CPU load",
            "cpuSchedule": "CPU scheduling",
            "cpuTemp": "CPU temp",
            "dark": "Dark",
            "discrete": "Discrete",
            "disk": "Disk",
            "doClean": "Clean selected",
            "empty": "Nothing to show",
            "external": "External tools",
            "floatingWindow": "Floating monitor",
            "freeGb": "GB free",
            "glass": "Liquid glass",
            "gpu": "GPU",
            "gpuTemp": "GPU temp",
            "graphicsMode": "Graphics mode",
            "hasUpdate": "New version found",
            "hw": "Hardware",
            "hwSub": "CPU, memory, GPU, disks and temperatures in one view.",
            "infected": "Threat found",
            "installRec": "Recommended install path",
            "integrated": "Integrated",
            "items": "items",
            "language": "Language",
            "launched": "Launched",
            "light": "Light",
            "load": "Load",
            "loading": "Loading…",
            "mem": "Memory",
            "memory": "Memory",
            "noUpdate": "Already up to date",
            "notScanned": "Not scanned",
            "open": "Open",
            "particles": "Particles",
            "path": "Target path",
            "pathHint": "File or folder path",
            "pickTheme": "Choose a theme",
            "preview": "Preview (dry run)",
            "ready": "Ready",
            "recommendedGpu": "Recommended GPU",
            "refresh": "Refresh",
            "remove": "Remove",
            "runtime": "Runtime",
            "runtimeFix": "Runtime check",
            "scan": "Antivirus",
            "scanNow": "Scan now",
            "scanSub": "Built-in YARA-X engine scans a file or folder.",
            "scanning": "Scanning…",
            "settings": "Settings",
            "settingsSub": "Theme, language and runtime.",
            "shredderHint": "File shredder needs a specific file; use it in the full app.",
            "smart": "Smart (light by day, dark at night)",
            "startScan": "Start scan",
            "system": "Follow system",
            "temp": "Temp",
            "theme": "Theme",
            "threads": "Threads",
            "toolActivityDesc": "Processes, CPU and memory usage",
            "toolActivityTitle": "Activity Monitor",
            "toolArrow": "Reversible; click again to restore",
            "toolArrowTitle": "Shortcut arrows",
            "toolAutorun": "View and manage startup apps",
            "toolAutorunTitle": "Startup apps",
            "toolDisk": "See which folders use the most space",
            "toolDiskTitle": "Disk usage",
            "toolDiskUtilDesc": "Disks, volumes and First Aid",
            "toolDiskUtilTitle": "Disk Utility",
            "toolExt": "Reversible; click again to hide",
            "toolExtTitle": "File extensions",
            "toolLoginDesc": "Manage startup items",
            "toolLoginTitle": "Login items",
            "toolNetwork": "Test connectivity and port usage",
            "toolNetworkSettingsDesc": "Network status and proxy",
            "toolNetworkSettingsTitle": "Network",
            "toolNetworkTitle": "Network",
            "toolProcesses": "See what is using CPU and memory",
            "toolProcessesTitle": "Processes",
            "toolRegistry": "Clean invalid entries; back up first",
            "toolRegistryTitle": "Registry",
            "toolRuntimes": "Check missing VC++ / DirectX and install",
            "toolRuntimesTitle": "Runtimes",
            "toolSelf": "Check whether the local environment is complete",
            "toolSelfTitle": "Self check",
            "toolShredder": "Release locks, then overwrite three times",
            "toolShredderTitle": "File shredder",
            "toolStorageDesc": "View space usage",
            "toolStorageTitle": "Storage",
            "tools": "Tools",
            "toolsSub": "Common maintenance tools that call native capabilities.",
            "total": "Reclaimable",
            "update": "Check updates",
            "usbCheck": "USB safety check",
            "welcome": "Welcome to QW PC Security Suite",
            "whitelist": "Whitelist",
            "wip": "Coming soon",
        ],
        "ja": [
            "add": "追加",
            "app": "QW PC セキュリティスイート",
            "auto": "自動",
            "autostart": "スタートアップ",
            "blur": "リアルタイムぼかし",
            "builtin": "内蔵エンジン",
            "checkUpdate": "今すぐ確認",
            "clean": "クリーンアップ",
            "cleanFile": "脅威なし",
            "cleanNow": "今すぐ削除",
            "cleanSub": "一時ファイル、キャッシュ、ゴミ箱をスキャンし、確認後に削除。",
            "cleanup": "クリーンアップ",
            "confirm": "続行",
            "cores": "コア数",
            "cpu": "CPU",
            "cpuLoad": "CPU 使用率",
            "cpuSchedule": "CPU スケジューリング",
            "cpuTemp": "CPU 温度",
            "dark": "ダーク",
            "discrete": "専用",
            "disk": "ディスク",
            "doClean": "選択項目を削除",
            "empty": "データなし",
            "external": "外部ツール",
            "floatingWindow": "フローティング監視",
            "freeGb": "GB 空き",
            "glass": "リキッドグラス",
            "gpu": "GPU",
            "gpuTemp": "GPU 温度",
            "graphicsMode": "グラフィックモード",
            "hasUpdate": "新しいバージョンがあります",
            "hw": "ハードウェア",
            "hwSub": "CPU、メモリ、GPU、ディスク、温度を一括表示。",
            "infected": "脅威を検出",
            "installRec": "推奨インストール先",
            "integrated": "内蔵",
            "items": "項目",
            "language": "言語",
            "launched": "起動しました",
            "light": "ライト",
            "load": "負荷",
            "loading": "読み込み中…",
            "mem": "メモリ",
            "memory": "メモリ",
            "noUpdate": "最新版です",
            "notScanned": "未スキャン",
            "open": "開く",
            "particles": "パーティクル",
            "path": "対象パス",
            "pathHint": "ファイルまたはフォルダーのパス",
            "pickTheme": "テーマを選択",
            "preview": "プレビュー（削除なし）",
            "ready": "準備完了",
            "recommendedGpu": "推奨 GPU",
            "refresh": "更新",
            "remove": "削除",
            "runtime": "実行状態",
            "runtimeFix": "ランタイム補完",
            "scan": "ウイルス対策",
            "scanNow": "スキャン開始",
            "scanSub": "内蔵 YARA-X でファイルやフォルダーを検査。",
            "scanning": "スキャン中…",
            "settings": "設定",
            "settingsSub": "テーマ、言語、実行状態。",
            "shredderHint": "ファイルシュレッダーは具体的なファイルを選択してください。フル版で使用します。",
            "smart": "スマート（昼はライト、夜はダーク）",
            "startScan": "スキャン開始",
            "system": "システムに従う",
            "temp": "温度",
            "theme": "テーマ",
            "threads": "マルチスレッド",
            "toolActivityDesc": "プロセス、CPU、メモリ使用状況",
            "toolActivityTitle": "アクティビティモニタ",
            "toolArrow": "元に戻せます。もう一度クリックで復元",
            "toolArrowTitle": "ショートカット矢印を削除",
            "toolAutorun": "スタートアップアプリを表示・管理",
            "toolAutorunTitle": "スタートアップ管理",
            "toolDisk": "容量を最も使うフォルダーを確認",
            "toolDiskTitle": "ディスク分析",
            "toolDiskUtilDesc": "ディスク、ボリューム、応急処置",
            "toolDiskUtilTitle": "ディスクユーティリティ",
            "toolExt": "元に戻せます。もう一度クリックで非表示",
            "toolExtTitle": "ファイル拡張子を表示",
            "toolLoginDesc": "起動項目を管理",
            "toolLoginTitle": "ログイン項目",
            "toolNetwork": "接続テストとポート使用状況",
            "toolNetworkSettingsDesc": "ネットワーク状態とプロキシ",
            "toolNetworkSettingsTitle": "ネットワーク",
            "toolNetworkTitle": "ネットワーク診断",
            "toolProcesses": "CPU とメモリの使用状況を確認",
            "toolProcessesTitle": "プロセス管理",
            "toolRegistry": "無効な項目を整理。実行前にバックアップ",
            "toolRegistryTitle": "レジストリ整理",
            "toolRuntimes": "VC++ / DirectX の不足を確認して一括補完",
            "toolRuntimesTitle": "ランタイム補完",
            "toolSelf": "本機環境が完全か確認",
            "toolSelfTitle": "環境セルフチェック",
            "toolShredder": "ロックを解除してから3回上書き",
            "toolShredderTitle": "ファイルシュレッダー",
            "toolStorageDesc": "使用容量を確認",
            "toolStorageTitle": "ストレージ",
            "tools": "ツール",
            "toolsSub": "システム保守の定番ツールを直接起動。",
            "total": "削除可能",
            "update": "アップデート確認",
            "usbCheck": "USB 安全チェック",
            "welcome": "QW PC セキュリティスイートへようこそ",
            "whitelist": "ホワイトリスト",
            "wip": "開発中",
        ],
        "ko": [
            "add": "추가",
            "app": "QW PC 보안 관리자",
            "auto": "자동",
            "autostart": "시작 프로그램",
            "blur": "실시간 흐림",
            "builtin": "내장 엔진",
            "checkUpdate": "지금 확인",
            "clean": "시스템 정리",
            "cleanFile": "위협 없음",
            "cleanNow": "지금 정리",
            "cleanSub": "임시 파일, 캐시, 휴지통을 검사한 뒤 확인 후 삭제합니다.",
            "cleanup": "시스템 정리",
            "confirm": "계속",
            "cores": "코어 수",
            "cpu": "CPU",
            "cpuLoad": "CPU 사용률",
            "cpuSchedule": "CPU 스케줄링",
            "cpuTemp": "CPU 온도",
            "dark": "다크",
            "discrete": "외장",
            "disk": "디스크",
            "doClean": "선택 항목 정리",
            "empty": "데이터 없음",
            "external": "외부 도구",
            "floatingWindow": "플로팅 모니터",
            "freeGb": "GB 사용 가능",
            "glass": "리퀴드 글래스",
            "gpu": "GPU",
            "gpuTemp": "GPU 온도",
            "graphicsMode": "그래픽 모드",
            "hasUpdate": "새 버전 발견",
            "hw": "하드웨어",
            "hwSub": "CPU, 메모리, GPU, 디스크, 온도를 한 번에 표시.",
            "infected": "위협 발견",
            "installRec": "권장 설치 위치",
            "integrated": "내장",
            "items": "항목",
            "language": "언어",
            "launched": "실행됨",
            "light": "라이트",
            "load": "부하",
            "loading": "읽는 중…",
            "mem": "메모리",
            "memory": "메모리",
            "noUpdate": "최신 버전입니다",
            "notScanned": "검사 전",
            "open": "열기",
            "particles": "파티클 효과",
            "path": "검사 경로",
            "pathHint": "파일 또는 폴더 경로",
            "pickTheme": "테마 선택",
            "preview": "미리보기(삭제 안 함)",
            "ready": "준비",
            "recommendedGpu": "권장 GPU",
            "refresh": "새로고침",
            "remove": "제거",
            "runtime": "실행 상태",
            "runtimeFix": "런타임 보완",
            "scan": "바이러스 검사",
            "scanNow": "검사 시작",
            "scanSub": "내장 YARA-X로 파일 또는 폴더를 검사.",
            "scanning": "검사 중…",
            "settings": "설정",
            "settingsSub": "테마, 언어, 실행 상태.",
            "shredderHint": "파일 분쇄기는 특정 파일을 선택해야 하며 전체 버전에서 사용하세요.",
            "smart": "스마트(낮에는 라이트, 밤에는 다크)",
            "startScan": "검사 시작",
            "system": "시스템 설정 따르기",
            "temp": "온도",
            "theme": "테마",
            "threads": "멀티스레드",
            "toolActivityDesc": "프로세스, CPU 및 메모리 사용량",
            "toolActivityTitle": "활성 상태 보기",
            "toolArrow": "되돌릴 수 있습니다. 다시 클릭하면 복원",
            "toolArrowTitle": "바로가기 화살표 제거",
            "toolAutorun": "시작 프로그램 보기 및 관리",
            "toolAutorunTitle": "시작 프로그램 관리",
            "toolDisk": "용량을 가장 많이 차지하는 폴더 확인",
            "toolDiskTitle": "디스크 분석",
            "toolDiskUtilDesc": "디스크, 볼륨 및 응급 처치",
            "toolDiskUtilTitle": "디스크 유틸리티",
            "toolExt": "되돌릴 수 있습니다. 다시 클릭하면 숨김",
            "toolExtTitle": "파일 확장자 표시",
            "toolLoginDesc": "시작 항목 관리",
            "toolLoginTitle": "로그인 항목",
            "toolNetwork": "연결 테스트 및 포트 사용 확인",
            "toolNetworkSettingsDesc": "네트워크 상태 및 프록시",
            "toolNetworkSettingsTitle": "네트워크",
            "toolNetworkTitle": "네트워크 진단",
            "toolProcesses": "CPU와 메모리를 사용하는 항목 확인",
            "toolProcessesTitle": "프로세스 관리",
            "toolRegistry": "잘못된 항목 정리, 실행 전 백업",
            "toolRegistryTitle": "레지스트리 정리",
            "toolRuntimes": "VC++ / DirectX 누락 확인 및 일괄 설치",
            "toolRuntimesTitle": "런타임 보완",
            "toolSelf": "로컬 환경이 완전한지 확인",
            "toolSelfTitle": "환경 자체 점검",
            "toolShredder": "잠금 해제 후 3회 덮어쓰기",
            "toolShredderTitle": "파일 분쇄기",
            "toolStorageDesc": "공간 사용량 확인",
            "toolStorageTitle": "저장 공간",
            "tools": "도구 모음",
            "toolsSub": "시스템 관리 도구를 바로 실행.",
            "total": "정리 가능",
            "update": "업데이트 확인",
            "usbCheck": "USB 안전 검사",
            "welcome": "QW PC 보안 관리자에 오신 것을 환영합니다",
            "whitelist": "화이트리스트",
            "wip": "개발 중",
        ],
    ]

    func t(_ key: String) -> String {
        if let value = dict[lang]?[key], !value.isEmpty { return value }
        return dict["zh"]?[key] ?? key
    }

    func bootstrap() {
        refreshHardware()
        refreshRuntime()
    }

    func refreshHardware() {
        hardwareStatus = t("loading")
        Task {
            let r = await Task.detached(priority: .userInitiated) {
                Core.call { get_hardware_info($0, $1) }
            }.value
            hardwareStatus = r.message
            let d = Core.data(r)
            var rows: [InfoItem] = []
            func add(_ k: String, _ v: Any?) {
                let text = v.map { "\($0)" } ?? "-"
                rows.append(InfoItem(key: k, value: text == "<null>" ? "-" : text))
            }
            add(t("cpu"), d["cpu_name"])
            add(t("cores"), d["cpu_cores"])
            add(t("cpuLoad"), (d["cpu_load"].map { "\($0) %" }))
            add(t("memory"), "\(d["mem_used_gb"] ?? "-") / \(d["mem_total_gb"] ?? "-") GB")
            add(t("cpuTemp"), d["cpu_temp"])
            add(t("gpuTemp"), d["gpu_temp"])
            if let gpus = d["gpus"] as? [Any], !gpus.isEmpty { add(t("gpu"), gpus.map { "\($0)" }.joined(separator: " / ")) }
            if let disks = d["disks"] as? [[String: Any]] {
                for disk in disks {
                    add(disk["name"] as? String ?? t("disk"), "\(disk["free_gb"] ?? "-") \(t("freeGb")) / \(disk["total_gb"] ?? "-") GB")
                }
            }
            hardware = rows
        }
    }

    func scanCleanup() {
        cleanBusy = true
        cleanStatus = t("scanning")
        Task {
            let r = await Task.detached(priority: .userInitiated) {
                Core.call { cleanup_scan_mode("quick", "", $0, $1) }
            }.value
            cleanBusy = false
            cleanStatus = r.message
            let d = Core.data(r)
            let items = d["items"] as? [[String: Any]] ?? []
            cleanPaths = items.compactMap { $0["path"] as? String }
            let total = items.reduce(Int64(0)) { $0 + (($1["size_bytes"] as? NSNumber)?.int64Value ?? 0) }
            let itemsLabel = t("items")
            cleanStatus = "\(r.message) · \(items.count) \(itemsLabel) · \(ByteCountFormatter.string(fromByteCount: total, countStyle: .file))"
        }
    }

    func clean() {
        guard !cleanPaths.isEmpty else { return }
        cleanBusy = true
        let paths = cleanPaths
        Task {
            let req = (try? JSONSerialization.data(withJSONObject: ["paths": paths, "dry_run": false]))
                .flatMap { String(data: $0, encoding: .utf8) } ?? "{\"paths\":[],\"dry_run\":false}"
            let r = await Task.detached(priority: .userInitiated) {
                Core.call { execute_cleanup(req, $0, $1) }
            }.value
            cleanBusy = false
            cleanStatus = r.message
            if r.ok { cleanPaths = [] }
        }
    }

    func scanVirus() {
        scanBusy = true
        scanStatus = t("scanning")
        let target = scanPath
        Task {
            let r = await Task.detached(priority: .userInitiated) {
                Core.call { scan_file("builtin", target, $0, $1) }
            }.value
            scanBusy = false
            let d = Core.data(r)
            if r.ok {
                scanStatus = (d["infected"] as? Bool) == true ? t("infected") : t("cleanFile")
            } else {
                scanStatus = r.message
            }
        }
    }

    func refreshRuntime() {
        Task {
            let r = await Task.detached(priority: .utility) {
                Core.call { runtime_status($0, $1) }
            }.value
            runtime = r.ok ? r.message : r.message
        }
    }

    func runTool(_ id: String) {
        let ws = NSWorkspace.shared
        switch id {
        case "activity":
            ws.open(URL(fileURLWithPath: "/System/Applications/Utilities/Activity Monitor.app"))
        case "disk":
            ws.open(URL(fileURLWithPath: "/System/Applications/Utilities/Disk Utility.app"))
        case "network":
            ws.open(URL(string: "x-apple.systempreferences:com.apple.Network-Settings.extension")!)
        case "storage":
            ws.open(URL(string: "x-apple.systempreferences:com.apple.settings.Storage")!)
        case "login":
            ws.open(URL(string: "x-apple.systempreferences:com.apple.LoginItems-Settings.extension")!)
        case "selfcheck":
            Task {
                let r = await Task.detached { Core.call { env_check($0, $1) } }.value
                toolMessage = r.message
            }
        case "shredder":
            toolMessage = "文件粉碎机需要选择具体文件，请在完整版主界面使用。"
        default:
            ws.open(URL(string: "x-apple.systempreferences:com.apple.settings.PrivacySecurity")!)
        }
    }
}

// MARK: - UI

enum Page: String, CaseIterable, Identifiable {
    case hardware = "hw"
    case cleanup
    case scan
    case tools
    case settings
    var id: String { rawValue }
}

struct ContentView: View {
    @StateObject private var model = AppModel()
    @State private var page: Page? = .hardware

    var body: some View {
        NavigationSplitView {
            List(Page.allCases, selection: $page) { p in
                Label(model.t(p.rawValue), systemImage: icon(p))
                    .tag(p)
            }
            .navigationTitle(model.t("app"))
            .listStyle(.sidebar)
            .frame(minWidth: 210)
        } detail: {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    switch page ?? .hardware {
                    case .hardware: HardwareView(model: model)
                    case .cleanup: CleanupView(model: model)
                    case .scan: ScanView(model: model)
                    case .tools: ToolsView(model: model)
                    case .settings: SettingsView(model: model)
                    }
                }
                .padding(26)
                .frame(maxWidth: 980, alignment: .leading)
            }
            .background(Color(nsColor: .windowBackgroundColor))
        }
        .frame(minWidth: 940, minHeight: 620)
        .task { model.bootstrap() }
        .preferredColorScheme(model.darkMode == nil ? nil : (model.darkMode! ? .dark : .light))
    }

    private func icon(_ p: Page) -> String {
        switch p {
        case .hardware: return "cpu"
        case .cleanup: return "trash"
        case .scan: return "shield.lefthalf.filled"
        case .tools: return "wrench.and.screwdriver"
        case .settings: return "gearshape"
        }
    }
}

struct PageTitle: View {
    let title: String
    let subtitle: String
    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(.system(size: 28, weight: .semibold))
            Text(subtitle).font(.callout).foregroundStyle(.secondary)
        }
    }
}

struct Card<Content: View>: View {
    let content: Content
    init(@ViewBuilder content: () -> Content) { self.content = content() }
    var body: some View {
        content
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).stroke(.quaternary))
    }
}

struct HardwareView: View {
    @ObservedObject var model: AppModel
    var body: some View {
        PageTitle(title: model.t("hw"), subtitle: model.t("hwSub"))
        Card {
            VStack(alignment: .leading, spacing: 6) {
                if model.hardware.isEmpty {
                    HStack(spacing: 8) { ProgressView().controlSize(.small); Text(model.hardwareStatus.isEmpty ? model.t("loading") : model.hardwareStatus) }
                } else {
                    Text(model.hardwareStatus).font(.caption).foregroundStyle(.secondary)
                    ForEach(model.hardware) { item in
                        HStack(alignment: .top) {
                            Text(item.key).foregroundStyle(.secondary).frame(width: 110, alignment: .leading)
                            Text(item.value).textSelection(.enabled)
                        }
                        .font(.system(size: 13))
                    }
                }
            }
        }
    }
}

struct CleanupView: View {
    @ObservedObject var model: AppModel
    var body: some View {
        PageTitle(title: model.t("cleanup"), subtitle: model.t("cleanSub"))
        Card {
            HStack(spacing: 10) {
                Button(model.t("scanNow")) { model.scanCleanup() }.disabled(model.cleanBusy)
                Button(model.t("cleanNow")) { model.clean() }.disabled(model.cleanBusy || model.cleanPaths.isEmpty)
                if model.cleanBusy { ProgressView().controlSize(.small) }
            }
            Text(model.cleanStatus.isEmpty ? model.t("notScanned") : model.cleanStatus)
                .font(.callout).foregroundStyle(.secondary).padding(.top, 4)
        }
    }
}

struct ScanView: View {
    @ObservedObject var model: AppModel
    var body: some View {
        PageTitle(title: model.t("scan"), subtitle: model.t("scanSub"))
        Card {
            TextField(model.t("path"), text: $model.scanPath).textFieldStyle(.roundedBorder)
            HStack(spacing: 10) {
                Button(model.t("startScan")) { model.scanVirus() }.disabled(model.scanBusy)
                if model.scanBusy { ProgressView().controlSize(.small) }
                Text(model.scanStatus.isEmpty ? model.t("ready") : model.scanStatus).foregroundStyle(.secondary)
            }
        }
    }
}

struct ToolsView: View {
    @ObservedObject var model: AppModel
    var body: some View {
        PageTitle(title: model.t("tools"), subtitle: model.t("toolsSub"))
        VStack(spacing: 8) {
            ForEach(model.tools) { tool in
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(model.t(tool.titleKey)).font(.headline)
                        Text(model.t(tool.descKey)).font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button(model.t("open")) { model.runTool(tool.id) }
                }
                .padding(14)
                .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            }
        }
        if !model.toolMessage.isEmpty { Text(model.toolMessage).font(.callout).foregroundStyle(.secondary) }
    }
}

struct SettingsView: View {
    @ObservedObject var model: AppModel
    var body: some View {
        PageTitle(title: model.t("settings"), subtitle: model.t("settingsSub"))
        Card {
            Text(model.t("language")).font(.headline)
            Picker("", selection: $model.lang) {
                Text("简体中文").tag("zh")
                Text("繁體中文").tag("hant")
                Text("English").tag("en")
                Text("日本語").tag("ja")
                Text("한국어").tag("ko")
            }
            .pickerStyle(.segmented)
            .onChange(of: model.lang) { _, _ in model.refreshHardware() }
        }
        Card {
            Text(model.t("theme")).font(.headline)
            HStack {
                Button(model.t("light")) { model.darkMode = false }
                Button(model.t("dark")) { model.darkMode = true }
                Button(model.t("system")) { model.darkMode = nil }
            }
        }
        Card {
            Text(model.t("runtime")).font(.headline)
            Text(model.runtime.isEmpty ? model.t("loading") : model.runtime).font(.callout).foregroundStyle(.secondary)
        }
    }
}

@main
struct QWGuardApp: App {
    var body: some Scene {
        WindowGroup("QWGuard 1.2.0") { ContentView() }
            .windowStyle(.hiddenTitleBar)
    }
}
