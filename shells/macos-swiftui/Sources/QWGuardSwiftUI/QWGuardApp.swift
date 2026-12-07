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
        "zh": ["app": "QW 安全电脑管家", "hw": "硬件检测", "cleanup": "系统清理", "scan": "病毒查杀", "tools": "工具合集", "settings": "设置", "loading": "正在读取…", "scanNow": "开始扫描", "cleanNow": "一键清理", "notScanned": "尚未扫描", "scanning": "正在扫描…", "startScan": "开始扫描", "ready": "就绪", "open": "打开", "language": "语言", "theme": "主题", "light": "浅色", "dark": "深色", "system": "跟随系统", "runtime": "运行状态", "hwSub": "CPU、内存、显卡、磁盘与温度，一次读全。", "cleanSub": "扫描临时文件、缓存和回收站，确认后再删除。", "scanSub": "内置 YARA-X 引擎，可扫描单个文件或目录。", "toolsSub": "系统维护常用工具，直接调起本机能力。", "settingsSub": "主题、语言与运行状态。"],
        "en": ["app": "QW Security Manager", "hw": "Hardware", "cleanup": "Cleanup", "scan": "Virus scan", "tools": "Tools", "settings": "Settings", "loading": "Loading…", "scanNow": "Scan", "cleanNow": "Clean", "notScanned": "Not scanned", "scanning": "Scanning…", "startScan": "Start scan", "ready": "Ready", "open": "Open", "language": "Language", "theme": "Theme", "light": "Light", "dark": "Dark", "system": "System", "runtime": "Runtime", "hwSub": "CPU, memory, GPU, disks and temperatures in one view.", "cleanSub": "Scan caches, temp files and trash before deleting.", "scanSub": "Built-in YARA-X engine scans a file or folder.", "toolsSub": "Open native maintenance tools directly.", "settingsSub": "Theme, language and runtime."],
        "ja": ["app": "QW セキュリティ", "hw": "ハードウェア", "cleanup": "クリーニング", "scan": "ウイルススキャン", "tools": "ツール", "settings": "設定", "loading": "読み込み中…", "scanNow": "スキャン", "cleanNow": "削除", "notScanned": "未スキャン", "scanning": "スキャン中…", "startScan": "開始", "ready": "準備完了", "open": "開く", "language": "言語", "theme": "テーマ", "light": "ライト", "dark": "ダーク", "system": "システム", "runtime": "実行状態", "hwSub": "CPU、メモリ、GPU、ディスク、温度を一括表示。", "cleanSub": "一時ファイルとキャッシュを確認して削除。", "scanSub": "内蔵 YARA-X でファイルやフォルダを検査。", "toolsSub": "保守ツールを直接起動。", "settingsSub": "テーマ、言語、実行状態。"],
        "ko": ["app": "QW 보안 관리자", "hw": "하드웨어", "cleanup": "정리", "scan": "바이러스 검사", "tools": "도구", "settings": "설정", "loading": "읽는 중…", "scanNow": "검사", "cleanNow": "정리", "notScanned": "검사 전", "scanning": "검사 중…", "startScan": "검사 시작", "ready": "준비", "open": "열기", "language": "언어", "theme": "테마", "light": "라이트", "dark": "다크", "system": "시스템", "runtime": "실행 상태", "hwSub": "CPU, 메모리, GPU, 디스크와 온도를 한 번에.", "cleanSub": "임시 파일과 캐시를 확인 후 삭제.", "scanSub": "내장 YARA-X로 파일과 폴더를 검사.", "toolsSub": "시스템 관리 도구를 바로 실행.", "settingsSub": "테마, 언어, 실행 상태."]
    ]

    func t(_ key: String) -> String {
        if lang == "hant" {
            let s = dict["zh"]?[key] ?? key
            return s
        }
        return dict[lang]?[key] ?? dict["zh"]?[key] ?? key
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
            add("CPU", d["cpu_name"])
            add("Cores", d["cpu_cores"])
            add("CPU", (d["cpu_load"].map { "\($0) %" }))
            add("Memory", "\(d["mem_used_gb"] ?? "-") / \(d["mem_total_gb"] ?? "-") GB")
            add("CPU °C", d["cpu_temp"])
            add("GPU °C", d["gpu_temp"])
            if let gpus = d["gpus"] as? [Any], !gpus.isEmpty { add("GPU", gpus.map { "\($0)" }.joined(separator: " / ")) }
            if let disks = d["disks"] as? [[String: Any]] {
                for disk in disks {
                    add(disk["name"] as? String ?? "Disk", "\(disk["free_gb"] ?? "-") GB free / \(disk["total_gb"] ?? "-") GB")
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
            cleanStatus = "\(r.message) · \(items.count) items · \(ByteCountFormatter.string(fromByteCount: total, countStyle: .file))"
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
                scanStatus = (d["infected"] as? Bool) == true ? "发现威胁" : "未发现威胁"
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
    case hardware, cleanup, scan, tools, settings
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
            TextField("Path", text: $model.scanPath).textFieldStyle(.roundedBorder)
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
                        Text(model.lang == "en" ? tool.titleEn : tool.titleZh).font(.headline)
                        Text(tool.desc).font(.caption).foregroundStyle(.secondary)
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
