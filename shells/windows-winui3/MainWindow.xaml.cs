using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.UI;

namespace QWGuard.WinUI;

public sealed partial class MainWindow : Window
{
    private readonly Dictionary<string, Button> _nav = new();
    private readonly Dictionary<string, Dictionary<string, string>> _dicts = new();
    private readonly Dictionary<char, char> _hant = new();
    private string _lang = "zh";
    private string _page = "hardware";
    private bool _langReady;
    private readonly List<string> _cleanPaths = new();

    private static readonly (string Id, string Zh, string En)[] NavItems =
    {
        ("hardware", "硬件检测", "Hardware"),
        ("cleanup", "系统清理", "Cleanup"),
        ("scan", "病毒查杀", "Virus scan"),
        ("tools", "工具合集", "Tools"),
        ("settings", "设置", "Settings")
    };

    private static readonly (string Id, string Zh, string En)[] ToolItems =
    {
        ("autorun", "启动项管理", "Startup apps"),
        ("processes", "进程管理", "Processes"),
        ("network", "网络诊断", "Network"),
        ("disk", "磁盘分析", "Disk usage"),
        ("shredder", "文件粉碎机", "File shredder"),
        ("registry", "注册表清理", "Registry"),
        ("shortcut_arrow", "去除快捷方式小箭头", "Shortcut arrows"),
        ("show_ext", "显示文件后缀", "File extensions"),
        ("selfcheck", "环境自检", "Self check"),
        ("runtimes", "运行库补全", "Runtimes")
    };

    public MainWindow()
    {
        InitializeComponent();
        ExtendsContentIntoTitleBar = true;
        SetTitleBar(TitleBarGrid);
        try { SystemBackdrop = new MicaBackdrop(); } catch { }

        LoadLanguage();
        BuildNav();
        BuildLanguageBox();
        SelectLanguage(DetectLanguage());
        ShowPage("hardware");
    }

    private static string DetectLanguage()
    {
        try
        {
            var name = System.Globalization.CultureInfo.CurrentUICulture.Name.ToLowerInvariant();
            if (name.StartsWith("ja")) return "ja";
            if (name.StartsWith("ko")) return "ko";
            if (name.StartsWith("zh"))
            {
                if (name.Contains("hant") || name.Contains("-tw") || name.Contains("-hk") || name.Contains("-mo"))
                    return "hant";
                return "zh";
            }
            if (name.StartsWith("en")) return "en";
        }
        catch { }
        return "zh";
    }

    private void LoadLanguage()
    {
        try
        {
            var path = Path.Combine(AppContext.BaseDirectory, "i18n.json");
            if (!File.Exists(path)) return;
            using var doc = JsonDocument.Parse(File.ReadAllText(path));
            if (doc.RootElement.TryGetProperty("dicts", out var dicts))
            {
                foreach (var lang in dicts.EnumerateObject())
                {
                    var map = new Dictionary<string, string>(StringComparer.Ordinal);
                    foreach (var kv in lang.Value.EnumerateObject())
                        map[kv.Name] = kv.Value.GetString() ?? "";
                    _dicts[lang.Name] = map;
                }
            }
            if (doc.RootElement.TryGetProperty("hant_char", out var hant))
            {
                foreach (var kv in hant.EnumerateObject())
                    if (kv.Name.Length > 0 && (kv.Value.GetString()?.Length ?? 0) > 0)
                        _hant[kv.Name[0]] = kv.Value.GetString()![0];
            }
        }
        catch { }
    }

    private string T(string key, string fallback)
    {
        if (_dicts.TryGetValue(_lang, out var map) && map.TryGetValue(key, out var value) && value.Length > 0)
            return value;
        if (_lang == "hant")
        {
            if (_dicts.TryGetValue("zh", out var zh) && zh.TryGetValue(key, out var zhValue) && zhValue.Length > 0)
                return ToHant(zhValue);
        }
        return fallback;
    }

    private string ToHant(string s)
    {
        if (_hant.Count == 0) return s;
        var sb = new StringBuilder(s.Length);
        foreach (var ch in s) sb.Append(_hant.TryGetValue(ch, out var t) ? t : ch);
        return sb.ToString();
    }

    private void BuildLanguageBox()
    {
        LangBox.Items.Clear();
        foreach (var (code, name) in new[]
        {
            ("zh", "简体中文"), ("hant", "繁體中文"), ("en", "English"),
            ("ja", "日本語"), ("ko", "한국어")
        })
            LangBox.Items.Add(new ComboBoxItem { Content = name, Tag = code });
        _langReady = true;
    }

    private void BuildNav()
    {
        NavPanel.Children.Clear();
        _nav.Clear();
        foreach (var item in NavItems)
        {
            var b = new Button
            {
                Tag = item.Id,
                HorizontalAlignment = HorizontalAlignment.Stretch,
                HorizontalContentAlignment = HorizontalAlignment.Left,
                Padding = new Thickness(14, 11, 14, 11),
                Background = new SolidColorBrush(Microsoft.UI.Colors.Transparent),
                CornerRadius = new CornerRadius(10)
            };
            b.Click += (_, _) => ShowPage((string)b.Tag);
            NavPanel.Children.Add(b);
            _nav[item.Id] = b;
        }
    }

    private void ApplyLanguage()
    {
        AppTitle.Text = T("app", "QW 安全电脑管家");
        foreach (var item in NavItems)
            if (_nav.TryGetValue(item.Id, out var b)) b.Content = T(item.Id == "hardware" ? "hw" : item.Id, item.Zh);
        if (_langReady)
        {
            for (var i = 0; i < LangBox.Items.Count; i++)
                if (LangBox.Items[i] is ComboBoxItem ci && (string?)ci.Tag == _lang)
                    LangBox.SelectedIndex = i;
        }
    }

    private void SelectLanguage(string code)
    {
        _lang = _dicts.ContainsKey(code) || code == "hant" ? code : "zh";
        ApplyLanguage();
        ShowPage(_page);
    }

    private void LangBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_langReady) return;
        if (LangBox.SelectedItem is ComboBoxItem ci && ci.Tag is string code && code != _lang)
            SelectLanguage(code);
    }

    private void ShowPage(string id)
    {
        _page = id;
        ApplyLanguage();
        ContentPanel.Children.Clear();
        foreach (var (key, b) in _nav)
            b.Background = key == id
                ? new SolidColorBrush(Color.FromArgb(34, 120, 170, 255))
                : new SolidColorBrush(Microsoft.UI.Colors.Transparent);

        switch (id)
        {
            case "hardware": BuildHardware(); break;
            case "cleanup": BuildCleanup(); break;
            case "scan": BuildScan(); break;
            case "tools": BuildTools(); break;
            case "settings": BuildSettings(); break;
        }
    }

    private TextBlock Title(string text) => new()
    {
        Text = text, FontSize = 28, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
        Margin = new Thickness(0, 0, 0, 4)
    };

    private TextBlock Body(string text) => new()
    {
        Text = text, FontSize = 14, Opacity = 0.72, TextWrapping = TextWrapping.Wrap
    };

    private Border Card(params UIElement[] children)
    {
        var panel = new StackPanel { Spacing = 10 };
        foreach (var child in children) panel.Children.Add(child);
        return new Border
        {
            Background = (Brush)Application.Current.Resources["CardBackgroundFillColorDefaultBrush"],
            BorderBrush = (Brush)Application.Current.Resources["CardStrokeColorDefaultBrush"],
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(14),
            Padding = new Thickness(18),
            Child = panel
        };
    }

    private Grid Row(string key, string value)
    {
        var g = new Grid();
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(150) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        var k = new TextBlock { Text = key, Opacity = 0.6, FontSize = 13 };
        var v = new TextBlock { Text = value, FontSize = 13, TextWrapping = TextWrapping.Wrap };
        Grid.SetColumn(v, 1);
        g.Children.Add(k);
        g.Children.Add(v);
        return g;
    }

    private Button ActionButton(string text, RoutedEventHandler click)
    {
        var b = new Button { Content = text, Padding = new Thickness(16, 9, 16, 9), CornerRadius = new CornerRadius(9) };
        b.Click += click;
        return b;
    }

    private void BuildHardware()
    {
        ContentPanel.Children.Add(Title(T("hw", "硬件检测")));
        ContentPanel.Children.Add(Body(T("hwSub", "CPU、内存、显卡、磁盘与温度，一次读全。")));
        var status = new TextBlock { Text = T("loading", "正在读取..."), Opacity = 0.65, FontSize = 13 };
        var ring = new ProgressRing { IsActive = true, Width = 22, Height = 22 };
        var head = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10 };
        head.Children.Add(ring); head.Children.Add(status);
        ContentPanel.Children.Add(head);
        var holder = new StackPanel { Spacing = 10 };
        ContentPanel.Children.Add(holder);

        _ = Task.Run(() =>
        {
            var r = Core.Call((buf, len) => Core.get_hardware_info(buf, len));
            DispatcherQueue.TryEnqueue(() =>
            {
                ring.IsActive = false;
                status.Text = r.Message;
                holder.Children.Clear();
                if (!r.Ok) { holder.Children.Add(Card(Body(r.Message))); return; }
                var d = r.Data;
                var lines = new List<UIElement>
                {
                    Row("CPU", Js(d, "cpu_name")),
                    Row(T("cores", "核心数"), Js(d, "cpu_cores")),
                    Row(T("cpuLoad", "CPU 占用"), Js(d, "cpu_load") + " %"),
                    Row(T("memory", "内存"), $"{Js(d, "mem_used_gb")} / {Js(d, "mem_total_gb")} GB"),
                    Row(T("cpuTemp", "CPU 温度"), Js(d, "cpu_temp") + " °C"),
                    Row(T("gpuTemp", "显卡温度"), Js(d, "gpu_temp") + " °C")
                };
                var gpus = new List<string>();
                if (d.TryGetProperty("gpus", out var ga))
                    foreach (var g in ga.EnumerateArray()) gpus.Add(g.ToString());
                lines.Add(Row("GPU", gpus.Count > 0 ? string.Join(" / ", gpus) : "-"));
                if (d.TryGetProperty("disks", out var disks))
                    foreach (var disk in disks.EnumerateArray())
                        lines.Add(Row(Js(disk, "name"), $"{Js(disk, "free_gb")} GB free / {Js(disk, "total_gb")} GB"));
                holder.Children.Add(Card(lines.ToArray()));
            });
        });
    }

    private void BuildCleanup()
    {
        ContentPanel.Children.Add(Title(T("clean", "系统清理")));
        ContentPanel.Children.Add(Body(T("cleanSub", "扫描临时文件、缓存和回收站，确认后再删除。")));
        var result = new TextBlock { Text = T("notScanned", "尚未扫描"), Opacity = 0.72, TextWrapping = TextWrapping.Wrap };
        var ring = new ProgressRing { IsActive = false, Width = 22, Height = 22 };
        var clean = ActionButton(T("cleanNow", "一键清理"), async (_, _) => { });
        clean.IsEnabled = false;
        Button scan = null!;
        scan = ActionButton(T("scanNow", "开始扫描"), async (_, _) =>
        {
            scan.IsEnabled = false; ring.IsActive = true; result.Text = T("scanning", "正在扫描...");
            _cleanPaths.Clear();
            var r = await Task.Run(() => Core.Call((buf, len) =>
                Core.cleanup_scan_mode("quick", "", buf, len)));
            ring.IsActive = false; scan.IsEnabled = true;
            if (!r.Ok) { result.Text = r.Message; return; }
            var total = 0L;
            var count = 0;
            if (r.Data.TryGetProperty("items", out var items))
                foreach (var it in items.EnumerateArray())
                {
                    var p = Js(it, "path");
                    if (p.Length > 0) _cleanPaths.Add(p);
                    if (long.TryParse(Js(it, "size_bytes"), out var n)) total += n;
                    count++;
                }
            result.Text = $"{r.Message} · {count} {T("items", "项")} · {Fmt(total)}";
            clean.IsEnabled = _cleanPaths.Count > 0;
        });
        clean.Click += async (_, _) =>
        {
            if (_cleanPaths.Count == 0) return;
            clean.IsEnabled = false; ring.IsActive = true;
            var req = JsonSerializer.Serialize(new { paths = _cleanPaths, dry_run = false });
            var r = await Task.Run(() => Core.Call((buf, len) =>
                Core.execute_cleanup(req, buf, len)));
            ring.IsActive = false; clean.IsEnabled = true;
            result.Text = r.Message + (r.Ok ? " · " + Js(r.Data, "freed_bytes") + " bytes" : "");
            _cleanPaths.Clear();
        };
        var bar = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10 };
        bar.Children.Add(scan); bar.Children.Add(clean); bar.Children.Add(ring);
        ContentPanel.Children.Add(Card(bar, result));
    }

    private void BuildScan()
    {
        ContentPanel.Children.Add(Title(T("scan", "病毒查杀")));
        ContentPanel.Children.Add(Body(T("scanSub", "内置 YARA-X 引擎，可扫描单个文件或目录。")));
        var path = new TextBox { Text = @"C:\Windows\System32\notepad.exe", PlaceholderText = T("pathHint", "文件或目录路径") };
        var result = new TextBlock { Text = T("ready", "就绪"), Opacity = 0.72, TextWrapping = TextWrapping.Wrap };
        var ring = new ProgressRing { IsActive = false, Width = 22, Height = 22 };
        Button go = null!;
        go = ActionButton(T("startScan", "开始扫描"), async (_, _) =>
        {
            go.IsEnabled = false; ring.IsActive = true; result.Text = T("scanning", "正在扫描...");
            var target = path.Text.Trim();
            var r = await Task.Run(() => Core.Call((buf, len) =>
                Core.scan_file("builtin", target, buf, len)));
            ring.IsActive = false; go.IsEnabled = true;
            result.Text = r.Ok
                ? (Js(r.Data, "infected") == "true" ? T("infected", "发现威胁") : T("cleanFile", "未发现威胁"))
                : r.Message;
        });
        var bar = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10 };
        bar.Children.Add(go); bar.Children.Add(ring);
        ContentPanel.Children.Add(Card(path, bar, result));
    }

    private void BuildTools()
    {
        ContentPanel.Children.Add(Title(T("tools", "工具合集")));
        ContentPanel.Children.Add(Body(T("toolsSub", "系统维护常用工具，直接调起本机能力。")));
        var msg = new TextBlock { Opacity = 0.7, TextWrapping = TextWrapping.Wrap };
        var list = new StackPanel { Spacing = 8 };
        foreach (var tool in ToolItems)
        {
            var text = new StackPanel { Spacing = 2 };
            text.Children.Add(new TextBlock { Text = ToolTitle(tool.Id, tool.En), FontSize = 15, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
            text.Children.Add(new TextBlock
            {
                Text = ToolDesc(tool.Id), FontSize = 12, Opacity = 0.6, TextWrapping = TextWrapping.Wrap
            });
            var open = new Button { Content = T("open", "打开"), Padding = new Thickness(14, 7, 14, 7) };
            open.Click += (_, _) => RunTool(tool.Id, msg);
            var grid = new Grid();
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            grid.Children.Add(text);
            Grid.SetColumn(open, 1);
            grid.Children.Add(open);
            list.Children.Add(new Border
            {
                Background = (Brush)Application.Current.Resources["CardBackgroundFillColorDefaultBrush"],
                BorderBrush = (Brush)Application.Current.Resources["CardStrokeColorDefaultBrush"],
                BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(12),
                Padding = new Thickness(14), Child = grid
            });
        }
        ContentPanel.Children.Add(list);
        ContentPanel.Children.Add(msg);
    }

    private string ToolTitle(string id, string fallback) => id switch
    {
        "autorun" => T("toolAutorunTitle", fallback),
        "processes" => T("toolProcessesTitle", fallback),
        "network" => T("toolNetworkTitle", fallback),
        "disk" => T("toolDiskTitle", fallback),
        "shredder" => T("toolShredderTitle", fallback),
        "registry" => T("toolRegistryTitle", fallback),
        "shortcut_arrow" => T("toolArrowTitle", fallback),
        "show_ext" => T("toolExtTitle", fallback),
        "selfcheck" => T("toolSelfTitle", fallback),
        _ => T("toolRuntimesTitle", fallback)
    };

    private string ToolDesc(string id) => id switch
    {
        "autorun" => T("toolAutorun", "查看和管理开机启动的程序"),
        "processes" => T("toolProcesses", "看谁在吃 CPU 和内存"),
        "network" => T("toolNetwork", "测连通性、看端口占用"),
        "disk" => T("toolDisk", "哪些目录最占地方"),
        "shredder" => T("toolShredder", "先解除占用，再三遍覆写"),
        "registry" => T("toolRegistry", "清无效项，动手前先备份"),
        "shortcut_arrow" => T("toolArrow", "可逆，再点一次恢复"),
        "show_ext" => T("toolExt", "可逆，再点一次隐藏"),
        "selfcheck" => T("toolSelf", "检查本机环境是否完整"),
        _ => T("toolRuntimes", "查 VC++ / DirectX 缺什么，一键补齐")
    };

    private void RunTool(string id, TextBlock msg)
    {
        try
        {
            switch (id)
            {
                case "autorun":
                case "processes": Process.Start(new ProcessStartInfo("taskmgr.exe") { UseShellExecute = true }); break;
                case "network": Process.Start(new ProcessStartInfo("resmon.exe") { UseShellExecute = true }); break;
                case "disk": Process.Start(new ProcessStartInfo("cleanmgr.exe") { UseShellExecute = true }); break;
                case "registry": Process.Start(new ProcessStartInfo("regedit.exe") { UseShellExecute = true }); break;
                case "runtimes":
                    Process.Start(new ProcessStartInfo("https://learn.microsoft.com/cpp/windows/latest-supported-vc-redist") { UseShellExecute = true }); break;
                case "shredder": msg.Text = T("shredderHint", "文件粉碎机需要选择具体文件，请在完整版主界面使用。"); return;
                case "shortcut_arrow":
                {
                    var r = Core.Call((buf, len) => Core.shortcut_arrow(1, buf, len));
                    msg.Text = r.Message; return;
                }
                case "show_ext":
                {
                    var r = Core.Call((buf, len) => Core.file_ext_show(1, buf, len));
                    msg.Text = r.Message; return;
                }
                case "selfcheck":
                {
                    var r = Core.Call((buf, len) => Core.env_check(buf, len));
                    msg.Text = r.Message; return;
                }
            }
            msg.Text = T("launched", "已启动");
        }
        catch (Exception e) { msg.Text = e.Message; }
    }

    private void BuildSettings()
    {
        ContentPanel.Children.Add(Title(T("settings", "设置")));
        ContentPanel.Children.Add(Body(T("settingsSub", "主题、语言与运行状态。")));
        var theme = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        theme.Children.Add(ActionButton(T("light", "浅色"), (_, _) => SetTheme(ElementTheme.Light)));
        theme.Children.Add(ActionButton(T("dark", "深色"), (_, _) => SetTheme(ElementTheme.Dark)));
        theme.Children.Add(ActionButton(T("system", "跟随系统"), (_, _) => SetTheme(ElementTheme.Default)));
        var lang = new StackPanel { Spacing = 8 };
        foreach (var (code, name) in new[] { ("zh", "简体中文"), ("hant", "繁體中文"), ("en", "English"), ("ja", "日本語"), ("ko", "한국어") })
        {
            var b = ActionButton(name, (_, _) => SelectLanguage(code));
            b.HorizontalAlignment = HorizontalAlignment.Stretch;
            b.HorizontalContentAlignment = HorizontalAlignment.Left;
            lang.Children.Add(b);
        }
        var status = new TextBlock { Text = T("loading", "正在读取..."), Opacity = 0.7, TextWrapping = TextWrapping.Wrap };
        _ = Task.Run(() =>
        {
            var r = Core.Call((buf, len) => Core.runtime_status(buf, len));
            DispatcherQueue.TryEnqueue(() => status.Text = r.Ok ? r.Raw : r.Message);
        });
        ContentPanel.Children.Add(Card(Body(T("theme", "主题")), theme));
        ContentPanel.Children.Add(Card(Body(T("language", "语言")), lang));
        ContentPanel.Children.Add(Card(Body(T("runtime", "运行状态")), status));
    }

    private void SetTheme(ElementTheme theme)
    {
        if (Content is FrameworkElement root) root.RequestedTheme = theme;
    }

    private static string Js(JsonElement e, string name)
    {
        if (e.ValueKind != JsonValueKind.Object || !e.TryGetProperty(name, out var v)) return "-";
        return v.ValueKind switch
        {
            JsonValueKind.String => v.GetString() ?? "-",
            JsonValueKind.Number => v.ToString(),
            JsonValueKind.True => "true",
            JsonValueKind.False => "false",
            JsonValueKind.Null => "-",
            _ => v.ToString()
        };
    }

    private static string Fmt(long bytes)
    {
        string[] units = { "B", "KB", "MB", "GB" };
        double n = bytes; var u = 0;
        while (n >= 1024 && u < units.Length - 1) { n /= 1024; u++; }
        return $"{n:0.#} {units[u]}";
    }
}

internal readonly record struct CoreResult(bool Ok, string Message, string Raw, JsonElement Data);

internal static class Core
{
    private const int BufSize = 4 * 1024 * 1024;

    [DllImport("toolkit_native.dll", CallingConvention = CallingConvention.Cdecl)]
    public static extern int ping();
    [DllImport("toolkit_native.dll", CallingConvention = CallingConvention.Cdecl)]
    public static extern int get_hardware_info(byte[] buf, nuint len);
    [DllImport("toolkit_native.dll", CallingConvention = CallingConvention.Cdecl)]
    public static extern int cleanup_scan_mode([MarshalAs(UnmanagedType.LPUTF8Str)] string mode,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string path, byte[] buf, nuint len);
    [DllImport("toolkit_native.dll", CallingConvention = CallingConvention.Cdecl)]
    public static extern int execute_cleanup([MarshalAs(UnmanagedType.LPUTF8Str)] string req,
        byte[] buf, nuint len);
    [DllImport("toolkit_native.dll", CallingConvention = CallingConvention.Cdecl)]
    public static extern int scan_file([MarshalAs(UnmanagedType.LPUTF8Str)] string engine,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string target, byte[] buf, nuint len);
    [DllImport("toolkit_native.dll", CallingConvention = CallingConvention.Cdecl)]
    public static extern int env_check(byte[] buf, nuint len);
    [DllImport("toolkit_native.dll", CallingConvention = CallingConvention.Cdecl)]
    public static extern int runtime_status(byte[] buf, nuint len);
    [DllImport("toolkit_native.dll", CallingConvention = CallingConvention.Cdecl)]
    public static extern int shortcut_arrow(int on, byte[] buf, nuint len);
    [DllImport("toolkit_native.dll", CallingConvention = CallingConvention.Cdecl)]
    public static extern int file_ext_show(int show, byte[] buf, nuint len);

    public static CoreResult Call(Func<byte[], nuint, int> fn)
    {
        try
        {
            var buf = new byte[BufSize];
            var code = fn(buf, (nuint)buf.Length);
            var end = Array.IndexOf(buf, (byte)0);
            if (end < 0) end = buf.Length;
            var raw = Encoding.UTF8.GetString(buf, 0, end);
            using var doc = JsonDocument.Parse(raw);
            var root = doc.RootElement.Clone();
            var ok = root.TryGetProperty("success", out var s) && s.ValueKind == JsonValueKind.True;
            var msg = root.TryGetProperty("message", out var m) ? m.GetString() ?? "" : "";
            var data = root.TryGetProperty("data", out var d) ? d.Clone() : default;
            return new CoreResult(ok, msg.Length > 0 ? msg : $"code={code}", raw, data);
        }
        catch (Exception e)
        {
            return new CoreResult(false, "核心不可用: " + e.Message, e.Message, default);
        }
    }
}
