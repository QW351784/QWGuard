//! QWGuard 1.2.0 — GTK4 原生壳层。
//! 与 Flutter 主版共用 Rust 核心 `toolkit_native`，共用五语言字典和功能清单，
//! 不再只是“Rust core + GTK4 shell”的占位窗口。
use gtk4 as gtk;
use gtk::prelude::*;
use gtk::{
    glib, Application, ApplicationWindow, Box as GtkBox, Button, DropDown, Entry, HeaderBar,
    Label, MessageDialog, Notebook, Orientation, ScrolledWindow, Separator,
};
use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

mod core;

const APP_ID: &str = "com.qw351784.qwguard.gtk4";
const VERSION: &str = "1.2.0";

#[derive(Clone)]
struct Lang {
    code: String,
    dicts: HashMap<String, HashMap<String, String>>,
    hant: HashMap<String, String>,
}

impl Lang {
    fn load() -> Self {
        let root: Value =
            serde_json::from_str(include_str!("../../shared/i18n.json")).unwrap_or(Value::Null);
        let mut dicts = HashMap::new();
        if let Some(map) = root.get("dicts").and_then(Value::as_object) {
            for (k, v) in map {
                let mut d = HashMap::new();
                if let Some(obj) = v.as_object() {
                    for (kk, vv) in obj {
                        if let Some(s) = vv.as_str() {
                            d.insert(kk.clone(), s.to_string());
                        }
                    }
                }
                dicts.insert(k.clone(), d);
            }
        }
        let mut hant = HashMap::new();
        if let Some(obj) = root.get("hant_char").and_then(Value::as_object) {
            for (k, v) in obj {
                if let Some(s) = v.as_str() {
                    hant.insert(k.clone(), s.to_string());
                }
            }
        }
        Self { code: detect_lang(), dicts, hant }
    }

    fn t(&self, key: &str, fallback: &str) -> String {
        let get = |code: &str| self.dicts.get(code).and_then(|d| d.get(key)).cloned();
        match self.code.as_str() {
            "en" => get("en").or_else(|| get("zh")).unwrap_or_else(|| fallback.into()),
            "hant" => get("hant")
                .or_else(|| get("zh").map(|s| self.to_hant(&s)))
                .unwrap_or_else(|| fallback.into()),
            "ja" => get("ja")
                .or_else(|| get("en"))
                .or_else(|| get("zh"))
                .unwrap_or_else(|| fallback.into()),
            "ko" => get("ko")
                .or_else(|| get("en"))
                .or_else(|| get("zh"))
                .unwrap_or_else(|| fallback.into()),
            _ => get("zh").unwrap_or_else(|| fallback.into()),
        }
    }

    fn to_hant(&self, text: &str) -> String {
        text.chars()
            .map(|c| {
                self.hant
                    .get(&c.to_string())
                    .and_then(|s| s.chars().next())
                    .unwrap_or(c)
            })
            .collect()
    }

    fn set(&mut self, code: &str) {
        self.code = code.to_string();
    }
}

fn detect_lang() -> String {
    let raw = std::env::var("LC_ALL")
        .or_else(|_| std::env::var("LANG"))
        .unwrap_or_default()
        .to_lowercase();
    if raw.starts_with("ja") {
        "ja".into()
    } else if raw.starts_with("ko") {
        "ko".into()
    } else if raw.starts_with("zh") {
        if raw.contains("hant") || raw.contains("tw") || raw.contains("hk") || raw.contains("mo") {
            "hant".into()
        } else {
            "zh".into()
        }
    } else if raw.starts_with("en") {
        "en".into()
    } else {
        "zh".into()
    }
}

struct Ui {
    lang: Rc<RefCell<Lang>>,
    labels: Rc<RefCell<Vec<(Label, String, String)>>>,
}

impl Ui {
    fn label(&self, key: &str, fallback: &str) -> Label {
        let text = self.lang.borrow().t(key, fallback);
        let l = Label::new(Some(&text));
        l.set_xalign(0.0);
        self.labels
            .borrow_mut()
            .push((l.clone(), key.to_string(), fallback.to_string()));
        l
    }

    fn t(&self, key: &str, fallback: &str) -> String {
        self.lang.borrow().t(key, fallback)
    }
}

fn section(ui: &Ui, key: &str, fallback: &str) -> Label {
    let l = ui.label(key, fallback);
    l.add_css_class("title-3");
    l.set_margin_top(8);
    l
}

fn page_box() -> GtkBox {
    let page = GtkBox::new(Orientation::Vertical, 10);
    page.set_margin_top(16);
    page.set_margin_bottom(16);
    page.set_margin_start(18);
    page.set_margin_end(18);
    page
}

fn format_hw(v: &Value) -> String {
    let d = core::data(v);
    let cpu = d.get("cpu_name").and_then(Value::as_str).unwrap_or("—");
    let cores = d.get("cpu_cores").and_then(Value::as_u64).unwrap_or(0);
    let load = d.get("cpu_load").and_then(Value::as_f64).unwrap_or(0.0);
    let mem_total = d.get("mem_total_gb").and_then(Value::as_f64).unwrap_or(0.0);
    let mem_used = d.get("mem_used_gb").and_then(Value::as_f64).unwrap_or(0.0);
    let mut out = format!(
        "CPU  {cpu}\n{cores} 核   负载 {load:.1}%\n\n内存  {mem_used:.1} / {mem_total:.1} GB\n"
    );
    if let Some(gpus) = d.get("gpus").and_then(Value::as_array) {
        for g in gpus {
            let name = g.get("name").and_then(Value::as_str).unwrap_or("—");
            let vram = g.get("vram_mb").and_then(Value::as_u64).unwrap_or(0);
            out.push_str(&format!("\n显卡  {name}  {vram} MB"));
        }
    }
    if let Some(disks) = d.get("disks").and_then(Value::as_array) {
        for disk in disks {
            let name = disk.get("name").and_then(Value::as_str).unwrap_or("—");
            let total = disk.get("total_gb").and_then(Value::as_f64).unwrap_or(0.0);
            let free = disk.get("free_gb").and_then(Value::as_f64).unwrap_or(0.0);
            out.push_str(&format!("\n磁盘  {name}  {free:.1} / {total:.1} GB 可用"));
        }
    }
    if !core::ok(v) {
        out.push_str(&format!("\n\n核心错误：{}", core::msg(v)));
    }
    out
}

fn human_bytes(n: u64) -> String {
    if n >= 1_073_741_824 {
        format!("{:.2} GB", n as f64 / 1_073_741_824.0)
    } else if n >= 1_048_576 {
        format!("{:.1} MB", n as f64 / 1_048_576.0)
    } else if n >= 1024 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else {
        format!("{n} B")
    }
}

fn toast(parent: &ApplicationWindow, text: &str) {
    let d = MessageDialog::builder()
        .transient_for(parent)
        .modal(true)
        .text(text)
        .build();
    d.add_button("好", gtk::ResponseType::Ok);
    d.connect_response(|d, _| d.close());
    d.present();
}

fn build_hardware(ui: &Ui) -> GtkBox {
    let page = page_box();
    page.append(&section(ui, "hw", "硬件检测"));
    let info = Label::new(None);
    info.set_xalign(0.0);
    info.set_wrap(true);
    info.set_selectable(true);
    info.set_label(&format_hw(&core::hardware_info()));
    let refresh = Button::with_label(&ui.t("refresh", "刷新"));
    let info_c = info.clone();
    refresh.connect_clicked(move |_| {
        info_c.set_label(&format_hw(&core::hardware_info()));
    });
    page.append(&refresh);
    page.append(&Separator::new(Orientation::Horizontal));
    page.append(&info);
    page
}

fn build_cleanup(ui: &Ui, window: &ApplicationWindow) -> GtkBox {
    let page = page_box();
    page.append(&section(ui, "clean", "系统清理"));
    let hint = ui.label("cleanHint", "扫描系统临时文件、缓存和日志，确认后再删除。");
    hint.set_wrap(true);
    page.append(&hint);
    let status = Label::new(Some(&ui.t("empty", "暂无数据")));
    status.set_xalign(0.0);
    status.set_wrap(true);
    let paths: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(Vec::new()));
    let scan = Button::with_label(&ui.t("scanNow", "开始扫描"));
    let clean = Button::with_label(&ui.t("doClean", "确认清理"));
    clean.set_sensitive(false);
    let paths_scan = paths.clone();
    let status_scan = status.clone();
    let clean_btn = clean.clone();
    scan.connect_clicked(move |_| {
        status_scan.set_label("正在扫描…");
        let r = core::cleanup_scan("quick", "");
        let d = core::data(&r);
        let total = d.get("total_bytes").and_then(Value::as_u64).unwrap_or(0);
        let items = d
            .get("items")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut ps = Vec::new();
        for item in &items {
            if let Some(p) = item.get("path").and_then(Value::as_str) {
                ps.push(p.to_string());
            }
        }
        let n = ps.len();
        *paths_scan.borrow_mut() = ps;
        clean_btn.set_sensitive(n > 0);
        let err = core::msg(&r);
        status_scan.set_label(&format!(
            "找到 {n} 项，可清理 {}\n{}",
            human_bytes(total),
            if core::ok(&r) { "" } else { err.as_str() }
        ));
    });
    let paths_clean = paths.clone();
    let status_clean = status.clone();
    let window_c = window.clone();
    clean.connect_clicked(move |_| {
        let ps = paths_clean.borrow().clone();
        if ps.is_empty() {
            toast(&window_c, "先扫描，没有可清理项");
            return;
        }
        let dialog = MessageDialog::builder()
            .transient_for(&window_c)
            .modal(true)
            .text(&format!("确认删除这 {} 项？此操作不可撤销。", ps.len()))
            .build();
        dialog.add_button("取消", gtk::ResponseType::Cancel);
        dialog.add_button("删除", gtk::ResponseType::Yes);
        let status = status_clean.clone();
        dialog.connect_response(move |d, resp| {
            if resp == gtk::ResponseType::Yes {
                let r = core::cleanup_execute(&json!({"paths": ps, "dry_run": false}));
                let dta = core::data(&r);
                let deleted = dta
                    .get("deleted_files")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let freed = dta.get("freed_bytes").and_then(Value::as_u64).unwrap_or(0);
                status.set_label(&format!(
                    "已删除 {deleted} 项，释放 {}",
                    human_bytes(freed)
                ));
            }
            d.close();
        });
        dialog.present();
    });
    let row = GtkBox::new(Orientation::Horizontal, 8);
    row.append(&scan);
    row.append(&clean);
    page.append(&row);
    page.append(&status);
    page
}

fn build_scan(ui: &Ui) -> GtkBox {
    let page = page_box();
    page.append(&section(ui, "scan", "病毒查杀"));
    let hint = ui.label("scanHint", "选择文件或目录，用内置 YARA-X 引擎扫描。");
    hint.set_wrap(true);
    page.append(&hint);
    let path = Entry::new();
    path.set_placeholder_text(Some("/home/user/下载/可疑文件"));
    let btn = Button::with_label(&ui.t("scanNow", "开始扫描"));
    let result = Label::new(None);
    result.set_xalign(0.0);
    result.set_wrap(true);
    result.set_selectable(true);
    let path_c = path.clone();
    let result_c = result.clone();
    btn.connect_clicked(move |_| {
        let p = path_c.text().to_string();
        if p.trim().is_empty() {
            result_c.set_label("先填扫描路径");
            return;
        }
        result_c.set_label("扫描中…");
        let r = core::scan("yara-x", p.trim());
        let d = core::data(&r);
        let infected = d.get("infected").and_then(Value::as_bool).unwrap_or(false);
        let threats = d
            .get("threats")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if !core::ok(&r) {
            result_c.set_label(&format!("扫描失败：{}", core::msg(&r)));
        } else if infected {
            result_c.set_label(&format!(
                "发现 {} 个威胁：\n{}",
                threats.len(),
                threats
                    .iter()
                    .map(|t| t.to_string())
                    .collect::<Vec<_>>()
                    .join("\n")
            ));
        } else {
            result_c.set_label("未发现威胁");
        }
    });
    page.append(&path);
    page.append(&btn);
    page.append(&result);
    page
}

fn build_tools(ui: &Ui, window: &ApplicationWindow) -> GtkBox {
    let page = page_box();
    page.append(&section(ui, "tools", "工具合集"));
    let status = Label::new(None);
    status.set_xalign(0.0);
    status.set_wrap(true);
    let root: Value =
        serde_json::from_str(include_str!("../../shared/features.json")).unwrap_or(Value::Null);
    if let Some(tools) = root.get("tools").and_then(Value::as_array) {
        for tool in tools {
            let platforms = tool
                .get("platforms")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if !platforms.iter().any(|p| p.as_str() == Some("linux")) {
                continue;
            }
            let id = tool.get("id").and_then(Value::as_str).unwrap_or("").to_string();
            let title = tool
                .get("title_zh")
                .and_then(Value::as_str)
                .unwrap_or(&id)
                .to_string();
            let desc = tool
                .get("desc_zh")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let arg = tool
                .get("arg")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let row = GtkBox::new(Orientation::Horizontal, 10);
            let text = GtkBox::new(Orientation::Vertical, 2);
            let t = Label::new(Some(&title));
            t.set_xalign(0.0);
            let d = Label::new(Some(&desc));
            d.set_xalign(0.0);
            d.add_css_class("dim-label");
            text.append(&t);
            text.append(&d);
            text.set_hexpand(true);
            let btn = Button::with_label("运行");
            let status_c = status.clone();
            let window_c = window.clone();
            let title_c = title.clone();
            btn.connect_clicked(move |_| {
                let r = match id.as_str() {
                    "selfcheck" => core::env_check(),
                    "shortcut_arrow" => core::shortcut_arrow(true),
                    "show_ext" => core::file_ext_show(true),
                    "shredder" => {
                        toast(&window_c, "文件粉碎机：请在主界面选择文件后使用");
                        return;
                    }
                    _ => core::external(if arg.is_empty() { &id } else { &arg }),
                };
                let msg = if core::msg(&r).is_empty() {
                    "已执行".to_string()
                } else {
                    core::msg(&r)
                };
                status_c.set_label(&format!("{title_c}：{msg}"));
            });
            row.append(&text);
            row.append(&btn);
            page.append(&row);
        }
    }
    page.append(&Separator::new(Orientation::Horizontal));
    page.append(&status);
    page
}

fn build_settings(ui: &Ui) -> GtkBox {
    let page = page_box();
    page.append(&section(ui, "settings", "设置"));
    let about = Label::new(Some(&format!(
        "QW 安全电脑管家 {VERSION}\nRust 核心 + GTK4 原生界面\n\
         五语言：简体中文 / 繁體中文 / English / 日本語 / 한국어"
    )));
    about.set_xalign(0.0);
    about.set_wrap(true);
    page.append(&about);
    let dark = gtk::CheckButton::with_label("深色模式");
    dark.connect_toggled(|b| {
        if let Some(settings) = gtk::Settings::default() {
            settings.set_gtk_application_prefer_dark_theme(b.is_active());
        }
    });
    page.append(&dark);
    page
}

fn build_ui(app: &Application) {
    let ui = Ui {
        lang: Rc::new(RefCell::new(Lang::load())),
        labels: Rc::new(RefCell::new(Vec::new())),
    };
    let window = ApplicationWindow::builder()
        .application(app)
        .title(format!("QW 安全电脑管家 {VERSION}"))
        .default_width(1080)
        .default_height(760)
        .build();

    let header = HeaderBar::new();
    header.set_title_widget(Some(&Label::new(Some(&format!(
        "QW 安全电脑管家 {VERSION}"
    )))));
    let lang_names = ["简体中文", "繁體中文", "English", "日本語", "한국어"];
    let dropdown = DropDown::from_strings(&lang_names);
    let codes = ["zh", "hant", "en", "ja", "ko"];
    let current = ui.lang.borrow().code.clone();
    if let Some(idx) = codes.iter().position(|c| *c == current) {
        dropdown.set_selected(idx as u32);
    }
    dropdown.set_tooltip_text(Some("界面语言 / Language"));
    let ui_lang = ui.lang.clone();
    let ui_labels = ui.labels.clone();
    dropdown.connect_selected_notify(move |d| {
        let idx = d.selected() as usize;
        if let Some(code) = codes.get(idx) {
            ui_lang.borrow_mut().set(code);
            let lang = ui_lang.borrow();
            for (l, key, fallback) in ui_labels.borrow().iter() {
                l.set_label(&lang.t(key, fallback));
            }
        }
    });
    header.pack_end(&dropdown);
    window.set_titlebar(Some(&header));

    let notebook = Notebook::new();
    let pages: Vec<(&str, GtkBox)> = vec![
        ("hw", build_hardware(&ui)),
        ("clean", build_cleanup(&ui, &window)),
        ("scan", build_scan(&ui)),
        ("tools", build_tools(&ui, &window)),
        ("settings", build_settings(&ui)),
    ];
    for (key, page) in pages {
        let title = ui.t(key, key);
        let scroll = ScrolledWindow::builder().vexpand(true).child(&page).build();
        notebook.append_page(&scroll, Some(&Label::new(Some(&title))));
    }
    window.set_child(Some(&notebook));
    window.present();
}

fn main() -> glib::ExitCode {
    let app = Application::builder().application_id(APP_ID).build();
    app.connect_activate(build_ui);
    app.run()
}
