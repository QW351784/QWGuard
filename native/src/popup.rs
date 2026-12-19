//! 工具箱弹窗拦截（用户态）：枚举可见顶层窗口，按广告弹窗关键词识别，
//! 预演返回候选列表，确认后 PostMessage(WM_CLOSE) 关闭。不装驱动、不注入。
use std::ffi::c_char;

#[cfg(windows)]
mod imp {
    use serde_json::json;
    use windows::Win32::Foundation::{BOOL, HWND, LPARAM, WPARAM};
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetClassNameW, GetWindowTextLengthW, GetWindowTextW, IsWindowVisible,
        PostMessageW, WM_CLOSE,
    };

    struct Found {
        hwnd: isize,
        title: String,
        class: String,
    }
    struct Ctx {
        items: Vec<Found>,
    }

    fn is_ad_title(title: &str) -> bool {
        let t = title.trim();
        if t.chars().count() < 2 || t.chars().count() > 80 {
            return false;
        }
        let safe = [
            "确认", "确定", "提示", "警告", "错误", "打开", "另存为", "保存", "选择", "属性",
            "安装", "卸载", "设置", "登录", "注册", "更新", "权限", "安全", "QW 安全电脑管家",
            "任务管理器", "运行", "文件资源管理器",
        ];
        if safe.iter().any(|x| t.contains(x)) {
            return false;
        }
        let keys = [
            "广告", "抽奖", "红包", "福利", "限时", "秒杀", "特惠", "庆典", "推广", "迷你资讯",
            "热点资讯", "今日热点", "热点推荐", "游戏中心", "软件管家", "免费领", "立即领取",
            "开宝箱", "惊喜", "优惠券", "活动专场",
        ];
        keys.iter().any(|x| t.contains(x))
    }

    unsafe extern "system" fn cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let ctx = &mut *(lparam.0 as *mut Ctx);
        if !unsafe { IsWindowVisible(hwnd) }.as_bool() {
            return BOOL(1);
        }
        let len = unsafe { GetWindowTextLengthW(hwnd) };
        if len <= 0 || len > 160 {
            return BOOL(1);
        }
        let mut buf = vec![0u16; (len + 1) as usize];
        let n = unsafe { GetWindowTextW(hwnd, &mut buf) };
        if n <= 0 {
            return BOOL(1);
        }
        let title = String::from_utf16_lossy(&buf[..n as usize]);
        let mut cbuf = [0u16; 128];
        let cn = unsafe { GetClassNameW(hwnd, &mut cbuf) };
        let class = String::from_utf16_lossy(&cbuf[..cn.max(0) as usize]);
        if is_ad_title(&title) && !class.eq_ignore_ascii_case("Progman") {
            ctx.items.push(Found {
                hwnd: hwnd.0 as isize,
                title,
                class,
            });
        }
        BOOL(1)
    }

    pub fn run(do_close: bool) -> serde_json::Value {
        let mut ctx = Ctx { items: Vec::new() };
        unsafe {
            let _ = EnumWindows(Some(cb), LPARAM(&mut ctx as *mut Ctx as isize));
        }
        let mut closed = 0usize;
        let mut list = Vec::new();
        for it in ctx.items.iter().take(30) {
            let mut ok = false;
            if do_close {
                let hwnd = HWND(it.hwnd as *mut core::ffi::c_void);
                if unsafe { PostMessageW(hwnd, WM_CLOSE, WPARAM(0), LPARAM(0)) }.is_ok() {
                    ok = true;
                    closed += 1;
                }
            }
            list.push(json!({"title": it.title, "class": it.class, "closed": ok}));
        }
        json!({
            "ok": true,
            "mode": if do_close { "close" } else { "scan" },
            "matched": ctx.items.len(),
            "closed": closed,
            "windows": list
        })
    }
}

#[no_mangle]
pub extern "C" fn popup_blocker(do_close: i32, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        #[cfg(windows)]
        {
            let v = imp::run(do_close != 0);
            let matched = v["matched"].as_u64().unwrap_or(0) as i64;
            return crate::ok(
                buf,
                len,
                if matched > 0 { "发现广告弹窗" } else { "未发现可疑弹窗" },
                v,
            );
        }
        #[cfg(not(windows))]
        {
            let _ = do_close;
            crate::fail(buf, len, -3, "弹窗拦截仅支持 Windows")
        }
    })
}

/// 让 `c_char` 在非 Windows 编译下不报警
#[allow(dead_code)]
fn _unused(_: *const c_char) {}
