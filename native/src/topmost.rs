//! Windows 窗口置顶：按标题找到子窗口 HWND 并设为 TOPMOST

use std::ffi::c_char;
use windows::Win32::Foundation::{BOOL, HWND, LPARAM};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowTextW, SetWindowPos, HWND_TOPMOST, SWP_NOACTIVATE, SWP_NOMOVE,
    SWP_NOSIZE, SWP_SHOWWINDOW,
};

struct Ctx {
    name: String,
    found: Option<HWND>,
}

unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let ctx = &mut *(lparam.0 as *mut Ctx);
    let mut buf = [0u16; 512];
    let len = unsafe { GetWindowTextW(hwnd, &mut buf) };
    if len > 0 {
        let text = String::from_utf16_lossy(&buf[..len as usize]);
        if text == ctx.name {
            ctx.found = Some(hwnd);
            return BOOL(0);
        }
    }
    BOOL(1)
}

#[no_mangle]
pub extern "C" fn set_topmost(title: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let Some(name) = crate::cstr(title) else {
            return crate::fail(buf, len, -1, "标题为空");
        };

        let mut ctx = Ctx { name, found: None };
        unsafe {
            let _ = EnumWindows(Some(enum_cb), LPARAM(&mut ctx as *mut Ctx as isize));
        }

        match ctx.found {
            Some(hwnd) => {
                let r = unsafe {
                    SetWindowPos(
                        hwnd,
                        HWND_TOPMOST,
                        0,
                        0,
                        0,
                        0,
                        SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW,
                    )
                };
                if r.is_ok() {
                    crate::ok(buf, len, "已置顶", serde_json::json!({"title": ctx.name}))
                } else {
                    crate::fail(buf, len, -3, "置顶失败")
                }
            }
            None => crate::fail(buf, len, -3, "未找到目标窗口"),
        }
    })
}

/// 单实例闸门：第二个实例不再注册托盘，只把已有主窗口叫到前台。
/// 之前没有这道闸门，安装器/快捷方式/自动启动各拉一次就会出现两个同名托盘图标，
/// 其中一个属于没有窗口的僵尸实例，点了自然没反应。
#[no_mangle]
pub extern "C" fn single_instance(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        #[cfg(windows)]
        {
            use windows::core::PCWSTR;
            use windows::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
            use windows::Win32::System::Threading::CreateMutexW;
            use windows::Win32::UI::WindowsAndMessaging::{
                FindWindowW, SetForegroundWindow, ShowWindow, SW_RESTORE,
            };

            fn wide(s: &str) -> Vec<u16> {
                s.encode_utf16().chain(std::iter::once(0)).collect()
            }

            let name = wide("Global\\QWGuard.SingleInstance.1_2");
            let _mutex = unsafe { CreateMutexW(None, false, PCWSTR(name.as_ptr())) };
            let already = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
            if already {
                let title = wide("QW 安全电脑管家");
                if let Ok(hwnd) =
                    unsafe { FindWindowW(PCWSTR::null(), PCWSTR(title.as_ptr())) }
                {
                    unsafe {
                        let _ = ShowWindow(hwnd, SW_RESTORE);
                        let _ = SetForegroundWindow(hwnd);
                    }
                }
            }
            return crate::ok(
                buf,
                len,
                if already { "已有实例" } else { "首个实例" },
                serde_json::json!({"primary": !already}),
            );
        }
        #[cfg(not(windows))]
        {
            crate::ok(buf, len, "非 Windows", serde_json::json!({"primary": true}))
        }
    })
}


/// 主窗口的圆角由 runner 用 SetWindowRgn 裁成连续曲率 squircle；
/// 这里只负责把 Win11 的 DWM 正圆角关掉，避免它盖在自定义形状上。
/// 不再写 DWMWA_BORDER_COLOR：边框由 Flutter 的 squircle 描边负责，
/// DWM 那条边在部分驱动上会时有时无。
#[no_mangle]
pub extern "C" fn set_window_corners(title: *const c_char, buf: *mut u8, len: usize) -> i32 {
    crate::ffi_guard!(buf, len, {
        let Some(name) = crate::cstr(title) else {
            return crate::fail(buf, len, -1, "标题为空");
        };
        #[cfg(windows)]
        {
            use windows::core::PCWSTR;
            use windows::Win32::UI::WindowsAndMessaging::FindWindowW;

            // 直接调 dwmapi.dll，避免 windows crate 的 DWM feature 版本差异。
            #[link(name = "dwmapi")]
            extern "system" {
                fn DwmSetWindowAttribute(
                    hwnd: isize,
                    dwattribute: u32,
                    pvattribute: *const core::ffi::c_void,
                    cbattribute: u32,
                ) -> i32;
            }

            let title_w: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
            let hwnd = unsafe { FindWindowW(PCWSTR::null(), PCWSTR(title_w.as_ptr())) };
            match hwnd {
                Ok(h) => {
                    // DWMWCP_DONOTROUND：不要让 DWM 再套一层正圆角。
                    let pref: i32 = 1;
                    let _ = unsafe {
                        DwmSetWindowAttribute(
                            h.0 as isize,
                            33, // DWMWA_WINDOW_CORNER_PREFERENCE
                            &pref as *const i32 as *const core::ffi::c_void,
                            std::mem::size_of::<i32>() as u32,
                        )
                    };
                    // 即使 DWM 属性调用失败（Win10），runner 的 SetWindowRgn
                    // 也已经把窗口裁成 squircle，所以这里按成功返回。
                    return crate::ok(
                        buf,
                        len,
                        "squircle 圆角已启用",
                        serde_json::json!({"round": true, "squircle": true, "dwm": false}),
                    );
                }
                Err(_) => return crate::fail(buf, len, -3, "未找到窗口"),
            }
        }
        #[cfg(not(windows))]
        {
            crate::ok(buf, len, "非 Windows", serde_json::json!({"round": false}))
        }
    })
}
