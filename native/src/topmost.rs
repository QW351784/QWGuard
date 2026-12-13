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


/// 给无边框主窗口显式打开 Windows 11 的原生圆角。
/// 不依赖 DWM 的默认策略：某些显卡驱动/远程桌面会把无边框窗口按直角处理，
/// 用户看到的就是「R 角只圆了一半」。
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
                    let pref: i32 = 2; // DWMWCP_ROUND
                    let r = unsafe {
                        DwmSetWindowAttribute(
                            h.0 as isize,
                            33, // DWMWA_WINDOW_CORNER_PREFERENCE
                            &pref as *const i32 as *const core::ffi::c_void,
                            std::mem::size_of::<i32>() as u32,
                        )
                    };
                    if r >= 0 {
                        // 圆角有了但边框常被 DWM 默认色吃掉；给一条品牌蓝细边。
                        // COLORREF = 0x00BBGGRR（RGB 47,123,255）。
                        let border: u32 = 0x00FF7B2F;
                        let _ = unsafe {
                            DwmSetWindowAttribute(
                                h.0 as isize,
                                34, // DWMWA_BORDER_COLOR
                                &border as *const u32 as *const core::ffi::c_void,
                                std::mem::size_of::<u32>() as u32,
                            )
                        };
                        return crate::ok(
                            buf,
                            len,
                            "圆角与边框已开启",
                            serde_json::json!({"round": true, "border": true}),
                        );
                    }
                    return crate::fail(buf, len, -3, "DWM 圆角设置失败");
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
