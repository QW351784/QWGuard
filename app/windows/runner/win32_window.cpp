#include "win32_window.h"

#include <dwmapi.h>
#include <flutter_windows.h>

#include <algorithm>
#include <cmath>
#include <vector>

#include "resource.h"

namespace {

constexpr int kWindowCornerRadiusDip = 20;
constexpr double kPi = 3.14159265358979323846;
/// 与 Dart 端 theme.dart 的 squirclePath 完全同一套算法（figma-squircle，
/// corner smoothing = 0.6）。之前 C++ 这边用超椭圆 n=5 近似，算出来的轮廓
/// 和 Flutter 画的边框、阴影不是同一条曲线 —— 圆角处边框被 region 裁掉一截，
/// 用户看到的就是「角是圆的，但边框没有了」。
struct SqPoint {
  double x, y;
};

void AppendCubic(std::vector<SqPoint>& out, SqPoint p0, SqPoint p1, SqPoint p2,
                 SqPoint p3, int steps) {
  for (int i = 1; i <= steps; ++i) {
    const double t = static_cast<double>(i) / steps;
    const double u = 1.0 - t;
    const double x = u * u * u * p0.x + 3 * u * u * t * p1.x +
                     3 * u * t * t * p2.x + t * t * t * p3.x;
    const double y = u * u * u * p0.y + 3 * u * u * t * p1.y +
                     3 * u * t * t * p2.y + t * t * t * p3.y;
    out.push_back({x, y});
  }
}

void AppendArc(std::vector<SqPoint>& out, SqPoint c, double r, double a0_deg,
               double sweep_deg, int steps) {
  for (int i = 1; i <= steps; ++i) {
    const double a = (a0_deg + sweep_deg * i / steps) * kPi / 180.0;
    out.push_back({c.x + r * std::cos(a), c.y + r * std::sin(a)});
  }
}

/// 生成一个角的采样点（局部坐标：角的顶点在原点，形状朝 -x/+y 方向鼓起）。
/// 起点 (-pLen, 0) 在上/右边缘，终点 (0, pLen) 在另一条边，顺序固定。
std::vector<SqPoint> SquircleCorner(double radius, double budget) {
  std::vector<SqPoint> pts;
  const double rr = radius;
  const double pLen = std::min((1.0 + 0.6) * rr, budget);
  const double sEff = pLen <= rr ? 0.0 : (pLen / rr - 1.0);
  const double arcMeasure = 90.0 * (1.0 - sEff);
  const double arcLen = std::sin(arcMeasure / 2.0 * kPi / 180.0) * rr * std::sqrt(2.0);
  const double angleAlpha = (90.0 - arcMeasure) / 2.0;
  const double p3p4 = rr * std::tan(angleAlpha / 2.0 * kPi / 180.0);
  const double angleBeta = 45.0 * sEff;
  const double cc = p3p4 * std::cos(angleBeta * kPi / 180.0);
  const double dd = cc * std::tan(angleBeta * kPi / 180.0);
  const double bb = (pLen - arcLen - cc - dd) / 3.0;
  const double aa = 2.0 * bb;

  // 起点：x = -pLen, y = 0
  pts.push_back({-pLen, 0.0});
  // 第一段三次贝塞尔
  AppendCubic(pts, {-pLen, 0.0}, {-pLen + aa, 0.0}, {-pLen + aa + bb, 0.0},
              {-pLen + aa + bb + cc, dd}, 12);
  // 圆弧
  const SqPoint arcStart = pts.back();
  const SqPoint arcEnd{arcStart.x + arcLen, arcStart.y + arcLen};
  const double cx = arcStart.x - rr * std::sin(angleAlpha * kPi / 180.0);
  const double cy = arcStart.y + rr * std::cos(angleAlpha * kPi / 180.0);
  const double a0 = std::atan2(arcStart.y - cy, arcStart.x - cx) * 180.0 / kPi;
  AppendArc(pts, {cx, cy}, rr, a0, arcMeasure, 12);
  // 第二段三次贝塞尔
  const SqPoint p3{0.0, pLen};
  AppendCubic(pts, arcEnd, {0.0, arcEnd.y + cc}, {0.0, arcEnd.y + bb + cc}, p3,
              12);
  return pts;
}

HRGN CreateSquircleRegion(int width, int height, int radius) {
  if (width <= 0 || height <= 0) return nullptr;
  const double budget = std::min(width, height) / 2.0;
  const double rr = std::min<double>(radius, budget);
  if (rr <= 0.5) return nullptr;

  const std::vector<SqPoint> corner = SquircleCorner(rr, budget);
  std::vector<POINT> pts;
  pts.reserve(corner.size() * 4 + 8);

  auto push = [&](double x, double y) {
    POINT p{static_cast<LONG>(std::llround(x)), static_cast<LONG>(std::llround(y))};
    if (pts.empty() || pts.back().x != p.x || pts.back().y != p.y) pts.push_back(p);
  };
  // 四个角的顶点 + 旋转角度（顺时针：右上 → 右下 → 左下 → 左上）
  const double w = width, h = height;
  const SqPoint corners[4] = {{w, 0}, {w, h}, {0, h}, {0, 0}};
  for (int c = 0; c < 4; ++c) {
    const SqPoint o = corners[c];
    for (std::size_t i = 0; i < corner.size(); ++i) {
      const double x = corner[i].x, y = corner[i].y;
      double tx = x, ty = y;
      switch (c) {
        case 0: tx = x; ty = y; break;            // 右上：直接映射
        case 1: tx = -y; ty = x; break;           // 右下：顺时针 90°
        case 2: tx = -x; ty = -y; break;          // 左下：180°
        case 3: tx = y; ty = -x; break;           // 左上：270°
      }
      push(o.x + tx, o.y + ty);
    }
  }
  return CreatePolygonRgn(pts.data(), static_cast<int>(pts.size()), WINDING);
}

/// 统一给顶层窗口钉上「squircle + 可见边框」。
/// flutter_acrylic 每次切材质都会重置 DWM 非客户区属性，只靠 Dart 端
/// FindWindowW 调一次不够；放在 runner 里创建/改尺寸/改主题时都重钉。
void ApplyWindowFrame(HWND window) {
  if (!window) return;

  // 先明确关掉 Win11 的 DWM 正圆角，避免它盖在我们自己的 squircle 区域上。
  int pref = 1;  // DWMWCP_DONOTROUND
  DwmSetWindowAttribute(window, 33, &pref, sizeof(pref));

  RECT rc{};
  if (!GetWindowRect(window, &rc)) return;
  const int w = rc.right - rc.left;
  const int h = rc.bottom - rc.top;
  if (w <= 0 || h <= 0) return;
  const UINT dpi = GetDpiForWindow(window);
  const int radius =
      static_cast<int>(kWindowCornerRadiusDip * (dpi / 96.0));
  HRGN region = CreateSquircleRegion(w, h, radius);
  if (region) {
    SetWindowRgn(window, region, TRUE);
    // SetWindowRgn 成功后 region 归系统所有，不能 DeleteObject。
  }
}

/// Window attribute that enables dark mode window decorations.
///
/// Redefined in case the developer's machine has a Windows SDK older than
/// version 10.0.22000.0.
/// See: https://docs.microsoft.com/windows/win32/api/dwmapi/ne-dwmapi-dwmwindowattribute
#ifndef DWMWA_USE_IMMERSIVE_DARK_MODE
#define DWMWA_USE_IMMERSIVE_DARK_MODE 20
#endif

// Windows 11 22H2+ 的窗口圆角 / 边框颜色。旧 SDK 没有这两个宏，
// 这里写死数值，运行时失败会自动走 Win10 的 SetWindowRgn 兜底。
#ifndef DWMWA_WINDOW_CORNER_PREFERENCE
#define DWMWA_WINDOW_CORNER_PREFERENCE 33
#endif
#ifndef DWMWA_BORDER_COLOR
#define DWMWA_BORDER_COLOR 34
#endif
#ifndef DWMWCP_ROUND
#define DWMWCP_ROUND 2
#endif

constexpr const wchar_t kWindowClassName[] = L"FLUTTER_RUNNER_WIN32_WINDOW";

/// Registry key for app theme preference.
///
/// A value of 0 indicates apps should use dark mode. A non-zero or missing
/// value indicates apps should use light mode.
constexpr const wchar_t kGetPreferredBrightnessRegKey[] =
  L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize";
constexpr const wchar_t kGetPreferredBrightnessRegValue[] = L"AppsUseLightTheme";

// The number of Win32Window objects that currently exist.
static int g_active_window_count = 0;

using EnableNonClientDpiScaling = BOOL __stdcall(HWND hwnd);

// Scale helper to convert logical scaler values to physical using passed in
// scale factor
int Scale(int source, double scale_factor) {
  return static_cast<int>(source * scale_factor);
}

// Dynamically loads the |EnableNonClientDpiScaling| from the User32 module.
// This API is only needed for PerMonitor V1 awareness mode.
void EnableFullDpiSupportIfAvailable(HWND hwnd) {
  HMODULE user32_module = LoadLibraryA("User32.dll");
  if (!user32_module) {
    return;
  }
  auto enable_non_client_dpi_scaling =
      reinterpret_cast<EnableNonClientDpiScaling*>(
          GetProcAddress(user32_module, "EnableNonClientDpiScaling"));
  if (enable_non_client_dpi_scaling != nullptr) {
    enable_non_client_dpi_scaling(hwnd);
  }
  FreeLibrary(user32_module);
}

}  // namespace

// Manages the Win32Window's window class registration.
class WindowClassRegistrar {
 public:
  ~WindowClassRegistrar() = default;

  // Returns the singleton registrar instance.
  static WindowClassRegistrar* GetInstance() {
    if (!instance_) {
      instance_ = new WindowClassRegistrar();
    }
    return instance_;
  }

  // Returns the name of the window class, registering the class if it hasn't
  // previously been registered.
  const wchar_t* GetWindowClass();

  // Unregisters the window class. Should only be called if there are no
  // instances of the window.
  void UnregisterWindowClass();

 private:
  WindowClassRegistrar() = default;

  static WindowClassRegistrar* instance_;

  bool class_registered_ = false;
};

WindowClassRegistrar* WindowClassRegistrar::instance_ = nullptr;

const wchar_t* WindowClassRegistrar::GetWindowClass() {
  if (!class_registered_) {
    WNDCLASS window_class{};
    window_class.hCursor = LoadCursor(nullptr, IDC_ARROW);
    window_class.lpszClassName = kWindowClassName;
    window_class.style = CS_HREDRAW | CS_VREDRAW;
    window_class.cbClsExtra = 0;
    window_class.cbWndExtra = 0;
    window_class.hInstance = GetModuleHandle(nullptr);
    window_class.hIcon =
        LoadIcon(window_class.hInstance, MAKEINTRESOURCE(IDI_APP_ICON));
    window_class.hbrBackground = 0;
    window_class.lpszMenuName = nullptr;
    window_class.lpfnWndProc = Win32Window::WndProc;
    RegisterClass(&window_class);
    class_registered_ = true;
  }
  return kWindowClassName;
}

void WindowClassRegistrar::UnregisterWindowClass() {
  UnregisterClass(kWindowClassName, nullptr);
  class_registered_ = false;
}

Win32Window::Win32Window() {
  ++g_active_window_count;
}

Win32Window::~Win32Window() {
  --g_active_window_count;
  Destroy();
}

bool Win32Window::Create(const std::wstring& title,
                         const Point& origin,
                         const Size& size) {
  Destroy();

  const wchar_t* window_class =
      WindowClassRegistrar::GetInstance()->GetWindowClass();

  const POINT target_point = {static_cast<LONG>(origin.x),
                              static_cast<LONG>(origin.y)};
  HMONITOR monitor = MonitorFromPoint(target_point, MONITOR_DEFAULTTONEAREST);
  UINT dpi = FlutterDesktopGetDpiForMonitor(monitor);
  double scale_factor = dpi / 96.0;

  HWND window = CreateWindow(
      window_class, title.c_str(), WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
      Scale(origin.x, scale_factor), Scale(origin.y, scale_factor),
      Scale(size.width, scale_factor), Scale(size.height, scale_factor),
      nullptr, nullptr, GetModuleHandle(nullptr), this);

  if (!window) {
    return false;
  }

  ApplyWindowFrame(window);
  UpdateTheme(window);

  return OnCreate();
}

bool Win32Window::Show() {
  return ShowWindow(window_handle_, SW_SHOWNORMAL);
}

// static
LRESULT CALLBACK Win32Window::WndProc(HWND const window,
                                      UINT const message,
                                      WPARAM const wparam,
                                      LPARAM const lparam) noexcept {
  if (message == WM_NCCREATE) {
    auto window_struct = reinterpret_cast<CREATESTRUCT*>(lparam);
    SetWindowLongPtr(window, GWLP_USERDATA,
                     reinterpret_cast<LONG_PTR>(window_struct->lpCreateParams));

    auto that = static_cast<Win32Window*>(window_struct->lpCreateParams);
    EnableFullDpiSupportIfAvailable(window);
    that->window_handle_ = window;
  } else if (Win32Window* that = GetThisFromHandle(window)) {
    return that->MessageHandler(window, message, wparam, lparam);
  }

  return DefWindowProc(window, message, wparam, lparam);
}

LRESULT
Win32Window::MessageHandler(HWND hwnd,
                            UINT const message,
                            WPARAM const wparam,
                            LPARAM const lparam) noexcept {
  switch (message) {
    case WM_DESTROY:
      window_handle_ = nullptr;
      Destroy();
      if (quit_on_close_) {
        PostQuitMessage(0);
      }
      return 0;

    case WM_DPICHANGED: {
      auto newRectSize = reinterpret_cast<RECT*>(lparam);
      LONG newWidth = newRectSize->right - newRectSize->left;
      LONG newHeight = newRectSize->bottom - newRectSize->top;

      SetWindowPos(hwnd, nullptr, newRectSize->left, newRectSize->top, newWidth,
                   newHeight, SWP_NOZORDER | SWP_NOACTIVATE);
      ApplyWindowFrame(hwnd);

      return 0;
    }
    case WM_SIZE: {
      RECT rect = GetClientArea();
      if (child_content_ != nullptr) {
        // Size and position the child window.
        MoveWindow(child_content_, rect.left, rect.top, rect.right - rect.left,
                   rect.bottom - rect.top, TRUE);
      }
      // 改变尺寸后 Win10 的圆角区域要按新窗口宽高重算。
      ApplyWindowFrame(hwnd);
      return 0;
    }

    case WM_ACTIVATE:
      if (child_content_ != nullptr) {
        SetFocus(child_content_);
      }
      return 0;

    case WM_DWMCOLORIZATIONCOLORCHANGED:
      UpdateTheme(hwnd);
      return 0;
  }

  return DefWindowProc(window_handle_, message, wparam, lparam);
}

void Win32Window::Destroy() {
  OnDestroy();

  if (window_handle_) {
    DestroyWindow(window_handle_);
    window_handle_ = nullptr;
  }
  if (g_active_window_count == 0) {
    WindowClassRegistrar::GetInstance()->UnregisterWindowClass();
  }
}

Win32Window* Win32Window::GetThisFromHandle(HWND const window) noexcept {
  return reinterpret_cast<Win32Window*>(
      GetWindowLongPtr(window, GWLP_USERDATA));
}

void Win32Window::SetChildContent(HWND content) {
  child_content_ = content;
  SetParent(content, window_handle_);
  RECT frame = GetClientArea();

  MoveWindow(content, frame.left, frame.top, frame.right - frame.left,
             frame.bottom - frame.top, true);

  SetFocus(child_content_);
}

RECT Win32Window::GetClientArea() {
  RECT frame;
  GetClientRect(window_handle_, &frame);
  return frame;
}

HWND Win32Window::GetHandle() {
  return window_handle_;
}

void Win32Window::SetQuitOnClose(bool quit_on_close) {
  quit_on_close_ = quit_on_close;
}

bool Win32Window::OnCreate() {
  // No-op; provided for subclasses.
  return true;
}

void Win32Window::OnDestroy() {
  // No-op; provided for subclasses.
}

void Win32Window::UpdateTheme(HWND const window) {
  DWORD light_mode;
  DWORD light_mode_size = sizeof(light_mode);
  LSTATUS result = RegGetValue(HKEY_CURRENT_USER, kGetPreferredBrightnessRegKey,
                               kGetPreferredBrightnessRegValue,
                               RRF_RT_REG_DWORD, nullptr, &light_mode,
                               &light_mode_size);

  if (result == ERROR_SUCCESS) {
    BOOL enable_dark_mode = light_mode == 0;
    DwmSetWindowAttribute(window, DWMWA_USE_IMMERSIVE_DARK_MODE,
                          &enable_dark_mode, sizeof(enable_dark_mode));
  }
}
