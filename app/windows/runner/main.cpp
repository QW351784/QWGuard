#include <flutter/dart_project.h>
#include <flutter/flutter_view_controller.h>
#include <windows.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>

#include "flutter_window.h"
#include "utils.h"

namespace {

// Task 4 installer contract: d3d12 is the default, d3d11 is selected only
// when the installer probe writes render-backend.txt or sets QWGUARD_RENDER.
// Task 3 installers do neither, so they keep the Impeller-only path.
std::filesystem::path GetExecutableDirectory() {
  wchar_t exe_path[MAX_PATH] = {0};
  if (::GetModuleFileNameW(nullptr, exe_path, MAX_PATH) > 0) {
    return std::filesystem::path(exe_path).parent_path();
  }
  return {};
}

std::string GetRenderBackend() {
  const auto exe_dir = GetExecutableDirectory();
  if (!exe_dir.empty()) {
    const auto config_path = exe_dir / L"render-backend.txt";
    std::ifstream config(config_path);
    std::string backend;
    if (config >> backend && (backend == "d3d12" || backend == "d3d11")) {
      return backend;
    }
  }

  char* env_value = nullptr;
  size_t env_len = 0;
  if (_dupenv_s(&env_value, &env_len, "QWGUARD_RENDER") == 0 &&
      env_value != nullptr) {
    std::string backend(env_value);
    free(env_value);
    if (backend == "d3d12" || backend == "d3d11") {
      return backend;
    }
  }

  return "d3d12";
}

}  // namespace

int APIENTRY wWinMain(_In_ HINSTANCE instance, _In_opt_ HINSTANCE prev,
                      _In_ wchar_t *command_line, _In_ int show_command) {
  // Attach to console when present (e.g., 'flutter run') or create a
  // new console when running with a debugger.
  if (!::AttachConsole(ATTACH_PARENT_PROCESS) && ::IsDebuggerPresent()) {
    CreateAndAttachConsole();
  }

  // Initialize COM, so that it is available for use in the library and/or
  // plugins.
  ::CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

  // 资源路径必须锚定在 exe 所在目录。Flutter 脚手架默认传相对路径
  // L"data"，依赖当前工作目录；从 Run 对话框、计划任务、CI 启动时
  // 工作目录不是安装目录，引擎找不到 flutter_assets 会直接创建失败。
  const auto exe_dir = GetExecutableDirectory();
  const auto data_dir = exe_dir.empty() ? std::filesystem::path(L"data")
                                        : exe_dir / L"data";
  flutter::DartProject project(data_dir.wstring());
  const bool use_d3d11 = GetRenderBackend() == "d3d11";
  project.set_impeller_switch(use_d3d11 ? flutter::ImpellerSwitch::Disabled
                                       : flutter::ImpellerSwitch::Enabled);

  std::vector<std::string> command_line_arguments =
      GetCommandLineArguments();

  project.set_dart_entrypoint_arguments(std::move(command_line_arguments));

  FlutterWindow window(project);
  Win32Window::Point origin(10, 10);
  Win32Window::Size size(1280, 720);
  if (!window.Create(L"system_toolbox", origin, size)) {
    return EXIT_FAILURE;
  }
  window.SetQuitOnClose(true);

  ::MSG msg;
  while (::GetMessage(&msg, nullptr, 0, 0)) {
    ::TranslateMessage(&msg);
    ::DispatchMessage(&msg);
  }

  ::CoUninitialize();
  return EXIT_SUCCESS;
}
