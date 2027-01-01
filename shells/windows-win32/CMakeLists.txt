cmake_minimum_required(VERSION 3.20)
project(QWGuard.Win32 LANGUAGES CXX)
enable_language(RC)

if(NOT WIN32)
  message(FATAL_ERROR "QWGuard Win32 compatibility shell must be built on Windows")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(QWGuard.Win32 WIN32
  src/main.cpp
  src/core.cpp
  src/i18n.cpp
  src/json.cpp
  app.rc
)

target_compile_definitions(QWGuard.Win32 PRIVATE
  UNICODE
  _UNICODE
  WIN32_LEAN_AND_MEAN
  _WIN32_WINNT=0x0602
  WINVER=0x0602
)
target_compile_options(QWGuard.Win32 PRIVATE /utf-8 /W3 /EHsc)
set_property(TARGET QWGuard.Win32 PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded")
target_link_libraries(QWGuard.Win32 PRIVATE comctl32 shell32 gdi32 user32)

# 不依赖 VC++ 运行库 DLL（/MT 静态链接），Windows 8 干净系统也可直接运行。
set_target_properties(QWGuard.Win32 PROPERTIES
  OUTPUT_NAME "QWGuard.Win32"
  LINK_FLAGS "/MANIFEST:NO"
  VS_GLOBAL_GenerateManifest "false"
)
