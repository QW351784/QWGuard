cmake_minimum_required(VERSION 3.20)
project(QWGuard.Win32 LANGUAGES CXX)
enable_language(RC)

if(NOT WIN32)
  message(FATAL_ERROR "QWGuard Win32 compatibility shell must be built for Windows")
endif()

option(QWGUARD_TARGET_WIN7 "Build Windows 7 compatible variant (NT 6.1)" OFF)
option(QWGUARD_TARGET_XP "Build Windows XP compatible variant (NT 5.1 x86 / 5.2 x64)" OFF)
option(QWGUARD_TARGET_VISTA "Build Windows Vista compatible variant (NT 6.0)" OFF)

set(QWGUARD_LEGACY_COUNT 0)
foreach(_opt QWGUARD_TARGET_XP QWGUARD_TARGET_VISTA QWGUARD_TARGET_WIN7)
  if(${_opt})
    math(EXPR QWGUARD_LEGACY_COUNT "${QWGUARD_LEGACY_COUNT} + 1")
  endif()
endforeach()
if(QWGUARD_LEGACY_COUNT GREATER 1)
  message(FATAL_ERROR "QWGUARD_TARGET_XP / QWGUARD_TARGET_VISTA / QWGUARD_TARGET_WIN7 are mutually exclusive")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(MINGW)
  set(CMAKE_RC_FLAGS "${CMAKE_RC_FLAGS} --codepage=65001")
endif()

if(QWGUARD_TARGET_XP)
  if(CMAKE_SIZEOF_VOID_P EQUAL 8)
    set(QWGUARD_WINVER 0x0502)
    set(QWGUARD_SUBSYSTEM 5.02)
  else()
    set(QWGUARD_WINVER 0x0501)
    set(QWGUARD_SUBSYSTEM 5.01)
  endif()
  set(QWGUARD_RC app-legacy.rc)
  set(QWGUARD_TAG QWGUARD_TARGET_XP)
  set(QWGUARD_EXTRA_SRC src/winxp_compat.cpp)
elseif(QWGUARD_TARGET_VISTA)
  set(QWGUARD_WINVER 0x0600)
  set(QWGUARD_SUBSYSTEM 6.00)
  set(QWGUARD_RC app.rc)
  set(QWGUARD_TAG QWGUARD_TARGET_VISTA)
  set(QWGUARD_EXTRA_SRC src/winxp_compat.cpp)
elseif(QWGUARD_TARGET_WIN7)
  set(QWGUARD_WINVER 0x0601)
  set(QWGUARD_SUBSYSTEM 6.01)
  set(QWGUARD_RC app.rc)
  set(QWGUARD_TAG QWGUARD_TARGET_WIN7)
  set(QWGUARD_EXTRA_SRC "")
else()
  set(QWGUARD_WINVER 0x0602)
  set(QWGUARD_SUBSYSTEM 6.02)
  set(QWGUARD_RC app.rc)
  set(QWGUARD_TAG "")
  set(QWGUARD_EXTRA_SRC "")
endif()

add_executable(QWGuard.Win32 WIN32
  src/main.cpp
  src/core.cpp
  src/i18n.cpp
  src/json.cpp
  ${QWGUARD_EXTRA_SRC}
  ${QWGUARD_RC}
)

target_compile_definitions(QWGuard.Win32 PRIVATE
  UNICODE
  _UNICODE
  WIN32_LEAN_AND_MEAN
  _WIN32_WINNT=${QWGUARD_WINVER}
  WINVER=${QWGUARD_WINVER}
  ${QWGUARD_TAG}
)

if(MINGW)
  target_compile_options(QWGuard.Win32 PRIVATE
    -municode -O2 -Wall
    -finput-charset=UTF-8 -fexec-charset=UTF-8 -fwide-exec-charset=UTF-16LE
  )
  target_link_options(QWGuard.Win32 PRIVATE
    -municode -static -static-libgcc -static-libstdc++
    -Wl,--allow-multiple-definition
    -Wl,--subsystem,windows:${QWGUARD_SUBSYSTEM}
  )
elseif(MSVC)
  target_compile_options(QWGuard.Win32 PRIVATE /utf-8 /W3 /EHsc)
  set_property(TARGET QWGuard.Win32 PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded")
endif()

target_link_libraries(QWGuard.Win32 PRIVATE comctl32 shell32 gdi32 user32 advapi32)

set_target_properties(QWGuard.Win32 PROPERTIES
  OUTPUT_NAME "QWGuard.Win32"
  VS_GLOBAL_GenerateManifest "false"
)

if(MSVC)
  set_target_properties(QWGuard.Win32 PROPERTIES
    LINK_FLAGS "/MANIFEST:NO /SUBSYSTEM:WINDOWS,${QWGUARD_SUBSYSTEM}"
  )
endif()
