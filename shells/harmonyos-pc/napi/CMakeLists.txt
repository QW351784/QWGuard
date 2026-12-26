cmake_minimum_required(VERSION 3.5.0)
project(qw_ohos LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# 默认使用仓库内 OHOS ARM64 Rust 发布产物，可在 DevEco/命令行用 -DQW_TOOLKIT_NATIVE_LIB=... 覆盖。
set(QW_TOOLKIT_NATIVE_LIB
    "${CMAKE_CURRENT_SOURCE_DIR}/../../../native/target/aarch64-unknown-linux-ohos/release/libtoolkit_native.so"
    CACHE FILEPATH "Prebuilt QWGuard Rust core for HarmonyOS ARM64")

add_library(toolkit_native SHARED IMPORTED)
set_target_properties(toolkit_native PROPERTIES
    IMPORTED_LOCATION "${QW_TOOLKIT_NATIVE_LIB}"
    IMPORTED_NO_SONAME TRUE)

add_library(qw_ohos SHARED qw_ohos_module.cpp)
target_include_directories(qw_ohos PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(qw_ohos PUBLIC toolkit_native ace_napi.z)

# 把 Rust 核心库一并放到 CMake 输出目录，Hvigor 的 ProcessLibs 才会把它打进 HAP。
add_custom_command(TARGET qw_ohos POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${QW_TOOLKIT_NATIVE_LIB}"
        "$<TARGET_FILE_DIR:qw_ohos>/libtoolkit_native.so"
    COMMENT "Copy QWGuard Rust core library beside libqw_ohos.so")