cmake_minimum_required(VERSION 3.5.0)
project(qw_ohos_entry LANGUAGES CXX)
# 复用 shells/harmonyos-pc/napi 下的 NAPI 封装与 Rust 核心链接配置
add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../../../../napi" qw_ohos_napi)
