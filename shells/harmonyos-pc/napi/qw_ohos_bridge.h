/*
 * QWGuard 鸿蒙 PC（HarmonyOS PC）NAPI JSON 桥接口
 * 版本：ohos-json-v2
 *
 * 约定：
 *  - action / request_json 为 UTF-8 C 字符串；无请求可传 NULL 或 ""。
 *  - 返回值 0 表示 JSON 信封已写入 buf；-1 参数错，-2 缓冲区不足，-4 内部错误已拦截。
 *  - 业务成功与否看信封内 success/code 字段（与主程序 FFI 完全一致）。
 *  - buf 由调用方分配，函数保证以 '\0' 结尾；建议至少 1 MiB 以容纳硬件/磁盘/网络结果。
 */
#ifndef QWGUARD_OHOS_BRIDGE_H
#define QWGUARD_OHOS_BRIDGE_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define QW_OHOS_BRIDGE_VERSION "ohos-json-v2"

int qw_ohos_invoke(const char *action, const char *request_json, char *buf, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* QWGUARD_OHOS_BRIDGE_H */
