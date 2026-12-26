// QWGuard 鸿蒙 PC NAPI 模块类型声明（ohos-json-v1）
// 使用：import qwOhos from 'libqw_ohos.so';

/**
 * 调用原生能力，返回统一 JSON 信封字符串：
 * {"success":true,"code":0,"message":"...","data":{...}}
 * 业务失败同样以 JSON 信封返回；请求参数必须是 JSON 字符串。
 */
export const invoke: (action: string, request?: string) => string;

/** 返回桥接协议版本，当前为 ohos-json-v1。 */
export const bridgeVersion: () => string;