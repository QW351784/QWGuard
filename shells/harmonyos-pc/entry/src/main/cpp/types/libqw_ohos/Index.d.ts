// QWGuard 鸿蒙 PC NAPI 模块类型声明（ohos-json-v2）
// 使用：import qwOhos from 'libqw_ohos.so';

interface QwOhosNative {
  /** 调用原生能力，返回统一 JSON 信封字符串。 */
  invoke(action: string, request?: string): string;
  /** 返回桥接协议版本，当前为 ohos-json-v2。 */
  bridgeVersion(): string;
}

declare const qwOhos: QwOhosNative;
export default qwOhos;
