/*
 * QWGuard 鸿蒙 PC NAPI 模块：把 Rust 核心的 qw_ohos_invoke JSON 桥暴露给 ArkTS。
 * 仅做参数/缓冲区搬运，不在此处做业务判断；业务结果统一看返回的 JSON 信封。
 */
#include "napi/native_api.h"

#include <new>
#include <string>

#include "qw_ohos_bridge.h"

namespace {

constexpr size_t kBridgeBufSize = 1024 * 1024;

std::string read_string(napi_env env, napi_value value, bool &ok) {
  ok = false;
  napi_valuetype type = napi_undefined;
  if (napi_typeof(env, value, &type) != napi_ok || type != napi_string) {
    return {};
  }
  size_t len = 0;
  if (napi_get_value_string_utf8(env, value, nullptr, 0, &len) != napi_ok) {
    return {};
  }
  std::string out(len + 1, '\0');
  if (len > 0) {
    size_t copied = 0;
    if (napi_get_value_string_utf8(env, value, out.data(), len + 1, &copied) != napi_ok) {
      return {};
    }
    out.resize(copied);
  } else {
    out.clear();
  }
  ok = true;
  return out;
}

std::string error_envelope(const char *message) {
  return std::string("{\"success\":false,\"code\":-1,\"message\":\"") + message +
         "\",\"data\":null}";
}

napi_value make_string(napi_env env, const std::string &text) {
  napi_value result = nullptr;
  napi_create_string_utf8(env, text.c_str(), text.size(), &result);
  return result;
}

napi_value Invoke(napi_env env, napi_callback_info info) {
  size_t argc = 2;
  napi_value argv[2] = {nullptr, nullptr};
  if (napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr) != napi_ok || argc < 1) {
    return make_string(env, error_envelope("操作名称为空"));
  }

  bool action_ok = false;
  std::string action = read_string(env, argv[0], action_ok);
  if (!action_ok || action.empty()) {
    return make_string(env, error_envelope("操作名称为空"));
  }

  std::string request;
  if (argc >= 2) {
    bool req_ok = false;
    request = read_string(env, argv[1], req_ok);
    // 第二参数允许省略或 null；传了非字符串则明确报错，避免静默忽略坏请求。
    napi_valuetype req_type = napi_undefined;
    if (argc >= 2 && argv[1] != nullptr) {
      napi_typeof(env, argv[1], &req_type);
    }
    if (!req_ok && req_type != napi_undefined && req_type != napi_null) {
      return make_string(env, error_envelope("请求参数必须是字符串"));
    }
  }

  char *buf = new (std::nothrow) char[kBridgeBufSize];
  if (buf == nullptr) {
    return make_string(env, error_envelope("内存不足"));
  }
  buf[0] = '\0';
  int rc = qw_ohos_invoke(action.c_str(), request.empty() ? nullptr : request.c_str(), buf,
                          kBridgeBufSize);
  std::string out;
  if (rc == 0) {
    out.assign(buf);
  } else if (rc == -2) {
    out = error_envelope("缓冲区不足");
  } else if (rc == -4) {
    out = error_envelope("原生接口内部错误");
  } else {
    out = error_envelope("原生接口参数错误");
  }
  delete[] buf;
  return make_string(env, out);
}

napi_value BridgeVersion(napi_env env, napi_callback_info /*info*/) {
  return make_string(env, QW_OHOS_BRIDGE_VERSION);
}

napi_value Init(napi_env env, napi_value exports) {
  napi_property_descriptor desc[] = {
      {"invoke", nullptr, Invoke, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"bridgeVersion", nullptr, BridgeVersion, nullptr, nullptr, nullptr, napi_default,
       nullptr},
  };
  napi_define_properties(env, exports, sizeof(desc) / sizeof(desc[0]), desc);
  return exports;
}

napi_module g_module = {
    1,
    0,
    nullptr,
    Init,
    "qw_ohos",
    nullptr,
    {0},
};

}  // namespace

extern "C" __attribute__((constructor)) void RegisterQwOhosModule(void) {
  napi_module_register(&g_module);
}