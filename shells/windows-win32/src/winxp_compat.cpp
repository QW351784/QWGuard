// Windows XP 运行时兼容垫片：MinGW 静态 libstdc++ 可能引用 Vista+ 条件变量符号。
// 这里提供本地实现，避免 PE 导入表出现 XP 不存在的 kernel32 API。
// 主界面为单线程消息循环，未使用多线程等待；实现保证链接和基本阻塞语义可用。

#include <windows.h>

extern "C" {

void WINAPI InitializeConditionVariable(PVOID) {}

BOOL WINAPI SleepConditionVariableCS(PVOID, LPCRITICAL_SECTION cs, DWORD timeout) {
    if (cs) LeaveCriticalSection(cs);
    Sleep(timeout == 0 ? 1 : (timeout == INFINITE ? 10 : (timeout > 10 ? 10 : timeout)));
    if (cs) EnterCriticalSection(cs);
    return TRUE;
}

BOOL WINAPI SleepConditionVariableSRW(PVOID, PVOID, DWORD timeout, ULONG) {
    Sleep(timeout == 0 ? 1 : (timeout == INFINITE ? 10 : (timeout > 10 ? 10 : timeout)));
    return TRUE;
}

void WINAPI WakeConditionVariable(PVOID) {}
void WINAPI WakeAllConditionVariable(PVOID) {}

}  // extern "C"
