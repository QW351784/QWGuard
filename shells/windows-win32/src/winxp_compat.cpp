// Windows XP 运行时兼容垫片：MinGW 静态 libstdc++ 可能引用 Vista+ 条件变量符号。
// 为调用方使用的 __imp_* 指针槽提供本地函数地址，避免 PE 导入表出现 XP 不存在的 API。

#include <windows.h>

extern "C" {

void WINAPI qw_InitializeConditionVariable(PVOID) {}

BOOL WINAPI qw_SleepConditionVariableCS(PVOID, LPCRITICAL_SECTION cs, DWORD timeout) {
    if (cs) LeaveCriticalSection(cs);
    Sleep(timeout == 0 ? 1 : (timeout == INFINITE ? 10 : (timeout > 10 ? 10 : timeout)));
    if (cs) EnterCriticalSection(cs);
    return TRUE;
}

void WINAPI qw_WakeConditionVariable(PVOID) {}
void WINAPI qw_WakeAllConditionVariable(PVOID) {}

#if defined(_WIN64)
__attribute__((used)) void (WINAPI *qw_imp_InitializeConditionVariable)(PVOID) __asm__("__imp_InitializeConditionVariable") = qw_InitializeConditionVariable;
__attribute__((used)) BOOL (WINAPI *qw_imp_SleepConditionVariableCS)(PVOID, LPCRITICAL_SECTION, DWORD) __asm__("__imp_SleepConditionVariableCS") = qw_SleepConditionVariableCS;
__attribute__((used)) void (WINAPI *qw_imp_WakeConditionVariable)(PVOID) __asm__("__imp_WakeConditionVariable") = qw_WakeConditionVariable;
__attribute__((used)) void (WINAPI *qw_imp_WakeAllConditionVariable)(PVOID) __asm__("__imp_WakeAllConditionVariable") = qw_WakeAllConditionVariable;
#else
__attribute__((used)) void (WINAPI *qw_imp_InitializeConditionVariable)(PVOID) __asm__("__imp__InitializeConditionVariable@4") = qw_InitializeConditionVariable;
__attribute__((used)) BOOL (WINAPI *qw_imp_SleepConditionVariableCS)(PVOID, LPCRITICAL_SECTION, DWORD) __asm__("__imp__SleepConditionVariableCS@12") = qw_SleepConditionVariableCS;
__attribute__((used)) void (WINAPI *qw_imp_WakeConditionVariable)(PVOID) __asm__("__imp__WakeConditionVariable@4") = qw_WakeConditionVariable;
__attribute__((used)) void (WINAPI *qw_imp_WakeAllConditionVariable)(PVOID) __asm__("__imp__WakeAllConditionVariable@4") = qw_WakeAllConditionVariable;
#endif

}  // extern "C"
