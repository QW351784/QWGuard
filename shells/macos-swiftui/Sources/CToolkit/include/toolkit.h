#ifndef QWGUARD_TOOLKIT_H
#define QWGUARD_TOOLKIT_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
int32_t ping(void);
int32_t get_hardware_info(uint8_t *buf, size_t len);
int32_t get_hardware_metrics(uint8_t *buf, size_t len);
int32_t cleanup_scan_mode(const char *mode, const char *path, uint8_t *buf, size_t len);
int32_t cleanup_progress(uint8_t *buf, size_t len);
int32_t execute_cleanup(const char *req, uint8_t *buf, size_t len);
int32_t scan_file(const char *engine, const char *target, uint8_t *buf, size_t len);
int32_t env_check(uint8_t *buf, size_t len);
int32_t runtime_status(uint8_t *buf, size_t len);
int32_t shortcut_arrow(int32_t on, uint8_t *buf, size_t len);
int32_t file_ext_show(int32_t show, uint8_t *buf, size_t len);
#ifdef __cplusplus
}
#endif
#endif
