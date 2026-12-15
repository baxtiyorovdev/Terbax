#ifndef TERBAX_IOS_BRIDGE_H
#define TERBAX_IOS_BRIDGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint8_t *ptr;
    size_t len;
    char *name_ptr;
} IosByteBuffer;

typedef struct {
    char *(*read_clipboard)(void);
    bool (*write_clipboard)(const char *text);
    IosByteBuffer (*pick_open_document)(const char *extensions_csv);
    bool (*pick_save_document)(const char *suggested_name, const uint8_t *data, size_t len);
    bool (*share_file)(const char *title, const char *file_name, const uint8_t *data, size_t len);
    void (*free_c_string)(char *ptr);
    void (*free_buffer)(IosByteBuffer buf);
} IosNativeHooks;

void terbax_ios_register_hooks(IosNativeHooks hooks);
void terbax_ios_on_lifecycle(int32_t state_code);
void terbax_ios_on_network(int32_t state_code, int32_t transport_code, bool metered);
void terbax_ios_on_memory_warning(int32_t level);
void terbax_ios_on_keyboard_frame(bool visible, float height_pt, float safe_bottom_pt);

#ifdef __cplusplus
}
#endif

#endif /* TERBAX_IOS_BRIDGE_H */
