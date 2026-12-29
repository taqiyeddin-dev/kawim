#define EXPORT __attribute__((visibility("default")))
typedef long handle_t;
EXPORT long use_handle(handle_t h) { return h; }
