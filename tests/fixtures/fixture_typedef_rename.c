#include <stddef.h>
#include <stdarg.h>
struct Point { int x; int y; };
enum Mode { MODE_OFF = 0, MODE_ON = 1 };
typedef unsigned long handle2_t;
typedef int (*callback_t)(void *ctx, const char *msg);
__attribute__((visibility("default"))) int process(const char *input, size_t length) { return (int)length + (input ? input[0] : 0); }
__attribute__((visibility("default"))) long int scale(long value, signed int factor) { return value * factor; }
__attribute__((visibility("default"))) struct Point move_point(struct Point p, int dx, int dy) { p.x += dx; p.y += dy; return p; }
__attribute__((visibility("default"))) enum Mode set_mode(enum Mode m, volatile int *flag) { *flag = (int)m; return m; }
__attribute__((visibility("default"))) handle2_t open_handle(const char *restrict path, int flags) { return (handle2_t)(path ? path[0] : 0) + flags; }
__attribute__((visibility("default"))) int register_cb(callback_t cb, void *ctx) { return cb(ctx, "hi"); }
__attribute__((visibility("default"))) int sum_all(int count, ...) { va_list ap; va_start(ap, count); int s = 0; for (int i = 0; i < count; i++) s += va_arg(ap, int); va_end(ap); return s; }
__attribute__((visibility("default"))) unsigned long long checksum(const unsigned char *data, size_t n) { unsigned long long s = 0; for (size_t i = 0; i < n; i++) s += data[i]; return s; }
__attribute__((visibility("default"))) _Bool is_ready(const struct Point *p) { return p && p->x > 0; }
__attribute__((visibility("default"))) void fill(int values[16], unsigned count) { for (unsigned i = 0; i < count && i < 16; i++) values[i] = (int)i; }
