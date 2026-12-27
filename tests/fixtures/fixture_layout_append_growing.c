#define EXPORT __attribute__((visibility("default")))
struct Config { int a; int b; char tag; long long extra; };
struct Handle { int a; int b; int extra; };
EXPORT int use_config(struct Config c) { return c.a + c.b + c.tag + (int)c.extra; }
EXPORT int use_handle(struct Handle *h) { return h->a + h->b + h->extra; }
