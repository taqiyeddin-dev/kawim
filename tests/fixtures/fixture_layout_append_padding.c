#define EXPORT __attribute__((visibility("default")))
struct Config { int a; int b; char tag; char extra; };
EXPORT int use_config(struct Config c) { return c.a + c.b + c.tag + c.extra; }
