#define EXPORT __attribute__((visibility("default")))
struct Config { int a; int inserted; int b; char tag; };
EXPORT int use_config(struct Config c) { return c.a + c.b + c.tag + c.inserted; }
