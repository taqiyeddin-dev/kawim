#define EXPORT __attribute__((visibility("default")))
struct Config { int alpha; int b; char tag; };
EXPORT int use_config(struct Config c) { return c.alpha + c.b + c.tag; }
