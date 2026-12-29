#define EXPORT __attribute__((visibility("default")))
EXPORT int soname_probe(int x) { return x + 1; }
