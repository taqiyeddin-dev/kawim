#define EXPORT __attribute__((visibility("default")))
struct Api { int version; int inserted; int flags; };
EXPORT int register_api(void *api) { return ((struct Api *)api)->version; }
