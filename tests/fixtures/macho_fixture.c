#include <stddef.h>
__attribute__((visibility("default"))) int process(const char *input, size_t length) { return (int)length + (input ? input[0] : 0); }
__attribute__((visibility("default"))) long scale(long v, int f) { return v*f; }
