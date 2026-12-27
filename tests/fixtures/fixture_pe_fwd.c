#define EXPORT __declspec(dllexport)
EXPORT int real_fn(int x) { return x + 1; }
EXPORT int exported_data = 42;
