#define EXPORT __declspec(dllexport)
struct EXPORT Beta { int v; int get() const; };
int Beta::get() const { return v + 1; }
