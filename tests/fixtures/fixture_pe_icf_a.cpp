#define EXPORT __declspec(dllexport)
struct EXPORT Alpha { int v; int get() const; };
int Alpha::get() const { return v + 1; }
