#define EXPORT __declspec(dllexport)
struct A { int v; };
struct B { int v; };
EXPORT int fold_a(struct A *p) { return p->v + 1; }
EXPORT int fold_b(struct B *p) { return p->v + 1; }
EXPORT int unique_fn(int x) { return x * 7 + 3; }
