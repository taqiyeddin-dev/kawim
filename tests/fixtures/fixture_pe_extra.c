#include <stddef.h>
#define EXPORT __declspec(dllexport)
union Value { int i; double d; };
struct Outer { struct { int a; long b; } inner; int tag; };
typedef struct { int x; int y; } anon_point_t;
enum Big { BIG_A = 0, BIG_B = 1 };
EXPORT union Value make_value(int i) { union Value v; v.i = i; return v; }
EXPORT int outer_tag(struct Outer *o) { return o->tag + o->inner.a; }
EXPORT int anon_sum(anon_point_t p) { return p.x + p.y; }
EXPORT double vec_add(double a, double b) { return a + b; }
EXPORT __vectorcall double vec_call(double a, double b, double c) { return a + b + c; }
EXPORT wchar_t wide_first(const wchar_t *s) { return s ? s[0] : 0; }
EXPORT long double ld_scale(long double v, int f) { return v * f; }
EXPORT void noargs(void) {}
EXPORT int arr_param(int values[], unsigned n) { return n ? values[0] : 0; }
EXPORT const char *const *argv_like(int argc) { (void)argc; return 0; }

int _fltused;
