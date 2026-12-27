#define EXPORT __declspec(dllexport)
namespace demo {
class EXPORT Klass { public: int v; int method(int x); };
int Klass::method(int x) { return v + x; }
enum class Color : unsigned char { Red, Green };
EXPORT Color pick(Color c) { return c; }
EXPORT int member_ptr(int Klass::*mp, Klass *k) { return k->*mp; }
EXPORT int member_fn(int (Klass::*mf)(int), Klass *k) { return (k->*mf)(3); }
struct EXPORT Base { int b; virtual int f(int x); };
int Base::f(int x) { return b + x; }
struct EXPORT Derived : Base { int d; int f(int x) override; };
int Derived::f(int x) { return d + x; }
}
