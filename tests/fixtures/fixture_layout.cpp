#define EXPORT __attribute__((visibility("default")))
namespace demo {
struct Base { int b; virtual ~Base(); virtual int f(); };
struct Derived : Base { long long d; int f() override; };
class Widget { public: int w; void m(int) noexcept; private: double secret; };
struct VBase { int v; };
struct Mid : virtual VBase { int m; };
struct Leaf : Mid { int l; };
}
demo::Base::~Base() {}
int demo::Base::f() { return b; }
int demo::Derived::f() { return (int)d; }
void demo::Widget::m(int x) noexcept { w = x; }
extern "C" EXPORT int use_cpp(demo::Derived *d, demo::Widget w, demo::Leaf *l) { return d->f() + w.w + l->l + l->m + l->v; }
extern "C" EXPORT demo::Leaf make_leaf() { demo::Leaf l; l.l=1; l.m=2; l.v=3; return l; }
extern "C" EXPORT int plain_fn(int x) noexcept { return x; }
extern "C" EXPORT int throwing_fn(int x) { if (x < 0) throw x; return x; }
