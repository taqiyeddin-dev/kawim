#define EXPORT __declspec(dllexport)
namespace demo {
struct Base { int b; virtual ~Base(); virtual int f(); };
struct Derived : Base { long long d; int f() override; };
class Widget { public: int w; void m(int) noexcept; private: double secret; };
}
demo::Base::~Base() {}
int demo::Base::f() { return b; }
int demo::Derived::f() { return (int)d; }
void demo::Widget::m(int x) noexcept { w = x; }
extern "C" EXPORT int use_cpp(demo::Derived *d, demo::Widget w) { return d->f() + w.w; }
extern "C" EXPORT int plain_fn(int x) noexcept { return x; }
