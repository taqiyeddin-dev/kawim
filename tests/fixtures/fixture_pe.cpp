#include <stddef.h>
#define EXPORT __declspec(dllexport)
namespace demo {
struct EXPORT Widget {
  int value;
  int compute(const char *label, size_t n) const;
  int compute(int x) const;
  static int create(int seed);
};
int Widget::compute(const char *label, size_t n) const {
  return value + (int)n + (label ? label[0] : 0);
}
int Widget::compute(int x) const { return value + x; }
int Widget::create(int seed) { return seed * 3; }
EXPORT long process(const long &input, long &&extra) { return input + extra; }
EXPORT long process(long input) { return input * 2; }
template <typename T> EXPORT T twice(T v) { return v + v; }
template EXPORT int twice<int>(int);
} // namespace demo
extern "C" EXPORT int use_widget(demo::Widget *w) {
  return w->compute("x", 3) + w->compute(4) + demo::twice<int>(2);
}
