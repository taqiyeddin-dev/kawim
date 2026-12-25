#include <cstddef>
namespace demo {
struct Widget {
  int value;
  int compute(const char *label, std::size_t n) const;
  int compute(int x) const;
};
__attribute__((visibility("default"))) int Widget::compute(const char *label, std::size_t n) const {
  return value + (int)n + (label ? label[0] : 0);
}
__attribute__((visibility("default"))) int Widget::compute(int x) const { return value + x; }
__attribute__((visibility("default"))) long process(const long &input, long &&extra) { return input + extra; }
__attribute__((visibility("default"))) long process(long input) { return input * 2; }
template <typename T> __attribute__((visibility("default"))) T twice(T v) { return v + v; }
template __attribute__((visibility("default"))) int twice<int>(int);
} // namespace demo
extern "C" __attribute__((visibility("default"))) int use_widget(demo::Widget *w) {
  return w->compute("x", 3) + w->compute(4) + demo::twice<int>(2);
}
