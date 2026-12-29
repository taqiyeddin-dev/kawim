#include <tiers_pub.h>
#define EXPORT __attribute__((visibility("default")))
struct Caller { int a; int inserted; int b; };
struct Inner { int x; int inserted; int y; };
struct Handle { struct Inner *inner; int v; };
struct ByVal { int a; int inserted; int b; };
struct Outer { struct ByVal embedded; struct Caller *ptr; };
EXPORT int use_pub(struct Pub *p) { return p->a + p->b; }
EXPORT int use_caller(struct Caller *c) { return c->a + c->b; }
EXPORT int use_handle(struct Handle *h) { return h->inner->x + h->v; }
EXPORT int use_byval(struct ByVal b) { return b.a + b.b; }
EXPORT int use_outer(struct Outer o) { return o.embedded.a + o.ptr->a; }
struct Exported { int a; int b; };
EXPORT struct Exported exported_obj;
