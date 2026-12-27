#include <stddef.h>
#define EXPORT __attribute__((visibility("default")))
struct Point { int x; long long y; unsigned flags:3; char tag; };
struct Inner { short a; int b; };
union U { int i; double d; char c[8]; };
struct Outer { struct Inner in; union U u; struct { int anon1; char anon2; }; int *ptr; };
struct Packed { char c; int i; } __attribute__((packed));
struct Aligned { char c; } __attribute__((aligned(16)));
typedef struct { int a; int b; } AnonTd;
struct Opaque;
struct Config { int a; int b; char tag; };
struct Handle { int a; int b; };
EXPORT int use_point(struct Point p, struct Point *pp, struct Outer *o, union U u, AnonTd t, struct Opaque *op, struct Packed pk, struct Aligned al) { return p.x + (int)pp->y + o->in.b + u.i + t.a + pk.i + al.c + (op!=0); }
EXPORT int use_config(struct Config c) { return c.a + c.b + c.tag; }
EXPORT int use_handle(struct Handle *h) { return h->a + h->b; }
