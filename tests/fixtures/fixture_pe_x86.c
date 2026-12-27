#define EXPORT __declspec(dllexport)
EXPORT int __stdcall std_add(int a, int b) { return a+b; }
EXPORT int __fastcall fast_add(int a, int b) { return a+b; }
EXPORT int __cdecl cdecl_add(int a, int b) { return a+b; }
EXPORT double __stdcall std_dbl(double a) { return a*2; }
int _fltused;
