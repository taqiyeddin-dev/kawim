# Test fixtures

Checked-in binaries so DWARF tests run on every CI platform (kawim
parses ELF/Mach-O itself). Sources are beside the binaries.

Regenerate (Linux, gcc + clang):

```sh
gcc   -g -O0 -fPIC -shared fixture.c   -o c_gcc_o0.so
gcc   -g -O2 -fPIC -shared fixture.c   -o c_gcc_o2.so
clang -g -O0 -fPIC -shared fixture.c   -o c_clang_o0.so
clang -g -O2 -fPIC -shared fixture.c   -o c_clang_o2.so
g++     -g -O2 -fPIC -shared fixture.cpp -o cpp_gcc_o2.so
clang++ -g -O2 -fPIC -shared fixture.cpp -o cpp_clang_o2.so
gcc -g -O2 -fPIC -shared fixture_break_param.c    -o c_break_param.so
gcc -g -O2 -fPIC -shared fixture_break_return.c   -o c_break_return.so
gcc -g -O2 -fPIC -shared fixture_param_rename.c   -o c_param_rename.so
gcc -g -O2 -fPIC -shared fixture_typedef_rename.c -o c_typedef_rename.so
cp c_gcc_o2.so c_stripped.so && strip c_stripped.so
```

Mach-O fixture (clang + ld64.lld + dsymutil):

```sh
clang -target x86_64-apple-darwin -g -O2 -fPIC -c macho_fixture.c -o f.o
ld64.lld -platform_version macos 11.0 11.0 -arch x86_64 -dylib -o macho/libf.dylib f.o
dsymutil macho/libf.dylib -o macho/libf.dylib.dSYM
# keep only Contents/Resources/DWARF/libf.dylib from the bundle
```
