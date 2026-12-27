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
# Layout fixtures (schema v3):
gcc   -g -O2 -fPIC -shared fixture_layout.c -o layout_gcc_o2.so
gcc   -g -O0 -fPIC -shared fixture_layout.c -o layout_gcc_o0.so
clang -g -O2 -fPIC -shared fixture_layout.c -o layout_clang_o2.so
clang -g -O0 -fPIC -shared fixture_layout.c -o layout_clang_o0.so
g++     -g -O2 -fPIC -shared fixture_layout.cpp -o layout_cpp_gcc_o2.so
clang++ -g -O2 -fPIC -shared fixture_layout.cpp -o layout_cpp_clang_o2.so
gcc -g -O2 -fPIC -shared fixture_layout_insert.c          -o layout_insert.so
gcc -g -O2 -fPIC -shared fixture_layout_append_padding.c  -o layout_append_padding.so
gcc -g -O2 -fPIC -shared fixture_layout_append_growing.c  -o layout_append_growing.so
gcc -g -O2 -fPIC -shared fixture_layout_rename.c          -o layout_rename.so
```

Mach-O fixture (clang + ld64.lld + dsymutil):

```sh
clang -target x86_64-apple-darwin -g -O2 -fPIC -c macho_fixture.c -o f.o
ld64.lld -platform_version macos 11.0 11.0 -arch x86_64 -dylib -o macho/libf.dylib f.o
dsymutil macho/libf.dylib -o macho/libf.dylib.dSYM
# keep only Contents/Resources/DWARF/libf.dylib from the bundle
```

PE+PDB fixtures (clang-cl + lld-link 23; `/GS- /GR-` so no CRT/RTTI
dependencies, `/pdbaltpath:%_PDB%` so the RSDS record carries only
the PDB basename). Sources are the `fixture_pe*.c/cpp` files beside
the pairs; breakage variants differ from `fixture_pe.c` in exactly
one signature each.

```sh
LLVM=/usr/lib/llvm-23/bin
build() { # name opt src...
  name=$1; opt=$2; shift 2; objs=""
  for src in "$@"; do
    $LLVM/clang-cl /c /Z7 /GS- /GR- $opt /Fo/tmp/$name.obj $src
    objs="$objs /tmp/$name.obj"
  done
  $LLVM/lld-link /dll /debug /pdbaltpath:%_PDB% /pdb:$name.pdb \
    /out:$name.dll /nodefaultlib /noentry $objs
  rm -f $name.lib $name.exp
}
build pe_c_o2 /O2 fixture_pe.c
build pe_c_od /Od fixture_pe.c
build pe_cpp_o2 /O2 fixture_pe.cpp
build pe_cpp_od /Od fixture_pe.cpp
build pe_extra_c /O2 fixture_pe_extra.c
build pe_extra_cpp /O2 fixture_pe_extra.cpp
build pe_break_param /O2 fixture_pe_break_param.c
build pe_break_return /O2 fixture_pe_break_return.c
build pe_param_rename /O2 fixture_pe_param_rename.c
build pe_typedef_rename /O2 fixture_pe_typedef_rename.c
build pe_typedef_retarget /O2 fixture_pe_typedef_retarget.c
# ICF pairs add /opt:icf at link time:
#   pe_icf_cpp: fixture_pe_icf_a.cpp + fixture_pe_icf_b.cpp
#   pe_icf_c:   fixture_pe_icf.c
# x86: clang-cl --target=i686-pc-windows-msvc, lld-link /machine:x86
#   pe_x86: fixture_pe_x86.c
# Forwarded/data exports: lld-link /def:fixture_pe_fwd.def
#   pe_fwd: fixture_pe_fwd.c
build layout_pe /Od fixture_layout_pe.c
build layout_pe_cpp /Od fixture_layout_pe.cpp
# Assembly export: llvm-ml64 fixture_pe_asm.asm + fixture_pe_asm.c,
#   lld-link /export:asm_add  ->  pe_asm
```

MSVC-produced pairs are not checked in; Windows CI regenerates them
into `msvc/` via `make_pdb_fixtures.bat` and the PDB tests assert
their presence there (skip is a failure). Other platforms test the
clang-cl pairs above.
