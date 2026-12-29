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
# Layout fixtures (schema v3, still used under v4):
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
# Reachability tiers / public-header signal (schema v4). The include
# path matters: DWARF must record tiers/include/tiers_pub.h so the
# public-header signal fires; tiers_insert/ is the inserted-field twin.
gcc -g -O2 -fPIC -shared -Itiers/include        fixture_tiers.c        -o tiers_gcc_o2.so
gcc -g -O2 -fPIC -shared -Itiers_insert/include fixture_tiers_insert.c -o tiers_insert.so
# Large single CU (>4096 root children; tail signatures must survive)
# and a 1100-parameter function. Sources are generated:
#   fixture_many.c: 4500 int globals kawim_many_v0..v4499 plus
#     kawim_many_tail_a/b at the end (loop-emitted, checked in).
#   fixture_many_params.c: one function with 1100 int parameters.
gcc -g -O0 -fPIC -shared fixture_many.c        -o many_gcc_o0.so
gcc -g -O0 -fPIC -shared fixture_many_params.c -o many_params.so
# Typedef retarget pair (handle_t: int -> long must be breaking):
gcc -g -O2 -fPIC -shared fixture_handle_int.c  -o handle_int.so
gcc -g -O2 -fPIC -shared fixture_handle_long.c -o handle_long.so
# Library identity pair (same source, SONAME-only change):
gcc -g -O2 -fPIC -shared -Wl,-soname,libprobe.so.1 fixture_soname.c -o soname1.so
gcc -g -O2 -fPIC -shared -Wl,-soname,libprobe.so.2 fixture_soname.c -o soname2.so
# void*-only public type (--public-type force-collect) pair:
gcc -g -O2 -fPIC -shared fixture_void_public.c        -o void_public.so
gcc -g -O2 -fPIC -shared fixture_void_public_insert.c -o void_public_insert.so
# ARM64 DWARF signatures (constants are not extracted on ARM64):
clang --target=aarch64-linux-gnu -g -O2 -fPIC -shared -nostdlib -fuse-ld=lld fixture.c -o c_clang_arm64.so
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
# ICF pairs: same build() compile step, link adds /opt:icf and both
# object files on one lld-link line:
#   pe_icf_cpp: fixture_pe_icf_a.cpp + fixture_pe_icf_b.cpp
#   pe_icf_c:   fixture_pe_icf.c
# x86: clang-cl --target=i686-pc-windows-msvc /c /Z7 /GS- /GR- /O2
#   fixture_pe_x86.c, then lld-link /machine:x86 /dll /debug
#   /pdbaltpath:%_PDB% /pdb:pe_x86.pdb /out:pe_x86.dll
#   /nodefaultlib /noentry pe_x86.obj
# Forwarded/data exports: build() compile step for
#   fixture_pe_fwd.c, link adds /def:fixture_pe_fwd.def -> pe_fwd
build layout_pe /Od fixture_layout_pe.c
build layout_pe_cpp /Od fixture_layout_pe.cpp
# Assembly export: llvm-ml64 /c fixture_pe_asm.asm plus the build()
# compile step for fixture_pe_asm.c, lld-link /export:asm_add with
# both objects -> pe_asm
```

MSVC-produced pairs are not checked in; Windows CI regenerates them
into `msvc/` via `make_pdb_fixtures.bat` and the PDB tests assert
their presence there (skip is a failure). Other platforms test the
clang-cl pairs above.
