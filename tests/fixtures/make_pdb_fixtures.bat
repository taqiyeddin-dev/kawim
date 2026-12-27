@echo off
rem Regenerate MSVC-produced PE+PDB fixtures into tests\fixtures\msvc\
rem (Windows CI; see docs/design-pdb-signatures.md). A failure here
rem must fail CI: the PDB tests assert these fixtures exist when
rem KAWIM_REQUIRE_MSVC_FIXTURES=1.
setlocal EnableDelayedExpansion
set "FIXTURES=%~dp0"
set "OUT=%FIXTURES%msvc"
if not exist "%OUT%" mkdir "%OUT%"

rem Locate Visual Studio and enter the x64 developer environment.
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" (
  echo vswhere.exe not found; cannot locate MSVC 1>&2
  exit /b 1
)
for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSINSTALL=%%i"
if not defined VSINSTALL (
  echo Visual Studio with VC tools not found 1>&2
  exit /b 1
)
call "%VSINSTALL%\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1

rem /Zi: PDB debug info. /GS- /GR-: no CRT/RTTI dependencies, so the
rem fixtures link with /nodefaultlib /noentry like the clang-cl ones.
cl /nologo /c /Zi /GS- /GR- /O2 /Fo"%OUT%\pe_c_o2.obj" /Fd"%OUT%\pe_c_o2.pdb" "%FIXTURES%fixture_pe.c" || exit /b 1
link /nologo /dll /debug /pdb:"%OUT%\pe_c_o2.pdb" /out:"%OUT%\pe_c_o2.dll" /nodefaultlib /noentry "%OUT%\pe_c_o2.obj" || exit /b 1

cl /nologo /c /Zi /GS- /GR- /O2 /EHsc- /Fo"%OUT%\pe_cpp_o2.obj" /Fd"%OUT%\pe_cpp_o2.pdb" "%FIXTURES%fixture_pe.cpp" || exit /b 1
link /nologo /dll /debug /pdb:"%OUT%\pe_cpp_o2.pdb" /out:"%OUT%\pe_cpp_o2.dll" /nodefaultlib /noentry "%OUT%\pe_cpp_o2.obj" || exit /b 1

cl /nologo /c /Zi /GS- /GR- /O2 /Fo"%OUT%\layout_pe.obj" /Fd"%OUT%\layout_pe.pdb" "%FIXTURES%fixture_layout_pe.c" || exit /b 1
link /nologo /dll /debug /pdb:"%OUT%\layout_pe.pdb" /out:"%OUT%\layout_pe.dll" /nodefaultlib /noentry "%OUT%\layout_pe.obj" || exit /b 1

cl /nologo /c /Zi /GS- /GR- /O2 /EHsc- /Fo"%OUT%\layout_pe_cpp.obj" /Fd"%OUT%\layout_pe_cpp.pdb" "%FIXTURES%fixture_layout_pe.cpp" || exit /b 1
link /nologo /dll /debug /pdb:"%OUT%\layout_pe_cpp.pdb" /out:"%OUT%\layout_pe_cpp.dll" /nodefaultlib /noentry "%OUT%\layout_pe_cpp.obj" || exit /b 1

del "%OUT%\*.obj" "%OUT%\*.lib" "%OUT%\*.exp" 2>nul
echo MSVC PDB fixtures written to %OUT%
endlocal
