@echo off
rem Build zipcheck on Windows (output goes to build\).
rem   With MSYS2 / mingw-w64 (gcc in PATH):              build.bat
rem   With Visual Studio (Developer Command Prompt):     build.bat msvc
setlocal
if not exist build mkdir build
set ENGINE=engine\zc_core.c engine\zc_pe.c engine\zc_explain.c engine\zc_defender.c engine\zc_inflate.c engine\zc_sha256.c

if /I "%1"=="msvc" goto msvc

cd app
windres zc_gui.rc -O coff -o ..\build\zc_gui_res.o || goto fail
cd ..
gcc -std=c11 -O2 -Wall -Iengine -municode -mwindows app\zc_gui.c %ENGINE% build\zc_gui_res.o -o build\zipcheck.exe -lcomctl32 -lcomdlg32 -lshell32 -lole32 -luxtheme -luser32 -lgdi32 -lcrypt32 -static -s || goto fail
gcc -std=c11 -O2 -Wall -Iengine -municode app\zc_cli.c %ENGINE% -o build\zipcheck-cli.exe -lcrypt32 -static -s || goto fail
gcc -std=c11 -O2 -Wall -Iengine tests\test_zipcheck.c %ENGINE% -o build\zipcheck-tests.exe -lcrypt32 -static -s || goto fail
gcc -std=c11 -O2 -Wall -Iengine helper\zc_host.c %ENGINE% -o build\zc_host.exe -lcrypt32 -static -s || goto fail
goto ok

:msvc
cd app
rc /nologo /fo ..\build\zc_gui.res zc_gui.rc || goto fail
cd ..
set CLF=/nologo /O2 /W3 /std:c11 /D_CRT_SECURE_NO_WARNINGS /Iengine /Fobuild\
cl %CLF% /DUNICODE /D_UNICODE app\zc_gui.c %ENGINE% build\zc_gui.res /Fe:build\zipcheck.exe /link /SUBSYSTEM:WINDOWS comctl32.lib comdlg32.lib shell32.lib ole32.lib uxtheme.lib user32.lib gdi32.lib crypt32.lib || goto fail
cl %CLF% app\zc_cli.c %ENGINE% /Fe:build\zipcheck-cli.exe /link crypt32.lib || goto fail
cl %CLF% tests\test_zipcheck.c %ENGINE% /Fe:build\zipcheck-tests.exe /link crypt32.lib || goto fail
cl %CLF% helper\zc_host.c %ENGINE% /Fe:build\zc_host.exe /link crypt32.lib || goto fail
goto ok

:fail
echo BUILD FAILED
exit /b 1
:ok
echo Built build\zipcheck.exe, build\zipcheck-cli.exe, build\zipcheck-tests.exe and build\zc_host.exe
echo Run the tests:  build\zipcheck-tests.exe tests\dataset
