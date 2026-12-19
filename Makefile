# zipcheck: plain C build. No third-party libraries.
#
#   make windows    cross-compile everything for Windows with mingw-w64 (into build/):
#                   zipcheck.exe (GUI), zipcheck-cli.exe, zipcheck-tests.exe, zc_host.exe (Chrome helper)
#   make native     build zipcheck-cli and zipcheck-tests for this machine (Linux/macOS: engine + CLI only)
#   make test       build and run the tests natively, including the synthetic dataset in tests/dataset
#   make release    build for Windows and pack the two release zips into dist/
#
# On Windows with MSYS2/mingw-w64 in PATH:  mingw32-make windows CROSS=     (or run build.bat)

VERSION := 2.2.0
CROSS   ?= x86_64-w64-mingw32-
CC_WIN  := $(CROSS)gcc
WINDRES := $(CROSS)windres
CC      ?= cc
CFLAGS  := -std=c11 -O2 -Wall -Wextra -Iengine
ENGINE  := engine/zc_core.c engine/zc_pe.c engine/zc_explain.c engine/zc_defender.c engine/zc_inflate.c engine/zc_sha256.c
HDRS    := $(wildcard engine/*.h)
OUT     := build
DIST    := dist
DATASET ?= tests/dataset
WINLIBS := -lcomctl32 -lcomdlg32 -lshell32 -lole32 -luxtheme -luser32 -lgdi32

.PHONY: all windows native test release clean
all: windows

windows: $(OUT)/zipcheck.exe $(OUT)/zipcheck-cli.exe $(OUT)/zipcheck-tests.exe $(OUT)/zc_host.exe

$(OUT):
	mkdir -p $(OUT)

$(OUT)/zc_gui_res.o: app/zc_gui.rc app/zipcheck.manifest app/zipcheck.ico | $(OUT)
	cd app && $(WINDRES) zc_gui.rc -O coff -o ../$@

$(OUT)/zipcheck.exe: app/zc_gui.c $(ENGINE) $(HDRS) $(OUT)/zc_gui_res.o
	$(CC_WIN) $(CFLAGS) -municode -mwindows app/zc_gui.c $(ENGINE) $(OUT)/zc_gui_res.o -o $@ $(WINLIBS) -lcrypt32 -static -s

$(OUT)/zipcheck-cli.exe: app/zc_cli.c $(ENGINE) $(HDRS) | $(OUT)
	$(CC_WIN) $(CFLAGS) -municode app/zc_cli.c $(ENGINE) -o $@ -lcrypt32 -static -s

$(OUT)/zipcheck-tests.exe: tests/test_zipcheck.c $(ENGINE) $(HDRS) | $(OUT)
	$(CC_WIN) $(CFLAGS) tests/test_zipcheck.c $(ENGINE) -o $@ -lcrypt32 -static -s

$(OUT)/zc_host.exe: helper/zc_host.c $(ENGINE) $(HDRS) | $(OUT)
	$(CC_WIN) $(CFLAGS) helper/zc_host.c $(ENGINE) -o $@ -lcrypt32 -static -s

native: $(OUT)/zipcheck-cli $(OUT)/zipcheck-tests

$(OUT)/zipcheck-cli: app/zc_cli.c $(ENGINE) $(HDRS) | $(OUT)
	$(CC) $(CFLAGS) app/zc_cli.c $(ENGINE) -o $@ -lm

$(OUT)/zipcheck-tests: tests/test_zipcheck.c $(ENGINE) $(HDRS) | $(OUT)
	$(CC) $(CFLAGS) tests/test_zipcheck.c $(ENGINE) -o $@ -lm

test: $(OUT)/zipcheck-tests
	$(OUT)/zipcheck-tests $(DATASET)

# Two zips for a GitHub Release (see docs/RELEASING.md):
#   zipcheck-<ver>-windows-x64.zip       the desktop app and command line
#   zip-checker-chrome-<ver>.zip          the extension, the helper and its installer
release: windows
	rm -rf $(DIST) && mkdir -p $(DIST)/app $(DIST)/chrome/native-host
	cp $(OUT)/zipcheck.exe $(OUT)/zipcheck-cli.exe LICENSE $(DIST)/app/
	cp -r extension $(DIST)/chrome/extension
	cp $(OUT)/zc_host.exe $(OUT)/zipcheck.exe helper/install.bat helper/install.ps1 helper/uninstall.bat helper/uninstall.ps1 $(DIST)/chrome/native-host/
	cp LICENSE $(DIST)/chrome/
	cd $(DIST)/app && sha256sum *.exe > SHA256SUMS.txt && zip -qr ../zipcheck-$(VERSION)-windows-x64.zip .
	cd $(DIST)/chrome/native-host && sha256sum *.exe > SHA256SUMS.txt
	cd $(DIST)/chrome && zip -qr ../zip-checker-chrome-$(VERSION).zip .
	cd $(DIST) && sha256sum *.zip > SHA256SUMS.txt && cat SHA256SUMS.txt

clean:
	rm -rf $(OUT) $(DIST)
