#!/bin/sh
# Builds test/msvc64/test_*.c and test_*.cpp with the MSVC x64 command-line
# tools and runs the resulting executables under wibo64. Each test returns 0
# when it passes. The compiler itself runs under Wine: wibo64 cannot run
# cl.exe yet because it imports UCRT symbols wibo does not provide. See
# docs/msvc64-toolchain.md.
#
# C fixtures link against wibo's generated import libraries with the
# CRT-less entry.c. C++ fixtures link /MT against the real static CRT: the
# guest must supply its own __CxxFrameHandler4/3, so wibo must not supply the
# handler. /MT binaries import only kernel32 and run under wibo64 directly.
# Each C++ fixture runs twice: default FH4 and /d2FH4- FH3.
#
# usage: test/msvc64/run.sh MSVC64_DIR WIBO_BINARY DEF_DIR
#   MSVC64_DIR   extracted MSVC x64 toolchain root (holds VC/Tools/MSVC/<ver>/
#                and Windows Kits/10/). The version directory is detected
#                from the tree. Pinned here: 14.29.30133 + SDK 10.0.19041.0.
#   WIBO_BINARY  wibo64 executable to run the tests with
#   DEF_DIR      directory with the generated kernel32.def and msvcrt.def
#                (build/wibo64-x86_64/generated)
set -eu

if [ "$#" -ne 3 ]; then
	echo "usage: $0 MSVC64_DIR WIBO_BINARY DEF_DIR" >&2
	exit 2
fi

src=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$1" && pwd)
wibo=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
defs=$(cd "$3" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Detect the toolset and SDK versions from the tree layout.
ver=$(ls "$root/VC/Tools/MSVC" | head -n 1)
sdk=$(ls "$root/Windows Kits/10/Include" | head -n 1)
if [ -z "$ver" ] || [ -z "$sdk" ]; then
	echo "error: cannot detect MSVC/SDK version under $root" >&2
	exit 2
fi
bindir="$root/VC/Tools/MSVC/$ver/bin/Hostx64/x64"
inc="$root/VC/Tools/MSVC/$ver/include"
sdkinc="$root/Windows Kits/10/Include/$sdk"
sdklib="$root/Windows Kits/10/Lib/$sdk"
if [ ! -f "$bindir/cl.exe" ]; then
	echo "error: no cl.exe under $bindir" >&2
	exit 2
fi

# Wine maps Z:\ onto the host root. The C: drive mapping does not reach
# the repository tree from this environment, so all paths use Z:.
winpath() {
	printf 'Z:%s' "$(printf '%s' "$1" | tr / '\\')"
}

# Compiler and linker run under Wine. DEF files are copied into the work
# directory: Wine here cannot open them under C:\root\wibo\build paths.
wine_tool() {
	prog=$1
	shift
	(cd "$work" && WINEDEBUG=-all WINEPREFIX="${WINEPREFIX:-/tmp/winepfx64}" \
		wine "$(winpath "$bindir")\\$prog" "$@")
}

export WINEDEBUG=-all
: "${WINEPREFIX:=/tmp/winepfx64}"
export WINEPREFIX

cp "$src"/entry.c "$src"/test_*.c "$src"/delayed64_dll.c "$work"/ 2>/dev/null || true
cp "$src"/test_*.cpp "$work"/ 2>/dev/null || true
cp "$src"/../test_assert.h "$work"/
cp "$defs/kernel32.def" "$defs/msvcrt.def" "$work"/
cd "$work"

for lib in kernel32 msvcrt; do
	wine_tool LIB.EXE /nologo /MACHINE:X64 "/DEF:$lib.def" "/OUT:$lib.lib"
done

wine_tool CL.EXE /nologo /EHsc /D_NO_CRT_STDIO_INLINE \
	"/I$(winpath "$inc")" \
	"/I$(winpath "$sdkinc/ucrt")" \
	"/I$(winpath "$sdkinc/um")" \
	"/I$(winpath "$sdkinc/shared")" /c entry.c

# Helper DLL for test_delayload64.c.
if [ -f delayed64_dll.c ]; then
	wine_tool CL.EXE /nologo /EHsc /D_NO_CRT_STDIO_INLINE \
		"/I$(winpath "$inc")" \
		"/I$(winpath "$sdkinc/ucrt")" \
		"/I$(winpath "$sdkinc/um")" \
		"/I$(winpath "$sdkinc/shared")" /c delayed64_dll.c
	wine_tool LINK.EXE /nologo /DLL /OUT:delayed64_dll.dll delayed64_dll.obj kernel32.lib msvcrt.lib \
		"/LIBPATH:$(winpath "$root/VC/Tools/MSVC/$ver/lib/x64")" \
		"/LIBPATH:$(winpath "$sdklib/ucrt/x64")" \
		"/LIBPATH:$(winpath "$sdklib/um/x64")" /NODEFAULTLIB:kernel32.lib \
		"$(winpath "$sdklib/um/x64")\\kernel32.Lib" \
		"$(winpath "$sdklib/um/x64")\\User32.Lib"
	# Import lib for the delay fixture comes from the DLL itself via
	# LINK output (delayed64_dll.lib beside the DLL).
fi

fail=0
for c in test_*.c; do
	name=${c%.*}
	wine_tool CL.EXE /nologo /EHsc /D_NO_CRT_STDIO_INLINE \
		"/I$(winpath "$inc")" \
		"/I$(winpath "$sdkinc/ucrt")" \
		"/I$(winpath "$sdkinc/um")" \
		"/I$(winpath "$sdkinc/shared")" /c "$c"
	if [ "$name" = "test_delayload64" ]; then
		wine_tool LINK.EXE /nologo /NODEFAULTLIB /ENTRY:entry /DELAYLOAD:delayed64_dll.dll /DELAY:UNLOAD \
			"/OUT:$name.exe" "$name.obj" entry.obj delayed64_dll.lib msvcrt.lib kernel32.lib
	else
		wine_tool LINK.EXE /nologo /NODEFAULTLIB /ENTRY:entry "/OUT:$name.exe" \
			"$name.obj" entry.obj msvcrt.lib kernel32.lib
	fi
	if "$wibo" "./$name.exe"; then
		echo "[  OK  ] msvc64.$name"
	else
		rc=$?
		echo "[ FAIL ] msvc64.$name (exit $rc)"
		fail=1
	fi
done

# C++ fixtures: /MT real static CRT, so the guest carries its own
# __CxxFrameHandler4 (default) or __CxxFrameHandler3 (/d2FH4-). The binary
# imports only kernel32, which wibo serves. Wine is the reference run first.
for c in test_*.cpp; do
	[ -e "$c" ] || continue
	name=${c%.*}
	for variant in fh4 fh3; do
		out="$name-$variant.exe"
		case $variant in
		fh3) extra="/d2FH4-" ;;
		*) extra="" ;;
		esac
		# shellcheck disable=SC2086
		wine_tool CL.EXE /nologo /EHsc /MT $extra \
			"/I$(winpath "$inc")" \
			"/I$(winpath "$sdkinc/ucrt")" \
			"/I$(winpath "$sdkinc/um")" \
			"/I$(winpath "$sdkinc/shared")" "$c" "/Fe:$out" /link \
			"/LIBPATH:$(winpath "$root/VC/Tools/MSVC/$ver/lib/x64")" \
			"/LIBPATH:$(winpath "$sdklib/ucrt/x64")" \
			"/LIBPATH:$(winpath "$sdklib/um/x64")" /NODEFAULTLIB:kernel32.lib \
			"$(winpath "$sdklib/um/x64")\\kernel32.Lib" \
			"$(winpath "$sdklib/um/x64")\\User32.Lib"
		if WINEDEBUG=-all WINEPREFIX="$WINEPREFIX" wine "./$out" >/dev/null 2>&1; then
			wine_rc=0
		else
			wine_rc=$?
		fi
		if [ "$wine_rc" -ne 0 ]; then
			echo "[ FAIL ] msvc64.$name-$variant (wine exit $wine_rc)"
			fail=1
			continue
		fi
		if "$wibo" "./$out"; then
			echo "[  OK  ] msvc64.$name-$variant"
		else
			rc=$?
			echo "[ FAIL ] msvc64.$name-$variant (exit $rc)"
			fail=1
		fi
	done
done

exit "$fail"
