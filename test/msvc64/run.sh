#!/bin/sh
# Builds test/msvc64/test_*.c with the MSVC x64 command-line tools and runs
# the resulting executables under wibo64. Each test returns 0 when it passes.
# The compiler itself runs under Wine: wibo64 cannot run cl.exe yet because
# it imports UCRT symbols wibo does not provide. See docs/msvc64-toolchain.md.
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

cp "$src"/entry.c "$src"/test_*.c "$src"/../test_assert.h "$work"/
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

fail=0
for c in test_*.c; do
	name=${c%.*}
	wine_tool CL.EXE /nologo /EHsc /D_NO_CRT_STDIO_INLINE \
		"/I$(winpath "$inc")" \
		"/I$(winpath "$sdkinc/ucrt")" \
		"/I$(winpath "$sdkinc/um")" \
		"/I$(winpath "$sdkinc/shared")" /c "$c"
	wine_tool LINK.EXE /nologo /NODEFAULTLIB /ENTRY:entry "/OUT:$name.exe" \
		"$name.obj" entry.obj msvcrt.lib kernel32.lib
	if "$wibo" "./$name.exe"; then
		echo "[  OK  ] msvc64.$name"
	else
		rc=$?
		echo "[ FAIL ] msvc64.$name (exit $rc)"
		fail=1
	fi
done

exit "$fail"
