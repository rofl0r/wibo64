#!/bin/sh
# Builds test/msvc/test_*.c with the MS 6.0 command-line tools and runs the
# resulting executables under wibo. Each test returns 0 when it passes.
#
# usage: test/msvc/run.sh MSVC_DIR WIBO_BINARY DEF_DIR [PSDK_INCLUDE_DIR]
#   MSVC_DIR           extracted MS toolchain (contains Bin/ and Include/)
#   WIBO_BINARY        wibo32 executable to run the tests with
#   DEF_DIR            directory with the generated kernel32.def and msvcrt.def
#   PSDK_INCLUDE_DIR   optional extra include directory searched after MSVC_DIR/Include
#                      (the msvc7.0 package ships no windows.h; take it from msvc6.0)
set -eu

if [ "$#" -lt 3 ] || [ "$#" -gt 4 ]; then
	echo "usage: $0 MSVC_DIR WIBO_BINARY DEF_DIR [PSDK_INCLUDE_DIR]" >&2
	exit 2
fi

src=$(cd "$(dirname "$0")" && pwd)
msvc=$(cd "$1" && pwd)
wibo=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
defs=$(cd "$3" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# wibo maps C:\ onto the host root, so /tmp/x becomes C:\tmp\x.
winpath() {
	printf 'C:%s' "$(printf '%s' "$1" | tr / '\\')"
}

tool() {
	prog=$1
	shift
	(cd "$work" && "$wibo" "$(winpath "$msvc/Bin")\\$prog" "$@")
}

export INCLUDE
INCLUDE=$(winpath "$msvc/Include")
if [ "$#" -eq 4 ]; then
	INCLUDE="$INCLUDE;$(winpath "$(cd "$4" && pwd)")"
fi
export LIB
LIB=$(winpath "$work")

cp "$src"/entry.c "$src"/test_*.c "$src"/test_*.cpp "$work"/
cp "$src"/delayed_dll.c "$src"/delayed_dll.def "$src"/delayed3.def "$work"/ 2>/dev/null || true
cd "$work"

for lib in kernel32 msvcrt; do
	tool LIB.EXE /nologo /MACHINE:X86 "/DEF:$(winpath "$defs")\\$lib.def" "/OUT:$lib.lib"
done

tool CL.EXE /nologo /c entry.c
python3 "$src/make_except_list.py" except_list.obj

# Helper DLL for test_delayload.c.
if [ -f delayed_dll.c ]; then
	tool CL.EXE /nologo /c delayed_dll.c
	tool LINK.EXE /nologo /DLL /NODEFAULTLIB /ENTRY:_DllMainCRTStartup@12 \
		/OUT:delayed_dll.dll delayed_dll.obj /DEF:delayed_dll.def kernel32.lib msvcrt.lib
	tool LIB.EXE /nologo /MACHINE:X86 /DEF:delayed3.def /OUT:delayed_dll.lib
fi

fail=0
for c in test_*.c test_*.cpp; do
	name=${c%.*}
	case $c in
	*.cpp) tool CL.EXE /nologo /GX /GR /c "$c" ;;
	*) tool CL.EXE /nologo /c "$c" ;;
	esac
	delayload=""
	case "$name" in
	test_delayload) delayload="/DELAYLOAD:delayed_dll.dll" ;;
	test_delayload_unload) delayload="/DELAYLOAD:delayed_dll.dll /DELAY:UNLOAD" ;;
	esac
	if [ "$name" = "test_delayload" ] || [ "$name" = "test_delayload_unload" ]; then
		tool LINK.EXE /nologo /NODEFAULTLIB /ENTRY:entry $delayload "/OUT:$name.exe" \
			"$name.obj" entry.obj except_list.obj delayed_dll.lib kernel32.lib msvcrt.lib
	else
		tool LINK.EXE /nologo /NODEFAULTLIB /ENTRY:entry "/OUT:$name.exe" \
			"$name.obj" entry.obj except_list.obj msvcrt.lib kernel32.lib
	fi
	if "$wibo" "./$name.exe"; then
		echo "[  OK  ] msvc.$name"
	else
		rc=$?
		echo "[ FAIL ] msvc.$name (exit $rc)"
		fail=1
	fi
done

# The C++ EH fixture again at /O1: frames come from __EH_prolog instead of inline prologues.
tool CL.EXE /nologo /GX /GR /O1 /c test_cxx_eh.cpp
tool LINK.EXE /nologo /NODEFAULTLIB /ENTRY:entry "/OUT:test_cxx_eh_o1.exe" \
	test_cxx_eh.obj entry.obj except_list.obj msvcrt.lib kernel32.lib
if "$wibo" "./test_cxx_eh_o1.exe"; then
	echo "[  OK  ] msvc.test_cxx_eh_o1"
else
	rc=$?
	echo "[ FAIL ] msvc.test_cxx_eh_o1 (exit $rc)"
	fail=1
fi

exit "$fail"
