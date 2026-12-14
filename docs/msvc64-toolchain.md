# MSVC x64 toolchain for wibo development

This document explains how the MSVC x64 command-line toolchain in
`msvc/` can be used to build and test PE32+ programs for `wibo64`.
The tree is a local development artifact. Do not commit it.
Do not delete it after use unless disk space forces it.

## What is in the tree

The download in this checkout uses:

- Visual Studio release channel: VS 2022
- MSVC toolset: `14.29.30133` (compiler version 19.29.30159)
- Windows SDK: `10.0.19041.0`
- Host and target: x64

An older toolset is deliberate. Newer toolsets are larger and add
little that wibo needs. The 14.29 tree is about 991 MiB after
unpacking, plus about 361 MiB in `downloads/` (the `.vsix` payloads
and SDK cabinets the downloader fetched). Both directories stay
untracked in git.

Relevant paths, relative to the repository root:

    msvc/VC/Tools/MSVC/14.29.30133/bin/Hostx64/x64/cl.exe
    msvc/VC/Tools/MSVC/14.29.30133/bin/Hostx64/x64/link.exe
    msvc/VC/Tools/MSVC/14.29.30133/bin/Hostx64/x64/lib.exe
    msvc/VC/Tools/MSVC/14.29.30133/include/
    msvc/VC/Tools/MSVC/14.29.30133/lib/x64/
    msvc/Windows Kits/10/Include/10.0.19041.0/ucrt/
    msvc/Windows Kits/10/Include/10.0.19041.0/um/
    msvc/Windows Kits/10/Include/10.0.19041.0/shared/
    msvc/Windows Kits/10/Lib/10.0.19041.0/um/x64/
    msvc/Windows Kits/10/Lib/10.0.19041.0/ucrt/x64/

On this host filesystem the SDK file is `Windows.h` (capital W).
Host-side `ls` and `find` are case-sensitive, so a lowercase
`windows.h` lookup fails there. The Windows tools under Wine
resolve includes case-insensitively, so `#include <windows.h>`
works in guest sources. Use the `um` directory either way. The
MSVC `include` directory ships the C runtime headers (`stdio.h`,
`setjmp.h`, and so on).

## How the toolchain was obtained

The user supplied `msvc.py` in the repository root (untracked).
It downloads the VS channel manifest from Microsoft `aka.ms`
URLs, then the MSVC toolset payloads and the Windows SDK MSIs
from Microsoft's download CDN. It verifies the SHA-256 of every
payload before unpacking. It writes the unpacked tree to `./msvc`
and the payloads to `./downloads`.

Prerequisites on Linux:

- Python 3.
- `msiextract` from the `msitools` package. The script needs it
  to unpack the Windows SDK MSIs. Without it the script exits
  before downloading anything.
- Working DNS and egress to `aka.ms` and to the payload CDN hosts
  named in the manifest. Resolution failures appear as
  `URLError` on the first manifest fetch.
- Disk space. The pinned 14.29 + SDK 19041 set needs roughly
  1.4 GiB including `downloads/`. Prefer the filesystem that
  holds the repository; `/tmp` is often a small tmpfs.

Download command used here (pinned, not newest):

    python3 msvc.py --accept-license --vs 2022 \
        --msvc-version 14.29 --sdk-version 19041 \
        --target x64 --host x64

Notes on the flags:

- `--accept-license` skips the interactive license prompt.
- `--vs 2022` selects the release channel. The script lists the
  toolset and SDK versions available in that channel with
  `--show-versions --vs 2022`.
- `--msvc-version` and `--sdk-version` pin exact versions. Omit
  them to take the newest in the channel. Newest is not required
  for wibo work and is considerably larger.
- `--target x64 --host x64` fetches only the x64 compiler and
  libraries. The default host is already x64; state both anyway
  so the command is reproducible.
- Output directories are fixed by the script: `./msvc` and
  `./downloads` next to the script. There is no output flag.

Do not download other copies of the toolchain from unofficial
mirrors. The script only fetches from official Microsoft
manifest URLs with hash verification.

## Which compiler runs where

`wibo64` runs PE32+ guests. The x64 `cl.exe`, `link.exe`, `lib.exe`
and `dumpbin.exe` in this tree run under `wibo64` as guests, with
the Wine 11.23 `ucrtbase.dll` copied beside `cl.exe`: the tree
ships no genuine `ucrtbase.dll`, and wibo rewrites
`api-ms-win-crt-*` imports to `ucrtbase.dll` before searching the
disk, so genuine `api-ms-*` DLLs beside the exe do not help. The
genuine `vcruntime140.dll`/`msvcp140.dll` stay beside the tools.
Several `ntdll`/`kernel32` gaps that blocked this were closed in
`e1f0b4a` (see `docs/translate-to-c-handover.md` session update 6).
A local launcher script beside this checkout sets `INCLUDE`, `LIB`
and `PATH` and runs a tool through `wibo64`; it is untracked and
not part of the repository.

Two ways to use the toolchain:

1. Run it under Wine. Wine runs the real Microsoft compiler
   against the real Microsoft libraries, so its output is genuine
   MSVC output. This stays the reference path for fixtures.
2. Run it under `wibo64` as a guest (needs the Wine `ucrtbase.dll`
   beside the tool and the `INCLUDE`/`LIB`/`PATH` setup below).
   This proves wibo can host the toolchain itself.
3. Use the compiler output (.obj files) as test input. Compile
   under Wine, then link and run the result under `wibo64`
   against wibo's own generated import libraries. This is the
   `test/msvc64/` path below.

Option 3 is the point of the tree for this project. The
existing MinGW-built fixtures cannot produce MSVC codegen for
PE32+ exception handling: MSVC `setjmp` on x64 is an intrinsic
that stores a real frame establisher in the jump buffer, and
only MSVC emits that shape. The older MSVC 6/7 trees in
`test/msvc/` cover PE32 only. The x64 tree covers the PE32+
shapes that neither MinGW nor PellesC produce.

## Building a program under Wine

Paths with spaces (`Windows Kits`) must be quoted. MSVC tools
take Windows paths. Wine maps `Z:\root\wibo\...` to the host
checkout. The `C:\root\wibo\...` mapping does not reach the
repository tree from this environment, so use `Z:` paths for
everything under the checkout. Plain file names in the scratch
directory also work for the `.def` files.

Set a scratch directory and the tool paths first:

    export WINEPREFIX=/tmp/winepfx64 WINEDEBUG=-all
    M='Z:\root\wibo\msvc'
    cd /tmp/msvc64prob          # any writable scratch dir

Compile only (produces `.obj`):

    wine "$M\VC\Tools\MSVC\14.29.30133\bin\Hostx64\x64\cl.exe" \
        /nologo /EHsc \
        /I"$M\VC\Tools\MSVC\14.29.30133\include" \
        /I"$M\Windows Kits\10\Include\10.0.19041.0\ucrt" \
        /I"$M\Windows Kits\10\Include\10.0.19041.0\um" \
        /I"$M\Windows Kits\10\Include\10.0.19041.0\shared" \
        /c test_setjmp_eh64.c

Always add all four include directories. The CRT headers need
`ucrt`, the Windows headers need `um` and `shared`, and the
C++ headers need the MSVC `include` directory.

Link a self-contained program against the real Microsoft
libraries (compile and link in one step):

    wine "$M\VC\Tools\MSVC\14.29.30133\bin\Hostx64\x64\cl.exe" \
        /nologo /EHsc \
        /I"$M\VC\Tools\MSVC\14.29.30133\include" \
        /I"$M\Windows Kits\10\Include\10.0.19041.0\ucrt" \
        /I"$M\Windows Kits\10\Include\10.0.19041.0\um" \
        /I"$M\Windows Kits\10\Include\10.0.19041.0\shared" \
        probe.c /link \
        /LIBPATH:"$M\Windows Kits\10\Lib\10.0.19041.0\um\x64" \
        /LIBPATH:"$M\Windows Kits\10\Lib\10.0.19041.0\ucrt\x64" \
        /LIBPATH:"$M\VC\Tools\MSVC\14.29.30133\lib\x64"

This produces a normal PE32+ `.exe` that imports the real
`msvcrt.dll`/`api-ms-win-crt-*` set. Run it under Wine to get
the reference result:

    wine probe.exe

Run the same binary under wibo only to see which imports wibo
lacks. Do not treat wibo failures on a real-library binary as
unwinder bugs until the imports are confirmed present.

## Building a fixture for wibo

Fixtures for `wibo64` must link against wibo's generated import
libraries, not the Microsoft ones. The generated `.def` files
live in the `wibo64` build directory:

    build/wibo64-x86_64/generated/msvcrt.def
    build/wibo64-x86_64/generated/kernel32.def

Build them with `make wibo64` first. Copy the `.def` files into
the scratch directory. Wine cannot open them under
`C:\root\wibo\...` paths from this environment (the `C:` drive
mapping does not reach the build tree), so copy them next to
the sources and pass bare file names.

Generate the import libraries with `lib.exe`:

    wine "$M\VC\Tools\MSVC\14.29.30133\bin\Hostx64\x64\lib.exe" \
        /nologo /MACHINE:X64 /DEF:msvcrt.def /OUT:msvcrt.lib
    wine "$M\VC\Tools\MSVC\14.29.30133\bin\Hostx64\x64\lib.exe" \
        /nologo /MACHINE:X64 /DEF:kernel32.def /OUT:kernel32.lib

Regenerate these libraries after any change that adds exports
to `dll/msvcrt.h` or the kernel32 headers. A stale library
fails at link time with unresolved externals such as `_setjmp`
or `longjmp`, even though wibo implements them.

Link the fixture with `/NODEFAULTLIB` and the CRT-less entry
point in `test/msvc64/entry.c`:

    wine "$M\VC\Tools\MSVC\14.29.30133\bin\Hostx64\x64\link.exe" \
        /nologo /NODEFAULTLIB /ENTRY:entry \
        /OUT:test_setjmp_eh64.exe \
        test_setjmp_eh64.obj entry.obj msvcrt.lib kernel32.lib

`entry.c` calls `exit(main())`. `exit` resolves from the
generated `msvcrt.lib`. Link errors for `__C_specific_handler`,
`_setjmp`/`_setjmpex`, `longjmp`, and `exit` mean the generated
libraries are missing or stale. Rebuild them as above. Do not
link the Microsoft `kernel32.lib`/`msvcrt.lib`/`ucrt.lib` from
the SDK into a wibo fixture: the resulting binary imports the
real UCRT `api-ms-win-crt-*` set, and wibo failures on it prove
nothing about the unwinder. The real-library link path is only
for checking what genuine MSVC output looks like under Wine.

Then run the fixture under both loaders:

    wine test_setjmp_eh64.exe                  # reference
    /path/to/wibo64 test_setjmp_eh64.exe       # under test

Both must print the same checks and exit 0. Always establish
the Wine result first. A fixture that fails under Wine tests
nothing about wibo.

## The test/msvc64 fixtures

`test/msvc64/` holds PE32+ sources that need MSVC codegen.
Each `test_*.c` is a self-checking fixture that returns 0 on
success and uses `test/test_assert.h` (copy it into the scratch
directory at build time; the MSVC include path does not cover
`test/`).

Current fixtures:

- `test_cxx_eh64.cpp`: MSVC C++ EH through the guest's own
  `__CxxFrameHandler4` (and `__CxxFrameHandler3` with `/d2FH4-`).
  Linked `/MT` against the real static CRT, so the binary imports
  only kernel32 and runs under both Wine (reference) and wibo64.
  wibo supplies the unwind services only. Covers catch matching,
  destructor order, nested rethrow, and mismatch-through-inner-try.
- `test_seh_callee_finally64.c`: callee `__finally` scopes run
  innermost first when a caller `__except` handles a fault below
  them. Linked against the generated libraries like the setjmp
  fixture.
- `test_setjmp_eh64.c`: a `longjmp` from a deep call crosses
  two `__try`/`__finally` scopes. It checks that both finally
  blocks run, inner first, before `setjmp` resumes. The header
  `<setjmpex.h>` is required: it maps `setjmp` to `_setjmpex`,
  which passes the frame's rsp as the registration argument.
  Plain `setjmp` maps to `_setjmp`, which stores 0 there and
  never runs cleanups on longjmp. This is the positive PE32+
  cleanup case that MinGW and PellesC cannot produce. See
  `docs/unwinding.md`.

  Compile fixtures with `/D_NO_CRT_STDIO_INLINE`. Without it
  the UCRT headers expand `printf`/`stdout` to
  `__stdio_common_vfprintf`/`__acrt_iob_func` calls inlined in
  the object. Wine's `msvcrt.dll` does not implement
  `__acrt_iob_func` (it aborts with "unimplemented function"),
  so the Wine reference run fails for an unrelated reason.
  With the inline disabled the object imports plain
  `printf`/`fprintf`/`__iob_func`, which both loaders provide.
  wibo implements the UCRT dispatchers as well (see
  `dll/msvcrt.c`), but the fixture stays on the plain imports
  so the Wine run remains a valid reference.

Run all fixtures at once with the harness script (builds
`wibo64` first if needed):

    make wibo64
    test/msvc64/run.sh ./msvc ./wibo64 build/wibo64-x86_64/generated

The script detects the toolset and SDK versions from the tree
layout, generates the import libraries from the `.def` files,
compiles each `test/msvc64/test_*.c` under Wine, links it
against the generated libraries, and runs it under `wibo64`.
Each `test/msvc64/test_*.cpp` instead links `/MT` against the
real static CRT (the guest must carry its own frame handler),
runs under Wine as the reference, then under `wibo64`, for both
FH4 and FH3.

## Rules for this tree

- Keep `msvc/` and `downloads/` untracked. Git status showing
  them as untracked is expected.
- Do not commit toolchain binaries, generated `.lib` files from
  Microsoft libraries, or built fixture `.exe` files. Commit
  only the fixture sources under `test/msvc64/`.
- Do not delete the tree after use. Later work needs it again.
  Remove `downloads/` first if space is tight; the unpacked
  `msvc/` tree is the part that matters.
- Pin versions in any document or script that refers to this
  tree. "Latest MSVC" will drift and break the paths above.
- When a fixture needs a newer compiler feature, state which
  toolset provides it before downloading anything new.
