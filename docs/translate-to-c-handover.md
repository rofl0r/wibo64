# Handover: C translation of wibo (`translate-to-c`)

Written for a new session that continues the work. It replaces the context of
session `0014a9ba-0f5c-4dd0-baa7-6a898d529174`, which became too large to load.

## Where the old session's content came from

- Old task `0014a9ba-0f5c-4dd0-baa7-6a898d529174` has one session,
  `4e7027d6-92f8-4df4-94a3-9b4eea378c63` (title "C translation rewrite"). Its
  events were read through the GitHub Copilot session-events API.
- The session has 26,893 events in the paged view (58,822 in its event file). Most of that is
  tool output, which is why the UI could not load it.
- The last ~140 events (2026-12-04 04:17–04:40 UTC) are mid-debugging. They contain
  no `task_complete` summary. The session ended mid-investigation, and the last assistant
  message at 04:38 is empty.
- The session kept a running research log, `cxx-eh-notes.md`, in its session folder.
  It is **not in the repo**. Its findings are summarised below.

## Last in-flight work (from the final turns)

1. **macOS trampoline link errors** (Round 51, 04:19): Mach-O treats names starting
   with `L` as local labels, so `call LookupPrivilegeValueA` is undefined. Bare `call Name`
   also lacks the `_` prefix that `SYMBOL_NAME` (`src/macros.h:47`) adds. Fix: route C
   symbol references in `tools/gentramp.c` through `SYMBOL_NAME`. This is what
   `45ac1d8` commits. Verify with the macOS CI jobs.
2. **`_stat64` layout** (04:34): `MsStat`/`fillMsStat` wrote 32-bit `atime`/`mtime`, while the
   test read `st.st_atime` as 64-bit. The layout question was still open when the session
   stopped. `45ac1d8` ("PE32 `_stat64` layout") appears to resolve it. Confirm against
   `test/test_msvcrt_fdio.c` and CI.
3. **Nested C++ rethrow state** (Round 43, 03:58): gdb probe for the FH4 wrapper
   (`0x140003520`). Throw #1 used state 2. The rethrow search used `ptd+0x78 = 3`, so the
   unwind target was `13eb`. Wine's target was `13fb`. The open question was whether Wine's
   `ptd+0x78` differs at the search, because a helper (`0x140005be0`) writes `-2` after it.
   `docs/translation-fixes.md` records the related `testNestedRethrow` fix as done. The
   state-3 mapping question was not confirmed closed in the transcript I read.

## Additional in-flight findings (02:08–03:37 UTC, 2026-12-04)

The session has no `task_complete` summaries or subagent results in the event
ranges I could read (sampled pages 60–1344). It compacted its context at 02:41 and
03:37 (`session.compaction_summarized`), but the summary text is not in the event
stream, so it can't be recovered through this API. The working findings below
come from the agent's own messages in those ranges.

- **Nested rethrow, RtlUnwindEx replay (03:01).** The first landing keeps the outer
  `RtlUnwindEx` record live. A second `RtlUnwindEx` from the same stack depth
  re-walks frame E, whose destructor has already run. The replay-skip rule does not
  cover that path, so it does not fix the bug. The agent saved its diff for reference
  and **reverted the code to `32240ad`**. Check whether the current branch (`45ac1d8`)
  still contains the reverted change, and whether the diff was saved anywhere.
- **Rethrow search reaches `testNestedRethrow` (02:08).** The walk reaches
  `0x1400013eb` with `unwinding=0`, then unwinds through the frame. The working
  tree at that point had uncommitted `dll/kernel32/errhandlingapi.c` edits.
- **`ScopeIndex` (02:25).** Wine's `unwind_exception_handler` copies `ScopeIndex`
  between dispatchers, but `virtual_unwind` zeroes it per frame. The agent was
  checking which FH4 code path writes `ScopeIndex` through a pointer.
- **Replay during the second walk (03:37).** The second walk runs E's UHANDLER with
  `ptd78=-2`, the same as the first search. The agent was recording this in
  `cxx-eh-notes.md`.

These findings are about the `testNestedRethrow` / FH4 unwind path. Treat them as
unverified until they are reproduced on the current branch.

## Done since the handover was written

- **Guest address space (commit `4d853f0`).** The 127 TiB PROT_NONE gap reservation is gone. Guest
  placement uses `MAP_FIXED_NOREPLACE` and retries on clashes, so a 20 GiB `RLIMIT_AS` works. Verified:
  `make test` (174 fixtures, wibo32) and `make wibo64.test` (88, wibo64) pass uncapped, under a 20 GiB
  cap, and under a 4 GiB cap. Released ranges are unmapped instead of left as placeholders. The change
  applies to 32-bit guests too. Not tested: overcommit-disabled systems. The clash-retry path is covered by
  `test/heap_clash_host.c` (run by `make test`); it fails if placement attempts are capped at one.
- **Baseline.** Before the change, `origin/translate-to-c` at `be88b23` passed both suites, so the
  interrupted session left no half-applied work in the committed tree.

## Open items to confirm first

- Commit `32240ad`, which the agent reverted to, is **not present in this clone**. Check
  `git fetch --all` and the remote branches for it. If it is missing, the agent's
  pre-revert diff was not saved anywhere the handover can reach.
- Whether the nested rethrow test still fails on the current branch (`45ac1d8`).
- Items 2 and 3 above: check whether they are closed by `45ac1d8` and the
  `testNestedRethrow` fix, or still failing.
- The macOS items in the list below, which need a CI run.

## Current state of the branch

- Branch: `translate-to-c` (tracks `origin/translate-to-c`).
- Last commit at handover: `45ac1d8` "Fix macOS link errors and PE32 _stat64 layout" (2026-12-04).
- Working tree was clean and in sync with origin before this document was added.
- The translation is the C port of the loader, shims (`dll/`), and tools (`tools/gentramp.c`).

## Verified bugs fixed during the translation

All entries are in `docs/translation-fixes.md`. Read that file before changing any
area it covers. The most recent fixes concern:

- macOS build and link: `ldt_entry` typedef (`src/setup_darwin.c`), `_XOPEN_SOURCE`
  for `ucontext.h` (`dll/kernel32/errhandlingapi.c`), `kernel32_unwindBelow` for
  the non-Linux branch, and `__USER_LABEL_PREFIX__` for stub thunks
  (`src/modules.c`). Mach-O call targets in `tools/gentramp.c` go through `SYMBOL_NAME()`.
- PE32 `_stat64` layout: `MS_STAT64_SIZE_OFF` is 24 for both guest widths.
- Exception handling (Win64): `UHANDLER` establisher tracking in
  `kernel32_unwindTo`, `ControlPc` passed as `frame.rip`, and the consolidate
  callback's resume RIP.

## Known unverified items (need a macOS run)

These are marked "Not verified" in `docs/translation-fixes.md`. The sandbox has no macOS SDK.

1. `src/setup_darwin.c`: `typedef union ldt_entry ldt_entry;`
2. `dll/kernel32/errhandlingapi.c`: `_XOPEN_SOURCE` on `__APPLE__`.
3. `dll/kernel32/errhandlingapi.c`: `kernel32_unwindBelow` fail-fast stub on non-Linux.
4. `src/modules.c`: `STUB_THUNK_ASM_NAME` prefixes `__USER_LABEL_PREFIX__`.
5. `tools/gentramp.c`: `SYMBOL_NAME()` call targets. Only checked by assembling the
   output with `clang -target x86_64-apple-macos` and inspecting `llvm-nm`.

CI jobs `macos-*` in `.github/workflows/ci.yml` are the only real check for these.

## Known TODOs in the source (not yet addressed)

- `src/loader.c`: delay-load imports bind on first call through
  `__delayLoadHelper`/`__delayLoadHelper2` in `dll/msvcrt.c`.
  `__FUnloadDelayLoadedDLL*`/`__HrLoadAllImportsForDll` implemented
  (unload keeps the mapping resident; see dll/msvcrt.c).
- `dll/kernel32/fileapi.c`: share-mode verification (line ~1241) and access checks
  (lines ~1721, 1749, 1771, 1836, 2012).
- `dll/kernel32/winnls.c`: en-US collation comparator shared by
  CompareString and lstrcmp. Non-en-US LCIDs sort as en-US.
- `dll/kernel32/libloaderapi.c`: `LoadLibraryEx` `dwFlags` resource-only
  bits (`AS_DATAFILE`, `AS_IMAGE_RESOURCE`, `AS_DATAFILE_EXCLUSIVE`) and
  `DONT_RESOLVE_DLL_REFERENCES` are handled; search-path modifiers and
  other bits are accepted and ignored.
- `dll/kernel32/processthreadsapi.c`: abandoned-mutex handling (line ~127), current
  thread handle behaviour (~466, ~531), access rights passed as `0 /* TODO */`
  (~550, ~703, ~705), and `lpStartupInfo` for `CreateProcess` (~732).
- `dll/ntdll.c`: `NtQueryInformationFile` supports `FileBasicInformation`,
  `FileStandardInformation`, `FilePositionInformation` and
  `FileNameInformation`; other classes return `STATUS_INVALID_INFO_CLASS`.
- `dll/rpcrt4.h:34`: `#ifndef __x86_64__ // TODO`.

## Known issues and limitations (consolidated)

This is the single list to check before claiming a guest failure is new. It
consolidates `docs/unwinding.md`, `docs/translation-fixes.md`, and the source
TODOs. Keep it current when a limitation is fixed or a new one is found.

### Exception handling and longjmp

- PE32 C++ functions whose FuncInfo has an IP-to-state map
  (`nIpMapEntries != 0`) abort, defensively. The map is reserved on
  i386 (NYI in `ehdata.h`; defined only for x64/ARM). No CL 6/7 i386
  output checked at `/Od /O1 /O2 /Ox` ever sets the field. PE32+ guests
  use their own `__CxxFrameHandler3/4`, which reads the map natively.
- Exit unwinds (`RtlUnwindEx` with a NULL target) unwind every frame, then
  terminate the thread. Collided unwinds (a nested `RtlUnwindEx` from inside
  an unwind handler) are supported on both widths. A 32-bit unwind handler
  that does not return `ExceptionContinueSearch` is fatal.
- The 32-bit unwind walk depends on an EBP chain and fails for frames built
  without frame pointers. Landing restores EBX/ESI/EDI approximately from the
  link record; EFLAGS is the fixed landing word 0x202. Win64 landing
  restores XMM/MXCSR
  from the captured context (best-effort from call records; exact from
  fault signal frames).
- Frames discarded by an unwind or longjmp do not return through host code, so
  host locks held in that span can stay held.
- 32-bit `longjmp` runs unwind handlers for skipped frames only for
  `_setjmp3` buffers (via `__CxxLongjmpUnwind`); plain `_setjmp` buffers land
  directly. Landing selects the guest link covering the captured esp, so
  cross-depth longjmps work. PE32+ `_setjmp`/`longjmp` capture and land
  through a full context; a nonzero `_setjmpex` registration first runs
  the unwind cleanup pass, matching Wine's `NTDLL_longjmp` split. The
  positive case is now verified with a real MSVC x64 buffer
  (`test/msvc64/test_setjmp_eh64.c`, needs `<setjmpex.h>`; see
  `docs/msvc64-toolchain.md`).
- Vectored exception and continue handlers are implemented and run before
  the SEH search. `RtlCaptureContext` captures control and integer
  registers on both widths; volatile registers are zero.
- 32-bit fault contexts now carry the FXSAVE image in `ExtendedRegisters`
  and a translated FSAVE image in `FloatSave` (`resumeGuestFault`);
  handler edits through either view are written back. The FSAVE
  tag/status DWORD fields and the ST(0) offset differ from Wine. The
  `_XcptFilter` SIG_IGN policy now matches genuine MSVC 6.0 msvcrt.dll
  (resume for every mapped signal; see `docs/unwinding.md`).

### Loader, files, processes, and system APIs

- Delay-load imports bind on first call. Snap-load
  (`__HrLoadAllImportsForDll`) and unload
  (`__FUnloadDelayLoadedDLL*`) are implemented; unload keeps the
  PE mapping resident in wibo, so rebinding sees a fresh module copy.
- `LoadLibraryEx` handles the resource-only bits and
  `DONT_RESOLVE_DLL_REFERENCES`; other `dwFlags` bits are accepted
  and ignored.
- File share-mode verification and several access checks are TODOs in
  `dll/kernel32/fileapi.c`. `SetFileAttributesA` is a no-op that returns
  success, and `SetFileTime` does not support creation time.
- `NtQueryInformationFile` implements the four basic classes listed above;
  any other class returns `STATUS_INVALID_INFO_CLASS`.
- CompareString with non-en-US LCIDs uses en-US collation order.
- Process/thread TODOs remain: abandoned-mutex handling, current-thread
  handle behavior, access rights recorded as `0`, and `lpStartupInfo` ignored
  by `CreateProcess`.
- Assorted stubs return defaults or no-ops instead of full behavior in areas
  including console mode/input, token information and impersonation, crypto
  contexts, COM activation, RPC calls, drive/volume information, locale
  queries, and heap validation.

### Platforms and tools

- nmake recipes that need `COMSPEC`/`cmd.exe` cannot run; wibo does not
  provide a command processor.
- The macOS CI jobs are disabled. Re-enable them only after the Darwin
  `mcontext64` accessors are implemented and verified on a real macOS run.
- The session 3 `lea ebp`/`lea esp` anomaly in allocated pages did not
  reproduce on current HEAD. Session 4 left the `__EH_prolog` stub unchanged.

## Build and test commands (from `AGENTS.md`)

- `make` builds `./wibo32`, and `./wibo64` when `CC` targets x86_64.
- `make DEBUG=1` for a `-O0 -g3` build.
- `make test` runs the fixtures (needs `i686-w64-mingw32-gcc` and `i686-w64-mingw32-windres`).
- `make test TEST=wibo.<name>` runs one fixture.
- `make wibo64.test` runs the Win64 fixtures.
- `test/msvc/run.sh MSVC_DIR ./wibo32 build/wibo32-x86_64/generated` runs the MS toolchain tests.
- Do not pass `GUEST64=1` on the command line. Use `make wibo64` or `make wibo64.test`.
- Native 32-bit build: `CC="gcc -m32" HOSTCC=gcc make`.

Always run a new fixture under `wine` first to establish expected behaviour:
`WINEDEBUG=-all wine build/wibo32/test/test_<feature>.exe`.

## Planned steps

1. Confirm the open items above (`_stat64` layout and the nested rethrow state
   question) against the current branch. Read the old session's events
   (`4e7027d6-92f8-4df4-94a3-9b4eea378c63`) only for specific gaps, not in full.
2. Run `make test` and `make wibo64.test` on Linux to confirm the branch is green.
3. Get the macOS CI jobs to pass. Start from the five unverified items above.
   Each fix needs a CI run, not local reasoning.
4. Work through the source TODOs, prioritised by which ones guest binaries hit.
   Add a fixture under `test/` for each behaviour change, and an entry in
   `docs/translation-fixes.md` when fixing a bug outside the translation's scope.
5. Once CI is green, open the PR against `main` and follow
   `.github/PULL_REQUEST_TEMPLATE.md` if it exists.

## Conventions to keep

- Tabs, lines under 120 columns, and the naming rules in `AGENTS.md`.
- Only comment code that needs clarification.
- Test fixtures must self-assert through `test_assert.h`.

## Session update (2026-12-13, PellesC 8 + MSVC 7)

Done on `translate-to-c`, all verified under Wine first:

- PellesC 8.00 Win32 non-GUI tools run under `wibo32` and match Wine
  no-argument output byte for byte, except `porc` (GetACP prints 28591
  here, 1252 under Wine; pre-existing choice). GUI-subsystem tools
  (`poide`, `poviewp`, `poreg`) are excluded. `pocc`+`polink` compile,
  link and run `hello.c` and an SEH `__finally` fixture (output matches
  Wine). Fixes: partial-copy semantics in `WideCharToMultiByte`/
  `MultiByteToWideChar`, FormatMessage variadic slot width and narrow
  inserts for the A variant, guest-heap allocation for
  `ALLOCATE_BUFFER`, loader decorated-import lookup for external DLLs,
  real times/index in `GetFileInformationByHandle`, `CopyFileA/W`,
  `CharToOemA`/`OemToCharA`, `SetFileApisToOEM`, `SetConsoleTitleA/W`,
  `UnhandledExceptionFilter` with no filter, SEC bits on
  `CreateFileMapping`, safe resource logging and fault address.
- MSVC 7.1 (`msvc7.0.tar.gz` from the decomp.me msvcwin9x release, same
  source as MSVC 6) runs under the default `wibo32` build. `msvcr70`
  and `msvcr71` alias the shared `msvcrt` implementation (registered
  after the embedded Wine stub, so Wine-DLL builds keep Wine's PE).
  Wide printf/IO, MBCS bounded helpers, wide path helpers and
  `_setjmp3`/`longjmp` (PE32) were added as the tools import them.
  `test/msvc/run.sh` passes all 7 fixtures with both MSVC 6 and
  MSVC 7.1; `make test` and `make wibo64.test` pass.

Open: `longjmp` does not run unwind handlers for skipped frames and
aborts for 64-bit guests. Wine-DLL builds still lack a `Lib/` in the
MSVC 7 tarball; `run.sh` uses generated `.def` libraries plus the
MSVC 6 `Include` for `windows.h`, as before.

## Session update 2 (MSVC 7.1 tools audit)

- cl, link, lib, ml (assembles COFF objects), dumpbin /HEADERS and
  undname now work under the default wibo32. undname demangles via the
  new __unDName subset in dll/msvcrt.c. dumpbin /HEADERS output matches
  Wine byte for byte apart from line endings (fixed in session update
  4: the MS CRT drops an incomplete trailing conversion, and LINK's
  pooled format string ends in a bare '%').
- editbin works through the new builtin imagehlp module
  (ImageNtHeader, CheckSumMappedFile, MapFileAndCheckSum).
- nmake parses makefiles and its up-to-date path exits 0. Recipe
  execution needs a command processor (COMSPEC/cmd.exe), which wibo
  does not provide. feof/ferror now publish MS FILE _flag bits, which
  nmake's lexer needs at end of file.
- rc.exe works (fixed in session update 4). The cleanup crash was the
  _setjmp3 captured-esp bug: longjmp landed with the arguments already
  cleaned, esp drifted by 8, and the RCDLL worker's saved esi was
  overwritten. swscanf and _wcsupr were also missing.

## Session update 3 (C++ exception handling, PE32)

Done on `translate-to-c`:

- Catch copies now honour the CatchableType PMD (plain and virtual-base
  adjustment for reference, pointer and by-value catches) and run the
  copy constructor for by-value catches. MSVC 6 `/Od`, `/O1` and `/O2`
  builds of the EH fixture pass.
- PE32 RTTI is implemented: `typeid` (name/raw_name/==/!=/before) and
  `dynamic_cast` (pointer, reference with a catchable `bad_cast` throw)
  through the guest RTTI tables. CL 6 drops the try block around a
  reference cast at `/O1`/`/O2` (verified in its `/FA` listing), so the
  RTTI fixture is built at `/Od` only; see `docs/unwinding.md`.
- `__EH_prolog` is served as a guest-code stub; `test/msvc/run.sh`
  builds `test_cxx_eh.cpp` again at `/O1`. `test_rtti.cpp` covers RTTI.
  MSVC 6 and 7.1 suites pass; `make test` (196) and `make wibo64.test`
  (99) pass. The native i386 build could not be checked here (no 32-bit
  libc headers in the sandbox).
- Known wibo quirk found while probing: `lea ebp`/`lea esp` in
  VirtualAlloc'd pages disturbed ESP (works in normal image code).
  The stub avoids LEA for EBP/ESP. Not root-caused there; see session
  update 4: the anomaly does not reproduce on current HEAD.

Still open from the handover: the defensive IP-to-state abort (no i386
shape produces a map; see the EH limits list). Exit unwinds, collided
unwinds and 64-bit `longjmp` are implemented; see above.

## Session update 4 (dumpbin '%', rc.exe, lea probes)

Done on `translate-to-c`:

- dumpbin `%`: LINK pools its format strings, so the data-directory
  format ends with a bare `%` before the NUL. `formatMs` appended the
  incomplete spec. The MS CRT drops an incomplete conversion at the
  end of the format (verified against Wine's msvcrt: `"A%"` prints
  `A`, `"X%5"` prints `X`). `link -dump /HEADERS` now matches Wine
  byte for byte apart from line endings.
- rc.exe: `_setjmp3` captured esp with the argument bytes already
  added, so `longjmp` landed 8 bytes high and the RCDLL worker's
  saved esi was overwritten by the cookie-check call's return
  address. Fixed in `kernel32_guestCallerRegs`. `swscanf` and
  `_wcsupr`/`_wcslwr` were missing and are now implemented. rc
  compiles a resource byte-identically to Wine, and the no-argument
  form prints RC1107 with exit 1.
- lea probes: the session-3 anomaly (`lea ebp`/`lea esp` in
  VirtualAlloc'd pages disturbing ESP) does not reproduce on current
  HEAD. Direct calls, thread entry, lea-esp frames with import calls
  and lea-ebp-then-import all match Wine for disp8/disp32, dest
  eax/ebp/esp, base ebp/esp, at 0x110000 and 0x60000000. The
  `__EH_prolog` stub keeps its `add ebp,4` form; nothing was changed
  there. If the anomaly resurfaces, the probe programs from this
  session are the starting point.
- Suites: MSVC 6 and 7.1 fixture suites pass. `make test` and
  `make wibo64.test` were re-run after the fixes (see below).


## Session update 5 (tools, _XcptFilter dispatch)

Done on `translate-to-c`:

- `gendef` is now `dll2def` (rename, `d93a65e`). `def2lib` lives next
  to it (`tools/def2lib.c`, `make def2lib`): it builds the COFF
  import library from a `.def` without a Microsoft toolchain.
  Data members byte-match LIB.EXE 6.0 output for genuine
  MSVCRT.DLL and MSVCR71.DLL except timestamps; MSVC 6 LINK and
  MSVC 7 LINK both link hello-world against its output.
- `_XcptFilter` dispatches on its first argument, matching
  genuine MSVCRT 6.0 / MSVCR71 (`4f654b9`). Wine dispatches on
  the record code; the fixture pins the genuine behaviour, so
  those cases fail under Wine by design. A NULL record
  dispatches on the first argument. SIG_DFL and no-entry cases
  fall through to `UnhandledExceptionFilter`.
- Suites pass: `wibo32.test`, `wibo64.test`, MSVC 6 (10/10),
  MSVC 64. The i686 musl build passes except the known host
  localeconv limitation (not a wibo bug).
- Repo-root `msvcrt.lib` / `msvcr71.lib` are still the
  gendef+LIB.EXE versions (untracked). Regenerate with
  dll2def+def2lib when convenient. No binaries are committed.

Still open: the defensive IP-to-state abort (reserved, no
emitting shape known), the `lea ebp/esp` anomaly (does not
reproduce), macOS (needs a real run), and the def2lib nit in
`tools/def2lib.c` (member 2 `.idata$6` reloc pointer alias and
m0 symbol order differ from LIB; linkers accept both).

## Session update 6 (MSVC x64 toolchain under wibo64)

Done on `translate-to-c` (`e1f0b4a`):

- The MSVC 14.29.30133 x64 toolchain runs under `wibo64` with the
  Wine 11.23 `ucrtbase.dll` copied beside `cl.exe` (the tree ships
  no genuine ucrtbase; wibo rewrites `api-ms-win-crt-*` to
  `ucrtbase.dll`). `cl /EHsc` compiles and links hello-world,
  `dumpbin /HEADERS` and `cl /?` work. `docs/msvc64-toolchain.md`
  describes setup; the launch script and toolchain tree stay
  untracked and out of git.
- Fixes landed in that chain: `__wine_dbg_*` under `WIBO_WINE_COMPAT`
  (default on), PEB `ProcessHeap` published eagerly before guest
  load, `IsBadStringPtrA/W` (NULL-only), ETW stubs, `*_itoa_s`
  family, `wcstol`/`wcstoul` clamp fixes, `_strtoi64` family,
  `GetModuleHandleExA`, `NtCreateFile`/`NtClose` (forwarded through
  `CreateFileA`), a real `NtQueryDirectoryFile` for classes 1/2/3
  (Wine returns `STATUS_NOT_IMPLEMENTED`; c1 needs real enumeration
  or every source lookup fails with C1083), `SearchPathA/W`,
  `RtlCreate/Free/InitUnicodeString`, ntdll forwards for
  `_setjmp`/`_setjmpex`/`longjmp`/`_vsnprintf`/`RtlUnwind`/
  `RtlUnwindEx`/`RtlCaptureContext`/`RtlPcToFileHeader` (single host
  definition in kernel32, declared in ntdll.h),
  `GetNativeSystemInfo`, `GlobalMemoryStatusEx`,
  `OpenSemaphoreA/W`, `SwitchToThread`, `FreeLibraryAndExitThread`,
  `CoCreateGuid`/`UuidCreate`, `VariantInit`/`VariantClear` with
  oleaut32 ordinals 8/9, `InterlockedFlushSList`.
- `LoadLibraryEx` resource-only loads (`AS_DATAFILE`,
  `AS_IMAGE_RESOURCE`, `AS_DATAFILE_EXCLUSIVE`): map with no
  relocations, imports, TLS or `DllMain`; distinct handle per load;
  kept out of the module maps; `FreeLibrary` is a no-op. This is
  what lets `cl.exe` load `1033/clui.dll` (passed flags `0x3c`).
  `DONT_RESOLVE_DLL_REFERENCES` maps executable but skips resolve
  and `DllMain`.
- `def2lib` x64 support verified byte-wise against LIB.EXE 14.29:
  no optional header on descriptor objects, reloc type 3, x64
  `@comp.id`, 8-byte thunk sections, even-padded `.idata$6`,
  case-preserved descriptor base, undecorated nameType1 short
  imports, members sorted by symbol name with hints in sorted
  order. MSVC64 LINK hello test passes with def2lib output.

## Session update 7 (delay-load, share modes, NtQueryInformationFile)

Done on `translate-to-c` (`d224524`..`e9d7585`):

- `def2lib` matches LIB: `.idata$6` PointerToRelocations
  duplicates the `.idata$2` relocation pointer, `.idata$6`
  even-padded on X86 too; dead `descIdx`/`id2Idx` removed.
  Repo-root `msvcrt.lib`/`msvcr71.lib` regenerated with
  dll2def+def2lib (untracked).
- Delay-load imports bind on first call (`02e6511`,
  `e9d7585`): loader leaves delay IAT slots as INT values;
  `__delayLoadHelper` (VC6) and `__delayLoadHelper2` (VC7,
  2-arg on PE32, 3-arg native on PE32+) load and resolve
  by name/ordinal, raising 0xC06D007E/0xC06D007F on
  failure. Fixture `test/msvc/test_delayload.c` passes
  under MSVC 6 and 7.1 suites. Unload/snap-load helpers
  remain stubs.
- File share modes enforced (`4b7eeb1`): second opens
  check read/write sharing both ways; delete needs
  FILE_SHARE_DELETE. Conflicts return
  ERROR_SHARING_VIOLATION. Fixture `test/test_file_share.c`.
- `NtQueryInformationFile` gains Internal, Ea, Access,
  Mode, EndOfFile, All and Stat (34) classes (`22feebe`),
  Wine-probed. Unsupported classes still return
  STATUS_INVALID_INFO_CLASS.

Suites pass after these: wibo32.test, wibo64.test,
MSVC 6, MSVC 7.1, MSVC 64.

Still open: macOS (needs a real run), the defensive
IP-to-state abort (reserved), and assorted API stubs
listed above. Delay unload/snap, process/thread TODOs
and lstrcmp en-US collation are done; see session
updates 7 and the commits after it.
