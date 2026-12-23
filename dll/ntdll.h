#pragma once

#include "types.h"

typedef PVOID PIO_APC_ROUTINE;

typedef struct _IO_STATUS_BLOCK {
	union {
		NTSTATUS Status;
		GUEST_PTR Pointer;
	};
	ULONG_PTR Information;
} IO_STATUS_BLOCK, *PIO_STATUS_BLOCK;

// NtCreateFile / NtQueryDirectoryFile shapes (winternl.h). OBJECT_ATTRIBUTES
// is parsed by raw offsets in dll/ntdll.c because its guest layout differs
// by width (x64 has padding after Length and Attributes). Only the
// dispositions/options constants live here.
typedef struct _OBJECT_ATTRIBUTES OBJECT_ATTRIBUTES, *POBJECT_ATTRIBUTES;

#define OBJ_CASE_INSENSITIVE 0x00000040u
#define OBJ_OPENIF 0x00000080u

#define FILE_SUPERSEDE 0x00000000u
#define FILE_OPEN 0x00000001u
#define FILE_CREATE 0x00000002u
#define FILE_OPEN_IF 0x00000003u
#define FILE_OVERWRITE 0x00000004u
#define FILE_OVERWRITE_IF 0x00000005u

#define FILE_DIRECTORY_FILE 0x00000001u
#define FILE_SYNCHRONOUS_IO_NONALERT 0x00000020u
#define FILE_NON_DIRECTORY_FILE 0x00000040u

typedef enum {
	ProcessBasicInformation = 0,
	ProcessWow64Information = 26,
	ProcessImageFileName = 27,
} PROCESSINFOCLASS;

typedef struct _RTL_OSVERSIONINFOW {
	ULONG dwOSVersionInfoSize;
	ULONG dwMajorVersion;
	ULONG dwMinorVersion;
	ULONG dwBuildNumber;
	ULONG dwPlatformId;
	WCHAR szCSDVersion[128];
} RTL_OSVERSIONINFOW, *PRTL_OSVERSIONINFOW;

PVOID CDECL ntdll_memset(PVOID dest, int ch, SIZE_T count);
NTSTATUS WINAPI NtReadFile(HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext,
						   PIO_STATUS_BLOCK IoStatusBlock, PVOID Buffer, ULONG Length, PLARGE_INTEGER ByteOffset,
						   PULONG Key);
NTSTATUS WINAPI NtWriteFile(HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext,
							PIO_STATUS_BLOCK IoStatusBlock, PVOID Buffer, ULONG Length, PLARGE_INTEGER ByteOffset,
							PULONG Key);
NTSTATUS WINAPI NtAllocateVirtualMemory(HANDLE ProcessHandle, GUEST_PTR *BaseAddress, ULONG_PTR ZeroBits,
										PSIZE_T RegionSize, ULONG AllocationType, ULONG Protect);
NTSTATUS WINAPI NtProtectVirtualMemory(HANDLE ProcessHandle, GUEST_PTR *BaseAddress, PSIZE_T NumberOfBytesToProtect,
									   ULONG NewAccessProtection, PULONG OldAccessProtection);
NTSTATUS WINAPI NtQueryInformationFile(HANDLE FileHandle, PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation,
									   ULONG Length, FILE_INFORMATION_CLASS FileInformationClass);
NTSTATUS WINAPI NtQuerySystemTime(PLARGE_INTEGER SystemTime);
BOOLEAN WINAPI RtlTimeToSecondsSince1970(PLARGE_INTEGER Time, PULONG ElapsedSeconds);
VOID WINAPI RtlInitializeBitMap(PRTL_BITMAP BitMapHeader, PULONG BitMapBuffer, ULONG SizeOfBitMap);
VOID WINAPI RtlSetBits(PRTL_BITMAP BitMapHeader, ULONG StartingIndex, ULONG NumberToSet);
BOOLEAN WINAPI RtlAreBitsSet(PRTL_BITMAP BitMapHeader, ULONG StartingIndex, ULONG Length);
BOOLEAN WINAPI RtlAreBitsClear(PRTL_BITMAP BitMapHeader, ULONG StartingIndex, ULONG Length);
NTSTATUS WINAPI RtlGetVersion(PRTL_OSVERSIONINFOW lpVersionInformation);
GUEST_PTR WINAPI RtlLookupFunctionEntry(ULONGLONG ControlPc, GUEST_PTR ImageBase, GUEST_PTR HistoryTable);
GUEST_PTR WINAPI RtlVirtualUnwind(DWORD HandlerType, ULONGLONG ImageBase, ULONGLONG ControlPc, GUEST_PTR FunctionEntry,
								  GUEST_PTR ContextRecord, GUEST_PTR HandlerData, GUEST_PTR EstablisherFrame,
								  GUEST_PTR ContextPointers);
// Implemented in kernel32 (dll/kernel32/winnt.c); the ntdll export forwards to that host function.
void WINAPI RtlUnwindEx(GUEST_PTR TargetFrame, GUEST_PTR TargetIp, GUEST_PTR ExceptionRecord, GUEST_PTR ReturnValue,
						GUEST_PTR ContextRecord, GUEST_PTR HistoryTable);
void WINAPI RtlUnwind(GUEST_PTR TargetFrame, GUEST_PTR TargetIp, GUEST_PTR ExceptionRecord, GUEST_PTR ReturnValue);
// Implemented in kernel32 (dll/kernel32/errhandlingapi.c); ntdll forwards.
void WINAPI RtlCaptureContext(GUEST_PTR ContextRecord);
PVOID WINAPI RtlPcToFileHeader(PVOID PcValue, PVOID *BaseOfImage);
// Wine ucrtbase (and genuine MSVCRT via ntdll) import the CRT setjmp family
// from ntdll, not msvcrt. Forward to dll/msvcrt.c. Declared here so the
// ntdll thunk table picks them up; C names carry no ntdll_ prefix.
int CDECL _setjmp(void *buf);
int CDECL _setjmpex(void *buf, void *registration);
int CDECL longjmp(void *buf, int value);
int CDECL _vsnprintf(char *buf, SIZE_T count, const char *format, void *ap);
NTSTATUS WINAPI NtCreateFile(HANDLE *FileHandle, ULONG DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes,
							 PIO_STATUS_BLOCK IoStatusBlock, PLARGE_INTEGER AllocationSize, ULONG FileAttributes,
							 ULONG ShareAccess, ULONG CreateDisposition, ULONG CreateOptions, PVOID EaBuffer,
							 ULONG EaBufferLength);
NTSTATUS WINAPI NtClose(HANDLE Handle);
NTSTATUS WINAPI NtQueryDirectoryFile(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext,
									 PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation, ULONG Length,
									 FILE_INFORMATION_CLASS FileInformationClass, BOOLEAN ReturnSingleEntry,
									 PUNICODE_STRING FileName, BOOLEAN RestartScan);
BOOLEAN WINAPI RtlCreateUnicodeString(PUNICODE_STRING destinationString, LPCWSTR sourceString);
VOID WINAPI RtlFreeUnicodeString(PUNICODE_STRING unicodeString);
VOID WINAPI RtlInitUnicodeString(PUNICODE_STRING destinationString, LPCWSTR sourceString);
NTSTATUS WINAPI NtQueryInformationProcess(HANDLE ProcessHandle, PROCESSINFOCLASS ProcessInformationClass,
										  PVOID ProcessInformation, ULONG ProcessInformationLength,
										  PULONG ReturnLength);
NTSTATUS WINAPI LdrAddRefDll(ULONG Flags, HMODULE Module);
#if !defined(WIBO_WINE_COMPAT) || WIBO_WINE_COMPAT
// Wine-only debug helpers (dll/ntdll.c). Wine-built DLLs import these from
// ntdll; genuine Microsoft binaries never do. The C names carry no ntdll_
// prefix, so the exported names are the __wine_dbg_* names verbatim.
int CDECL __wine_dbg_get_channel_flags(const void *channel);
int CDECL __wine_dbg_header(const char *channel, const char *name, const char *file, unsigned int line, char *buf,
							size_t size);
int CDECL_VARARG __wine_dbg_output(const char *fmt, ...);
char *CDECL __wine_dbg_strdup(const char *str);
#endif
