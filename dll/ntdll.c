#include "ntdll.h"

#include "common.h"
#include "context.h"
#include "context64.h"
#include "errors.h"
#include "files.h"
#include "handles.h"
#include "heap.h"
#include "kernel32/errhandlingapi.h"
#include "kernel32/fileapi.h"
#include "kernel32/handleapi.h"
#include "kernel32/internal.h"
#include "msvcrt.h"
#include "kernel32/minwinbase.h"
#include "kernel32/processthreadsapi.h"
#include "modules.h"
#include "processes.h"
#include "strutil.h"
#include "types.h"
#include "unwind.h"

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

typedef struct {
	NTSTATUS ExitStatus;
	GUEST_PTR PebBaseAddress;
	ULONG_PTR AffinityMask;
	LONG BasePriority;
	ULONG_PTR UniqueProcessId;
	ULONG_PTR InheritedFromUniqueProcessId;
} PROCESS_BASIC_INFORMATION;

typedef struct {
	pid_t pid;
	DWORD exitCode;
	PEB *peb;
	bool isCurrentProcess;
} ProcessHandleDetails;

typedef struct {
	RTL_OSVERSIONINFOW base;
	WORD wServicePackMajor;
	WORD wServicePackMinor;
	WORD wSuiteMask;
	BYTE wProductType;
	BYTE wReserved;
} RtlOsVersionInfoEx;

typedef struct {
	bool ok;
	int err;
} StatFetchResult;

static const LONG kDefaultBasePriority = 8;

static const ULONG kOsMajorVersion = 6;
static const ULONG kOsMinorVersion = 2;
static const ULONG kOsBuildNumber = 0;
static const ULONG kOsPlatformId = 2;          // VER_PLATFORM_WIN32_NT
static const BYTE kProductTypeWorkstation = 1; // VER_NT_WORKSTATION

static const ULONGLONG kHundredNanosecondsPerSecond = 10000000ULL;
static const ULONGLONG kUnixEpochAsFileTime = 116444736000000000ULL;

static const LARGE_INTEGER kFileWriteToEndOfFile = {.QuadPart = -1};
static const LARGE_INTEGER kFileUseFilePointerPosition = {.QuadPart = -2};

#if defined(__APPLE__)
static struct timespec accessTimespec(const struct stat *st) { return st->st_atimespec; }
static struct timespec modifyTimespec(const struct stat *st) { return st->st_mtimespec; }
static struct timespec changeTimespec(const struct stat *st) { return st->st_ctimespec; }
#elif defined(__linux__)
static struct timespec accessTimespec(const struct stat *st) { return st->st_atim; }
static struct timespec modifyTimespec(const struct stat *st) { return st->st_mtim; }
static struct timespec changeTimespec(const struct stat *st) { return st->st_ctim; }
#else
static struct timespec accessTimespec(const struct stat *st) {
	return (struct timespec){.tv_sec = st->st_atime, .tv_nsec = 0};
}
static struct timespec modifyTimespec(const struct stat *st) {
	return (struct timespec){.tv_sec = st->st_mtime, .tv_nsec = 0};
}
static struct timespec changeTimespec(const struct stat *st) {
	return (struct timespec){.tv_sec = st->st_ctime, .tv_nsec = 0};
}
#endif

static LONGLONG timespecToFileTime(struct timespec ts) {
#if defined(__SIZEOF_INT128__)
	__int128 ticks = (__int128)ts.tv_sec * (__int128)kHundredNanosecondsPerSecond;
	ticks += (__int128)(ts.tv_nsec / 100);
	ticks += (__int128)kUnixEpochAsFileTime;
	if (ticks < 0) {
		return 0;
	}
	if (ticks > (__int128)INT64_MAX) {
		return INT64_MAX;
	}
	return (LONGLONG)ticks;
#else
	long double ticks = (long double)ts.tv_sec * (long double)kHundredNanosecondsPerSecond;
	ticks += (long double)ts.tv_nsec / 100.0L;
	ticks += (long double)kUnixEpochAsFileTime;
	if (ticks < 0.0L) {
		return 0;
	}
	if (ticks > (long double)LLONG_MAX) {
		return LLONG_MAX;
	}
	return (LONGLONG)ticks;
#endif
}

static DWORD buildFileAttributes(const struct stat *st) {
	DWORD attributes = 0;
	mode_t mode = st->st_mode;
	if (S_ISDIR(mode)) {
		attributes |= FILE_ATTRIBUTE_DIRECTORY;
	}
	if (S_ISREG(mode)) {
		attributes |= FILE_ATTRIBUTE_ARCHIVE;
	}
	if ((mode & S_IWUSR) == 0) {
		attributes |= FILE_ATTRIBUTE_READONLY;
	}
	if (attributes == 0) {
		attributes = FILE_ATTRIBUTE_NORMAL;
	}
	return attributes;
}

static StatFetchResult fetchStat(FsObject *fs, struct stat *st) {
	StatFetchResult res = {.ok = false, .err = 0};
	if (!fs) {
		return res;
	}
	if (FsObject_valid(fs)) {
		if (fstat(fs->fd, st) == 0) {
			res.ok = true;
			return res;
		}
		if (errno != EBADF) {
			res.err = errno;
			return res;
		}
	}
	if (fs->canonicalPath && fs->canonicalPath[0]) {
		if (stat(fs->canonicalPath, st) == 0) {
			res.ok = true;
		} else {
			res.err = errno;
		}
	}
	return res;
}

static bool resolveProcessDetails(HANDLE processHandle, ProcessHandleDetails *details) {
	if (kernel32_isPseudoCurrentProcessHandle(processHandle)) {
		details->pid = getpid();
		details->exitCode = STILL_ACTIVE;
		details->peb = wibo_processPeb;
		details->isCurrentProcess = true;
		return true;
	}

	ObjectBase *ref = Handles_getAs(wibo_handles(), processHandle, ObjectType_Process, NULL);
	if (!ref) {
		return false;
	}
	ProcessObject *po = (ProcessObject *)ref;
	details->pid = po->pid;
	details->exitCode = po->exitCode;
	details->isCurrentProcess = po->pid == getpid();
	details->peb = details->isCurrentProcess ? wibo_processPeb : NULL;
	ObjectBase_unref(ref);
	return true;
}

// Returns a malloc'd Windows path, or an empty string when unavailable.
static char *toWindowsPathOrEmpty(const char *hostPath) {
	char *canonical = files_canonicalPath(hostPath);
	char *windowsPath = canonical ? files_pathToWindows(canonical) : NULL;
	free(canonical);
	return windowsPath ? windowsPath : xstrdup("");
}

// Returns a malloc'd Windows path, or an empty string when unavailable.
static char *windowsImagePathFor(const ProcessHandleDetails *details) {
	if (details->isCurrentProcess && wibo_guestExecutablePath && wibo_guestExecutablePath[0]) {
		return toWindowsPathOrEmpty(wibo_guestExecutablePath);
	}

	char linkPath[64];
	snprintf(linkPath, sizeof(linkPath), "/proc/%ld/exe", (long)details->pid);
	char target[PATH_MAX];
	ssize_t len = readlink(linkPath, target, sizeof(target) - 1);
	if (len < 0) {
		return xstrdup("");
	}
	target[len] = '\0';
	return toWindowsPathOrEmpty(target);
}

// Strips any drive letter and ensures the result starts with a backslash. Returns a malloc'd string.
static char *volumeRelativePath(const char *windowsPath) {
	if (!windowsPath || !windowsPath[0]) {
		return xstrdup("");
	}
	const char *rest = windowsPath;
	if (windowsPath[1] == ':') {
		rest += 2;
	}
	size_t restLen = strlen(rest);
	char *result = xmalloc(restLen + 2);
	if (rest[0] != '\\') {
		result[0] = '\\';
		memcpy(result + 1, rest, restLen + 1);
	} else {
		memcpy(result, rest, restLen + 1);
	}
	return result;
}

PVOID CDECL ntdll_memset(PVOID dest, int ch, SIZE_T count) {
	VERBOSE_LOG("ntdll_memset(%p, %i, %zu)\n", dest, ch, count);
	return memset(dest, ch, count);
}

// OBJECT_ATTRIBUTES guest offsets (winternl.h):
//   x64 guest: Length@0 RootDirectory@8 ObjectName@16 Attributes@24
//   x86 guest: Length@0 RootDirectory@4 ObjectName@8 Attributes@12
// SecurityDescriptor/SecurityQoS are ignored by wibo.
static bool oaName(HANDLE rootDir, GUEST_PTR objectName, char **winPathOut) {
	(void)rootDir;
	if (!objectName) {
		return false;
	}
	UNICODE_STRING *name = fromGuestPtr(objectName);
	if (!name->Buffer) {
		return false;
	}
	const uint16_t *buf = fromGuestPtr(name->Buffer);
	size_t chars = name->Length / sizeof(WCHAR);
	char *narrow = wideStringToString(buf, (int)chars);
	// Strip NT volume prefix \??\ (or \??\Z: style) to a Win32 path.
	const char *p = narrow;
	if (strncmp(p, "\\??\\", 4) == 0) {
		p += 4;
	} else if (strncmp(p, "\\\\?\\", 4) == 0) {
		p += 4;
	}
	*winPathOut = xstrdup(p);
	free(narrow);
	return true;
}

NTSTATUS WINAPI NtCreateFile(HANDLE *FileHandle, ULONG DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes,
							 PIO_STATUS_BLOCK IoStatusBlock, PLARGE_INTEGER AllocationSize, ULONG FileAttributes,
							 ULONG ShareAccess, ULONG CreateDisposition, ULONG CreateOptions, PVOID EaBuffer,
							 ULONG EaBufferLength) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("NtCreateFile(%p, %lx, %p, %p, %p, %lx, %lx, %lu, %lx, %lu) ", (void *)FileHandle,
			  (unsigned long)DesiredAccess, (void *)ObjectAttributes, (void *)IoStatusBlock,
			  (void *)AllocationSize, (unsigned long)FileAttributes, (unsigned long)ShareAccess,
			  (unsigned long)CreateDisposition, (unsigned long)CreateOptions, (unsigned long)EaBufferLength);
	(void)AllocationSize;
	(void)EaBuffer;
	(void)EaBufferLength;
	if (!FileHandle || !ObjectAttributes || !IoStatusBlock) {
		return STATUS_INVALID_PARAMETER;
	}
	*FileHandle = NO_HANDLE;
	IoStatusBlock->Status = STATUS_SUCCESS;
	IoStatusBlock->Information = 0;

	bool existedBefore = false;
	{
		char *winPath = NULL;
#ifdef WIBO_GUEST64
		ULONG length = *(ULONG *)fromGuestPtr((GUEST_PTR)(uintptr_t)ObjectAttributes);
		(void)length;
		GUEST_PTR rootDir = *(GUEST_PTR *)((uint8_t *)fromGuestPtr((GUEST_PTR)(uintptr_t)ObjectAttributes) + 8);
		GUEST_PTR objName = *(GUEST_PTR *)((uint8_t *)fromGuestPtr((GUEST_PTR)(uintptr_t)ObjectAttributes) + 16);
#else
		GUEST_PTR rootDir = *(GUEST_PTR *)((uint8_t *)fromGuestPtr((GUEST_PTR)(uintptr_t)ObjectAttributes) + 4);
		GUEST_PTR objName = *(GUEST_PTR *)((uint8_t *)fromGuestPtr((GUEST_PTR)(uintptr_t)ObjectAttributes) + 8);
#endif
		if (!oaName((HANDLE)rootDir, objName, &winPath)) {
			IoStatusBlock->Status = STATUS_INVALID_PARAMETER;
			DEBUG_LOG("-> 0x%x (bad name)\n", STATUS_INVALID_PARAMETER);
			return STATUS_INVALID_PARAMETER;
		}
		char *hostPath = files_pathFromWindows(winPath);
		struct stat st;
		existedBefore = hostPath && stat(hostPath, &st) == 0;
		free(hostPath);

		// Map NtCreateFile dispositions onto CreateFile dispositions.
		DWORD winDisp = OPEN_EXISTING;
		switch (CreateDisposition) {
		case FILE_CREATE:
			winDisp = CREATE_NEW;
			break;
		case FILE_OPEN:
			winDisp = OPEN_EXISTING;
			break;
		case FILE_OPEN_IF:
			winDisp = OPEN_ALWAYS;
			break;
		case FILE_OVERWRITE:
			winDisp = TRUNCATE_EXISTING;
			break;
		case FILE_SUPERSEDE:
			winDisp = TRUNCATE_EXISTING;
			break;
		default:
			free(winPath);
			IoStatusBlock->Status = STATUS_INVALID_PARAMETER;
			return STATUS_INVALID_PARAMETER;
		}

		DWORD flags = FileAttributes & 0xFFFFu;
		if (CreateOptions & FILE_DIRECTORY_FILE) {
			flags |= FILE_FLAG_BACKUP_SEMANTICS;
		}
		if (CreateOptions & FILE_SYNCHRONOUS_IO_NONALERT) {
			// wibo synchronous handles need no flag; accept and ignore.
		}
		bool nonDir = (CreateOptions & FILE_NON_DIRECTORY_FILE) != 0;
		(void)nonDir;

		HANDLE h = CreateFileA(winPath, DesiredAccess, ShareAccess, NULL, winDisp, flags, NO_HANDLE);
		free(winPath);
		if (h == INVALID_HANDLE_VALUE) {
			DWORD err = kernel32_getLastError();
			NTSTATUS status;
			switch (err) {
			case ERROR_FILE_NOT_FOUND:
				status = (NTSTATUS)0xC0000034; // STATUS_OBJECT_NAME_NOT_FOUND
				break;
			case ERROR_PATH_NOT_FOUND:
				status = (NTSTATUS)0xC000003A; // STATUS_OBJECT_PATH_NOT_FOUND
				break;
			case ERROR_FILE_EXISTS:
			case ERROR_ALREADY_EXISTS:
				status = (NTSTATUS)0xC0000035; // STATUS_OBJECT_NAME_COLLISION
				break;
			case ERROR_ACCESS_DENIED:
				status = (NTSTATUS)0xC0000022; // STATUS_ACCESS_DENIED
				break;
			case ERROR_INVALID_PARAMETER:
				status = STATUS_INVALID_PARAMETER;
				break;
			default:
				status = wibo_statusFromWinError(err);
				break;
			}
			IoStatusBlock->Status = status;
			DEBUG_LOG("-> 0x%x (winerr %lu)\n", status, (unsigned long)err);
			return status;
		}
		*FileHandle = h;
		// Information: 1=opened existing, 2=created new. Wine fills this;
		// ucrtbase/c1 check it for create-vs-open.
		bool wasCreated = !existedBefore &&
							(CreateDisposition == FILE_CREATE || CreateDisposition == FILE_OPEN_IF ||
							 CreateDisposition == FILE_OVERWRITE_IF);
		IoStatusBlock->Information = wasCreated ? 2 : 1;
		IoStatusBlock->Status = STATUS_SUCCESS;
		DEBUG_LOG("-> SUCCESS info=%lu h=%p\n", (unsigned long)IoStatusBlock->Information, (void *)(uintptr_t)h);
		return STATUS_SUCCESS;
	}
}

NTSTATUS WINAPI NtClose(HANDLE Handle) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("NtClose(%p)\n", (void *)(uintptr_t)Handle);
	if (CloseHandle(Handle)) {
		return STATUS_SUCCESS;
	}
	NTSTATUS status = STATUS_INVALID_HANDLE;
	DEBUG_LOG("-> 0x%x\n", status);
	return status;
}

// Directory query backing. c1 (MSVC 14.29) opens the source directory with
// NtCreateFile(FILE_LIST_DIRECTORY) then calls NtQueryDirectoryFile with
// FileDirectoryInformation (class 1), ReturnSingleEntry=TRUE, and a
// FileName filter when looking up one file (hello.c). Wine returns
// STATUS_NOT_IMPLEMENTED for every class in that shape, so c1 falls back
// and reports C1083 even though the file exists. Real enumeration here is
// small: readdir the directory fd, honour RestartScan and the optional
// name filter, and pack entries. The DirectoryObject enumCookie tracks
// the readdir position across calls; RestartScan resets it.
typedef struct {
	ULONG NextEntryOffset;
	ULONG FileIndex;
	LONGLONG CreationTime;
	LONGLONG LastAccessTime;
	LONGLONG LastWriteTime;
	LONGLONG ChangeTime;
	LONGLONG EndOfFile;
	LONGLONG AllocationSize;
	ULONG FileAttributes;
	ULONG FileNameLength;
	// WCHAR FileName[] follows.
} FileDirInfo;

typedef struct {
	ULONG NextEntryOffset;
	ULONG FileIndex;
	LONGLONG CreationTime;
	LONGLONG LastAccessTime;
	LONGLONG LastWriteTime;
	LONGLONG ChangeTime;
	LONGLONG EndOfFile;
	LONGLONG AllocationSize;
	ULONG FileAttributes;
	ULONG FileNameLength;
	ULONG EaSize;
	// WCHAR FileName[] follows (Full) or EaSize+ShortName then FileName (Both).
} FileFullDirInfo;

#define STATUS_NO_MORE_FILES_LOCAL ((NTSTATUS)0x80000006u)
#define STATUS_BUFFER_TOO_SMALL_LOCAL ((NTSTATUS)0xC0000023u)

// Callers fetch one entry per call, so the listing is read once per scan and kept on the DirectoryObject. Rereading it
// for each entry made a scan quadratic in the directory size.
static pthread_mutex_t g_directoryListingMutex = PTHREAD_MUTEX_INITIALIZER;

static DirectoryListing *readDirectoryListing(const char *path, const char *filter) {
	DIR *dp = opendir(path);
	if (!dp) {
		return NULL;
	}
	DirectoryListing *listing = xcalloc(1, sizeof(*listing));
	size_t capacity = 0;
	struct dirent *de;
	while ((de = readdir(dp)) != NULL) {
		if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
			continue;
		}
		if (filter && strcasecmp(de->d_name, filter) != 0) {
			continue;
		}
		if (listing->count == capacity) {
			capacity = capacity ? capacity * 2 : 16;
			listing->items = xrealloc(listing->items, capacity * sizeof(*listing->items));
		}
		DirectoryMatch *match = &listing->items[listing->count++];
		match->name = xstrdup(de->d_name);
		memset(&match->st, 0, sizeof(match->st));
		fstatat(dirfd(dp), de->d_name, &match->st, 0);
	}
	closedir(dp);
	return listing;
}

NTSTATUS WINAPI NtQueryDirectoryFile(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext,
									 PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation, ULONG Length,
									 FILE_INFORMATION_CLASS FileInformationClass, BOOLEAN ReturnSingleEntry,
									 PUNICODE_STRING FileName, BOOLEAN RestartScan) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("NtQueryDirectoryFile(%p, %p, %p, %u, %u, %d, %p, %d) ", (void *)(uintptr_t)FileHandle,
			  (void *)(uintptr_t)Event,
			  FileInformation, (unsigned)Length, (unsigned)FileInformationClass, (int)ReturnSingleEntry, FileName,
			  (int)RestartScan);
	(void)Event;
	(void)ApcRoutine;
	(void)ApcContext;
	if (!IoStatusBlock) {
		return STATUS_INVALID_PARAMETER;
	}
	IoStatusBlock->Status = STATUS_SUCCESS;
	IoStatusBlock->Information = 0;
	if (!FileInformation || Length == 0) {
		IoStatusBlock->Status = STATUS_INVALID_PARAMETER;
		return STATUS_INVALID_PARAMETER;
	}
	if (FileInformationClass != FileDirectoryInformation &&
		FileInformationClass != FileFullDirectoryInformation && FileInformationClass != FileBothDirectoryInformation) {
		IoStatusBlock->Status = STATUS_NOT_IMPLEMENTED;
		DEBUG_LOG("-> 0x%x (class %u)\n", STATUS_NOT_IMPLEMENTED, (unsigned)FileInformationClass);
		return STATUS_NOT_IMPLEMENTED;
	}

	ObjectBase *ref = Handles_getAs(wibo_handles(), FileHandle, ObjectType_Directory, NULL);
	if (!ref) {
		// c1 sometimes passes a plain file handle here after a failed
		// directory open fallback; treat non-directories as not-implemented
		// only when the handle is a valid FsObject, else invalid handle.
		ObjectBase *fsRef = Handles_getWithFlag(wibo_handles(), FileHandle, Of_FsObject, NULL);
		if (fsRef) {
			ObjectBase_unref(fsRef);
			IoStatusBlock->Status = STATUS_NOT_IMPLEMENTED;
			return STATUS_NOT_IMPLEMENTED;
		}
		IoStatusBlock->Status = STATUS_INVALID_HANDLE;
		return STATUS_INVALID_HANDLE;
	}
	DirectoryObject *dir = (DirectoryObject *)ref;
	if (!FsObject_valid(&dir->base)) {
		ObjectBase_unref(ref);
		IoStatusBlock->Status = STATUS_INVALID_HANDLE;
		return STATUS_INVALID_HANDLE;
	}

	char *filter = NULL;
	if (FileName) {
		UNICODE_STRING *fn = fromGuestPtr(FileName);
		if (fn->Buffer && fn->Length > 0) {
			const uint16_t *buf = fromGuestPtr(fn->Buffer);
			filter = wideStringToString(buf, (int)(fn->Length / sizeof(WCHAR)));
		}
	}
	pthread_mutex_lock(&g_directoryListingMutex);
	if (RestartScan) {
		dir->enumCookie = 0;
	}
	if (dir->enumCookie == 0 || !dir->listing) {
		DirectoryListing *listing = readDirectoryListing(dir->base.canonicalPath ? dir->base.canonicalPath : ".", filter);
		if (!listing) {
			pthread_mutex_unlock(&g_directoryListingMutex);
			free(filter);
			ObjectBase_unref(ref);
			IoStatusBlock->Status = (NTSTATUS)0xC000003Au; // STATUS_OBJECT_PATH_NOT_FOUND
			return IoStatusBlock->Status;
		}
		DirectoryListing_free(dir->listing);
		dir->listing = listing;
	}
	free(filter);
	const DirectoryMatch *matches = dir->listing->items;
	const size_t nMatches = dir->listing->count;

	size_t skip = (size_t)dir->enumCookie;
	if (skip >= nMatches) {
		pthread_mutex_unlock(&g_directoryListingMutex);
		ObjectBase_unref(ref);
		IoStatusBlock->Status = STATUS_NO_MORE_FILES_LOCAL;
		DEBUG_LOG("-> 0x%x (no more)\n", STATUS_NO_MORE_FILES_LOCAL);
		return STATUS_NO_MORE_FILES_LOCAL;
	}

	size_t avail = nMatches - skip;
	size_t take = ReturnSingleEntry ? 1 : avail;
	size_t written = 0;
	size_t consumed = 0;
	NTSTATUS status = STATUS_SUCCESS;

	for (size_t idx = skip; idx < nMatches && consumed < take; idx++) {
		const DirectoryMatch *m = &matches[idx];
		uint16_t *wideName = stringToWideString(m->name, strlen(m->name));
		size_t nameBytes = wstrlen(wideName) * sizeof(WCHAR);
		size_t header = 0;
		size_t entrySize = 0;
		if (FileInformationClass == FileDirectoryInformation) {
			header = sizeof(ULONG) * 2 + sizeof(LONGLONG) * 6 + sizeof(ULONG) * 2;
			entrySize = header + nameBytes;
		} else if (FileInformationClass == FileFullDirectoryInformation) {
			header = sizeof(ULONG) * 2 + sizeof(LONGLONG) * 6 + sizeof(ULONG) * 3;
			entrySize = header + nameBytes;
		} else {
			// Both: EaSize + ShortNameLength(1, padded to 4?) + ShortName[12] + FileName.
			// Layout: ... FileNameLength(4) EaSize(4) ShortNameLength(1) pad(1)+ShortName(24) FileName.
			header = sizeof(ULONG) * 2 + sizeof(LONGLONG) * 6 + sizeof(ULONG) * 3 + 2 + 12 * sizeof(WCHAR);
			// Align header's short-name tail: struct pads to 8 for the
			// following WCHAR array in practice via explicit fields; use
			// the computed header and align entry start to 8 below.
			entrySize = header + nameBytes;
		}
		entrySize = (entrySize + 7) & ~(size_t)7;
		if (written + entrySize > Length) {
			if (written == 0) {
				status = STATUS_BUFFER_TOO_SMALL_LOCAL;
			}
			free(wideName);
			break;
		}
		uint8_t *base = (uint8_t *)FileInformation + written;
		FileDirInfo *d = (FileDirInfo *)base;
		memset(base, 0, entrySize);
		bool hasMore = (idx + 1 < nMatches) && (consumed + 1 < take || !ReturnSingleEntry);
		// NextEntryOffset is 0 on the last entry returned in this call.
		// When more entries remain beyond this call (ReturnSingleEntry or
		// buffer full next round), the caller resumes with RestartScan
		// FALSE and enumCookie picks up here. Set offset now; fix after
		// we know whether this is the final packed entry.
		d->FileIndex = (ULONG)(idx + 1);
		d->CreationTime = timespecToFileTime(changeTimespec(&m->st));
		d->LastAccessTime = timespecToFileTime(accessTimespec(&m->st));
		d->LastWriteTime = timespecToFileTime(modifyTimespec(&m->st));
		d->ChangeTime = d->CreationTime;
		bool isDir = S_ISDIR(m->st.st_mode);
		d->EndOfFile = isDir ? 0 : (LONGLONG)m->st.st_size;
		d->AllocationSize = 0;
		d->FileAttributes = buildFileAttributes(&m->st);
		d->FileNameLength = (ULONG)nameBytes;
		if (FileInformationClass == FileDirectoryInformation) {
			memcpy(base + header, wideName, nameBytes);
		} else if (FileInformationClass == FileFullDirectoryInformation) {
			FileFullDirInfo *f = (FileFullDirInfo *)base;
			f->EaSize = 0;
			memcpy(base + header, wideName, nameBytes);
		} else {
			FileFullDirInfo *f = (FileFullDirInfo *)base;
			f->EaSize = 0;
			uint8_t *tail = base + sizeof(ULONG) * 2 + sizeof(LONGLONG) * 6 + sizeof(ULONG) * 3;
			tail[0] = 0; // ShortNameLength
			// ShortName[12] stays zeroed; FileName follows at header.
			memcpy(base + header, wideName, nameBytes);
			(void)tail;
		}
		(void)hasMore;
		written += entrySize;
		consumed++;
		free(wideName);
	}

	// Patch NextEntryOffsets: chain packed entries, last one 0.
	{
		size_t off = 0;
		for (size_t n = 0; n < consumed; n++) {
			FileDirInfo *d = (FileDirInfo *)((uint8_t *)FileInformation + off);
			if (n + 1 < consumed) {
				size_t eSize = (FileInformationClass == FileDirectoryInformation)
								   ? (sizeof(FileDirInfo) + d->FileNameLength)
								   : (sizeof(FileFullDirInfo) + d->FileNameLength +
									  (FileInformationClass == FileBothDirectoryInformation
										   ? 2 + 12 * sizeof(WCHAR)
										   : 0));
				eSize = (eSize + 7) & ~(size_t)7;
				d->NextEntryOffset = (ULONG)eSize;
				off += eSize;
			} else {
				d->NextEntryOffset = 0;
			}
		}
	}

	dir->enumCookie = skip + consumed;
	pthread_mutex_unlock(&g_directoryListingMutex);
	ObjectBase_unref(ref);

	if (status != STATUS_SUCCESS && written == 0) {
		IoStatusBlock->Status = status;
		IoStatusBlock->Information = 0;
		DEBUG_LOG("-> 0x%x (buffer too small)\n", status);
		return status;
	}
	IoStatusBlock->Status = STATUS_SUCCESS;
	IoStatusBlock->Information = written;
	DEBUG_LOG("-> SUCCESS info=%zu entries=%zu\n", written, consumed);
	return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtReadFile(HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext,
						   PIO_STATUS_BLOCK IoStatusBlock, PVOID Buffer, ULONG Length, PLARGE_INTEGER ByteOffset,
						   PULONG Key) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("NtReadFile(%p, %p, %p, %p, %p, %p, %u, %p, %p) ", FileHandle, Event, ApcRoutine, ApcContext,
			  IoStatusBlock, Buffer, Length, ByteOffset, Key);
	(void)ApcRoutine;
	(void)ApcContext;
	(void)Key;

	if (!IoStatusBlock) {
		return STATUS_INVALID_PARAMETER;
	}
	IoStatusBlock->Information = 0;

	NTSTATUS status = STATUS_SUCCESS;
	ObjectBase *fileRef = Handles_getWithFlag(wibo_handles(), FileHandle, Of_File, NULL);
	ObjectBase *eventRef = NULL;
	FileObject *file = (FileObject *)fileRef;
	if (!file || !FsObject_valid(&file->base)) {
		IoStatusBlock->Status = STATUS_INVALID_HANDLE;
		IoStatusBlock->Information = 0;
		status = STATUS_INVALID_HANDLE;
		goto done;
	}

	bool useOverlapped = file->overlapped;
	bool useCurrentFilePosition = (ByteOffset == NULL);
	if (!useCurrentFilePosition && ByteOffset->QuadPart == kFileUseFilePointerPosition.QuadPart) {
		useCurrentFilePosition = true;
	}

	off_t offsetValue = 0;
	const off_t *offset = NULL;
	if (!useCurrentFilePosition) {
		offsetValue = (off_t)ByteOffset->QuadPart;
		offset = &offsetValue;
	}

	if (useOverlapped && useCurrentFilePosition) {
		IoStatusBlock->Status = STATUS_INVALID_PARAMETER;
		IoStatusBlock->Information = 0;
		status = STATUS_INVALID_PARAMETER;
		goto done;
	}

	if (Event) {
		eventRef = Handles_getAs(wibo_handles(), Event, ObjectType_Event, NULL);
		if (!eventRef) {
			IoStatusBlock->Status = STATUS_INVALID_HANDLE;
			IoStatusBlock->Information = 0;
			status = STATUS_INVALID_HANDLE;
			goto done;
		}
		EventObject_reset((EventObject *)eventRef);
	}

	bool updateFilePointer = !useOverlapped;
	IOResult io = files_read(file, Buffer, Length, offset, updateFilePointer);
	if (io.unixError != 0) {
		status = wibo_statusFromErrno(io.unixError);
	} else if (io.reachedEnd && io.bytesTransferred == 0) {
		status = file->isPipe ? STATUS_PIPE_BROKEN : STATUS_END_OF_FILE;
	}

	IoStatusBlock->Status = status;
	IoStatusBlock->Information = (ULONG_PTR)io.bytesTransferred;

	if (eventRef && (status == STATUS_SUCCESS || status == STATUS_END_OF_FILE)) {
		EventObject_set((EventObject *)eventRef);
	}

done:
	if (eventRef) {
		ObjectBase_unref(eventRef);
	}
	if (fileRef) {
		ObjectBase_unref(fileRef);
	}
	DEBUG_LOG("-> 0x%x\n", status);
	return status;
}

NTSTATUS WINAPI NtWriteFile(HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext,
							PIO_STATUS_BLOCK IoStatusBlock, PVOID Buffer, ULONG Length, PLARGE_INTEGER ByteOffset,
							PULONG Key) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("NtWriteFile(%p, %p, %p, %p, %p, %p, %u, %p, %p) ", FileHandle, Event, ApcRoutine, ApcContext,
			  IoStatusBlock, Buffer, Length, ByteOffset, Key);
	(void)ApcRoutine;
	(void)ApcContext;
	(void)Key;

	if (!IoStatusBlock) {
		return STATUS_INVALID_PARAMETER;
	}
	IoStatusBlock->Information = 0;

	NTSTATUS status = STATUS_SUCCESS;
	ObjectBase *fileRef = Handles_getWithFlag(wibo_handles(), FileHandle, Of_File, NULL);
	ObjectBase *eventRef = NULL;
	FileObject *file = (FileObject *)fileRef;
	if (!file || !FsObject_valid(&file->base)) {
		IoStatusBlock->Status = STATUS_INVALID_HANDLE;
		status = STATUS_INVALID_HANDLE;
		goto done;
	}

	bool useOverlapped = file->overlapped;
	bool useCurrentFilePosition = (ByteOffset == NULL);
	bool writeToEndOfFile = false;
	if (ByteOffset) {
		if (ByteOffset->QuadPart == kFileUseFilePointerPosition.QuadPart) {
			useCurrentFilePosition = true;
		} else if (ByteOffset->QuadPart == kFileWriteToEndOfFile.QuadPart) {
			writeToEndOfFile = true;
		}
	}

	off_t offsetValue = 0;
	bool hasOffset = false;
	if (!useCurrentFilePosition && !writeToEndOfFile) {
		offsetValue = (off_t)ByteOffset->QuadPart;
		hasOffset = true;
	}

	if (useOverlapped && useCurrentFilePosition) {
		IoStatusBlock->Status = STATUS_INVALID_PARAMETER;
		status = STATUS_INVALID_PARAMETER;
		goto done;
	}

	if (Event) {
		eventRef = Handles_getAs(wibo_handles(), Event, ObjectType_Event, NULL);
		if (!eventRef) {
			IoStatusBlock->Status = STATUS_INVALID_HANDLE;
			status = STATUS_INVALID_HANDLE;
			goto done;
		}
		EventObject_reset((EventObject *)eventRef);
	}

	bool updateFilePointer = file->isPipe ? true : !useOverlapped;

	if (writeToEndOfFile && !file->isPipe) {
		struct stat st = {0};
		if (fstat(file->base.fd, &st) != 0) {
			int err = errno ? errno : EIO;
			status = wibo_statusFromErrno(err);
			IoStatusBlock->Status = status;
			goto done;
		}
		offsetValue = (off_t)st.st_size;
		hasOffset = true;
	}

	const off_t *offset = hasOffset ? &offsetValue : NULL;
	IOResult io = files_write(file, Buffer, (size_t)Length, offset, updateFilePointer);
	if (io.unixError != 0) {
		status = wibo_statusFromErrno(io.unixError);
	}

	IoStatusBlock->Status = status;
	IoStatusBlock->Information = (ULONG_PTR)io.bytesTransferred;

	if (eventRef && status == STATUS_SUCCESS) {
		EventObject_set((EventObject *)eventRef);
	}

done:
	if (eventRef) {
		ObjectBase_unref(eventRef);
	}
	if (fileRef) {
		ObjectBase_unref(fileRef);
	}
	DEBUG_LOG("-> 0x%x\n", status);
	return status;
}

NTSTATUS WINAPI NtAllocateVirtualMemory(HANDLE ProcessHandle, GUEST_PTR *BaseAddress, ULONG_PTR ZeroBits,
										PSIZE_T RegionSize, ULONG AllocationType, ULONG Protect) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("NtAllocateVirtualMemory(%p, %p, %lu, %p, %lu, %lu) ", ProcessHandle, BaseAddress, ZeroBits, RegionSize,
			  AllocationType, Protect);
	if (ProcessHandle != (HANDLE)-1) {
		DEBUG_LOG("-> 0x%x\n", STATUS_INVALID_HANDLE);
		return STATUS_INVALID_HANDLE;
	}
	if (ZeroBits != 0 || BaseAddress == NULL || RegionSize == NULL) {
		DEBUG_LOG("-> 0x%x\n", STATUS_INVALID_PARAMETER);
		return STATUS_INVALID_PARAMETER;
	}

	void *baseAddress = fromGuestPtr(*BaseAddress);
	size_t regionSize = (size_t)*RegionSize;
	VmStatus vmStatus =
		wibo_heap_virtualAlloc(&baseAddress, &regionSize, (DWORD)AllocationType, (DWORD)Protect, MEM_PRIVATE);
	if (vmStatus != VmStatus_Success) {
		NTSTATUS status = wibo_heap_ntStatusFromVmStatus(vmStatus);
		DEBUG_LOG("-> 0x%x\n", status);
		return status;
	}

	*BaseAddress = toGuestPtr(baseAddress);
	*RegionSize = (SIZE_T)regionSize;

	DEBUG_LOG("-> 0x%x\n", STATUS_SUCCESS);
	return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtProtectVirtualMemory(HANDLE ProcessHandle, GUEST_PTR *BaseAddress, PSIZE_T NumberOfBytesToProtect,
									   ULONG NewAccessProtection, PULONG OldAccessProtection) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("NtProtectVirtualMemory(%p, %p, %p, %lu, %p) ", ProcessHandle, BaseAddress, NumberOfBytesToProtect,
			  NewAccessProtection, OldAccessProtection);
	if (ProcessHandle != (HANDLE)-1) {
		DEBUG_LOG("-> 0x%x\n", STATUS_INVALID_HANDLE);
		return STATUS_INVALID_HANDLE;
	}
	if (BaseAddress == NULL || NumberOfBytesToProtect == NULL) {
		DEBUG_LOG("-> 0x%x\n", STATUS_INVALID_PARAMETER);
		return STATUS_INVALID_PARAMETER;
	}

	void *base = fromGuestPtr(*BaseAddress);
	size_t length = (size_t)*NumberOfBytesToProtect;
	VmStatus vmStatus = wibo_heap_virtualProtect(base, length, (DWORD)NewAccessProtection, OldAccessProtection);
	if (vmStatus != VmStatus_Success) {
		NTSTATUS status = wibo_heap_ntStatusFromVmStatus(vmStatus);
		DEBUG_LOG("-> 0x%x\n", status);
		return status;
	}

	DEBUG_LOG("-> 0x%x\n", STATUS_SUCCESS);
	return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtQueryInformationFile(HANDLE FileHandle, PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation,
									   ULONG Length, FILE_INFORMATION_CLASS FileInformationClass) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("NtQueryInformationFile(%p, %p, %p, %u, %u) ", FileHandle, IoStatusBlock, FileInformation, Length,
			  (unsigned)FileInformationClass);

	if (!IoStatusBlock) {
		DEBUG_LOG("-> 0x%x\n", STATUS_ACCESS_VIOLATION);
		return STATUS_ACCESS_VIOLATION;
	}

	IoStatusBlock->Information = 0;

	if (Length != 0 && !FileInformation) {
		IoStatusBlock->Status = STATUS_ACCESS_VIOLATION;
		DEBUG_LOG("-> 0x%x\n", STATUS_ACCESS_VIOLATION);
		return STATUS_ACCESS_VIOLATION;
	}

	if ((int32_t)(uintptr_t)FileHandle < 0) {
		IoStatusBlock->Status = STATUS_OBJECT_TYPE_MISMATCH;
		DEBUG_LOG("-> 0x%x\n", STATUS_OBJECT_TYPE_MISMATCH);
		return STATUS_OBJECT_TYPE_MISMATCH;
	}

	ObjectBase *objRef = Handles_getWithFlag(wibo_handles(), FileHandle, Of_FsObject, NULL);
	FsObject *obj = (FsObject *)objRef;
	if (!obj || !FsObject_valid(obj)) {
		IoStatusBlock->Status = STATUS_INVALID_HANDLE;
		DEBUG_LOG("-> 0x%x\n", STATUS_INVALID_HANDLE);
		if (objRef) {
			ObjectBase_unref(objRef);
		}
		return STATUS_INVALID_HANDLE;
	}

	pthread_mutex_lock(&obj->m);
	NTSTATUS status = STATUS_SUCCESS;

	switch (FileInformationClass) {
	case FileBasicInformation: {
		if (Length < sizeof(FILE_BASIC_INFORMATION)) {
			status = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		struct stat st = {0};
		StatFetchResult statRes = fetchStat(obj, &st);
		if (!statRes.ok) {
			status = wibo_statusFromErrno(statRes.err != 0 ? statRes.err : EINVAL);
			break;
		}
		PFILE_BASIC_INFORMATION info = (PFILE_BASIC_INFORMATION)FileInformation;
		info->CreationTime.QuadPart = timespecToFileTime(changeTimespec(&st));
		info->LastAccessTime.QuadPart = timespecToFileTime(accessTimespec(&st));
		info->LastWriteTime.QuadPart = timespecToFileTime(modifyTimespec(&st));
		info->ChangeTime.QuadPart = timespecToFileTime(changeTimespec(&st));
		info->FileAttributes = buildFileAttributes(&st);
		IoStatusBlock->Information = sizeof(FILE_BASIC_INFORMATION);
		break;
	}
	case FileStandardInformation: {
		if (Length < sizeof(FILE_STANDARD_INFORMATION)) {
			status = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		struct stat st = {0};
		StatFetchResult statRes = fetchStat(obj, &st);
		if (!statRes.ok) {
			status = wibo_statusFromErrno(statRes.err != 0 ? statRes.err : EINVAL);
			break;
		}
		PFILE_STANDARD_INFORMATION info = (PFILE_STANDARD_INFORMATION)FileInformation;
		unsigned long long allocation = (unsigned long long)st.st_blocks * 512ULL;
		info->AllocationSize.QuadPart = (LONGLONG)allocation;
		info->EndOfFile.QuadPart = (LONGLONG)st.st_size;
		info->NumberOfLinks = (ULONG)st.st_nlink;
		info->DeletePending = obj->deletePending ? TRUE : FALSE;
		info->Directory = S_ISDIR(st.st_mode) ? TRUE : FALSE;
		info->Reserved = 0;
		IoStatusBlock->Information = sizeof(FILE_STANDARD_INFORMATION);
		break;
	}
	case FilePositionInformation: {
		FileObject *file = (FileObject *)Handles_getWithFlag(wibo_handles(), FileHandle, Of_File, NULL);
		if (!file) {
			status = STATUS_INVALID_PARAMETER;
			break;
		}
		if (Length < sizeof(FILE_POSITION_INFORMATION)) {
			status = STATUS_INFO_LENGTH_MISMATCH;
		} else {
			PFILE_POSITION_INFORMATION info = (PFILE_POSITION_INFORMATION)FileInformation;
			info->CurrentByteOffset.QuadPart = (LONGLONG)file->filePos;
			IoStatusBlock->Information = sizeof(FILE_POSITION_INFORMATION);
		}
		ObjectBase_unref(&file->base.base);
		break;
	}
	case FileNameInformation: {
		if (Length < sizeof(ULONG)) {
			status = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		char *windowsPath = NULL;
		if (obj->canonicalPath) {
			windowsPath = files_pathToWindows(obj->canonicalPath);
		}
		char *volumeRelative = volumeRelativePath(windowsPath);
		free(windowsPath);
		uint16_t *wide = stringToWideString(volumeRelative, SIZE_MAX);
		free(volumeRelative);
		size_t charCount = wstrlen(wide);
		size_t bytesRequired = charCount * sizeof(uint16_t);
		PFILE_NAME_INFORMATION info = (PFILE_NAME_INFORMATION)FileInformation;
		if (Length < sizeof(ULONG) + bytesRequired) {
			info->FileNameLength = (ULONG)bytesRequired;
			status = STATUS_INFO_LENGTH_MISMATCH;
		} else {
			info->FileNameLength = (ULONG)bytesRequired;
			if (bytesRequired > 0) {
				memcpy(info->FileName, wide, bytesRequired);
			}
			IoStatusBlock->Information = (ULONG)(sizeof(ULONG) + bytesRequired);
		}
		free(wide);
		break;
	}
	case FileInternalInformation: {
		if (Length < sizeof(FILE_INTERNAL_INFORMATION)) {
			status = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		struct stat st = {0};
		StatFetchResult statRes = fetchStat(obj, &st);
		if (!statRes.ok) {
			status = wibo_statusFromErrno(statRes.err != 0 ? statRes.err : EINVAL);
			break;
		}
		PFILE_INTERNAL_INFORMATION info = (PFILE_INTERNAL_INFORMATION)FileInformation;
		// Wine returns the inode in the low half; match that shape.
		info->IndexNumber.QuadPart = (LONGLONG)st.st_ino;
		IoStatusBlock->Information = sizeof(FILE_INTERNAL_INFORMATION);
		break;
	}
	case FileEaInformation: {
		if (Length < sizeof(FILE_EA_INFORMATION)) {
			status = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		PFILE_EA_INFORMATION info = (PFILE_EA_INFORMATION)FileInformation;
		info->EaSize = 0;
		IoStatusBlock->Information = sizeof(FILE_EA_INFORMATION);
		break;
	}
	case FileAccessInformation: {
		if (Length < sizeof(FILE_ACCESS_INFORMATION)) {
			status = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		HandleMeta meta = {0};
		ObjectBase *ref = Handles_getWithFlag(wibo_handles(), FileHandle, Of_FsObject, &meta);
		PFILE_ACCESS_INFORMATION info = (PFILE_ACCESS_INFORMATION)FileInformation;
		info->AccessFlags = ref ? meta.grantedAccess : 0;
		if (ref) {
			ObjectBase_unref(ref);
		}
		IoStatusBlock->Information = sizeof(FILE_ACCESS_INFORMATION);
		break;
	}
	case FileModeInformation: {
		if (Length < sizeof(FILE_MODE_INFORMATION)) {
			status = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		PFILE_MODE_INFORMATION info = (PFILE_MODE_INFORMATION)FileInformation;
		info->Mode = 0x20; // FILE_OPEN | FILE_SYNCHRONOUS_IO_NONALERT shape Wine reports
		IoStatusBlock->Information = sizeof(FILE_MODE_INFORMATION);
		break;
	}
	case FileEndOfFileInformation: {
		if (Length < sizeof(FILE_END_OF_FILE_INFORMATION)) {
			status = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		struct stat st = {0};
		StatFetchResult statRes = fetchStat(obj, &st);
		if (!statRes.ok) {
			status = wibo_statusFromErrno(statRes.err != 0 ? statRes.err : EINVAL);
			break;
		}
		PFILE_END_OF_FILE_INFORMATION info = (PFILE_END_OF_FILE_INFORMATION)FileInformation;
		info->EndOfFile.QuadPart = (LONGLONG)st.st_size;
		IoStatusBlock->Information = sizeof(FILE_END_OF_FILE_INFORMATION);
		break;
	}
	case FileAllInformation: {
		// Basic+Standard+Internal+Ea+Access+Position+Mode+Alignment+Name.
		// Each subfield follows the same length rules as its standalone
		// class; a short buffer fails the whole query.
		struct stat st = {0};
		StatFetchResult statRes = fetchStat(obj, &st);
		if (!statRes.ok) {
			status = wibo_statusFromErrno(statRes.err != 0 ? statRes.err : EINVAL);
			break;
		}
		char *windowsPath = NULL;
		if (obj->canonicalPath) {
			windowsPath = files_pathToWindows(obj->canonicalPath);
		}
		char *volumeRelative = volumeRelativePath(windowsPath);
		free(windowsPath);
		uint16_t *wide = stringToWideString(volumeRelative, SIZE_MAX);
		free(volumeRelative);
		size_t bytesRequired = wstrlen(wide) * sizeof(uint16_t);
		size_t fixedSize = offsetof(FILE_ALL_INFORMATION, NameInformation) + sizeof(ULONG);
		if (Length < fixedSize + bytesRequired) {
			free(wide);
			status = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		FILE_ALL_INFORMATION *all = (FILE_ALL_INFORMATION *)FileInformation;
		memset(all, 0, fixedSize);
		all->BasicInformation.CreationTime.QuadPart = timespecToFileTime(changeTimespec(&st));
		all->BasicInformation.LastAccessTime.QuadPart = timespecToFileTime(accessTimespec(&st));
		all->BasicInformation.LastWriteTime.QuadPart = timespecToFileTime(modifyTimespec(&st));
		all->BasicInformation.ChangeTime.QuadPart = timespecToFileTime(changeTimespec(&st));
		all->BasicInformation.FileAttributes = buildFileAttributes(&st);
		all->StandardInformation.AllocationSize.QuadPart = (LONGLONG)((unsigned long long)st.st_blocks * 512ULL);
		all->StandardInformation.EndOfFile.QuadPart = (LONGLONG)st.st_size;
		all->StandardInformation.NumberOfLinks = (ULONG)st.st_nlink;
		all->StandardInformation.DeletePending = obj->deletePending ? TRUE : FALSE;
		all->StandardInformation.Directory = S_ISDIR(st.st_mode) ? TRUE : FALSE;
		all->InternalInformation.IndexNumber.QuadPart = (LONGLONG)st.st_ino;
		all->EaInformation.EaSize = 0;
		{
			HandleMeta meta = {0};
			ObjectBase *ref = Handles_getWithFlag(wibo_handles(), FileHandle, Of_FsObject, &meta);
			all->AccessInformation.AccessFlags = ref ? meta.grantedAccess : 0;
			if (ref) {
				ObjectBase_unref(ref);
			}
			FileObject *file = (FileObject *)Handles_getWithFlag(wibo_handles(), FileHandle, Of_File, NULL);
			all->PositionInformation.CurrentByteOffset.QuadPart = file ? (LONGLONG)file->filePos : 0;
			if (file) {
				ObjectBase_unref(&file->base.base);
			}
		}
		all->ModeInformation.Mode = 0x20;
		all->AlignmentInformation.AlignmentRequirement = 0;
		all->NameInformation.FileNameLength = (ULONG)bytesRequired;
		if (bytesRequired > 0) {
			memcpy(all->NameInformation.FileName, wide, bytesRequired);
		}
		free(wide);
		IoStatusBlock->Information = (ULONG)(fixedSize + bytesRequired);
		break;
	}
	case FileStatInformation: {
		// Layout: basic fields, attributes, allocation, end of file,
		// link count, then delete/directory/reparse bytes. Reported
		// size is the fixed part through EndOfFile plus links+flags
		// as Wine computes it (see test_ntqueryfile.c).
		struct stat st = {0};
		StatFetchResult statRes = fetchStat(obj, &st);
		if (!statRes.ok) {
			status = wibo_statusFromErrno(statRes.err != 0 ? statRes.err : EINVAL);
			break;
		}
		const size_t needed = 40 + 8 + 8 + 4 + 3;
		if (Length < needed) {
			status = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		unsigned char *out = (unsigned char *)FileInformation;
		memset(out, 0, needed);
		PFILE_BASIC_INFORMATION basic = (PFILE_BASIC_INFORMATION)out;
		basic->CreationTime.QuadPart = timespecToFileTime(changeTimespec(&st));
		basic->LastAccessTime.QuadPart = timespecToFileTime(accessTimespec(&st));
		basic->LastWriteTime.QuadPart = timespecToFileTime(modifyTimespec(&st));
		basic->ChangeTime.QuadPart = timespecToFileTime(changeTimespec(&st));
		basic->FileAttributes = buildFileAttributes(&st);
		LONGLONG alloc = (LONGLONG)((unsigned long long)st.st_blocks * 512ULL);
		LONGLONG eof = (LONGLONG)st.st_size;
		memcpy(out + 40, &alloc, sizeof(alloc));
		memcpy(out + 48, &eof, sizeof(eof));
		ULONG links = (ULONG)st.st_nlink;
		memcpy(out + 56, &links, sizeof(links));
		out[60] = obj->deletePending ? 1 : 0;
		out[61] = S_ISDIR(st.st_mode) ? 1 : 0;
		out[62] = 0;
		IoStatusBlock->Information = (ULONG)needed;
		break;
	}
	default:
		DEBUG_LOG("FIXME: NtQueryInformationFile: Unsupported info class");
		status = STATUS_INVALID_INFO_CLASS;
		break;
	}

	pthread_mutex_unlock(&obj->m);
	ObjectBase_unref(objRef);

	IoStatusBlock->Status = status;
	DEBUG_LOG("-> 0x%x\n", status);
	return status;
}

NTSTATUS WINAPI NtQuerySystemTime(PLARGE_INTEGER SystemTime) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("NtQuerySystemTime(%p) ", SystemTime);
	if (!SystemTime) {
		DEBUG_LOG("-> 0x%x\n", STATUS_ACCESS_VIOLATION);
		return STATUS_ACCESS_VIOLATION;
	}

	struct timespec now;
	clock_gettime(CLOCK_REALTIME, &now);
	ULONGLONG sinceUnix = (ULONGLONG)now.tv_sec * kHundredNanosecondsPerSecond + (ULONGLONG)(now.tv_nsec / 100);
	ULONGLONG fileTime = kUnixEpochAsFileTime + sinceUnix;
	SystemTime->QuadPart = (LONGLONG)fileTime;

	DEBUG_LOG("-> 0x%x\n", STATUS_SUCCESS);
	return STATUS_SUCCESS;
}

BOOLEAN WINAPI RtlTimeToSecondsSince1970(PLARGE_INTEGER Time, PULONG ElapsedSeconds) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("RtlTimeToSecondsSince1970(%p, %p) ", Time, ElapsedSeconds);
	if (!Time || !ElapsedSeconds) {
		DEBUG_LOG("-> %u\n", FALSE);
		return FALSE;
	}

	LONGLONG fileTimeSigned = Time->QuadPart;
	if (fileTimeSigned < 0) {
		DEBUG_LOG("-> %u\n", FALSE);
		return FALSE;
	}

	ULONGLONG fileTime = (ULONGLONG)fileTimeSigned;
	if (fileTime < kUnixEpochAsFileTime) {
		DEBUG_LOG("-> %u\n", FALSE);
		return FALSE;
	}

	ULONGLONG delta = fileTime - kUnixEpochAsFileTime;
	ULONGLONG seconds = delta / kHundredNanosecondsPerSecond;
	if (seconds > 0xFFFFFFFFULL) {
		DEBUG_LOG("-> %u\n", FALSE);
		return FALSE;
	}

	*ElapsedSeconds = (ULONG)seconds;
	DEBUG_LOG("-> %u\n", TRUE);
	return TRUE;
}

VOID WINAPI RtlInitializeBitMap(PRTL_BITMAP BitMapHeader, PULONG BitMapBuffer, ULONG SizeOfBitMap) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("RtlInitializeBitMap(%p, %p, %u)\n", BitMapHeader, BitMapBuffer, SizeOfBitMap);
	if (!BitMapHeader) {
		return;
	}

	BitMapHeader->SizeOfBitMap = SizeOfBitMap;
	BitMapHeader->Buffer = toGuestPtr(BitMapBuffer);
}

VOID WINAPI RtlSetBits(PRTL_BITMAP BitMapHeader, ULONG StartingIndex, ULONG NumberToSet) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("RtlSetBits(%p, %u, %u)\n", BitMapHeader, StartingIndex, NumberToSet);
	if (!BitMapHeader || !BitMapHeader->Buffer || NumberToSet == 0) {
		return;
	}

	ULONG size = BitMapHeader->SizeOfBitMap;
	if (StartingIndex >= size) {
		return;
	}

	ULONG available = size - StartingIndex;
	if (NumberToSet > available) {
		NumberToSet = available;
	}

	ULONG *words = fromGuestPtr(BitMapHeader->Buffer);
	for (ULONG i = 0; i < NumberToSet; ++i) {
		ULONG bitIndex = StartingIndex + i;
		ULONG wordIndex = bitIndex / 32;
		ULONG offset = bitIndex % 32;
		words[wordIndex] |= (1u << offset);
	}
}

BOOLEAN WINAPI RtlAreBitsSet(PRTL_BITMAP BitMapHeader, ULONG StartingIndex, ULONG Length) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("RtlAreBitsSet(%p, %u, %u) ", BitMapHeader, StartingIndex, Length);
	if (!BitMapHeader || !BitMapHeader->Buffer || Length == 0) {
		DEBUG_LOG("-> %u\n", FALSE);
		return FALSE;
	}

	ULONG size = BitMapHeader->SizeOfBitMap;
	if (StartingIndex >= size || Length > size - StartingIndex) {
		DEBUG_LOG("-> %u\n", FALSE);
		return FALSE;
	}

	ULONG *words = fromGuestPtr(BitMapHeader->Buffer);
	for (ULONG i = 0; i < Length; ++i) {
		ULONG bitIndex = StartingIndex + i;
		ULONG wordIndex = bitIndex / 32;
		ULONG offset = bitIndex % 32;
		if ((words[wordIndex] & (1u << offset)) == 0) {
			DEBUG_LOG("-> %u\n", FALSE);
			return FALSE;
		}
	}

	DEBUG_LOG("-> %u\n", TRUE);
	return TRUE;
}

BOOLEAN WINAPI RtlAreBitsClear(PRTL_BITMAP BitMapHeader, ULONG StartingIndex, ULONG Length) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("RtlAreBitsClear(%p, %u, %u) ", BitMapHeader, StartingIndex, Length);
	if (!BitMapHeader || !BitMapHeader->Buffer || Length == 0) {
		DEBUG_LOG("-> %u\n", FALSE);
		return FALSE;
	}

	ULONG size = BitMapHeader->SizeOfBitMap;
	if (StartingIndex >= size || Length > size - StartingIndex) {
		DEBUG_LOG("-> %u\n", FALSE);
		return FALSE;
	}

	ULONG *words = fromGuestPtr(BitMapHeader->Buffer);
	for (ULONG i = 0; i < Length; ++i) {
		ULONG bitIndex = StartingIndex + i;
		ULONG wordIndex = bitIndex / 32;
		ULONG offset = bitIndex % 32;
		if ((words[wordIndex] & (1u << offset)) != 0) {
			DEBUG_LOG("-> %u\n", FALSE);
			return FALSE;
		}
	}

	DEBUG_LOG("-> %u\n", TRUE);
	return TRUE;
}

GUEST_PTR WINAPI RtlLookupFunctionEntry(ULONGLONG ControlPc, GUEST_PTR ImageBase, GUEST_PTR HistoryTable) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("RtlLookupFunctionEntry(0x%llx, %p, %p) ", (unsigned long long)ControlPc, (void *)(uintptr_t)ImageBase,
			  (void *)(uintptr_t)HistoryTable);
#ifdef WIBO_GUEST64
	static __thread WiboRuntimeFunction s_lastEntry;
	uint64_t moduleBase = 0;
	if (!wibo_lookupRuntimeFunction(ControlPc, &moduleBase, &s_lastEntry)) {
		DEBUG_LOG("-> NULL\n");
		return GUEST_NULL;
	}
	if (ImageBase) {
		*(uint64_t *)(uintptr_t)ImageBase = moduleBase;
	}
	DEBUG_LOG("-> %p\n", &s_lastEntry);
	return (GUEST_PTR)(uintptr_t)&s_lastEntry;
#else
	DEBUG_LOG("-> NULL\n");
	return GUEST_NULL;
#endif
}

GUEST_PTR WINAPI RtlVirtualUnwind(DWORD HandlerType, ULONGLONG ImageBase, ULONGLONG ControlPc, GUEST_PTR FunctionEntry,
								  GUEST_PTR ContextRecord, GUEST_PTR HandlerData, GUEST_PTR EstablisherFrame,
								  GUEST_PTR ContextPointers) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("RtlVirtualUnwind(%u, 0x%llx, 0x%llx, %p, %p) ", HandlerType, (unsigned long long)ImageBase,
			  (unsigned long long)ControlPc, (void *)(uintptr_t)FunctionEntry, (void *)(uintptr_t)ContextRecord);
#ifdef WIBO_GUEST64
	// Context pointers (non-volatile register locations) are not reported; callers get the unwound values.
	(void)ContextPointers;
	if (!ContextRecord) {
		return GUEST_NULL;
	}
	WiboWin64Context *context = (WiboWin64Context *)(uintptr_t)ContextRecord;
	WiboContext64 unwind;
	wibo_contextToUnwind(context, &unwind);
	const WiboRuntimeFunction *function = (const WiboRuntimeFunction *)(uintptr_t)FunctionEntry;
	WiboFrameInfo info;
	if (!wibo_unwindWithFunction(&unwind, ControlPc, ImageBase, function, &info)) {
		DEBUG_LOG("-> NULL (unsupported unwind code)\n");
		return GUEST_NULL;
	}
	wibo_contextFromUnwind(&unwind, context);
	if (EstablisherFrame) {
		*(uint64_t *)(uintptr_t)EstablisherFrame = info.establisherFrame;
	}
	if (!(info.handlerFlags & HandlerType) || !info.languageHandler) {
		DEBUG_LOG("-> NULL\n");
		return GUEST_NULL;
	}
	if (HandlerData) {
		*(uint64_t *)(uintptr_t)HandlerData = info.handlerData;
	}
	DEBUG_LOG("-> %p\n", (void *)(uintptr_t)info.languageHandler);
	return (GUEST_PTR)info.languageHandler;
#else
	(void)HandlerData;
	(void)EstablisherFrame;
	(void)ContextPointers;
	DEBUG_LOG("-> NULL\n");
	return GUEST_NULL;
#endif
}

NTSTATUS WINAPI RtlGetVersion(PRTL_OSVERSIONINFOW lpVersionInformation) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("RtlGetVersion(%p) ", lpVersionInformation);
	if (!lpVersionInformation) {
		DEBUG_LOG("-> 0x%x\n", STATUS_INVALID_PARAMETER);
		return STATUS_INVALID_PARAMETER;
	}

	ULONG size = lpVersionInformation->dwOSVersionInfoSize;
	if (size < sizeof(RTL_OSVERSIONINFOW)) {
		DEBUG_LOG("-> 0x%x\n", STATUS_INVALID_PARAMETER);
		return STATUS_INVALID_PARAMETER;
	}

	memset(lpVersionInformation, 0, (size_t)size);
	lpVersionInformation->dwOSVersionInfoSize = size;
	lpVersionInformation->dwMajorVersion = kOsMajorVersion;
	lpVersionInformation->dwMinorVersion = kOsMinorVersion;
	lpVersionInformation->dwBuildNumber = kOsBuildNumber;
	lpVersionInformation->dwPlatformId = kOsPlatformId;

	if (size >= sizeof(RtlOsVersionInfoEx)) {
		RtlOsVersionInfoEx *extended = (RtlOsVersionInfoEx *)lpVersionInformation;
		extended->wProductType = kProductTypeWorkstation;
	}

	DEBUG_LOG("-> 0x%x\n", STATUS_SUCCESS);
	return STATUS_SUCCESS;
}

NTSTATUS WINAPI NtQueryInformationProcess(HANDLE ProcessHandle, PROCESSINFOCLASS ProcessInformationClass,
										  PVOID ProcessInformation, ULONG ProcessInformationLength,
										  PULONG ReturnLength) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("NtQueryInformationProcess(%p, %u, %p, %u, %p) ", ProcessHandle, (unsigned)ProcessInformationClass,
			  ProcessInformation, ProcessInformationLength, ReturnLength);
	if (!ProcessInformation) {
		DEBUG_LOG("-> 0x%x\n", STATUS_INVALID_PARAMETER);
		return STATUS_INVALID_PARAMETER;
	}

	ProcessHandleDetails details = {.pid = -1, .exitCode = STILL_ACTIVE, .peb = NULL, .isCurrentProcess = false};
	if (!resolveProcessDetails(ProcessHandle, &details)) {
		DEBUG_LOG("-> 0x%x\n", STATUS_INVALID_HANDLE);
		return STATUS_INVALID_HANDLE;
	}

	switch (ProcessInformationClass) {
	case ProcessBasicInformation: {
		size_t required = sizeof(PROCESS_BASIC_INFORMATION);
		if (ReturnLength) {
			*ReturnLength = (ULONG)required;
		}
		if (ProcessInformationLength < required) {
			DEBUG_LOG("-> 0x%x\n", STATUS_INFO_LENGTH_MISMATCH);
			return STATUS_INFO_LENGTH_MISMATCH;
		}

		PROCESS_BASIC_INFORMATION *info = (PROCESS_BASIC_INFORMATION *)ProcessInformation;
		memset(info, 0, sizeof(*info));
		info->ExitStatus = (NTSTATUS)details.exitCode;
		info->PebBaseAddress = toGuestPtr(details.peb);
		DWORD_PTR processMask = 0;
		DWORD_PTR systemMask = 0;
		if (GetProcessAffinityMask(ProcessHandle, &processMask, &systemMask)) {
			info->AffinityMask = (ULONG_PTR)(processMask == 0 ? 1 : processMask);
		} else {
			info->AffinityMask = 1;
		}
		info->BasePriority = kDefaultBasePriority;
		info->UniqueProcessId = (ULONG_PTR)details.pid;
		if (details.isCurrentProcess) {
			info->InheritedFromUniqueProcessId = (ULONG_PTR)getppid();
		} else {
			info->InheritedFromUniqueProcessId = (ULONG_PTR)getpid();
		}
		DEBUG_LOG("-> 0x%x\n", STATUS_SUCCESS);
		return STATUS_SUCCESS;
	}
	case ProcessWow64Information: {
		size_t required = sizeof(ULONG_PTR);
		if (ReturnLength) {
			*ReturnLength = (ULONG)required;
		}
		if (ProcessInformationLength < required) {
			DEBUG_LOG("-> 0x%x\n", STATUS_INFO_LENGTH_MISMATCH);
			return STATUS_INFO_LENGTH_MISMATCH;
		}
		ULONG_PTR *value = (ULONG_PTR *)ProcessInformation;
		*value = 0;
		DEBUG_LOG("-> 0x%x\n", STATUS_SUCCESS);
		return STATUS_SUCCESS;
	}
	case ProcessImageFileName: {
		size_t minimum = sizeof(UNICODE_STRING);
		if (ProcessInformationLength < minimum) {
			if (ReturnLength) {
				*ReturnLength = (ULONG)minimum;
			}
			DEBUG_LOG("-> 0x%x\n", STATUS_INFO_LENGTH_MISMATCH);
			return STATUS_INFO_LENGTH_MISMATCH;
		}

		char *imagePath = windowsImagePathFor(&details);
		DEBUG_LOG("  NtQueryInformationProcess image path: %s\n", imagePath);
		uint16_t *widePath = stringToWideString(imagePath, SIZE_MAX);
		free(imagePath);
		size_t units = wstrlen(widePath) + 1;
		size_t stringBytes = units * sizeof(uint16_t);
		size_t required = sizeof(UNICODE_STRING) + stringBytes;
		if (ReturnLength) {
			*ReturnLength = (ULONG)required;
		}
		if (ProcessInformationLength < required) {
			free(widePath);
			DEBUG_LOG("-> 0x%x\n", STATUS_INFO_LENGTH_MISMATCH);
			return STATUS_INFO_LENGTH_MISMATCH;
		}

		UNICODE_STRING *unicode = (UNICODE_STRING *)ProcessInformation;
		uint16_t *buffer = (uint16_t *)((uint8_t *)ProcessInformation + sizeof(UNICODE_STRING));
		memcpy(buffer, widePath, stringBytes);
		unicode->Length = (unsigned short)((units - 1) * sizeof(uint16_t));
		unicode->MaximumLength = (unsigned short)stringBytes;
		unicode->Buffer = toGuestPtr(buffer);
		free(widePath);
		DEBUG_LOG("-> 0x%x\n", STATUS_SUCCESS);
		return STATUS_SUCCESS;
	}
	default:
		DEBUG_LOG("-> 0x%x\n", STATUS_INVALID_INFO_CLASS);
		return STATUS_INVALID_INFO_CLASS;
	}
}

// RtlUnwind/RtlUnwindEx/RtlCaptureContext/RtlPcToFileHeader are declared
// in ntdll.h so gentramp emits ntdll thunks, but the host symbols are the
// kernel32 ones (errhandlingapi.c / winnt.c). Both thunk sets call the
// same host symbol; there is only one definition. Do not define them here.

// CRT family imported from ntdll by Wine ucrtbase. Forward to msvcrt.c.
int CDECL _setjmp(void *buf) {
	return msvcrt__setjmp(buf);
}

int CDECL _setjmpex(void *buf, void *registration) {
	return msvcrt__setjmpex(buf, registration);
}

int CDECL longjmp(void *buf, int value) {
	return msvcrt_longjmp(buf, value);
}

int CDECL _vsnprintf(char *buf, SIZE_T count, const char *format, void *ap) {
	return msvcrt__vsnprintf(buf, count, format, ap);
}

// RtlCreateUnicodeString allocates the buffer with RtlAllocateHeap on the
// process heap. Wine ucrtbase calls it for cwd handling in DllMain-adjacent
// paths, so it must really copy. Verified against Wine: returns 1 on
// success, Length=chars*2, MaximumLength=Length+2, buffer NUL-terminated.
// NULL source yields an empty string (Length 0, MaximumLength 2). NULL
// destination faults in Wine; wibo returns FALSE instead of crashing.
BOOLEAN WINAPI RtlCreateUnicodeString(PUNICODE_STRING destinationString, LPCWSTR sourceString) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("RtlCreateUnicodeString(%p, %p)\n", (void *)(uintptr_t)destinationString, (void *)(uintptr_t)sourceString);
	if (!destinationString) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	UNICODE_STRING *dest = fromGuestPtr(destinationString);
	size_t chars = sourceString ? wstrlen(sourceString) : 0;
	size_t bytes = (chars + 1) * sizeof(WCHAR);
	WCHAR *copy = wibo_heap_guestMalloc(bytes);
	if (!copy) {
		dest->Length = 0;
		dest->MaximumLength = 0;
		dest->Buffer = GUEST_NULL;
		return FALSE;
	}
	if (chars) {
		memcpy(copy, sourceString, chars * sizeof(WCHAR));
	}
	copy[chars] = L'\0';
	dest->Length = (USHORT)(chars * sizeof(WCHAR));
	dest->MaximumLength = (USHORT)bytes;
	dest->Buffer = toGuestPtr(copy);
	return TRUE;
}

VOID WINAPI RtlFreeUnicodeString(PUNICODE_STRING unicodeString) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("RtlFreeUnicodeString(%p)\n", (void *)(uintptr_t)unicodeString);
	if (!unicodeString) {
		return;
	}
	UNICODE_STRING *str = fromGuestPtr(unicodeString);
	if (str->Buffer) {
		wibo_heap_guestFree(fromGuestPtr(str->Buffer));
	}
	str->Length = 0;
	str->MaximumLength = 0;
	str->Buffer = GUEST_NULL;
}

VOID WINAPI RtlInitUnicodeString(PUNICODE_STRING destinationString, LPCWSTR sourceString) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("RtlInitUnicodeString(%p, %p)\n", (void *)(uintptr_t)destinationString, (void *)(uintptr_t)sourceString);
	if (!destinationString) {
		return;
	}
	UNICODE_STRING *dest = fromGuestPtr(destinationString);
	if (!sourceString) {
		dest->Length = 0;
		dest->MaximumLength = 0;
		dest->Buffer = GUEST_NULL;
		return;
	}
	size_t chars = wstrlen(sourceString);
	dest->Length = (USHORT)(chars * sizeof(WCHAR));
	dest->MaximumLength = (USHORT)((chars + 1) * sizeof(WCHAR));
	dest->Buffer = toGuestPtr((const void *)sourceString);
}

NTSTATUS WINAPI LdrAddRefDll(ULONG Flags, HMODULE Module) {
	DEBUG_LOG("STUB: LdrAddRefDll(%x, %p)\n", Flags, Module);
	(void)Flags;
	(void)Module;
	return STATUS_SUCCESS;
}

#if !defined(WIBO_WINE_COMPAT) || WIBO_WINE_COMPAT
// Wine debug channels stay off under wibo. __wine_dbg_header returning -1
// is Wine's "channel disabled" result; wine_dbg_log in Wine DLLs skips all
// output on -1. __wine_dbg_output is unreachable then, but stays a no-op in
// case a caller reaches it directly. __wine_dbg_strdup must really copy:
// Wine's msvcrt_init_args keeps the result as the live command-line copy.
int CDECL __wine_dbg_get_channel_flags(const void *channel) {
	HOST_CONTEXT_GUARD();
	(void)channel;
	return 0;
}

int CDECL __wine_dbg_header(const char *channel, const char *name, const char *file, unsigned int line, char *buf,
							size_t size) {
	HOST_CONTEXT_GUARD();
	(void)channel;
	(void)name;
	(void)file;
	(void)line;
	(void)buf;
	(void)size;
	return -1;
}

int CDECL_VARARG __wine_dbg_output(const char *fmt, ...) {
	HOST_CONTEXT_GUARD();
	(void)fmt;
	return 0;
}

char *CDECL __wine_dbg_strdup(const char *str) {
	HOST_CONTEXT_GUARD();
	if (!str) {
		return NULL;
	}
	size_t len = strlen(str) + 1;
	char *copy = wibo_heap_guestMalloc(len);
	if (!copy) {
		return NULL;
	}
	memcpy(copy, str, len);
	return copy;
}
#endif

#include "ntdll_trampolines.h"

const ModuleStub lib_ntdll = {
	.names =
		(const char *[]){
			"ntdll",
			NULL,
		},
	.byName = ntdllThunkByName,
};
