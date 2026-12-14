#pragma once

#include "types.h"

typedef enum SID_NAME_USE {
	SidTypeUser = 1,
	SidTypeGroup,
	SidTypeDomain,
	SidTypeAlias,
	SidTypeWellKnownGroup,
	SidTypeDeletedAccount,
	SidTypeInvalid,
	SidTypeUnknown,
	SidTypeComputer,
	SidTypeLabel
} SID_NAME_USE;

BOOL WINAPI LookupAccountSidW(LPCWSTR lpSystemName, PSID Sid, LPWSTR Name, LPDWORD cchName, LPWSTR ReferencedDomainName,
							  LPDWORD cchReferencedDomainName, SID_NAME_USE *peUse);
BOOL WINAPI LookupPrivilegeValueA(LPCSTR lpSystemName, LPCSTR lpName, PLUID lpLuid);
BOOL WINAPI LookupPrivilegeValueW(LPCWSTR lpSystemName, LPCWSTR lpName, PLUID lpLuid);
BOOL WINAPI GetUserNameA(LPSTR lpBuffer, LPDWORD pcbBuffer);
BOOL WINAPI GetUserNameW(LPWSTR lpBuffer, LPDWORD pcbBuffer);

// ETW manifest provider stubs. Wine returns ERROR_SUCCESS with a non-zero
// handle for EventRegister, and success for EventWrite/EventUnregister,
// even for a NULL provider or a bogus handle. Match that so genuine MSVCP140
// (which registers a provider in DllMain) loads. Events go nowhere.
typedef struct _EVENT_DATA_DESCRIPTOR {
	ULONG_PTR Ptr;
	ULONG Size;
	union {
		ULONG Reserved;
		struct {
			UCHAR Type;
			UCHAR Reserved1;
			UCHAR Reserved2;
			UCHAR Reserved3;
		};
	};
} EVENT_DATA_DESCRIPTOR, *PEVENT_DATA_DESCRIPTOR;

ULONG WINAPI EventRegister(const void *ProviderId, void *EnableCallback, void *CallbackContext,
						   ULONGLONG *RegistrationHandle);
ULONG WINAPI EventWrite(ULONGLONG RegistrationHandle, const void *EventDescriptor, ULONG UserDataCount,
						const EVENT_DATA_DESCRIPTOR *UserData);
ULONG WINAPI EventUnregister(ULONGLONG RegistrationHandle);
