#pragma once

#include "types.h"

typedef float FLOAT;
typedef double DOUBLE;
typedef int INT;
typedef LPWSTR BSTR;
typedef USHORT VARTYPE;
typedef struct tagVARIANT VARIANT;
struct tagVARIANT {
	union {
		struct {
			VARTYPE vt;
			WORD wReserved1;
			WORD wReserved2;
			WORD wReserved3;
			union {
				LONGLONG llVal;
				LONG lVal;
				BYTE bVal;
				SHORT iVal;
				FLOAT fltVal;
				DOUBLE dblVal;
				SHORT boolVal;
				LONG scode;
				LONGLONG cyVal;
				DOUBLE date;
				BSTR bstrVal;
				GUEST_PTR punkVal;
				GUEST_PTR pdispVal;
				GUEST_PTR parray;
				BYTE *pbVal;
				SHORT *piVal;
				LONG *plVal;
				LONGLONG *pllVal;
				FLOAT *pfltVal;
				DOUBLE *pdblVal;
				SHORT *pboolVal;
				LONG *pscode;
				LONGLONG *pcyVal;
				DOUBLE *pdate;
				BSTR *pbstrVal;
				GUEST_PTR *ppunkVal;
				GUEST_PTR *ppdispVal;
				GUEST_PTR *pparray;
				VARIANT *pvarVal;
				PVOID byref;
				CHAR cVal;
				USHORT uiVal;
				ULONG ulVal;
				ULONGLONG ullVal;
				INT intVal;
				UINT uintVal;
				PVOID pdecVal;
				CHAR *pcVal;
				USHORT *puiVal;
				ULONG *pulVal;
				ULONGLONG *pullVal;
				INT *pintVal;
				UINT *puintVal;
			};
		};
	};
};

void WINAPI VariantInit(VARIANT *pvarg);
HRESULT WINAPI VariantClear(VARIANT *pvarg);

GUEST_PTR WINAPI SysAllocString(LPCWSTR psz);
GUEST_PTR WINAPI SysAllocStringLen(LPCWSTR psz, UINT len);
void WINAPI SysFreeString(LPWSTR bstrString);
UINT WINAPI SysStringLen(LPCWSTR pbstr);
