#pragma once

#include "types.h"

typedef struct TP_WORK TP_WORK, *PTP_WORK;
typedef void(_CC_STDCALL *PTP_WORK_CALLBACK)(PVOID Instance, PVOID Context, PTP_WORK Work);

PTP_WORK WINAPI CreateThreadpoolWork(PTP_WORK_CALLBACK pfnwk, PVOID pv, PVOID pcbe);
void WINAPI SubmitThreadpoolWork(PTP_WORK pwk);
void WINAPI WaitForThreadpoolWorkCallbacks(PTP_WORK pwk, BOOL fCancelPendingCallbacks);
void WINAPI CloseThreadpoolWork(PTP_WORK pwk);
