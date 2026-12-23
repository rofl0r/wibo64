#include "threadpoolapiset.h"

#include "common.h"
#include "context.h"
#include "errors.h"
#include "heap.h"
#include "internal.h"
#include "kernel32.h"
#include "kernel32_trampolines.h"

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

// Lives in guest memory because the guest holds the pointer. The mutex guards every field and the queue.
struct TP_WORK {
	PTP_WORK_CALLBACK callback;
	PVOID context;
	TP_WORK *next; // queue link while queued != 0
	DWORD queued;  // submissions that have not started
	DWORD running;
	bool closed;
};

enum { kMaxWorkers = 500, kIdleSeconds = 10 };

static pthread_mutex_t g_poolMutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_workQueued = PTHREAD_COND_INITIALIZER;
static pthread_cond_t g_workFinished = PTHREAD_COND_INITIALIZER;
static TP_WORK *g_queueHead;
static TP_WORK *g_queueTail;
static size_t g_queuedCount;
static size_t g_workerCount;
static size_t g_idleCount;

static void freeIfUnusedLocked(TP_WORK *work) {
	if (work->closed && work->queued == 0 && work->running == 0) {
		wibo_heap_guestFree(work);
	}
}

static void unlinkLocked(TP_WORK *work) {
	TP_WORK *previous = NULL;
	for (TP_WORK *it = g_queueHead; it != work; it = it->next) {
		previous = it;
	}
	if (previous) {
		previous->next = work->next;
	} else {
		g_queueHead = work->next;
	}
	if (g_queueTail == work) {
		g_queueTail = previous;
	}
	work->next = NULL;
}

// Returns false when no work arrived for kIdleSeconds.
static bool waitForWorkLocked(void) {
	struct timespec deadline;
	clock_gettime(CLOCK_REALTIME, &deadline);
	deadline.tv_sec += kIdleSeconds;
	g_idleCount++;
	int rc = 0;
	while (!g_queueHead && rc != ETIMEDOUT) {
		rc = pthread_cond_timedwait(&g_workQueued, &g_poolMutex, &deadline);
	}
	g_idleCount--;
	return g_queueHead != NULL;
}

static void workerMain(void) {
	pthread_mutex_lock(&g_poolMutex);
	while (g_queueHead || waitForWorkLocked()) {
		TP_WORK *work = g_queueHead;
		g_queuedCount--;
		if (--work->queued == 0) {
			unlinkLocked(work);
		}
		work->running++;
		pthread_mutex_unlock(&g_poolMutex);
		call_PTP_WORK_CALLBACK(work->callback, NULL, work->context, work);
		pthread_mutex_lock(&g_poolMutex);
		work->running--;
		pthread_cond_broadcast(&g_workFinished);
		freeIfUnusedLocked(work);
	}
	g_workerCount--;
	pthread_mutex_unlock(&g_poolMutex);
}

PTP_WORK WINAPI CreateThreadpoolWork(PTP_WORK_CALLBACK pfnwk, PVOID pv, PVOID pcbe) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("CreateThreadpoolWork(%p, %p, %p)\n", (void *)pfnwk, pv, pcbe);
	if (!pfnwk) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return NULL;
	}
	TP_WORK *work = wibo_heap_guestMalloc(sizeof(*work));
	if (!work) {
		kernel32_setLastError(ERROR_NOT_ENOUGH_MEMORY);
		return NULL;
	}
	memset(work, 0, sizeof(*work));
	work->callback = pfnwk;
	work->context = pv;
	return work;
}

void WINAPI SubmitThreadpoolWork(PTP_WORK pwk) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("SubmitThreadpoolWork(%p)\n", pwk);
	pthread_mutex_lock(&g_poolMutex);
	if (pwk->queued++ == 0) {
		if (g_queueTail) {
			g_queueTail->next = pwk;
		} else {
			g_queueHead = pwk;
		}
		g_queueTail = pwk;
	}
	g_queuedCount++;
	// Callbacks may block on each other, so start a worker whenever the idle ones cannot take all queued work.
	const bool spawn = g_queuedCount > g_idleCount && g_workerCount < kMaxWorkers;
	if (spawn) {
		g_workerCount++;
	}
	pthread_cond_signal(&g_workQueued);
	pthread_mutex_unlock(&g_poolMutex);
	if (spawn && !kernel32_startHostWorker(workerMain)) {
		pthread_mutex_lock(&g_poolMutex);
		const bool stranded = --g_workerCount == 0;
		pthread_mutex_unlock(&g_poolMutex);
		if (stranded) {
			fprintf(stderr, "wibo: cannot start a thread pool worker\n");
			abort();
		}
	}
}

void WINAPI WaitForThreadpoolWorkCallbacks(PTP_WORK pwk, BOOL fCancelPendingCallbacks) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("WaitForThreadpoolWorkCallbacks(%p, %d)\n", pwk, fCancelPendingCallbacks);
	pthread_mutex_lock(&g_poolMutex);
	if (fCancelPendingCallbacks && pwk->queued != 0) {
		g_queuedCount -= pwk->queued;
		pwk->queued = 0;
		unlinkLocked(pwk);
		pthread_cond_broadcast(&g_workFinished);
	}
	while (pwk->queued != 0 || pwk->running != 0) {
		pthread_cond_wait(&g_workFinished, &g_poolMutex);
	}
	pthread_mutex_unlock(&g_poolMutex);
}

void WINAPI CloseThreadpoolWork(PTP_WORK pwk) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("CloseThreadpoolWork(%p)\n", pwk);
	pthread_mutex_lock(&g_poolMutex);
	pwk->closed = true;
	freeIfUnusedLocked(pwk);
	pthread_mutex_unlock(&g_poolMutex);
}
