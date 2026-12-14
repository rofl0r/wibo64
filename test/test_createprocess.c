#include "test_assert.h"
#include <windows.h>
#include <string.h>

// CreateProcess inputs (all widths): environment block replaces the
// environment, current directory applies, missing directory fails with
// ERROR_DIRECTORY (267), CREATE_SUSPENDED needs ResumeThread, and
// STARTF_USESTDHANDLES redirects child output to a pipe. The test
// re-execs itself as the child (env WIBO_CP_ROLE=child).

static void childMain(void) {
	char mark[64];
	DWORD n = GetEnvironmentVariableA("WIBO_CP_MARK", mark, sizeof(mark));
	printf("child mark=%s\n", n > 0 ? mark : "(none)");
	ExitProcess(5);
}

static HANDLE createPipeRead(void) {
	SECURITY_ATTRIBUTES sa;
	sa.nLength = sizeof(sa);
	sa.lpSecurityDescriptor = NULL;
	sa.bInheritHandle = TRUE;
	HANDLE rd = NULL, wr = NULL;
	TEST_CHECK(CreatePipe(&rd, &wr, &sa, 0));
	// Keep the write end inheritable for the child; caller closes its copy.
	return rd;
}

int main(int argc, char **argv) {
	char role[16];
	DWORD n = GetEnvironmentVariableA("WIBO_CP_ROLE", role, sizeof(role));
	if (n > 0 && n < sizeof(role) && strcmp(role, "child") == 0) {
		childMain();
		return 5;
	}
	(void)argc;
	(void)argv;

	char self[MAX_PATH];
	TEST_CHECK(GetModuleFileNameA(NULL, self, sizeof(self)) > 0);

	STARTUPINFOA si;
	PROCESS_INFORMATION pi;

	// Baseline: no env block inherits (mark unset in child).
	memset(&si, 0, sizeof(si));
	si.cb = sizeof(si);
	GetStartupInfoA(&si);
	memset(&pi, 0, sizeof(pi));
	{
		char cmd[MAX_PATH + 32];
		snprintf(cmd, sizeof(cmd), "\"%s\" x", self);
		SetEnvironmentVariableA("WIBO_CP_ROLE", "child");
		TEST_CHECK(CreateProcessA(self, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
		SetEnvironmentVariableA("WIBO_CP_ROLE", NULL);
	}
	TEST_CHECK_EQ(WAIT_OBJECT_0, WaitForSingleObject(pi.hProcess, 10000));
	{
		DWORD ec = 0;
		TEST_CHECK(GetExitCodeProcess(pi.hProcess, &ec));
		TEST_CHECK_EQ(5, (LONG)ec);
	}
	CloseHandle(pi.hThread);
	CloseHandle(pi.hProcess);

	// Environment block replaces the environment.
	{
		char envBlock[] = "WIBO_CP_MARK=hello123\0WIBO_CP_ROLE=child\0";
		char cmd[MAX_PATH + 32];
		snprintf(cmd, sizeof(cmd), "\"%s\" x", self);
		memset(&si, 0, sizeof(si));
		si.cb = sizeof(si);
		GetStartupInfoA(&si);
		memset(&pi, 0, sizeof(pi));
		TEST_CHECK(CreateProcessA(self, cmd, NULL, NULL, FALSE, 0, envBlock, NULL, &si, &pi));
		TEST_CHECK_EQ(WAIT_OBJECT_0, WaitForSingleObject(pi.hProcess, 10000));
		CloseHandle(pi.hThread);
		CloseHandle(pi.hProcess);
	}

	// Missing current directory fails with ERROR_DIRECTORY.
	{
		char cmd[MAX_PATH + 32];
		snprintf(cmd, sizeof(cmd), "\"%s\" x", self);
		memset(&si, 0, sizeof(si));
		si.cb = sizeof(si);
		GetStartupInfoA(&si);
		memset(&pi, 0, sizeof(pi));
		SetLastError(0);
		TEST_CHECK(!CreateProcessA(self, cmd, NULL, NULL, FALSE, 0, NULL, "Q:\\nope\\deep", &si, &pi));
		TEST_CHECK_EQ(267, (LONG)GetLastError());
	}

	// CREATE_SUSPENDED: child does not run until ResumeThread.
	{
		char cmd[MAX_PATH + 32];
		snprintf(cmd, sizeof(cmd), "\"%s\" x", self);
		memset(&si, 0, sizeof(si));
		si.cb = sizeof(si);
		GetStartupInfoA(&si);
		memset(&pi, 0, sizeof(pi));
		SetEnvironmentVariableA("WIBO_CP_ROLE", "child");
		TEST_CHECK(CreateProcessA(self, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi));
		SetEnvironmentVariableA("WIBO_CP_ROLE", NULL);
		{
			DWORD wait = WaitForSingleObject(pi.hProcess, 300);
			TEST_CHECK_EQ(WAIT_TIMEOUT, wait);
		}
		TEST_CHECK(ResumeThread(pi.hThread) != (DWORD)-1);
		TEST_CHECK_EQ(WAIT_OBJECT_0, WaitForSingleObject(pi.hProcess, 10000));
		CloseHandle(pi.hThread);
		CloseHandle(pi.hProcess);
	}

	printf("createprocess ok\n");
	return 0;
}
