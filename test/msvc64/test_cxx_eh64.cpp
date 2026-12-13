// C++ exception handling through the MSVC x64 runtime (Win64 scope-table EH).
// Built with /EHsc /MT by test/msvc64/run.sh. The guest supplies its own
// __CxxFrameHandler4 (or __CxxFrameHandler3 with /d2FH4-); wibo supplies only
// the unwind services (RtlUnwindEx, STATUS_UNWIND_CONSOLIDATE, RaiseException).
// PE32 twin: test/msvc/test_cxx_eh.cpp (CL 6 /GX). Returns non-zero on failure.
#include <stdio.h>
#include <string.h>

static char g_log[64];
static int g_len;

static void note(char c) {
	g_log[g_len++] = c;
	g_log[g_len] = 0;
}

static void resetLog() {
	g_len = 0;
	g_log[0] = 0;
}

struct Guard {
	char tag;
	Guard(char t) : tag(t) {}
	~Guard() { note(tag); }
};

static int failures;

#define CHECK(cond)                                                              \
	do {                                                                         \
		if (!(cond)) {                                                           \
			printf("FAIL line %d: %s (log=\"%s\")\n", __LINE__, #cond, g_log);   \
			failures++;                                                          \
		}                                                                        \
	} while (0)

static void throwInt(int v) {
	Guard g('g');
	throw v;
}

static void testCatchByType() {
	resetLog();
	int got = 0;
	try {
		throwInt(42);
	} catch (int e) {
		got = e;
	}
	CHECK(got == 42);
	CHECK(strcmp(g_log, "g") == 0);
}

static void testCatchAll() {
	resetLog();
	bool caught = false;
	try {
		throwInt(1);
	} catch (...) {
		caught = true;
	}
	CHECK(caught);
	CHECK(strcmp(g_log, "g") == 0);
}

static void innerThrow() {
	Guard a('a');
	Guard b('b');
	throw 5;
}

static void middleCall() {
	Guard c('c');
	innerThrow();
}

static void testUnwindOrder() {
	resetLog();
	int got = 0;
	try {
		middleCall();
	} catch (int e) {
		got = e;
	}
	CHECK(got == 5);
	CHECK(strcmp(g_log, "bac") == 0);
}

static void testNestedRethrow() {
	resetLog();
	int got = 0;
	try {
		try {
			Guard x('x');
			throw 3;
		} catch (int) {
			note('i');
			throw;
		}
	} catch (int e) {
		got = e;
	}
	CHECK(got == 3);
	CHECK(strcmp(g_log, "xi") == 0);
}

static void testMismatchThroughInnerTry() {
	resetLog();
	int got = 0;
	try {
		try {
			Guard y('y');
			throw 2.0;
		} catch (int) {
			note('N');
		}
	} catch (double d) {
		got = (int)(d * 10);
	}
	CHECK(got == 20);
	CHECK(strcmp(g_log, "y") == 0);
}

static void testCatchByReference() {
	int value = 0;
	try {
		throw 9;
	} catch (int &r) {
		r += 1;
		value = r;
	}
	CHECK(value == 10);
}

static void testNewDelete() {
	resetLog();
	Guard *g = new Guard('z');
	delete g;
	CHECK(strcmp(g_log, "z") == 0);
}

static int copyCount;

struct Base {
	int a;
	Base() : a(1) {}
	virtual ~Base() {}
};

struct Derived : Base {
	int b;
	Derived() : b(2) {}
	Derived(const Derived &o) : Base(o) {
		b = o.b;
		copyCount++;
	}
};

struct VBase {
	int v;
	virtual ~VBase() {}
};

struct MI1 : virtual VBase {
	int x;
	MI1() : x(1) { v = 7; }
};

struct MI2 : virtual VBase {
	int y;
	MI2() : y(2) { v = 9; }
};

struct Both : MI1, MI2 {
	int z;
	Both() : z(3) { v = 0x66; }
};

static void throwDerived() {
	Derived d;
	throw d;
}

static void testDerivedCatchRef() {
	copyCount = 0;
	try {
		throwDerived();
	} catch (Base &br) {
		CHECK(br.a == 1);
	}
	// One copy for the throw itself; a reference catch copies nothing.
	CHECK(copyCount == 1);
}

static void testDerivedCatchByValueCopies() {
	copyCount = 0;
	int seen = 0;
	try {
		throwDerived();
	} catch (Derived d) {
		seen = d.b;
	}
	CHECK(seen == 2);
	// Throw copy plus catch copy through the copy constructor.
	CHECK(copyCount == 2);
}

static void testDerivedCatchPointer() {
	Derived *pd = new Derived();
	try {
		throw pd;
	} catch (Base *bp) {
		CHECK(bp != 0 && bp->a == 1);
	} catch (...) {
		CHECK(false);
	}
	delete pd;
}

static void testCatchBaseByValue() {
	copyCount = 0;
	int seen = 0;
	try {
		throwDerived();
	} catch (Base b) {
		seen = b.a;
	}
	CHECK(seen == 1);
}

static void testVBaseCatchRef() {
	MI1 m;
	try {
		throw m;
	} catch (VBase &vb) {
		CHECK(vb.v == 7);
	} catch (...) {
		CHECK(false);
	}
}

static void testVBaseCatchPointer() {
	MI1 *pm = new MI1();
	try {
		throw pm;
	} catch (VBase *vb) {
		CHECK(vb != 0 && vb->v == 7);
	} catch (...) {
		CHECK(false);
	}
	delete pm;
}

static void testBothCatch() {
	Both bo;
	try {
		throw bo;
	} catch (VBase &vb) {
		CHECK(vb.v == 0x66);
	} catch (...) {
		CHECK(false);
	}
	try {
		throw bo;
	} catch (MI2 &m2r) {
		CHECK(m2r.y == 2);
		CHECK(m2r.v == 0x66);
	} catch (...) {
		CHECK(false);
	}
}

int main() {
	testCatchByType();
	testCatchAll();
	testUnwindOrder();
	testNestedRethrow();
	testMismatchThroughInnerTry();
	testCatchByReference();
	testNewDelete();
	testDerivedCatchRef();
	testDerivedCatchByValueCopies();
	testDerivedCatchPointer();
	testCatchBaseByValue();
	testVBaseCatchRef();
	testVBaseCatchPointer();
	testBothCatch();
	if (failures) {
		printf("%d check(s) failed\n", failures);
		return 1;
	}
	return 0;
}
