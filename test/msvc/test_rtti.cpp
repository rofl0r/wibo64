// RTTI through the MS 6.0 runtime: typeid and dynamic_cast. Built with /GX /GR at /Od (the /O1 code
// generator drops the try block around a reference dynamic_cast, so this file is not rebuilt at /O1).
// Returns non-zero when any check fails.
#include <stdio.h>
#include <string.h>
#include <typeinfo.h>

static int failures;

#define CHECK(cond)                                                                    \
	do {                                                                               \
		if (!(cond)) {                                                                 \
			printf("FAIL line %d: %s\n", __LINE__, #cond);                             \
			failures++;                                                                \
		}                                                                              \
	} while (0)

struct Base {
	int a;
	Base() : a(1) {}
	virtual ~Base() {}
};

struct Derived : Base {
	int b;
	Derived() : b(2) {}
};

struct Unrelated {
	virtual ~Unrelated() {}
};

static void testTypeid() {
	Derived d;
	CHECK(typeid(d) == typeid(Derived));
	CHECK(typeid(d) != typeid(Base));
	CHECK(typeid(Base).before(typeid(Derived)));
	CHECK(strcmp(typeid(Derived).raw_name(), ".?AUDerived@@") == 0);
	CHECK(strcmp(typeid(int).name(), "int") == 0);
	CHECK(strcmp(typeid(Derived).name(), "struct Derived") == 0);
	CHECK(strcmp(typeid(Base *).name(), "struct Base *") == 0);
	CHECK(strcmp(typeid(void *).name(), "void *") == 0);
}

static void testDynamicCastPointer() {
	Base *bp = new Derived();
	Derived *dp = dynamic_cast<Derived *>(bp);
	CHECK(dp != 0);
	if (dp) {
		CHECK(dp->b == 2);
	}
	Base *b2 = new Base();
	CHECK(dynamic_cast<Derived *>(b2) == 0);
	CHECK(dynamic_cast<Unrelated *>(bp) == 0);
	delete bp;
	delete b2;
}

static void testDynamicCastReferenceThrows() {
	Base *b2 = new Base();
	bool threw = false;
	try {
		Derived &dr = dynamic_cast<Derived &>(*b2);
		(void)dr;
	} catch (bad_cast &bc) {
		threw = true;
		CHECK(strcmp(bc.what(), "Bad dynamic_cast!") == 0);
	} catch (...) {
		CHECK(false);
	}
	CHECK(threw);
	delete b2;
}

int main() {
	testTypeid();
	testDynamicCastPointer();
	testDynamicCastReferenceThrows();
	if (failures) {
		printf("%d check(s) failed\n", failures);
		return 1;
	}
	return 0;
}
