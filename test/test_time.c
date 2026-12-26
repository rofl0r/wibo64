#include <windows.h>
#include <stdint.h>
#include <stdio.h>

#include "test_assert.h"

static uint64_t filetime_to_u64(const FILETIME *ft) {
    ULARGE_INTEGER li;
    li.LowPart = ft->dwLowDateTime;
    li.HighPart = ft->dwHighDateTime;
    return li.QuadPart;
}

static FILETIME u64_to_filetime(uint64_t value) {
    ULARGE_INTEGER li;
    li.QuadPart = value;
    FILETIME ft;
    ft.dwLowDateTime = li.LowPart;
    ft.dwHighDateTime = li.HighPart;
    return ft;
}

static uint64_t abs_u64_diff(uint64_t a, uint64_t b) {
    return (a > b) ? (a - b) : (b - a);
}

static void test_systemtime_roundtrip(void) {
    SYSTEMTIME st = {
        .wYear = 2023,
        .wMonth = 7,
        .wDay = 15,
        .wHour = 12,
        .wMinute = 34,
        .wSecond = 56,
        .wMilliseconds = 789
    };

    FILETIME ft;
    TEST_CHECK(SystemTimeToFileTime(&st, &ft));

    SYSTEMTIME converted = {0};
    TEST_CHECK(FileTimeToSystemTime(&ft, &converted));

    TEST_CHECK_EQ(st.wYear, converted.wYear);
    TEST_CHECK_EQ(st.wMonth, converted.wMonth);
    TEST_CHECK_EQ(st.wDay, converted.wDay);
    TEST_CHECK_EQ(st.wHour, converted.wHour);
    TEST_CHECK_EQ(st.wMinute, converted.wMinute);
    TEST_CHECK_EQ(st.wSecond, converted.wSecond);
    TEST_CHECK_EQ(st.wMilliseconds, converted.wMilliseconds);

    SetLastError(0);
    SYSTEMTIME invalid = st;
    invalid.wMonth = 13;
    TEST_CHECK(!SystemTimeToFileTime(&invalid, &ft));
    TEST_CHECK_EQ(ERROR_INVALID_PARAMETER, GetLastError());
}

static void test_filetime_known_timestamp(void) {
    /* 2023-01-01 00:00:00 UTC */
    const uint64_t expected_ticks = 133170048000000000ULL;
    FILETIME ft = u64_to_filetime(expected_ticks);

    SYSTEMTIME st = {0};
    TEST_CHECK(FileTimeToSystemTime(&ft, &st));
    TEST_CHECK_EQ(2023, st.wYear);
    TEST_CHECK_EQ(1, st.wMonth);
    TEST_CHECK_EQ(1, st.wDay);
    TEST_CHECK_EQ(0, st.wHour);
    TEST_CHECK_EQ(0, st.wMinute);
    TEST_CHECK_EQ(0, st.wSecond);
    TEST_CHECK_EQ(0, st.wMilliseconds);

    FILETIME back;
    TEST_CHECK(SystemTimeToFileTime(&st, &back));
    TEST_CHECK_U64_EQ(expected_ticks, filetime_to_u64(&back));
}

static void test_getsystemtimeasfiletime(void) {
    FILETIME from_api;
    GetSystemTimeAsFileTime(&from_api);

    SYSTEMTIME sys_now;
    GetSystemTime(&sys_now);
    FILETIME from_system;
    TEST_CHECK(SystemTimeToFileTime(&sys_now, &from_system));

    uint64_t delta = abs_u64_diff(filetime_to_u64(&from_api), filetime_to_u64(&from_system));
    /* allow 1 second of skew between calls */
    TEST_CHECK_MSG(delta < 10000000ULL, "GetSystemTimeAsFileTime skew too large: %llu", (unsigned long long)delta);
}

/* All clocks must agree to the millisecond, also just after the start of a new second */
static void test_system_clocks_agree(void) {
    int saw_milliseconds = 0;
    DWORD start = GetTickCount();
    while (GetTickCount() - start < 1100) {
        FILETIME before, after, utc_ft, local_before, local_after, local_ft;
        SYSTEMTIME utc_time, local_time;
        GetSystemTimeAsFileTime(&before);
        GetSystemTime(&utc_time);
        GetLocalTime(&local_time);
        GetSystemTimeAsFileTime(&after);

        TEST_CHECK(SystemTimeToFileTime(&utc_time, &utc_ft));
        TEST_CHECK(filetime_to_u64(&utc_ft) + 10000 > filetime_to_u64(&before));
        TEST_CHECK(filetime_to_u64(&utc_ft) <= filetime_to_u64(&after));

        TEST_CHECK(FileTimeToLocalFileTime(&before, &local_before));
        TEST_CHECK(FileTimeToLocalFileTime(&after, &local_after));
        TEST_CHECK(SystemTimeToFileTime(&local_time, &local_ft));
        TEST_CHECK(filetime_to_u64(&local_ft) + 10000 > filetime_to_u64(&local_before));
        TEST_CHECK(filetime_to_u64(&local_ft) <= filetime_to_u64(&local_after));

        saw_milliseconds |= utc_time.wMilliseconds != 0 && local_time.wMilliseconds != 0;
    }
    TEST_CHECK(saw_milliseconds);
}

static void test_gettickcount_progresses(void) {
    DWORD start = GetTickCount();
    Sleep(60);
    DWORD end = GetTickCount();
    DWORD diff = end - start;

    TEST_CHECK_MSG(diff >= 40, "GetTickCount diff too small: %lu", (unsigned long)diff);
    TEST_CHECK_MSG(diff <= 5000, "GetTickCount diff too large: %lu", (unsigned long)diff);
}

static void test_setfiletime_roundtrip(void) {
    char temp_path[MAX_PATH];
    char temp_file[MAX_PATH];

    DWORD path_len = GetTempPathA(sizeof(temp_path), temp_path);
    TEST_CHECK(path_len > 0 && path_len < sizeof(temp_path));

    UINT unique = GetTempFileNameA(temp_path, "TST", 0, temp_file);
    TEST_CHECK(unique != 0);

    HANDLE handle = CreateFileA(temp_file, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    TEST_CHECK(handle != INVALID_HANDLE_VALUE);

    FILETIME original_creation = {0}, original_access = {0}, original_write = {0};
    TEST_CHECK(GetFileTime(handle, &original_creation, &original_access, &original_write));

    SYSTEMTIME desired = {
        .wYear = 2022,
        .wMonth = 12,
        .wDay = 31,
        .wHour = 5,
        .wMinute = 45,
        .wSecond = 12,
        .wMilliseconds = 123
    };
    FILETIME desired_ft;
    TEST_CHECK(SystemTimeToFileTime(&desired, &desired_ft));

    TEST_CHECK(SetFileTime(handle, NULL, NULL, &desired_ft));

    FILETIME updated_creation = {0}, updated_access = {0}, updated_write = {0};
    TEST_CHECK(GetFileTime(handle, &updated_creation, &updated_access, &updated_write));
    TEST_CHECK_U64_EQ(filetime_to_u64(&desired_ft), filetime_to_u64(&updated_write));

    FILETIME zero = {0, 0};
    TEST_CHECK(SetFileTime(handle, NULL, &zero, NULL));

    FILETIME final_creation = {0}, final_access = {0}, final_write = {0};
    TEST_CHECK(GetFileTime(handle, &final_creation, &final_access, &final_write));
    TEST_CHECK_U64_EQ(filetime_to_u64(&updated_access), filetime_to_u64(&final_access));
    TEST_CHECK_U64_EQ(filetime_to_u64(&updated_write), filetime_to_u64(&final_write));

    CloseHandle(handle);
    DeleteFileA(temp_file);
}

static void test_local_filetime_conversions(void) {
    /* Choose a time likely to be affected by DST in many zones */
    SYSTEMTIME utc_time = {
        .wYear = 2021,
        .wMonth = 6,
        .wDay = 15,
        .wHour = 18,
        .wMinute = 0,
        .wSecond = 0,
        .wMilliseconds = 0
    };

    FILETIME utc_ft;
    TEST_CHECK(SystemTimeToFileTime(&utc_time, &utc_ft));

    FILETIME local_ft;
    TEST_CHECK(FileTimeToLocalFileTime(&utc_ft, &local_ft));

    FILETIME roundtrip;
    TEST_CHECK(LocalFileTimeToFileTime(&local_ft, &roundtrip));
    TEST_CHECK_U64_EQ(filetime_to_u64(&utc_ft), filetime_to_u64(&roundtrip));

    /* Local filetime should convert back to the original system time when interpreted locally */
    SYSTEMTIME local_st = {0};
    TEST_CHECK(FileTimeToSystemTime(&local_ft, &local_st));
    SYSTEMTIME utc_from_roundtrip = {0};
    TEST_CHECK(FileTimeToSystemTime(&roundtrip, &utc_from_roundtrip));
    TEST_CHECK_EQ(utc_time.wYear, utc_from_roundtrip.wYear);
    TEST_CHECK_EQ(utc_time.wMonth, utc_from_roundtrip.wMonth);
    TEST_CHECK_EQ(utc_time.wDay, utc_from_roundtrip.wDay);
    TEST_CHECK_EQ(utc_time.wHour, utc_from_roundtrip.wHour);
    TEST_CHECK_EQ(utc_time.wMinute, utc_from_roundtrip.wMinute);
    TEST_CHECK_EQ(utc_time.wSecond, utc_from_roundtrip.wSecond);
}

static void test_systemtime_to_local(void) {
    SYSTEMTIME utc_time = {
        .wYear = 2026,
        .wMonth = 7,
        .wDay = 15,
        .wHour = 23,
        .wMinute = 30,
        .wSecond = 5,
        .wMilliseconds = 7
    };

    /* NULL means the current zone, like FileTimeToLocalFileTime */
    FILETIME utc_ft, expected_ft, local_ft;
    TEST_CHECK(SystemTimeToFileTime(&utc_time, &utc_ft));
    TEST_CHECK(FileTimeToLocalFileTime(&utc_ft, &expected_ft));
    SYSTEMTIME local_time = {0};
    TEST_CHECK(SystemTimeToTzSpecificLocalTime(NULL, &utc_time, &local_time));
    TEST_CHECK(SystemTimeToFileTime(&local_time, &local_ft));
    TEST_CHECK_U64_EQ(filetime_to_u64(&expected_ft), filetime_to_u64(&local_ft));

    /* UTC+5:30 without DST crosses midnight */
    TIME_ZONE_INFORMATION zone = {.Bias = -330};
    TEST_CHECK(SystemTimeToTzSpecificLocalTime(&zone, &utc_time, &local_time));
    TEST_CHECK_EQ(16, local_time.wDay);
    TEST_CHECK_EQ(4, local_time.wDayOfWeek);
    TEST_CHECK_EQ(5, local_time.wHour);
    TEST_CHECK_EQ(0, local_time.wMinute);
    TEST_CHECK_EQ(5, local_time.wSecond);
    TEST_CHECK_EQ(7, local_time.wMilliseconds);
}

static void check_local_time(const TIME_ZONE_INFORMATION *zone, SYSTEMTIME utc_time, int day, int hour, int minute) {
    SYSTEMTIME local_time = {0};
    TEST_CHECK(SystemTimeToTzSpecificLocalTime(zone, &utc_time, &local_time));
    TEST_CHECK_EQ(day, local_time.wDay);
    TEST_CHECK_EQ(hour, local_time.wHour);
    TEST_CHECK_EQ(minute, local_time.wMinute);
    TEST_CHECK_EQ(utc_time.wSecond, local_time.wSecond);
    TEST_CHECK_EQ(utc_time.wMilliseconds, local_time.wMilliseconds);
}

static SYSTEMTIME utc(int year, int month, int day, int hour, int minute, int second, int ms) {
    SYSTEMTIME st = {
        .wYear = (WORD)year,
        .wMonth = (WORD)month,
        .wDay = (WORD)day,
        .wHour = (WORD)hour,
        .wMinute = (WORD)minute,
        .wSecond = (WORD)second,
        .wMilliseconds = (WORD)ms
    };
    return st;
}

static void test_systemtime_to_local_dst(void) {
    /* Central Europe: last Sunday in March 02:00 to last Sunday in October 03:00 */
    TIME_ZONE_INFORMATION berlin = {
        .Bias = -60,
        .StandardDate = {.wMonth = 10, .wDayOfWeek = 0, .wDay = 5, .wHour = 3},
        .DaylightDate = {.wMonth = 3, .wDayOfWeek = 0, .wDay = 5, .wHour = 2},
        .DaylightBias = -60
    };
    check_local_time(&berlin, utc(2026, 1, 15, 12, 0, 0, 0), 15, 13, 0);
    check_local_time(&berlin, utc(2026, 7, 15, 12, 0, 0, 0), 15, 14, 0);
    check_local_time(&berlin, utc(2026, 3, 29, 0, 59, 59, 999), 29, 1, 59);
    check_local_time(&berlin, utc(2026, 3, 29, 1, 0, 0, 0), 29, 3, 0);
    check_local_time(&berlin, utc(2026, 10, 25, 0, 59, 59, 999), 25, 2, 59);
    check_local_time(&berlin, utc(2026, 10, 25, 1, 0, 0, 0), 25, 2, 0);

    /* Southeast Australia: daylight time spans the new year */
    TIME_ZONE_INFORMATION sydney = {
        .Bias = -600,
        .StandardDate = {.wMonth = 4, .wDayOfWeek = 0, .wDay = 1, .wHour = 3},
        .DaylightDate = {.wMonth = 10, .wDayOfWeek = 0, .wDay = 1, .wHour = 2},
        .DaylightBias = -60
    };
    check_local_time(&sydney, utc(2026, 1, 15, 12, 0, 0, 0), 15, 23, 0);
    check_local_time(&sydney, utc(2026, 7, 15, 12, 0, 0, 0), 15, 22, 0);
    check_local_time(&sydney, utc(2026, 12, 31, 13, 30, 0, 0), 1, 0, 30);
    check_local_time(&sydney, utc(2026, 4, 4, 15, 59, 0, 0), 5, 2, 59);
    check_local_time(&sydney, utc(2026, 4, 4, 16, 0, 0, 0), 5, 2, 0);

    /* StandardBias counts too, and a date with a year happens once */
    TIME_ZONE_INFORMATION once = {
        .Bias = 0,
        .StandardDate = {.wYear = 2026, .wMonth = 9, .wDay = 10, .wHour = 0},
        .StandardBias = 15,
        .DaylightDate = {.wYear = 2026, .wMonth = 5, .wDay = 10, .wHour = 0},
        .DaylightBias = -30
    };
    check_local_time(&once, utc(2025, 7, 15, 12, 0, 0, 0), 15, 11, 45);
    check_local_time(&once, utc(2026, 7, 15, 12, 0, 0, 0), 15, 12, 30);
    check_local_time(&once, utc(2027, 7, 15, 12, 0, 0, 0), 15, 11, 45);

    /* Without dates the two biases are ignored */
    TIME_ZONE_INFORMATION no_dates = {.Bias = 300, .StandardBias = 15, .DaylightBias = -60};
    check_local_time(&no_dates, utc(2026, 7, 15, 12, 0, 0, 0), 15, 7, 0);

    /* One date without the other is invalid */
    TIME_ZONE_INFORMATION invalid = berlin;
    invalid.StandardDate.wMonth = 0;
    SYSTEMTIME utc_time = utc(2026, 7, 15, 12, 0, 0, 0);
    SYSTEMTIME local_time;
    SetLastError(0);
    TEST_CHECK(!SystemTimeToTzSpecificLocalTime(&invalid, &utc_time, &local_time));
    TEST_CHECK_EQ(ERROR_INVALID_PARAMETER, GetLastError());
}

static void test_current_time_zone(void) {
    TIME_ZONE_INFORMATION zone;
    DWORD id = GetTimeZoneInformation(&zone);
    TEST_CHECK(id != TIME_ZONE_ID_INVALID);
    TEST_CHECK_EQ(zone.DaylightDate.wMonth == 0, zone.StandardDate.wMonth == 0);
    TEST_CHECK_EQ(id == TIME_ZONE_ID_UNKNOWN, zone.DaylightDate.wMonth == 0);

    /* The documented formula gives the current local time */
    LONG bias = zone.Bias;
    if (id == TIME_ZONE_ID_STANDARD) {
        bias += zone.StandardBias;
    } else if (id == TIME_ZONE_ID_DAYLIGHT) {
        bias += zone.DaylightBias;
    }
    FILETIME utc_ft, local_ft;
    GetSystemTimeAsFileTime(&utc_ft);
    TEST_CHECK(FileTimeToLocalFileTime(&utc_ft, &local_ft));
    int64_t offset = (int64_t)(filetime_to_u64(&utc_ft) - filetime_to_u64(&local_ft));
    TEST_CHECK_EQ(offset / 600000000LL, bias);

    /* With the dates, the zone data gives the same result as the current zone for all of this year */
    if (id != TIME_ZONE_ID_UNKNOWN) {
        SYSTEMTIME now;
        GetSystemTime(&now);
        for (int month = 1; month <= 12; ++month) {
            for (int day = 1; day <= 28; ++day) {
                SYSTEMTIME time = utc(now.wYear, month, day, 12, 0, 0, 0);
                SYSTEMTIME expected, actual;
                TEST_CHECK(SystemTimeToTzSpecificLocalTime(NULL, &time, &expected));
                TEST_CHECK(SystemTimeToTzSpecificLocalTime(&zone, &time, &actual));
                TEST_CHECK(memcmp(&expected, &actual, sizeof(expected)) == 0);
            }
        }
    }
}

int main(void) {
    test_systemtime_roundtrip();
    test_filetime_known_timestamp();
    test_getsystemtimeasfiletime();
    test_system_clocks_agree();
    test_gettickcount_progresses();
    test_setfiletime_roundtrip();
    test_local_filetime_conversions();
    test_systemtime_to_local();
    test_systemtime_to_local_dst();
    test_current_time_zone();
    return 0;
}

