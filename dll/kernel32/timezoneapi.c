#include "timezoneapi.h"

#include "context.h"
#include "errors.h"
#include "internal.h"
#include "timeutil.h"

#include <errno.h>
#include <string.h>
#include <time.h>

BOOL WINAPI SystemTimeToFileTime(const SYSTEMTIME *lpSystemTime, LPFILETIME lpFileTime) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("SystemTimeToFileTime(%p, %p)\n", lpSystemTime, lpFileTime);
	if (!lpSystemTime || !lpFileTime) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	int64_t seconds = 0;
	uint32_t hundreds = 0;
	if (!systemTimeToUnixParts(lpSystemTime, &seconds, &hundreds)) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	FILETIME result;
	if (!unixPartsToFileTime(seconds, hundreds, &result)) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	if (fileTimeToDuration(result) >= MAX_VALID_FILETIME) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	*lpFileTime = result;
	return TRUE;
}

BOOL WINAPI FileTimeToSystemTime(const FILETIME *lpFileTime, LPSYSTEMTIME lpSystemTime) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("FileTimeToSystemTime(%p, %p)\n", lpFileTime, lpSystemTime);
	if (!lpFileTime || !lpSystemTime) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	uint64_t ticks = fileTimeToDuration(*lpFileTime);
	if (ticks >= MAX_VALID_FILETIME) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	uint64_t daysSince1601 = ticks / TICKS_PER_DAY;
	uint64_t ticksOfDay = ticks % TICKS_PER_DAY;
	uint32_t secondsOfDay = (uint32_t)(ticksOfDay / HUNDRED_NS_PER_SECOND);
	uint32_t hundredNs = (uint32_t)(ticksOfDay % HUNDRED_NS_PER_SECOND);
	int64_t daysSince1970 = (int64_t)daysSince1601 - DAYS_TO_UNIX_EPOCH;
	CivilDate date = civilFromDays(daysSince1970);
	lpSystemTime->wYear = (WORD)date.year;
	lpSystemTime->wMonth = (WORD)date.month;
	lpSystemTime->wDay = (WORD)date.day;
	lpSystemTime->wDayOfWeek = (WORD)((daysSince1601 + 1ULL) % 7ULL);
	lpSystemTime->wHour = (WORD)(secondsOfDay / 3600U);
	lpSystemTime->wMinute = (WORD)((secondsOfDay % 3600U) / 60U);
	lpSystemTime->wSecond = (WORD)(secondsOfDay % 60U);
	lpSystemTime->wMilliseconds = (WORD)(hundredNs / HUNDRED_NS_PER_MILLISECOND);
	return TRUE;
}

BOOL WINAPI FileTimeToLocalFileTime(const FILETIME *lpFileTime, LPFILETIME lpLocalFileTime) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("FileTimeToLocalFileTime(%p, %p)\n", lpFileTime, lpLocalFileTime);
	if (!lpFileTime || !lpLocalFileTime) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	int64_t seconds = 0;
	uint32_t hundreds = 0;
	if (!fileTimeToUnixParts(*lpFileTime, &seconds, &hundreds)) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	if (seconds > (int64_t)TIME_T_MAX || seconds < (int64_t)TIME_T_MIN) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	time_t unixTime = (time_t)seconds;
	struct tm localTm = {0};
#if defined(_POSIX_VERSION)
	if (!localtime_r(&unixTime, &localTm)) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
#else
	struct tm *tmp = localtime(&unixTime);
	if (!tmp) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	localTm = *tmp;
#endif
	int64_t localAsUtcSeconds = 0;
	if (!tmToUnixSeconds(&localTm, &localAsUtcSeconds)) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	int64_t offsetSeconds = localAsUtcSeconds - seconds;
	int64_t localSeconds = seconds + offsetSeconds;
	FILETIME result;
	if (!unixPartsToFileTime(localSeconds, hundreds, &result)) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	*lpLocalFileTime = result;
	return TRUE;
}

BOOL WINAPI LocalFileTimeToFileTime(const FILETIME *lpLocalFileTime, LPFILETIME lpFileTime) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("LocalFileTimeToFileTime(%p, %p)\n", lpLocalFileTime, lpFileTime);
	if (!lpLocalFileTime || !lpFileTime) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	uint64_t ticks = fileTimeToDuration(*lpLocalFileTime);
	if (ticks >= MAX_VALID_FILETIME) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	uint32_t hundredNs = (uint32_t)(ticks % HUNDRED_NS_PER_SECOND);
	uint64_t daysSince1601 = ticks / TICKS_PER_DAY;
	uint64_t ticksOfDay = ticks % TICKS_PER_DAY;
	uint32_t secondsOfDay = (uint32_t)(ticksOfDay / HUNDRED_NS_PER_SECOND);
	int64_t daysSince1970 = (int64_t)daysSince1601 - DAYS_TO_UNIX_EPOCH;
	CivilDate date = civilFromDays(daysSince1970);
	struct tm localTm = {0};
	localTm.tm_year = date.year - 1900;
	localTm.tm_mon = (int)date.month - 1;
	localTm.tm_mday = (int)date.day;
	localTm.tm_hour = (int)(secondsOfDay / 3600U);
	localTm.tm_min = (int)((secondsOfDay % 3600U) / 60U);
	localTm.tm_sec = (int)(secondsOfDay % 60U);
	localTm.tm_isdst = -1;
	struct tm tmCopy = localTm;
	errno = 0;
	time_t utcTime = mktime(&tmCopy);
	if (utcTime == (time_t)-1 && errno != 0) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	FILETIME result;
	if (!unixPartsToFileTime((int64_t)utcTime, hundredNs, &result)) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	*lpFileTime = result;
	return TRUE;
}

BOOL WINAPI DosDateTimeToFileTime(WORD wFatDate, WORD wFatTime, LPFILETIME lpFileTime) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("DosDateTimeToFileTime(%04x, %04x, %p)\n", wFatDate, wFatTime, lpFileTime);
	if (!lpFileTime) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	unsigned day = wFatDate & 0x1F;
	unsigned month = (wFatDate >> 5) & 0x0F;
	unsigned year = ((wFatDate >> 9) & 0x7F) + 1980;
	unsigned second = (wFatTime & 0x1F) * 2;
	unsigned minute = (wFatTime >> 5) & 0x3F;
	unsigned hour = (wFatTime >> 11) & 0x1F;
	if (day == 0 || month == 0 || month > 12 || day > 31 || hour > 23 || minute > 59 || second > 59) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	struct tm tmValue = {0};
	tmValue.tm_year = (int)year - 1900;
	tmValue.tm_mon = (int)month - 1;
	tmValue.tm_mday = (int)day;
	tmValue.tm_hour = (int)hour;
	tmValue.tm_min = (int)minute;
	tmValue.tm_sec = (int)second;
	tmValue.tm_isdst = -1;
	time_t localSeconds = mktime(&tmValue);
	if (localSeconds == (time_t)-1) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	uint64_t ticks = ((uint64_t)localSeconds + UNIX_TIME_ZERO / HUNDRED_NS_PER_SECOND) * 10000000ULL;
	*lpFileTime = fileTimeFromDuration(ticks);
	return TRUE;
}

BOOL WINAPI FileTimeToDosDateTime(const FILETIME *lpFileTime, LPWORD lpFatDate, LPWORD lpFatTime) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("FileTimeToDosDateTime(%p, %p, %p)\n", lpFileTime, lpFatDate, lpFatTime);
	if (!lpFileTime || !lpFatDate || !lpFatTime) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	uint64_t ticks = fileTimeToDuration(*lpFileTime);
	if (ticks < UNIX_TIME_ZERO) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	time_t utcSeconds = (time_t)((ticks / 10000000ULL) - (UNIX_TIME_ZERO / HUNDRED_NS_PER_SECOND));
	struct tm tmValue = {0};
	if (!localtime_r(&utcSeconds, &tmValue)) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	int year = tmValue.tm_year + 1900;
	if (year < 1980 || year > 2107) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	*lpFatDate = (WORD)(((year - 1980) << 9) | ((tmValue.tm_mon + 1) << 5) | tmValue.tm_mday);
	*lpFatTime = (WORD)(((tmValue.tm_hour & 0x1F) << 11) | ((tmValue.tm_min & 0x3F) << 5) |
						((tmValue.tm_sec / 2) & 0x1F));
	return TRUE;
}

// Converts a transition date to seconds and 100 ns units of wall-clock time. A zero wYear means a yearly rule: wDay
// is then the occurrence of wDayOfWeek in the month, and 5 selects the last one.
static bool transitionToUnixParts(const SYSTEMTIME *rule, int year, int64_t *secondsOut, uint32_t *hundredsOut) {
	SYSTEMTIME date = *rule;
	if (rule->wYear == 0) {
		if (rule->wMonth < 1 || rule->wMonth > 12 || rule->wDay < 1 || rule->wDay > 5 || rule->wDayOfWeek > 6) {
			return false;
		}
		// 1970-01-01 was a Thursday; the offset keeps the operand positive for dates since 1601.
		int64_t firstDay = daysFromCivil(year, rule->wMonth, 1);
		unsigned firstDayOfWeek = (unsigned)((firstDay + DAYS_TO_UNIX_EPOCH + 1) % 7);
		unsigned day = 1 + (rule->wDayOfWeek + 7U - firstDayOfWeek) % 7U + (rule->wDay - 1U) * 7U;
		if (day > daysInMonth(year, rule->wMonth)) {
			day -= 7;
		}
		date.wYear = (WORD)year;
		date.wDay = (WORD)day;
	}
	return systemTimeToUnixParts(&date, secondsOut, hundredsOut);
}

// Returns the offset in minutes (UTC = local time + bias) that the zone uses at a UTC time.
static bool zoneBiasAt(const TIME_ZONE_INFORMATION *zone, int64_t seconds, uint32_t hundreds, int64_t *biasOut) {
	// Without transition dates, StandardBias and DaylightBias are ignored.
	if (zone->DaylightDate.wMonth == 0) {
		*biasOut = zone->Bias;
		return true;
	}
	int64_t standardBias = (int64_t)zone->Bias + zone->StandardBias;
	int64_t daylightBias = (int64_t)zone->Bias + zone->DaylightBias;
	int64_t standardSeconds = seconds - standardBias * 60;
	int64_t standardDay = standardSeconds / SECONDS_PER_DAY - (standardSeconds % SECONDS_PER_DAY < 0 ? 1 : 0);
	int year = civilFromDays(standardDay).year;
	if (year < 1601) {
		year = 1601;
	}

	int64_t daylightStart = 0;
	int64_t standardStart = 0;
	uint32_t daylightHundreds = 0;
	uint32_t standardHundreds = 0;
	if (!transitionToUnixParts(&zone->DaylightDate, year, &daylightStart, &daylightHundreds) ||
		!transitionToUnixParts(&zone->StandardDate, year, &standardStart, &standardHundreds)) {
		return false;
	}
	// Each date is given in the local time that is in effect just before the transition.
	daylightStart += standardBias * 60;
	standardStart += daylightBias * 60;

	bool afterDaylightStart =
		seconds > daylightStart || (seconds == daylightStart && hundreds >= daylightHundreds);
	bool beforeStandardStart =
		seconds < standardStart || (seconds == standardStart && hundreds < standardHundreds);
	// In the southern hemisphere daylight time spans the new year.
	bool isDaylight = daylightStart < standardStart ? afterDaylightStart && beforeStandardStart
													: afterDaylightStart || beforeStandardStart;
	*biasOut = isDaylight ? daylightBias : standardBias;
	return true;
}

BOOL WINAPI SystemTimeToTzSpecificLocalTime(const TIME_ZONE_INFORMATION *lpTimeZoneInformation,
											const SYSTEMTIME *lpUniversalTime, LPSYSTEMTIME lpLocalTime) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("SystemTimeToTzSpecificLocalTime(%p, %p, %p)\n", lpTimeZoneInformation, lpUniversalTime, lpLocalTime);
	if (!lpUniversalTime || !lpLocalTime) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	FILETIME universalFileTime;
	if (!SystemTimeToFileTime(lpUniversalTime, &universalFileTime)) {
		return FALSE;
	}
	FILETIME localFileTime;
	if (!lpTimeZoneInformation) {
		if (!FileTimeToLocalFileTime(&universalFileTime, &localFileTime)) {
			return FALSE;
		}
		return FileTimeToSystemTime(&localFileTime, lpLocalTime);
	}
	int64_t seconds = 0;
	uint32_t hundreds = 0;
	if (!fileTimeToUnixParts(universalFileTime, &seconds, &hundreds)) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	int64_t bias = 0;
	if (!zoneBiasAt(lpTimeZoneInformation, seconds, hundreds, &bias)) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	int64_t localSeconds = seconds - bias * 60;
	if (!unixPartsToFileTime(localSeconds, hundreds, &localFileTime)) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	return FileTimeToSystemTime(&localFileTime, lpLocalTime);
}

typedef struct HostTransition {
	int64_t utcSeconds;
	int64_t offsetBefore;
	int64_t offsetAfter;
} HostTransition;

typedef struct HostZoneYear {
	int year;
	HostTransition toDaylight;
	HostTransition toStandard;
} HostZoneYear;

// Seconds to add to UTC to get the host's local time. Also reports which tzname entry applies.
static int64_t hostOffsetAt(int64_t seconds, int *nameIndexOut) {
	time_t unixTime = (time_t)seconds;
	struct tm localTm = {0};
	int64_t localSeconds = seconds;
	if (localtime_r(&unixTime, &localTm)) {
		tmToUnixSeconds(&localTm, &localSeconds);
	}
	if (nameIndexOut) {
		*nameIndexOut = localTm.tm_isdst > 0 ? 1 : 0;
	}
	return localSeconds - seconds;
}

// Finds the transitions of a year in which the host zone changes its offset once and changes it back. The larger
// offset counts as daylight time: tm_isdst is no guide, because Dublin has it set in winter.
static bool findHostTransitions(int year, HostZoneYear *out) {
	const int64_t step = 7 * SECONDS_PER_DAY;
	const int64_t end = daysFromCivil(year + 1, 1, 1) * SECONDS_PER_DAY;
	int64_t time = daysFromCivil(year, 1, 1) * SECONDS_PER_DAY;
	int64_t offset = hostOffsetAt(time, NULL);
	HostTransition found[2] = {{0}};
	unsigned count = 0;
	while (time < end) {
		int64_t next = time + step < end ? time + step : end;
		int64_t nextOffset = hostOffsetAt(next, NULL);
		if (nextOffset != offset) {
			if (count == 2) {
				return false;
			}
			int64_t before = time;
			int64_t after = next;
			while (after - before > 1) {
				int64_t middle = before + (after - before) / 2;
				if (hostOffsetAt(middle, NULL) == offset) {
					before = middle;
				} else {
					after = middle;
				}
			}
			found[count++] = (HostTransition){after, offset, nextOffset};
		}
		time = next;
		offset = nextOffset;
	}
	if (count != 2 || found[0].offsetBefore != found[1].offsetAfter) {
		return false;
	}
	bool daylightFirst = found[0].offsetAfter > found[0].offsetBefore;
	out->year = year;
	out->toDaylight = found[daylightFirst ? 0 : 1];
	out->toStandard = found[daylightFirst ? 1 : 0];
	return true;
}

// Describes a transition as a yearly rule. A transition at midnight can also be written as the last millisecond of
// the previous day, as Windows does for zones that change "at 24:00".
static SYSTEMTIME makeTransitionRule(const HostTransition *transition, bool lastInMonth, bool endOfDay) {
	int64_t localSeconds = transition->utcSeconds + transition->offsetBefore - (endOfDay ? 1 : 0);
	int64_t days = localSeconds / SECONDS_PER_DAY;
	unsigned secondsOfDay = (unsigned)(localSeconds % SECONDS_PER_DAY);
	CivilDate date = civilFromDays(days);
	SYSTEMTIME rule = {0};
	rule.wMonth = (WORD)date.month;
	rule.wDayOfWeek = (WORD)((days + DAYS_TO_UNIX_EPOCH + 1) % 7);
	rule.wDay = (WORD)(lastInMonth ? 5 : (date.day - 1) / 7 + 1);
	rule.wHour = (WORD)(secondsOfDay / 3600);
	rule.wMinute = (WORD)(secondsOfDay % 3600 / 60);
	rule.wSecond = (WORD)(secondsOfDay % 60);
	rule.wMilliseconds = endOfDay ? 999 : 0;
	return rule;
}

// One date fits several rules, such as "fourth Sunday" and "last Sunday". Takes the one that predicts the most of
// the given years; all of them are right for the first year.
static SYSTEMTIME chooseTransitionRule(const HostZoneYear *years, unsigned yearCount, bool toDaylight) {
	SYSTEMTIME best = {0};
	unsigned bestMatches = 0;
	for (unsigned variant = 0; variant < 4; ++variant) {
		bool lastInMonth = (variant & 1) == 0;
		bool endOfDay = (variant & 2) != 0;
		SYSTEMTIME rule =
			makeTransitionRule(toDaylight ? &years[0].toDaylight : &years[0].toStandard, lastInMonth, endOfDay);
		unsigned matches = 0;
		for (unsigned i = 0; i < yearCount; ++i) {
			const HostTransition *transition = toDaylight ? &years[i].toDaylight : &years[i].toStandard;
			int64_t expected = transition->utcSeconds + transition->offsetBefore - (endOfDay ? 1 : 0);
			int64_t seconds = 0;
			uint32_t hundreds = 0;
			if (transitionToUnixParts(&rule, years[i].year, &seconds, &hundreds) && seconds == expected) {
				++matches;
			} else if (i == 0) {
				break;
			}
		}
		if (matches > bestMatches) {
			best = rule;
			bestMatches = matches;
		}
	}
	return best;
}

static void copyTimeZoneName(WCHAR *dest, const char *src) {
	if (!src) {
		dest[0] = 0;
		return;
	}
	for (size_t i = 0; i < 31 && src[i]; ++i) {
		dest[i] = (unsigned char)src[i];
		dest[i + 1] = 0;
	}
}

DWORD WINAPI GetTimeZoneInformation(LPTIME_ZONE_INFORMATION lpTimeZoneInformation) {
	HOST_CONTEXT_GUARD();
	DEBUG_LOG("GetTimeZoneInformation(%p)\n", lpTimeZoneInformation);
	if (!lpTimeZoneInformation) {
		kernel32_setLastError(ERROR_INVALID_PARAMETER);
		return TIME_ZONE_ID_INVALID;
	}
	memset(lpTimeZoneInformation, 0, sizeof(*lpTimeZoneInformation));
	tzset();
	int64_t now = (int64_t)time(NULL);
	int nameIndex = 0;
	int64_t offset = hostOffsetAt(now, &nameIndex);
	int64_t localDay = (now + offset) / SECONDS_PER_DAY;
	int year = civilFromDays(localDay).year;

	// The following years show which yearly rule the transitions of this year belong to.
	HostZoneYear years[7];
	if (!findHostTransitions(year, &years[0])) {
		lpTimeZoneInformation->Bias = (LONG)(-offset / 60);
		copyTimeZoneName(lpTimeZoneInformation->StandardName, tzname[nameIndex]);
		copyTimeZoneName(lpTimeZoneInformation->DaylightName, tzname[nameIndex]);
		return TIME_ZONE_ID_UNKNOWN;
	}
	unsigned yearCount = 1;
	for (int i = 1; i < 7; ++i) {
		if (findHostTransitions(year + i, &years[yearCount])) {
			++yearCount;
		}
	}

	int64_t standardOffset = years[0].toDaylight.offsetBefore;
	int64_t daylightOffset = years[0].toDaylight.offsetAfter;
	lpTimeZoneInformation->Bias = (LONG)(-standardOffset / 60);
	lpTimeZoneInformation->DaylightBias = (LONG)((standardOffset - daylightOffset) / 60);
	lpTimeZoneInformation->DaylightDate = chooseTransitionRule(years, yearCount, true);
	lpTimeZoneInformation->StandardDate = chooseTransitionRule(years, yearCount, false);
	int daylightNameIndex = 0;
	int standardNameIndex = 0;
	hostOffsetAt(years[0].toDaylight.utcSeconds, &daylightNameIndex);
	hostOffsetAt(years[0].toStandard.utcSeconds, &standardNameIndex);
	copyTimeZoneName(lpTimeZoneInformation->StandardName, tzname[standardNameIndex]);
	copyTimeZoneName(lpTimeZoneInformation->DaylightName, tzname[daylightNameIndex]);
	return offset == daylightOffset ? TIME_ZONE_ID_DAYLIGHT : TIME_ZONE_ID_STANDARD;
}
