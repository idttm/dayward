package dayward.internal

import dayward.DaywardError
import java.time.*
import java.time.format.DateTimeFormatter
import java.util.regex.Pattern

class Instant private constructor(val epochSeconds: Long) {
    companion object {
        fun fromEpochSeconds(s: Long): Instant = Instant(s)
        fun fromDate(date: java.util.Date): Instant = Instant(date.time / 1000)

        fun now(): Instant = Instant(System.currentTimeMillis() / 1000)

        /**
         * The ONE receive grammar every implementation shares (PROTOCOL.md §6.1 rule 7):
         *
         *     YYYY-MM-DDTHH:MM:SS(.f{1,9})?(Z|[+-]HH:MM)
         *
         * ASCII digits only (`[0-9]`, never a Unicode digit class), fully anchored with `matches()`,
         * uppercase `T` and `Z` only. Year 0001-9999, month 01-12, a day that exists in that
         * month, hour 00-23, minute 00-59, second 00-59 (no leap second), offset hours 00-23
         * and minutes 00-59, and the instant after the offset within
         * 0001-01-01T00:00:00Z..9999-12-31T23:59:59Z. Integer calendar arithmetic, no
         * java.time parser. The fraction is validated and dropped, never rounded. The rejected
         * value is never echoed into the error. Pinned by `Spec/vectors/timestamps.json`.
         */
        private val ISO_RE = Pattern.compile(
            "([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})"
        )
        private const val MAX_LENGTH = 35 // 19 + "." + 9 digits + "+HH:MM"
        private const val EARLIEST_EPOCH_SECOND = -62135596800L // 0001-01-01T00:00:00Z
        private const val LATEST_EPOCH_SECOND = 253402300799L // 9999-12-31T23:59:59Z

        fun parse(text: String): Instant {
            val m = ISO_RE.matcher(text)
            if (text.length > MAX_LENGTH || !m.matches()) {
                throw DaywardError("invalid_timestamp", "not a protocol timestamp (PROTOCOL.md §6.1 rule 7)")
            }
            val year = m.group(1).toInt()
            val month = m.group(2).toInt()
            val day = m.group(3).toInt()
            val hour = m.group(4).toInt()
            val minute = m.group(5).toInt()
            val second = m.group(6).toInt()
            val zone = m.group(7)

            var offset = 0L
            if (zone != "Z") {
                val oh = zone.substring(1, 3).toInt()
                val om = zone.substring(4, 6).toInt()
                if (oh > 23 || om > 59) throw DaywardError("invalid_timestamp", "zone offset out of range")
                offset = (if (zone[0] == '-') -1L else 1L) * (oh * 3600L + om * 60L)
            }
            if (year < 1 || month < 1 || month > 12) throw DaywardError("invalid_timestamp", "date out of range")
            if (day < 1 || day > daysInMonth(year, month)) throw DaywardError("invalid_timestamp", "names a day that does not exist in that month")
            if (hour > 23 || minute > 59 || second > 59) throw DaywardError("invalid_timestamp", "time out of range")

            val epoch = daysFromCivil(year, month, day) * 86400L + hour * 3600L + minute * 60L + second - offset
            if (epoch < EARLIEST_EPOCH_SECOND || epoch > LATEST_EPOCH_SECOND) throw DaywardError("invalid_timestamp", "instant out of range")
            return Instant(epoch)
        }

        /** Days from 1970-01-01 to a proleptic Gregorian date (H. Hinnant's days_from_civil). */
        private fun daysFromCivil(year: Int, month: Int, day: Int): Long {
            val y = (if (month <= 2) year - 1 else year).toLong()
            val era = Math.floorDiv(y, 400L)
            val yoe = y - era * 400
            val mp = (if (month > 2) month - 3 else month + 9).toLong()
            val doy = (153 * mp + 2) / 5 + day - 1
            val doe = yoe * 365 + yoe / 4 - yoe / 100 + doy
            return era * 146097 + doe - 719468
        }

        private fun daysInMonth(year: Int, month: Int): Int {
            return when (month) {
                1, 3, 5, 7, 8, 10, 12 -> 31
                4, 6, 9, 11 -> 30
                2 -> if (isLeap(year)) 29 else 28
                else -> 31
            }
        }
        private fun isLeap(y: Int): Boolean = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
    }

    fun toISOString(): String {
        val dt = java.time.Instant.ofEpochSecond(epochSeconds).atOffset(ZoneOffset.UTC)
        // Locale.ROOT: some default locales format %d with non-ASCII digits.
        return String.format(java.util.Locale.ROOT, "%04d-%02d-%02dT%02d:%02d:%02dZ", dt.year, dt.monthValue, dt.dayOfMonth, dt.hour, dt.minute, dt.second)
    }

    fun equals(other: Instant): Boolean = this.epochSeconds == other.epochSeconds
    override fun equals(other: Any?): Boolean = other is Instant && epochSeconds == other.epochSeconds
    override fun hashCode(): Int = epochSeconds.hashCode()
    override fun toString(): String = toISOString()
}
