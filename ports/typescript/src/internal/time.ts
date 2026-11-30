import { fail } from '../errors.ts';

/**
 * A protocol timestamp: a whole number of seconds since the Unix epoch.
 *
 * Whole seconds is not a formatting preference. Values are floored at construction AND at
 * decode (PROTOCOL.md §6.1 rules 5–6) so that two timestamps which encode to the same
 * string also compare equal in memory — a signing layer cannot tolerate the alternative.
 * `Date` is deliberately not the currency of this API: it carries milliseconds that would
 * silently survive a round trip.
 */
export class Instant {
  readonly epochSeconds: number;

  private constructor(epochSeconds: number) {
    this.epochSeconds = epochSeconds;
  }

  static fromEpochSeconds(seconds: number): Instant {
    if (!Number.isFinite(seconds)) fail('invalid_timestamp', 'not a finite number of seconds');
    return new Instant(Math.floor(seconds));
  }

  static fromDate(date: Date): Instant {
    const ms = date.getTime();
    if (!Number.isFinite(ms)) fail('invalid_timestamp', 'invalid Date');
    return new Instant(Math.floor(ms / 1000));
  }

  static now(): Instant {
    return new Instant(Math.floor(Date.now() / 1000));
  }

  /**
   * The ONE receive grammar every implementation shares (PROTOCOL.md §6.1 rule 7):
   *
   *     YYYY-MM-DDTHH:MM:SS(.f{1,9})?(Z|[+-]HH:MM)
   *
   * ASCII digits only, fully anchored, uppercase `T` and `Z` only. Year 0001–9999, month
   * 01–12, a day that exists in that month (never rolled: `Date.UTC(2026, 1, 31)` silently
   * returns March 3rd, which is how this port once disagreed with Go and Python), hour 00–23,
   * minute 00–59, second 00–59 (no leap second: the specification names none), offset hours
   * 00–23 and minutes 00–59, and the instant after the offset inside
   * 0001-01-01T00:00:00Z … 9999-12-31T23:59:59Z. Computed with integer calendar arithmetic,
   * not `Date.UTC`. The fraction is validated and dropped, never rounded. The rejected value
   * is never echoed into the error. Pinned by `Spec/vectors/timestamps.json`.
   */
  static parse(text: string): Instant {
    const m = typeof text === 'string' && text.length <= MAX_TIMESTAMP_LENGTH ? ISO_8601.exec(text) : null;
    if (m === null) fail('invalid_timestamp', 'not a protocol timestamp (PROTOCOL.md §6.1 rule 7)');

    const [, y, mo, d, h, mi, s, zone] = m as unknown as string[];
    const year = Number(y);
    const month = Number(mo);
    const day = Number(d);
    const hour = Number(h);
    const minute = Number(mi);
    const second = Number(s);

    let offset = 0;
    if (zone !== 'Z') {
      const oh = Number(zone!.slice(1, 3));
      const om = Number(zone!.slice(4, 6));
      if (oh > 23 || om > 59) fail('invalid_timestamp', 'zone offset out of range');
      offset = (zone!.startsWith('-') ? -1 : 1) * (oh * 3600 + om * 60);
    }
    if (year < 1 || month < 1 || month > 12) fail('invalid_timestamp', 'date out of range');
    if (day < 1 || day > daysInMonth(year, month)) {
      fail('invalid_timestamp', 'names a day that does not exist in that month');
    }
    if (hour > 23 || minute > 59 || second > 59) fail('invalid_timestamp', 'time out of range');

    const epoch = daysFromCivil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second - offset;
    if (epoch < EARLIEST_EPOCH_SECOND || epoch > LATEST_EPOCH_SECOND) fail('invalid_timestamp', 'instant out of range');
    return new Instant(epoch);
  }

  /** The one legal spelling on the wire: UTC, `Z`, whole seconds. */
  toISOString(): string {
    const d = new Date(this.epochSeconds * 1000);
    const p2 = (n: number): string => String(n).padStart(2, '0');
    return (
      `${String(d.getUTCFullYear()).padStart(4, '0')}-${p2(d.getUTCMonth() + 1)}-${p2(d.getUTCDate())}` +
      `T${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}:${p2(d.getUTCSeconds())}Z`
    );
  }

  toDate(): Date {
    return new Date(this.epochSeconds * 1000);
  }

  equals(other: Instant): boolean {
    return this.epochSeconds === other.epochSeconds;
  }
}

// No `m` flag, so `$` is the true end of input (no trailing-newline exception), and `[0-9]`
// rather than `\d` keeps the digits ASCII whatever flags a later edit adds.
const ISO_8601 =
  /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})$/;
const MAX_TIMESTAMP_LENGTH = 35; // 19 + "." + 9 digits + "+HH:MM"
const EARLIEST_EPOCH_SECOND = -62135596800; // 0001-01-01T00:00:00Z
const LATEST_EPOCH_SECOND = 253402300799; // 9999-12-31T23:59:59Z

/** Days from 1970-01-01 to a proleptic Gregorian date (H. Hinnant's days_from_civil). */
function daysFromCivil(year: number, month: number, day: number): number {
  const y = month <= 2 ? year - 1 : year;
  const era = Math.floor(y / 400);
  const yoe = y - era * 400;
  const mp = month > 2 ? month - 3 : month + 9;
  const doy = Math.floor((153 * mp + 2) / 5) + day - 1;
  const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
  return era * 146097 + doe - 719468;
}

/** Days in a proleptic Gregorian month — the calendar ISO-8601 means by these digits. */
function daysInMonth(year: number, month: number): number {
  if (month === 2) {
    const isLeap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
    return isLeap ? 29 : 28;
  }
  return month === 4 || month === 6 || month === 9 || month === 11 ? 30 : 31;
}
