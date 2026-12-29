use crate::system::config::write_secret_config_atomic;
use crate::system::identity::unix_now;
use crate::system::tasks::TaskRunRequest;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use webergency_stack_core::codec::{ConfigValue, FromJson, ToJson};

static SCHED_SEQ: AtomicU64 = AtomicU64::new(1);
static TZ_CACHE: OnceLock<Mutex<HashMap<String, ParsedTimezone>>> = OnceLock::new();
const MAX_TZ_NAME_LEN: usize = 64;
const MAX_TZIF_BYTES: u64 = 1024 * 1024;
const MAX_FIXED_OFFSET_SECS: i32 = 14 * 3600;
const ZONEINFO_ROOT: &str = "/usr/share/zoneinfo";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OverlapPolicy {
    #[default]
    Skip,
    Queue,
    CancelPrevious,
}

impl OverlapPolicy {
    pub fn as_str(&self) -> &'static str {
        match self {
            OverlapPolicy::Skip => "skip",
            OverlapPolicy::Queue => "queue",
            OverlapPolicy::CancelPrevious => "cancel_previous",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "skip" => Ok(OverlapPolicy::Skip),
            "queue" | "allow" => Ok(OverlapPolicy::Queue),
            "cancel_previous" | "cancel" | "replace" => Ok(OverlapPolicy::CancelPrevious),
            other => Err(format!(
                "Invalid overlap policy '{}': expected skip, queue, or cancel_previous",
                other
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronSchedule {
    pub minutes: Vec<bool>, // 0..=59
    pub hours: Vec<bool>,   // 0..=23
    pub doms: Vec<bool>,    // 1..=31 (index 0 unused)
    pub months: Vec<bool>,  // 1..=12 (index 0 unused)
    pub dows: Vec<bool>,    // 0..=6 (0 = Sunday)
    pub dom_wildcard: bool,
    pub dow_wildcard: bool,
}

fn parse_cron_field(field: &str, min: usize, max: usize, is_dow: bool) -> Result<(Vec<bool>, bool), String> {
    let f = field.trim();
    if f.is_empty() {
        return Err("Empty cron field".to_string());
    }
    let mut allowed = vec![false; max + 1];
    let is_wild = f == "*";
    for part in f.split(',') {
        let p = part.trim();
        let (range_str, step) = if let Some((r, s)) = p.split_once('/') {
            let step_val = s
                .trim()
                .parse::<usize>()
                .map_err(|_| format!("Invalid cron step '{}'", s))?;
            if step_val == 0 {
                return Err("Cron step cannot be 0".to_string());
            }
            (r.trim(), step_val)
        } else {
            (p, 1usize)
        };

        let (start, end) = if range_str == "*" {
            (min, max)
        } else if let Some((a, b)) = range_str.split_once('-') {
            let s = a
                .trim()
                .parse::<usize>()
                .map_err(|_| format!("Invalid cron range start '{}'", a))?;
            let e = b
                .trim()
                .parse::<usize>()
                .map_err(|_| format!("Invalid cron range end '{}'", b))?;
            let range_max = if is_dow { 7 } else { max };
            if s < min || e > range_max || s > e {
                return Err(format!(
                    "Cron range '{}' out of bounds [{}, {}]",
                    range_str, min, range_max
                ));
            }
            (s, e)
        } else {
            let mut v = range_str
                .parse::<usize>()
                .map_err(|_| format!("Invalid cron value '{}'", range_str))?;
            if is_dow && v == 7 {
                v = 0;
            }
            if v < min || v > max {
                return Err(format!("Cron value {} out of bounds [{}, {}]", v, min, max));
            }
            if p.contains('/') {
                (v, max)
            } else {
                (v, v)
            }
        };

        let mut i = start;
        while i <= end {
            // Expand raw s..=e first, then map Sunday=7 -> 0 so ranges like 5-7 and 0-7 work.
            let idx = if is_dow && i == 7 { 0 } else { i };
            allowed[idx] = true;
            i += step;
        }
    }
    Ok((allowed, is_wild))
}

pub fn parse_cron(expr: &str) -> Result<CronSchedule, String> {
    let trimmed = expr.trim();
    let expanded = match trimmed.to_ascii_lowercase().as_str() {
        "@hourly" => "0 * * * *",
        "@daily" | "@midnight" => "0 0 * * *",
        "@weekly" => "0 0 * * 0",
        "@monthly" => "0 0 1 * *",
        "@every_1m" => "* * * * *",
        "@every_5m" => "*/5 * * * *",
        "@every_15m" => "*/15 * * * *",
        "@every_30m" => "*/30 * * * *",
        _ => trimmed,
    };
    let fields: Vec<&str> = expanded.split_whitespace().collect();
    if fields.len() != 5 {
        return Err(format!(
            "Invalid cron expression '{}': expected 5 fields (min hour dom month dow) or @macro",
            expr
        ));
    }
    let (minutes, _) = parse_cron_field(fields[0], 0, 59, false)?;
    let (hours, _) = parse_cron_field(fields[1], 0, 23, false)?;
    let (doms, dom_wildcard) = parse_cron_field(fields[2], 1, 31, false)?;
    let (months, _) = parse_cron_field(fields[3], 1, 12, false)?;
    let (dows, dow_wildcard) = parse_cron_field(fields[4], 0, 6, true)?;

    Ok(CronSchedule {
        minutes,
        hours,
        doms,
        months,
        dows,
        dom_wildcard,
        dow_wildcard,
    })
}

/// Howard Hinnant's civil-from-days algorithm (UTC).
/// Returns `(year, month 1..=12, day 1..=31, dow 0..=6 where 0=Sunday)`.
fn civil_from_days(z_input: i64) -> (i64, usize, usize, usize) {
    let dow = ((z_input + 4).rem_euclid(7)) as usize;
    let z = z_input + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as usize, d as usize, dow)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: usize) -> usize {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 30,
    }
}

/// Howard Hinnant's days-from-civil algorithm (inverse of `civil_from_days`).
fn days_from_civil(year: i64, month: usize, day: usize) -> i64 {
    let m = month as i64;
    let y = if m <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64; // [0, 399]
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64; // [0, 11]
    let doy = (153 * mp + 2) / 5 + (day as u64) - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146097 + (doe as i64) - 719468
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PosixDateRule {
    /// `Jn`: 1..=365, ignoring Feb 29.
    JulianNoLeap(u16),
    /// `n`: 0..=365, counting Feb 29 in leap years.
    JulianZeroBased(u16),
    /// `Mm.w.d`: month 1..=12, week 1..=5 (5 = last), dow 0..=6 (0 = Sunday).
    MonthWeekDay { month: u8, week: u8, dow: u8 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PosixTransitionRule {
    date: PosixDateRule,
    /// Local wall-clock time in seconds (may be negative or >= 86400 in TZif v3).
    time_secs: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PosixTz {
    /// Standard time offset east of UTC in seconds (ISO sign: UTC+1 = +3600).
    std_utoff_secs: i32,
    /// Optional DST offset + start/end transition rules.
    dst: Option<(i32, PosixTransitionRule, PosixTransitionRule)>,
}

#[derive(Debug, Clone)]
enum ParsedTimezone {
    Fixed(i32),
    Tzif {
        /// Sorted `(transition_unix_secs, utoff_east_secs)`.
        transitions: Vec<(i64, i32)>,
        /// Offset used for timestamps strictly before the first transition.
        initial_utoff: i32,
        /// Optional POSIX TZ rule for timestamps >= last transition (or when transitions empty).
        posix_footer: Option<PosixTz>,
    },
}

impl ParsedTimezone {
    fn offset_at(&self, unix_secs: i64) -> i32 {
        match self {
            ParsedTimezone::Fixed(off) => *off,
            ParsedTimezone::Tzif {
                transitions,
                initial_utoff,
                posix_footer,
            } => {
                if let Some(&(last_ts, last_off)) = transitions.last() {
                    if unix_secs >= last_ts {
                        if let Some(posix) = posix_footer {
                            return posix.offset_at(unix_secs);
                        }
                        return last_off;
                    }
                    let idx = transitions.partition_point(|&(t, _)| t <= unix_secs);
                    if idx == 0 {
                        *initial_utoff
                    } else {
                        transitions[idx - 1].1
                    }
                } else if let Some(posix) = posix_footer {
                    posix.offset_at(unix_secs)
                } else {
                    *initial_utoff
                }
            }
        }
    }
}

impl PosixTransitionRule {
    fn resolve_utc(&self, year: i64, current_utoff_secs: i32) -> i64 {
        let day_of_year_start = match self.date {
            PosixDateRule::JulianNoLeap(n) => {
                let base = days_from_civil(year, 1, 1);
                let mut offset = (n as i64) - 1;
                if n >= 60 && is_leap_year(year) {
                    offset += 1;
                }
                base + offset
            }
            PosixDateRule::JulianZeroBased(n) => days_from_civil(year, 1, 1) + (n as i64),
            PosixDateRule::MonthWeekDay { month, week, dow } => {
                let m = month as usize;
                let first_days = days_from_civil(year, m, 1);
                let first_dow = (first_days + 4).rem_euclid(7) as usize;
                let first_match_dom = 1 + ((dow as usize) + 7 - first_dow) % 7;
                let mut dom = first_match_dom + ((week as usize) - 1) * 7;
                let dim = days_in_month(year, m);
                if dom > dim {
                    dom -= 7;
                }
                days_from_civil(year, m, dom)
            }
        };
        day_of_year_start * 86400 + self.time_secs - (current_utoff_secs as i64)
    }
}

impl PosixTz {
    fn offset_at(&self, unix_secs: i64) -> i32 {
        let Some((dst_off, start_rule, end_rule)) = self.dst else {
            return self.std_utoff_secs;
        };
        let (year, _, _, _) = civil_from_days(unix_secs.div_euclid(86400));
        // Gather transitions for surrounding years so Southern Hemisphere & UTC midnight crossings
        // near Dec 31 / Jan 1 are handled uniformly.
        let mut events = [
            (start_rule.resolve_utc(year - 1, self.std_utoff_secs), dst_off),
            (end_rule.resolve_utc(year - 1, dst_off), self.std_utoff_secs),
            (start_rule.resolve_utc(year, self.std_utoff_secs), dst_off),
            (end_rule.resolve_utc(year, dst_off), self.std_utoff_secs),
            (start_rule.resolve_utc(year + 1, self.std_utoff_secs), dst_off),
            (end_rule.resolve_utc(year + 1, dst_off), self.std_utoff_secs),
        ];
        events.sort_by_key(|&(t, _)| t);
        let mut current = self.std_utoff_secs;
        for (t, off) in events {
            if t <= unix_secs {
                current = off;
            } else {
                break;
            }
        }
        current
    }
}

fn parse_posix_name(input: &str) -> Result<(&str, &str), String> {
    if let Some(rest) = input.strip_prefix('<') {
        let Some(end) = rest.find('>') else {
            return Err("Unterminated quoted timezone abbreviation in POSIX TZ".to_string());
        };
        let name = &rest[..end];
        if name.len() < 3
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-')
        {
            return Err("Invalid quoted timezone abbreviation in POSIX TZ".to_string());
        }
        Ok((name, &rest[end + 1..]))
    } else {
        let len = input
            .bytes()
            .take_while(|b| b.is_ascii_alphabetic())
            .count();
        if len < 3 {
            return Err("Invalid timezone abbreviation in POSIX TZ".to_string());
        }
        Ok((&input[..len], &input[len..]))
    }
}

fn parse_posix_signed_hms(input: &str, max_hours: i64) -> Result<(i64, &str), String> {
    let (sign, rest) = if let Some(r) = input.strip_prefix('-') {
        (-1i64, r)
    } else if let Some(r) = input.strip_prefix('+') {
        (1i64, r)
    } else {
        (1i64, input)
    };
    let h_len = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
    if h_len == 0 || h_len > 3 {
        return Err("Invalid hour component in POSIX TZ offset/time".to_string());
    }
    let hours: i64 = rest[..h_len]
        .parse()
        .map_err(|_| "Invalid hour value in POSIX TZ".to_string())?;
    if hours > max_hours {
        return Err("Hour value out of bounds in POSIX TZ".to_string());
    }
    let mut rem = &rest[h_len..];
    let mut minutes: i64 = 0;
    let mut seconds: i64 = 0;
    if let Some(after_colon) = rem.strip_prefix(':') {
        if after_colon.len() < 2
            || !after_colon.as_bytes()[0].is_ascii_digit()
            || !after_colon.as_bytes()[1].is_ascii_digit()
        {
            return Err("Invalid minute component in POSIX TZ".to_string());
        }
        minutes = after_colon[..2]
            .parse()
            .map_err(|_| "Invalid minute value in POSIX TZ".to_string())?;
        if minutes > 59 {
            return Err("Minute value out of bounds in POSIX TZ".to_string());
        }
        rem = &after_colon[2..];
        if let Some(after_sec_colon) = rem.strip_prefix(':') {
            if after_sec_colon.len() < 2
                || !after_sec_colon.as_bytes()[0].is_ascii_digit()
                || !after_sec_colon.as_bytes()[1].is_ascii_digit()
            {
                return Err("Invalid second component in POSIX TZ".to_string());
            }
            seconds = after_sec_colon[..2]
                .parse()
                .map_err(|_| "Invalid second value in POSIX TZ".to_string())?;
            if seconds > 59 {
                return Err("Second value out of bounds in POSIX TZ".to_string());
            }
            rem = &after_sec_colon[2..];
        }
    }
    Ok((sign * (hours * 3600 + minutes * 60 + seconds), rem))
}

fn parse_uint_prefix(input: &str) -> Result<(u32, &str), String> {
    let len = input.bytes().take_while(|b| b.is_ascii_digit()).count();
    if len == 0 {
        return Err("Expected integer in POSIX TZ rule".to_string());
    }
    let val: u32 = input[..len]
        .parse()
        .map_err(|_| "Invalid integer in POSIX TZ rule".to_string())?;
    Ok((val, &input[len..]))
}

fn parse_posix_rule(input: &str) -> Result<(PosixTransitionRule, &str), String> {
    let (date, mut rem) = if let Some(after_j) = input.strip_prefix('J') {
        let (n, r) = parse_uint_prefix(after_j)?;
        if !(1..=365).contains(&n) {
            return Err(format!("POSIX TZ Jn value {} out of range 1..=365", n));
        }
        (PosixDateRule::JulianNoLeap(n as u16), r)
    } else if let Some(after_m) = input.strip_prefix('M') {
        let (month, r) = parse_uint_prefix(after_m)?;
        let r = r
            .strip_prefix('.')
            .ok_or_else(|| "Expected '.' after month in POSIX TZ Mm.w.d rule".to_string())?;
        let (week, r) = parse_uint_prefix(r)?;
        let r = r
            .strip_prefix('.')
            .ok_or_else(|| "Expected '.' after week in POSIX TZ Mm.w.d rule".to_string())?;
        let (dow, r) = parse_uint_prefix(r)?;
        if !(1..=12).contains(&month) || !(1..=5).contains(&week) || dow > 6 {
            return Err("POSIX TZ Mm.w.d value out of bounds".to_string());
        }
        (
            PosixDateRule::MonthWeekDay {
                month: month as u8,
                week: week as u8,
                dow: dow as u8,
            },
            r,
        )
    } else {
        let (n, r) = parse_uint_prefix(input)?;
        if n > 365 {
            return Err(format!("POSIX TZ day {} out of range 0..=365", n));
        }
        (PosixDateRule::JulianZeroBased(n as u16), r)
    };

    let time_secs = if let Some(after_slash) = rem.strip_prefix('/') {
        let (secs, r) = parse_posix_signed_hms(after_slash, 167)?;
        rem = r;
        secs
    } else {
        2 * 3600 // POSIX default transition time is 02:00:00
    };

    Ok((PosixTransitionRule { date, time_secs }, rem))
}

fn parse_posix_tz(raw: &str) -> Result<PosixTz, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("Empty POSIX TZ string".to_string());
    }
    let (_, rem) = parse_posix_name(s)?;
    // POSIX TZ offset is west-positive (UTC = local + offset), so negate for east-positive utoff.
    let (std_posix_offset, rem) = parse_posix_signed_hms(rem, 24)?;
    let std_utoff_secs = i32::try_from(-std_posix_offset)
        .map_err(|_| "POSIX TZ std offset out of range".to_string())?;
    if rem.is_empty() {
        return Ok(PosixTz {
            std_utoff_secs,
            dst: None,
        });
    }

    let (_, rem) = parse_posix_name(rem)?;
    let (dst_utoff_secs, rem) = if rem.is_empty() || rem.starts_with(',') {
        // Default DST offset is 1 hour ahead of STD (i.e. std_utoff + 3600).
        (std_utoff_secs.saturating_add(3600), rem)
    } else {
        let (dst_posix_offset, r) = parse_posix_signed_hms(rem, 24)?;
        let off = i32::try_from(-dst_posix_offset)
            .map_err(|_| "POSIX TZ DST offset out of range".to_string())?;
        (off, r)
    };

    let rem = rem
        .strip_prefix(',')
        .ok_or_else(|| "POSIX TZ DST section missing transition rules".to_string())?;
    let (start_rule, rem) = parse_posix_rule(rem)?;
    let rem = rem
        .strip_prefix(',')
        .ok_or_else(|| "POSIX TZ DST section missing end transition rule".to_string())?;
    let (end_rule, rem) = parse_posix_rule(rem)?;
    if !rem.is_empty() {
        return Err(format!("Unexpected trailing data '{}' in POSIX TZ string", rem));
    }

    Ok(PosixTz {
        std_utoff_secs,
        dst: Some((dst_utoff_secs, start_rule, end_rule)),
    })
}

fn read_be_u32(bytes: &[u8], offset: usize) -> Result<u32, String> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| "Truncated TZif data (u32)".to_string())?;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_be_i32(bytes: &[u8], offset: usize) -> Result<i32, String> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| "Truncated TZif data (i32)".to_string())?;
    Ok(i32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_be_i64(bytes: &[u8], offset: usize) -> Result<i64, String> {
    let slice = bytes
        .get(offset..offset + 8)
        .ok_or_else(|| "Truncated TZif data (i64)".to_string())?;
    Ok(i64::from_be_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

#[derive(Clone, Copy)]
struct TzifHeader {
    version: u8,
    isutcnt: usize,
    isstdcnt: usize,
    leapcnt: usize,
    timecnt: usize,
    typecnt: usize,
    charcnt: usize,
}

fn parse_tzif_header(bytes: &[u8], start: usize) -> Result<TzifHeader, String> {
    let end = start
        .checked_add(44)
        .ok_or_else(|| "TZif header offset overflow".to_string())?;
    let hdr = bytes
        .get(start..end)
        .ok_or_else(|| "Truncated TZif header".to_string())?;
    if &hdr[0..4] != b"TZif" {
        return Err("Invalid TZif magic header".to_string());
    }
    let version = hdr[4];
    if !matches!(version, 0 | b'2' | b'3' | b'4') {
        return Err(format!("Unsupported TZif version byte {}", version));
    }
    let isutcnt = read_be_u32(hdr, 20)? as usize;
    let isstdcnt = read_be_u32(hdr, 24)? as usize;
    let leapcnt = read_be_u32(hdr, 28)? as usize;
    let timecnt = read_be_u32(hdr, 32)? as usize;
    let typecnt = read_be_u32(hdr, 36)? as usize;
    let charcnt = read_be_u32(hdr, 40)? as usize;
    if typecnt == 0 {
        return Err("TZif block has zero local time types".to_string());
    }
    Ok(TzifHeader {
        version,
        isutcnt,
        isstdcnt,
        leapcnt,
        timecnt,
        typecnt,
        charcnt,
    })
}

fn tzif_block_len(h: TzifHeader, time_size: usize) -> Result<usize, String> {
    let t_times = h.timecnt.checked_mul(time_size);
    let t_types = Some(h.timecnt);
    let ttinfos = h.typecnt.checked_mul(6);
    let chars = Some(h.charcnt);
    let leaps = h.leapcnt.checked_mul(time_size + 4);
    let stds = Some(h.isstdcnt);
    let uts = Some(h.isutcnt);

    let mut total = 0usize;
    for part in [t_times, t_types, ttinfos, chars, leaps, stds, uts] {
        let p = part.ok_or_else(|| "TZif block size overflow".to_string())?;
        total = total
            .checked_add(p)
            .ok_or_else(|| "TZif block size overflow".to_string())?;
    }
    Ok(total)
}

fn parse_tzif_block(
    bytes: &[u8],
    data_start: usize,
    h: TzifHeader,
    time_size: usize,
) -> Result<(ParsedTimezone, usize), String> {
    let block_len = tzif_block_len(h, time_size)?;
    let block_end = data_start
        .checked_add(block_len)
        .ok_or_else(|| "TZif block end overflow".to_string())?;
    if block_end > bytes.len() {
        return Err("Truncated TZif data block".to_string());
    }

    let times_offset = data_start;
    let type_idx_offset = times_offset + h.timecnt * time_size;
    let ttinfo_offset = type_idx_offset + h.timecnt;

    let mut types = Vec::with_capacity(h.typecnt);
    let mut initial_utoff: Option<i32> = None;
    for i in 0..h.typecnt {
        let off = ttinfo_offset + i * 6;
        let utoff = read_be_i32(bytes, off)?;
        let is_dst = bytes[off + 4] != 0;
        if initial_utoff.is_none() && !is_dst {
            initial_utoff = Some(utoff);
        }
        types.push(utoff);
    }
    let initial_utoff = initial_utoff.unwrap_or(types[0]);

    let mut transitions = Vec::with_capacity(h.timecnt);
    for i in 0..h.timecnt {
        let t = if time_size == 8 {
            read_be_i64(bytes, times_offset + i * 8)?
        } else {
            read_be_i32(bytes, times_offset + i * 4)? as i64
        };
        let type_idx = bytes[type_idx_offset + i] as usize;
        if type_idx >= types.len() {
            return Err("TZif transition references out-of-range type index".to_string());
        }
        transitions.push((t, types[type_idx]));
    }

    Ok((
        ParsedTimezone::Tzif {
            transitions,
            initial_utoff,
            posix_footer: None,
        },
        block_end,
    ))
}

fn parse_tzif_bytes(bytes: &[u8]) -> Result<ParsedTimezone, String> {
    let h1 = parse_tzif_header(bytes, 0)?;
    let v1_data_start = 44usize;
    let v1_len = tzif_block_len(h1, 4)?;
    let v2_header_start = v1_data_start
        .checked_add(v1_len)
        .ok_or_else(|| "TZif v1 block overflow".to_string())?;

    // Prefer the v2/v3/v4 64-bit block when present; fall back to v1 32-bit block otherwise.
    if h1.version >= b'2' && v2_header_start + 44 <= bytes.len() {
        let h2 = parse_tzif_header(bytes, v2_header_start)?;
        let (mut parsed, footer_start) = parse_tzif_block(bytes, v2_header_start + 44, h2, 8)?;
        if let Some(footer_bytes) = bytes.get(footer_start..)
            && let Some(after_nl) = footer_bytes.strip_prefix(b"\n")
            && let Some(nl_pos) = after_nl.iter().position(|&b| b == b'\n')
        {
            let tz_line = &after_nl[..nl_pos];
            if !tz_line.is_empty()
                && let Ok(tz_str) = std::str::from_utf8(tz_line)
                && let Ok(posix) = parse_posix_tz(tz_str)
                && let ParsedTimezone::Tzif {
                    ref mut posix_footer,
                    ..
                } = parsed
            {
                *posix_footer = Some(posix);
            }
        }
        return Ok(parsed);
    }

    let (parsed, _) = parse_tzif_block(bytes, v1_data_start, h1, 4)?;
    Ok(parsed)
}

fn format_fixed_offset(offset_secs: i32) -> String {
    if offset_secs == 0 {
        return "UTC".to_string();
    }
    let sign = if offset_secs < 0 { '-' } else { '+' };
    let abs = offset_secs.unsigned_abs();
    let h = abs / 3600;
    let m = (abs % 3600) / 60;
    format!("{}{:02}:{:02}", sign, h, m)
}

/// Parses fixed numeric offset forms without touching `/usr/share/zoneinfo`:
/// `""`, `"UTC"`, `"Z"`, `+HH:MM`, `-HH:MM`, `+HHMM`, `-HHMM`, `UTC+H`, `UTC-H:MM`.
fn try_parse_fixed_offset_tz(tz: &str) -> Result<Option<(String, i32)>, String> {
    let trimmed = tz.trim();
    if trimmed.is_empty() || trimmed == "UTC" || trimmed == "Z" {
        return Ok(Some(("UTC".to_string(), 0)));
    }

    let (has_utc_prefix, rest) = if let Some(r) = trimmed.strip_prefix("UTC") {
        (true, r)
    } else {
        (false, trimmed)
    };

    let (sign, digits) = if let Some(r) = rest.strip_prefix('+') {
        (1i32, r)
    } else if let Some(r) = rest.strip_prefix('-') {
        (-1i32, r)
    } else if has_utc_prefix {
        return Err(format!("Invalid UTC offset timezone '{}'", tz));
    } else {
        return Ok(None);
    };

    let (hours, minutes): (i32, i32) = if let Some((h_str, m_str)) = digits.split_once(':') {
        let valid_h = (!h_str.is_empty() && h_str.len() <= 2 && h_str.bytes().all(|b| b.is_ascii_digit()))
            && (m_str.len() == 2 && m_str.bytes().all(|b| b.is_ascii_digit()));
        if !valid_h {
            return Err(format!("Invalid fixed timezone offset '{}'", tz));
        }
        (
            h_str.parse().map_err(|_| format!("Invalid offset hours in '{}'", tz))?,
            m_str.parse().map_err(|_| format!("Invalid offset minutes in '{}'", tz))?,
        )
    } else if digits.len() == 4 && digits.bytes().all(|b| b.is_ascii_digit()) {
        (
            digits[..2].parse().map_err(|_| format!("Invalid offset hours in '{}'", tz))?,
            digits[2..].parse().map_err(|_| format!("Invalid offset minutes in '{}'", tz))?,
        )
    } else if (has_utc_prefix || digits.len() <= 2)
        && !digits.is_empty()
        && digits.len() <= 2
        && digits.bytes().all(|b| b.is_ascii_digit())
    {
        (
            digits.parse().map_err(|_| format!("Invalid offset hours in '{}'", tz))?,
            0,
        )
    } else {
        return Err(format!("Invalid fixed timezone offset '{}'", tz));
    };

    if minutes >= 60 {
        return Err(format!("Timezone offset minutes out of range in '{}'", tz));
    }
    let total = sign * (hours * 3600 + minutes * 60);
    if !(-MAX_FIXED_OFFSET_SECS..=MAX_FIXED_OFFSET_SECS).contains(&total) {
        return Err(format!(
            "Timezone offset '{}' out of bounds [-14:00, +14:00]",
            tz
        ));
    }
    Ok(Some((format_fixed_offset(total), total)))
}

fn validate_iana_tz_name(tz: &str) -> Result<(), String> {
    if tz.is_empty() {
        return Err("Timezone name cannot be empty".to_string());
    }
    if tz.len() > MAX_TZ_NAME_LEN {
        return Err(format!(
            "Timezone name '{}' exceeds maximum length of {} characters",
            tz, MAX_TZ_NAME_LEN
        ));
    }
    if tz.starts_with('/') || tz.ends_with('/') {
        return Err(format!("Invalid timezone name '{}': leading/trailing '/' forbidden", tz));
    }
    if !tz
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+' | b'/'))
    {
        return Err(format!(
            "Invalid timezone name '{}': contains disallowed characters",
            tz
        ));
    }
    for seg in tz.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!(
                "Invalid timezone name '{}': forbidden path segment",
                tz
            ));
        }
    }
    Ok(())
}

fn load_and_cache_timezone(tz: &str) -> Result<(String, ParsedTimezone), String> {
    let trimmed = tz.trim();
    if let Some((norm, offset)) = try_parse_fixed_offset_tz(trimmed)? {
        return Ok((norm, ParsedTimezone::Fixed(offset)));
    }
    validate_iana_tz_name(trimmed)?;

    let cache = TZ_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(cached) = cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(trimmed)
        .cloned()
    {
        return Ok((trimmed.to_string(), cached));
    }

    let path = Path::new(ZONEINFO_ROOT).join(trimmed);
    let meta = fs::metadata(&path)
        .map_err(|_| format!("Unknown or unreadable timezone '{}'", trimmed))?;
    if !meta.is_file() {
        return Err(format!("Timezone '{}' does not refer to a regular file", trimmed));
    }
    if meta.len() > MAX_TZIF_BYTES {
        return Err(format!("Timezone file for '{}' exceeds size limit", trimmed));
    }
    let bytes = fs::read(&path)
        .map_err(|e| format!("Failed to read timezone '{}': {}", trimmed, e))?;
    let parsed = parse_tzif_bytes(&bytes)
        .map_err(|e| format!("Invalid TZif file for '{}': {}", trimmed, e))?;

    cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(trimmed.to_string(), parsed.clone());
    Ok((trimmed.to_string(), parsed))
}

/// Validates a timezone string (IANA zoneinfo name, `"UTC"`/`"Z"`/`""`, or fixed numeric offset)
/// and returns its normalized name.
pub fn validate_timezone(tz: &str) -> Result<String, String> {
    let (norm, _) = load_and_cache_timezone(tz)?;
    Ok(norm)
}

/// Computes the next Unix timestamp strictly greater than `after_unix_secs` matching `expr`
/// evaluated in timezone `tz`.
///
/// DST handling:
/// - Spring-forward skipped local times advance cleanly to the next valid matching minute.
/// - Fall-back repeated local hours match cleanly and return a timestamp strictly `> after_unix_secs`.
pub fn next_cron_timestamp_in_tz(
    expr: &str,
    after_unix_secs: u64,
    tz: &str,
) -> Result<u64, String> {
    let sched = parse_cron(expr)?;
    let (_, zone) = load_and_cache_timezone(tz)?;

    // Start at the next full minute strictly greater than `after_unix_secs`.
    let mut ts = (after_unix_secs / 60 + 1) * 60;
    let max_ts = ts + 4 * 366 * 86400; // search up to 4 years ahead (covers leap day)

    while ts <= max_ts {
        let offset_secs = zone.offset_at(ts as i64) as i64;
        let local_secs = (ts as i64) + offset_secs;
        let local_days = local_secs.div_euclid(86400);
        let local_sod = local_secs.rem_euclid(86400) as u64;
        let hour = (local_sod / 3600) as usize;
        let minute = ((local_sod % 3600) / 60) as usize;
        let (year, month, day, dow) = civil_from_days(local_days);

        let delta_secs: u64 = if !sched.months[month] {
            let skip_days = (days_in_month(year, month).saturating_sub(day) + 1) as u64;
            (skip_days * 86400).saturating_sub(local_sod)
        } else {
            let day_ok = if sched.dom_wildcard && sched.dow_wildcard {
                true
            } else if sched.dom_wildcard {
                sched.dows[dow]
            } else if sched.dow_wildcard {
                sched.doms[day]
            } else {
                sched.doms[day] || sched.dows[dow]
            };

            if !day_ok {
                86400u64.saturating_sub(local_sod)
            } else if !sched.hours[hour] {
                3600u64.saturating_sub(local_sod % 3600)
            } else if !sched.minutes[minute] {
                60
            } else {
                return Ok(ts);
            }
        };

        let step = delta_secs.max(60);
        if step <= 60 {
            ts += 60;
        } else {
            // Verify no DST transition alters the offset across the proposed jump so we never skip
            // past a spring-forward/fall-back boundary where the target local hour might occur.
            let cand = ts + step;
            let same_at_end = zone.offset_at(cand as i64) as i64 == offset_secs;
            let same_at_mid =
                step <= 3600 || zone.offset_at((ts + step / 2) as i64) as i64 == offset_secs;
            if same_at_end && same_at_mid {
                ts = cand;
            } else if step > 3600 {
                ts += 3600;
            } else {
                ts += 60;
            }
        }
    }

    Err(format!(
        "No matching execution time found within 4 years for cron '{}' in timezone '{}'",
        expr, tz
    ))
}

pub fn next_cron_timestamp(expr: &str, after_unix_secs: u64) -> Result<u64, String> {
    next_cron_timestamp_in_tz(expr, after_unix_secs, "UTC")
}

#[derive(Debug, Clone)]
pub struct ScheduleRecord {
    pub id: String,
    pub name: String,
    pub tenant_id: String,
    pub actor: String,
    pub cron: String,
    pub timezone: String,
    pub paused: bool,
    pub overlap_policy: OverlapPolicy,
    pub max_retries: u32,
    pub retry_backoff_seconds: u64,
    pub webhook_url: Option<String>,
    pub webhook_secret: Option<String>,
    pub request: TaskRunRequest,
    pub created_at_secs: u64,
    pub last_run_at_secs: Option<u64>,
    pub next_run_at_secs: u64,
    pub last_job_id: Option<String>,
    pub run_count: u64,
}

impl ScheduleRecord {
    pub fn generate_id() -> String {
        let seq = SCHED_SEQ.fetch_add(1, Ordering::Relaxed);
        format!("sched_{}_{}", unix_now(), seq)
    }

    pub fn to_public_json(&self) -> ConfigValue {
        let mut safe_req = self.request.to_json();
        if let Some(obj) = safe_req.as_object_mut() {
            if let Some(env_val) = obj.get_mut("env")
                && let Some(env_obj) = env_val.as_object_mut()
            {
                for (k, v) in env_obj.iter_mut() {
                    if crate::system::policy::is_sensitive_env_key(k) {
                        *v = ConfigValue::String("[REDACTED]".to_string());
                    }
                }
            }
            if obj.contains_key("secretInjections") {
                obj.insert(
                    "secretInjections".to_string(),
                    ConfigValue::Array(
                        self.request
                            .secret_injections
                            .iter()
                            .map(|s| s.to_redacted_json())
                            .collect(),
                    ),
                );
            }
        }
        webergency_stack_core::json!({
            "id": self.id,
            "name": self.name,
            "tenantId": self.tenant_id,
            "actor": self.actor,
            "cron": self.cron,
            "timezone": self.timezone,
            "paused": self.paused,
            "overlapPolicy": self.overlap_policy.as_str(),
            "maxRetries": self.max_retries,
            "retryBackoffSeconds": self.retry_backoff_seconds,
            "webhookUrl": self.webhook_url,
            "request": safe_req,
            "createdAtSecs": self.created_at_secs,
            "lastRunAtSecs": self.last_run_at_secs,
            "nextRunAtSecs": self.next_run_at_secs,
            "lastJobId": self.last_job_id,
            "runCount": self.run_count
        })
    }
}

impl ToJson for ScheduleRecord {
    fn to_json(&self) -> ConfigValue {
        webergency_stack_core::json!({
            "id": self.id,
            "name": self.name,
            "tenantId": self.tenant_id,
            "actor": self.actor,
            "cron": self.cron,
            "timezone": self.timezone,
            "paused": self.paused,
            "overlapPolicy": self.overlap_policy.as_str(),
            "maxRetries": self.max_retries,
            "retryBackoffSeconds": self.retry_backoff_seconds,
            "webhookUrl": self.webhook_url,
            "webhookSecret": self.webhook_secret,
            "request": self.request,
            "createdAtSecs": self.created_at_secs,
            "lastRunAtSecs": self.last_run_at_secs,
            "nextRunAtSecs": self.next_run_at_secs,
            "lastJobId": self.last_job_id,
            "runCount": self.run_count
        })
    }
}

impl FromJson for ScheduleRecord {
    fn from_json(val: &ConfigValue) -> Result<Self, webergency_stack_core::error::CodecError> {
        let ov_str = val
            .get_as_opt("overlapPolicy")?
            .or_else(|| val.get_as_opt("overlap_policy").ok().flatten())
            .unwrap_or_else(|| "skip".to_string());
        let raw_tz = val
            .get_as_opt::<String>("timezone")?
            .unwrap_or_default();
        let timezone = if raw_tz.trim().is_empty() {
            "UTC".to_string()
        } else {
            validate_timezone(&raw_tz).unwrap_or_else(|_| "UTC".to_string())
        };
        Ok(Self {
            id: val.get_as_or("id", String::new()),
            name: val.get_as_or("name", String::new()),
            tenant_id: val
                .get_as_opt("tenantId")?
                .or_else(|| val.get_as_opt("tenant_id").ok().flatten())
                .unwrap_or_else(|| "default".to_string()),
            actor: val.get_as_or("actor", "unknown".to_string()),
            cron: val.get_as_or("cron", String::new()),
            timezone,
            paused: val.get_as_or("paused", false),
            overlap_policy: OverlapPolicy::parse(&ov_str).unwrap_or(OverlapPolicy::Skip),
            max_retries: val
                .get_as_opt("maxRetries")?
                .or_else(|| val.get_as_opt("max_retries").ok().flatten())
                .unwrap_or(0),
            retry_backoff_seconds: val
                .get_as_opt("retryBackoffSeconds")?
                .or_else(|| val.get_as_opt("retry_backoff_seconds").ok().flatten())
                .unwrap_or(5)
                .clamp(1, 300),
            webhook_url: val
                .get_as_opt("webhookUrl")?
                .or_else(|| val.get_as_opt("webhook_url").ok().flatten()),
            webhook_secret: val
                .get_as_opt("webhookSecret")?
                .or_else(|| val.get_as_opt("webhook_secret").ok().flatten()),
            request: val.get_as("request")?,
            created_at_secs: val
                .get_as_opt("createdAtSecs")?
                .or_else(|| val.get_as_opt("created_at_secs").ok().flatten())
                .unwrap_or(0),
            last_run_at_secs: val
                .get_as_opt("lastRunAtSecs")?
                .or_else(|| val.get_as_opt("last_run_at_secs").ok().flatten()),
            next_run_at_secs: val
                .get_as_opt("nextRunAtSecs")?
                .or_else(|| val.get_as_opt("next_run_at_secs").ok().flatten())
                .unwrap_or(0),
            last_job_id: val
                .get_as_opt("lastJobId")?
                .or_else(|| val.get_as_opt("last_job_id").ok().flatten()),
            run_count: val
                .get_as_opt("runCount")?
                .or_else(|| val.get_as_opt("run_count").ok().flatten())
                .unwrap_or(0),
        })
    }
}

pub struct ScheduleStore {
    file_path: PathBuf,
    records: Mutex<BTreeMap<String, ScheduleRecord>>,
}

impl ScheduleStore {
    pub fn open(file_path: PathBuf) -> Self {
        let mut records = BTreeMap::new();
        if file_path.exists() {
            match fs::read_to_string(&file_path) {
                Ok(content) => {
                    match webergency_stack_core::codec::json::from_str::<Vec<ScheduleRecord>>(
                        &content,
                    ) {
                        Ok(list) => {
                            for mut s in list {
                                match crate::system::crypto::decrypt_task_request_secrets(
                                    &s.request,
                                ) {
                                    Ok(dec) => s.request = dec,
                                    Err(e) => {
                                        eprintln!(
                                            "[aether] ERROR: failed to decrypt secrets for schedule '{}': {}; pausing schedule so it will not run with ciphertext",
                                            s.id, e
                                        );
                                        s.paused = true;
                                    }
                                }
                                if let Some(ref wh_sec) = s.webhook_secret {
                                    match crate::system::crypto::decrypt_inline_secret(wh_sec) {
                                        Ok(dec) => s.webhook_secret = Some(dec),
                                        Err(e) => {
                                            eprintln!(
                                                "[aether] ERROR: failed to decrypt webhook_secret for schedule '{}': {}; pausing schedule",
                                                s.id, e
                                            );
                                            s.paused = true;
                                        }
                                    }
                                }
                                records.insert(s.id.clone(), s);
                            }
                        }
                        Err(e) => {
                            crate::system::jobs::backup_corrupt_store_file(
                                &file_path,
                                "schedule",
                                &e.to_string(),
                            );
                        }
                    }
                }
                Err(e) => {
                    eprintln!(
                        "[aether] ERROR: failed to read schedule store {:?}: {}",
                        file_path, e
                    );
                }
            }
        }
        Self {
            file_path,
            records: Mutex::new(records),
        }
    }

    pub fn default_path() -> PathBuf {
        let inst = crate::system::config::get_instances_path();
        inst.parent().unwrap_or(&inst).join("schedules.json")
    }

    fn persist_locked(&self, records: &BTreeMap<String, ScheduleRecord>) -> Result<(), String> {
        let mut encrypted = Vec::with_capacity(records.len());
        for r in records.values() {
            let mut cloned = r.clone();
            cloned.request = crate::system::crypto::encrypt_task_request_secrets(&cloned.request)
                .map_err(|e| {
                format!(
                    "Failed to encrypt secrets for schedule '{}' while persisting {:?}: {}",
                    r.id, self.file_path, e
                )
            })?;
            if let Some(ref wh_sec) = cloned.webhook_secret {
                cloned.webhook_secret =
                    Some(crate::system::crypto::encrypt_inline_secret(wh_sec).map_err(|e| {
                        format!(
                            "Failed to encrypt webhook_secret for schedule '{}' while persisting {:?}: {}",
                            r.id, self.file_path, e
                        )
                    })?);
            }
            encrypted.push(cloned);
        }
        let json = webergency_stack_core::codec::json::to_string(&encrypted);
        write_secret_config_atomic(&self.file_path, &json).map_err(|e| {
            format!(
                "Failed to persist schedule store {:?}: {}",
                self.file_path, e
            )
        })
    }

    pub fn try_insert(&self, record: ScheduleRecord) -> Result<ScheduleRecord, String> {
        let mut guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
        let prev = guard.insert(record.id.clone(), record.clone());
        if let Err(e) = self.persist_locked(&guard) {
            match prev {
                Some(old) => {
                    guard.insert(record.id.clone(), old);
                }
                None => {
                    guard.remove(&record.id);
                }
            }
            return Err(e);
        }
        Ok(record)
    }

    pub fn insert(&self, record: ScheduleRecord) -> ScheduleRecord {
        match self.try_insert(record.clone()) {
            Ok(saved) => saved,
            Err(e) => {
                eprintln!("[aether] ERROR: {}", e);
                record
            }
        }
    }

    pub fn get(&self, id: &str) -> Option<ScheduleRecord> {
        let guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
        guard.get(id).cloned()
    }

    pub fn list(&self) -> Vec<ScheduleRecord> {
        let guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
        guard.values().cloned().collect()
    }

    pub fn try_set_paused(&self, id: &str, paused: bool) -> Result<Option<ScheduleRecord>, String> {
        let mut guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
        let Some(rec) = guard.get_mut(id) else {
            return Ok(None);
        };
        let prev = rec.clone();
        rec.paused = paused;
        if !paused
            && let Ok(next) = next_cron_timestamp_in_tz(&rec.cron, unix_now(), &rec.timezone)
        {
            rec.next_run_at_secs = next;
        }
        let cloned = rec.clone();
        if let Err(e) = self.persist_locked(&guard) {
            guard.insert(id.to_string(), prev);
            return Err(e);
        }
        Ok(Some(cloned))
    }

    pub fn set_paused(&self, id: &str, paused: bool) -> Option<ScheduleRecord> {
        match self.try_set_paused(id, paused) {
            Ok(res) => res,
            Err(e) => {
                eprintln!("[aether] ERROR: {}", e);
                None
            }
        }
    }

    pub fn try_delete(&self, id: &str) -> Result<Option<ScheduleRecord>, String> {
        let mut guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
        let Some(removed) = guard.remove(id) else {
            return Ok(None);
        };
        if let Err(e) = self.persist_locked(&guard) {
            guard.insert(id.to_string(), removed);
            return Err(e);
        }
        Ok(Some(removed))
    }

    pub fn delete(&self, id: &str) -> Option<ScheduleRecord> {
        match self.try_delete(id) {
            Ok(res) => res,
            Err(e) => {
                eprintln!("[aether] ERROR: {}", e);
                None
            }
        }
    }

    pub fn try_claim_due(&self, now_secs: u64) -> Result<Vec<ScheduleRecord>, String> {
        let mut guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
        let mut due = Vec::new();
        let mut prev_states: Vec<(String, ScheduleRecord)> = Vec::new();
        for rec in guard.values_mut() {
            if rec.paused || rec.next_run_at_secs > now_secs {
                continue;
            }
            prev_states.push((rec.id.clone(), rec.clone()));
            due.push(rec.clone());
            rec.last_run_at_secs = Some(now_secs);
            if let Ok(next) = next_cron_timestamp_in_tz(&rec.cron, now_secs, &rec.timezone) {
                rec.next_run_at_secs = next;
            } else {
                rec.paused = true;
            }
        }
        if !due.is_empty()
            && let Err(e) = self.persist_locked(&guard)
        {
            for (id, prev) in prev_states {
                guard.insert(id, prev);
            }
            return Err(e);
        }
        Ok(due)
    }

    pub fn claim_due(&self, now_secs: u64) -> Vec<ScheduleRecord> {
        match self.try_claim_due(now_secs) {
            Ok(due) => due,
            Err(e) => {
                eprintln!(
                    "[aether] ERROR: refusing to fire due schedules because persist failed: {}",
                    e
                );
                Vec::new()
            }
        }
    }

    pub fn try_record_triggered_job(
        &self,
        schedule_id: &str,
        job_id: &str,
    ) -> Result<(), String> {
        let mut guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
        let Some(rec) = guard.get_mut(schedule_id) else {
            return Ok(());
        };
        let prev = rec.clone();
        rec.last_job_id = Some(job_id.to_string());
        rec.run_count = rec.run_count.saturating_add(1);
        if let Err(e) = self.persist_locked(&guard) {
            guard.insert(schedule_id.to_string(), prev);
            return Err(e);
        }
        Ok(())
    }

    pub fn record_triggered_job(&self, schedule_id: &str, job_id: &str) {
        if let Err(e) = self.try_record_triggered_job(schedule_id, job_id) {
            eprintln!("[aether] ERROR: {}", e);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cron_parser_and_next_timestamp() {
        assert!(parse_cron("invalid").is_err());
        assert!(parse_cron("61 * * * *").is_err());
        assert!(parse_cron("*/0 * * * *").is_err());

        // 2024-01-01 00:00:00 UTC = 1704067200
        let jan1 = 1704067200u64;
        assert_eq!(next_cron_timestamp("@hourly", jan1).unwrap(), jan1 + 3600);
        assert_eq!(next_cron_timestamp("*/5 * * * *", jan1).unwrap(), jan1 + 300);
        assert_eq!(next_cron_timestamp("@daily", jan1).unwrap(), jan1 + 86400);

        // Leap day: 2024-02-28 23:59:00 UTC -> next midnight is 2024-02-29 00:00:00 UTC
        let feb28_2359 = 1709164740u64;
        let next = next_cron_timestamp("0 0 29 2 *", feb28_2359).unwrap();
        assert_eq!(next, feb28_2359 + 60);
    }

    #[test]
    fn cron_dow_sunday_seven_ranges() {
        // 5-7 => Fri(5), Sat(6), Sun(0)
        let s1 = parse_cron("0 9 * * 5-7").unwrap();
        assert_eq!(s1.dows, vec![true, false, false, false, false, true, true]);

        // 0-7 => all days 0..=6
        let s2 = parse_cron("0 9 * * 0-7").unwrap();
        assert_eq!(s2.dows, vec![true; 7]);

        // 5-7/2 => Fri(5), Sun(0)
        let s3 = parse_cron("0 9 * * 5-7/2").unwrap();
        assert_eq!(s3.dows, vec![true, false, false, false, false, true, false]);

        // 7 alone => Sun(0)
        let s4 = parse_cron("0 9 * * 7").unwrap();
        assert_eq!(s4.dows, vec![true, false, false, false, false, false, false]);

        // 7-7 => Sun(0)
        let s5 = parse_cron("0 9 * * 7-7").unwrap();
        assert_eq!(s5.dows, vec![true, false, false, false, false, false, false]);

        // Out of bounds / inverted still rejected
        assert!(parse_cron("0 9 * * 5-8").is_err());
        assert!(parse_cron("0 9 * * 6-2").is_err());
    }

    #[test]
    fn schedule_store_roundtrip_and_due() {
        let dir = std::env::temp_dir().join(format!(
            "aether_sched_test_dir_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("schedules.json");
        let store = ScheduleStore::open(path.clone());
        let rec = ScheduleRecord {
            id: "s1".to_string(),
            name: "nightly".to_string(),
            tenant_id: "acme".to_string(),
            actor: "user:bob".to_string(),
            cron: "@daily".to_string(),
            timezone: "UTC".to_string(),
            paused: false,
            overlap_policy: OverlapPolicy::Skip,
            max_retries: 2,
            retry_backoff_seconds: 15,
            webhook_url: Some("https://example.com/hook".to_string()),
            webhook_secret: Some("sched-wh-secret".to_string()),
            request: TaskRunRequest {
                image: "alpine:3.21".to_string(),
                command: vec!["echo".to_string(), "hi".to_string()],
                env: std::collections::HashMap::from([(
                    "API_TOKEN".to_string(),
                    "sched-secret-xyz".to_string(),
                )]),
                ..Default::default()
            },
            created_at_secs: 100,
            last_run_at_secs: None,
            next_run_at_secs: 200,
            last_job_id: None,
            run_count: 0,
        };
        let pub_json = webergency_stack_core::codec::json::to_string(&rec.to_public_json());
        assert!(!pub_json.contains("sched-wh-secret"));
        assert!(pub_json.contains("\"retryBackoffSeconds\":15"));

        store.insert(rec);
        let raw_disk = fs::read_to_string(&path).unwrap();
        assert!(!raw_disk.contains("sched-secret-xyz"));
        assert!(!raw_disk.contains("sched-wh-secret"));
        assert!(raw_disk.contains(crate::system::crypto::INLINE_SECRET_PREFIX));
        assert!(store.claim_due(150).is_empty());
        let due = store.claim_due(250);
        assert_eq!(due.len(), 1);
        store.record_triggered_job("s1", "job_1");
        let reloaded = ScheduleStore::open(path.clone());
        let s1 = reloaded.get("s1").unwrap();
        assert_eq!(s1.run_count, 1);
        assert_eq!(s1.retry_backoff_seconds, 15);
        assert_eq!(s1.webhook_secret.as_deref(), Some("sched-wh-secret"));
        assert_eq!(
            s1.request.env.get("API_TOKEN").map(String::as_str),
            Some("sched-secret-xyz")
        );

        // Snake_case FromJson compatibility
        let snake = webergency_stack_core::json!({
            "id": "s2",
            "name": "snake",
            "tenant_id": "beta",
            "cron": "@hourly",
            "overlap_policy": "queue",
            "max_retries": 3,
            "retry_backoff_seconds": 42,
            "webhook_url": "https://example.com/wh",
            "webhook_secret": "whsec",
            "request": { "image": "alpine:3.21", "command": ["true"] }
        });
        let parsed = ScheduleRecord::from_json(&snake).unwrap();
        assert_eq!(parsed.tenant_id, "beta");
        assert_eq!(parsed.overlap_policy, OverlapPolicy::Queue);
        assert_eq!(parsed.max_retries, 3);
        assert_eq!(parsed.retry_backoff_seconds, 42);
        assert_eq!(parsed.webhook_secret.as_deref(), Some("whsec"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn schedule_store_try_claim_due_rolls_back_on_persist_failure() {
        let dir = std::env::temp_dir().join(format!(
            "aether_sched_persist_err_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        // Make parent path a regular file so atomic persist into child fails cleanly.
        let blocker = dir.join("not_a_dir");
        fs::write(&blocker, "x").unwrap();
        let store = ScheduleStore::open(blocker.join("schedules.json"));
        let rec = ScheduleRecord {
            id: "s_fail".to_string(),
            name: "fail".to_string(),
            tenant_id: "acme".to_string(),
            actor: "user:a".to_string(),
            cron: "@hourly".to_string(),
            timezone: "UTC".to_string(),
            paused: false,
            overlap_policy: OverlapPolicy::Skip,
            max_retries: 0,
            retry_backoff_seconds: 5,
            webhook_url: None,
            webhook_secret: None,
            request: TaskRunRequest {
                image: "alpine:3.21".to_string(),
                command: vec!["true".to_string()],
                ..Default::default()
            },
            created_at_secs: 100,
            last_run_at_secs: None,
            next_run_at_secs: 200,
            last_job_id: None,
            run_count: 0,
        };
        store
            .records
            .lock()
            .unwrap()
            .insert(rec.id.clone(), rec.clone());

        assert!(store.try_claim_due(300).is_err());
        let after = store.get("s_fail").unwrap();
        assert_eq!(after.next_run_at_secs, 200, "next_run_at_secs must roll back on persist failure");
        assert!(after.last_run_at_secs.is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn schedule_store_corrupt_file_backed_up_aside() {
        let dir = std::env::temp_dir().join(format!(
            "aether_sched_corrupt_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("schedules.json");
        fs::write(&path, "{not valid json!!!").unwrap();

        let store = ScheduleStore::open(path.clone());
        assert!(store.list().is_empty());
        assert!(!path.exists(), "corrupt schedules.json must be renamed aside");

        let backups: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.starts_with("schedules.json.corrupt."))
            .collect();
        assert_eq!(backups.len(), 1);
        assert_eq!(
            fs::read_to_string(dir.join(&backups[0])).unwrap(),
            "{not valid json!!!"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_timezone_fixed_and_path_traversal() {
        assert_eq!(validate_timezone("").unwrap(), "UTC");
        assert_eq!(validate_timezone("UTC").unwrap(), "UTC");
        assert_eq!(validate_timezone("Z").unwrap(), "UTC");
        assert_eq!(validate_timezone("+00:00").unwrap(), "UTC");
        assert_eq!(validate_timezone("+02:00").unwrap(), "+02:00");
        assert_eq!(validate_timezone("-05:30").unwrap(), "-05:30");
        assert_eq!(validate_timezone("+0530").unwrap(), "+05:30");
        assert_eq!(validate_timezone("-0400").unwrap(), "-04:00");
        assert_eq!(validate_timezone("UTC+2").unwrap(), "+02:00");
        assert_eq!(validate_timezone("UTC-5:30").unwrap(), "-05:30");
        assert_eq!(validate_timezone("+14:00").unwrap(), "+14:00");
        assert_eq!(validate_timezone("-14:00").unwrap(), "-14:00");

        // Out-of-bounds / malformed fixed offsets
        assert!(validate_timezone("+15:00").is_err());
        assert!(validate_timezone("-14:01").is_err());
        assert!(validate_timezone("+02:60").is_err());
        assert!(validate_timezone("UTC+abc").is_err());

        // Path traversal & invalid characters
        assert!(validate_timezone("../etc/passwd").is_err());
        assert!(validate_timezone("/etc/passwd").is_err());
        assert!(validate_timezone("foo//bar").is_err());
        assert!(validate_timezone("foo/./bar").is_err());
        assert!(validate_timezone("foo/../bar").is_err());
        assert!(validate_timezone("Europe/Prague/").is_err());
        assert!(validate_timezone("Europe\\Prague").is_err());
        assert!(validate_timezone(&"A".repeat(65)).is_err());
    }

    #[test]
    fn cron_fixed_offsets_and_posix_footer() {
        // 2024-06-15 00:00:00 UTC = 1718409600
        let base = 1718409600u64;
        // 09:00 at +02:00 => 07:00 UTC
        assert_eq!(
            next_cron_timestamp_in_tz("0 9 * * *", base, "+02:00").unwrap(),
            base + 7 * 3600
        );
        // 09:00 at -05:30 => 14:30 UTC
        assert_eq!(
            next_cron_timestamp_in_tz("0 9 * * *", base, "-05:30").unwrap(),
            base + 14 * 3600 + 30 * 60
        );

        // POSIX TZ footer rules directly: CET-1CEST,M3.5.0,M10.5.0/3
        let cet = parse_posix_tz("CET-1CEST,M3.5.0,M10.5.0/3").unwrap();
        // 2050-01-15 12:00:00 UTC -> winter CET (+3600)
        let winter_2050 = days_from_civil(2050, 1, 15) * 86400 + 12 * 3600;
        assert_eq!(cet.offset_at(winter_2050), 3600);
        // 2050-07-15 12:00:00 UTC -> summer CEST (+7200)
        let summer_2050 = days_from_civil(2050, 7, 15) * 86400 + 12 * 3600;
        assert_eq!(cet.offset_at(summer_2050), 7200);

        // POSIX TZ without DST: <+0530>-5:30
        let ist = parse_posix_tz("<+0530>-5:30").unwrap();
        assert_eq!(ist.offset_at(winter_2050), 5 * 3600 + 30 * 60);
        assert_eq!(ist.offset_at(summer_2050), 5 * 3600 + 30 * 60);

        // POSIX TZ Julian Jn rule: TEST0TDST,J60,J300
        let jul = parse_posix_tz("TEST0TDST,J60,J300").unwrap();
        // 2050 (non-leap): J60 is Mar 1 (day index 59) at 02:00 UTC
        let mar1_2050 = days_from_civil(2050, 3, 1) * 86400 + 2 * 3600;
        assert_eq!(jul.offset_at(mar1_2050 - 1), 0);
        assert_eq!(jul.offset_at(mar1_2050), 3600);

        // POSIX TZ zero-based n rule: TEST0TDST,0,59
        let zrule = parse_posix_tz("TEST0TDST,0,59").unwrap();
        let jan1_2050 = days_from_civil(2050, 1, 1) * 86400 + 2 * 3600;
        assert_eq!(zrule.offset_at(jan1_2050), 3600);
    }

    #[test]
    fn cron_iana_zones_and_dst_transitions() {
        if !Path::new("/usr/share/zoneinfo/Europe/Prague").exists()
            || !Path::new("/usr/share/zoneinfo/America/New_York").exists()
        {
            return;
        }
        assert_eq!(validate_timezone("Europe/Prague").unwrap(), "Europe/Prague");
        assert_eq!(validate_timezone("America/New_York").unwrap(), "America/New_York");

        // Europe/Prague 2024-03-31 spring forward: 01:59 CET (+1) -> 03:00 CEST (+2) at 01:00 UTC.
        // Cron "30 2 * * *" skips nonexistent 2024-03-31 02:30 and lands on 2024-04-01 02:30 CEST (00:30 UTC).
        let prague_before_spring = days_from_civil(2024, 3, 31) * 86400; // 00:00 UTC (01:00 CET)
        let prague_spring_next =
            next_cron_timestamp_in_tz("30 2 * * *", prague_before_spring as u64, "Europe/Prague")
                .unwrap();
        let expected_apr1 = (days_from_civil(2024, 4, 1) * 86400 + 30 * 60) as u64;
        assert_eq!(prague_spring_next, expected_apr1);

        // America/New_York 2024-03-10 spring forward: 01:59 EST (-5) -> 03:00 EDT (-4) at 07:00 UTC.
        let ny_before_spring = (days_from_civil(2024, 3, 10) * 86400 + 6 * 3600) as u64; // 01:00 EST
        let ny_spring_next =
            next_cron_timestamp_in_tz("30 2 * * *", ny_before_spring, "America/New_York").unwrap();
        let expected_mar11 = (days_from_civil(2024, 3, 11) * 86400 + 6 * 3600 + 30 * 60) as u64; // 02:30 EDT
        assert_eq!(ny_spring_next, expected_mar11);

        // America/New_York 2024-11-03 fall back: 01:30 occurs at BOTH 05:30 UTC (EDT) and 06:30 UTC (EST).
        let ny_before_fall = (days_from_civil(2024, 11, 3) * 86400 + 5 * 3600) as u64; // 01:00 EDT
        let first_130 =
            next_cron_timestamp_in_tz("30 1 * * *", ny_before_fall, "America/New_York").unwrap();
        let expected_first = (days_from_civil(2024, 11, 3) * 86400 + 5 * 3600 + 30 * 60) as u64;
        assert_eq!(first_130, expected_first);

        let second_130 =
            next_cron_timestamp_in_tz("30 1 * * *", first_130, "America/New_York").unwrap();
        let expected_second = (days_from_civil(2024, 11, 3) * 86400 + 6 * 3600 + 30 * 60) as u64;
        assert!(second_130 > first_130);
        assert_eq!(second_130, expected_second);

        // Far-future evaluation (year 2050) exercises TZif POSIX footer beyond last transition.
        let base_2050 = (days_from_civil(2050, 7, 1) * 86400) as u64;
        let prague_summer =
            next_cron_timestamp_in_tz("0 9 * * *", base_2050, "Europe/Prague").unwrap();
        assert_eq!(prague_summer, base_2050 + 7 * 3600); // 09:00 CEST = 07:00 UTC

        // ScheduleRecord timezone serialization and legacy fallback
        let legacy_json = webergency_stack_core::json!({
            "id": "legacy",
            "name": "old",
            "cron": "@daily",
            "request": { "image": "alpine:3.21", "command": ["true"] }
        });
        assert_eq!(ScheduleRecord::from_json(&legacy_json).unwrap().timezone, "UTC");

        let bad_tz_json = webergency_stack_core::json!({
            "id": "badtz",
            "name": "old",
            "cron": "@daily",
            "timezone": "../etc/passwd",
            "request": { "image": "alpine:3.21", "command": ["true"] }
        });
        assert_eq!(ScheduleRecord::from_json(&bad_tz_json).unwrap().timezone, "UTC");

        let tz_json = webergency_stack_core::json!({
            "id": "tz1",
            "name": "prague",
            "cron": "@daily",
            "timezone": "Europe/Prague",
            "request": { "image": "alpine:3.21", "command": ["true"] }
        });
        let rec = ScheduleRecord::from_json(&tz_json).unwrap();
        assert_eq!(rec.timezone, "Europe/Prague");
        assert!(webergency_stack_core::codec::json::to_string(&rec.to_public_json())
            .contains("\"timezone\":\"Europe/Prague\""));
    }
}
