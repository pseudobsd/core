// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! `cal` applet (#191.2): print a month or a year calendar, written from the documented
//! behaviour, not from any other implementation's source.
//!
//! `cal [-m] [[month] year]`: no operand = the current month; one operand = that whole year
//! (three months across); two = that month (1-12) of that year. Weeks start on Sunday, or on
//! Monday with `-m`. Proleptic Gregorian calendar (no 1752 gap), years 1-9999. The current day
//! is not highlighted.

use std::ffi::OsString;
use std::io::Write;

const USAGE: &str = "usage: cal [-m] [[month] year]";
const MONTHS: [&str; 12] = [
    "January", "February", "March", "April", "May", "June", "July", "August", "September",
    "October", "November", "December",
];

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

pub fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if is_leap(y) {
                29
            } else {
                28
            }
        }
    }
}

/// Weekday of the 1st of month `m` of year `y`: 0 = Sunday .. 6 = Saturday.
pub fn first_weekday(y: i64, m: u32) -> u32 {
    // Days since 1970-01-01 (a Thursday) by the civil-date count.
    let (yy, mm) = if m <= 2 { (y - 1, m as i64 + 9) } else { (y, m as i64 - 3) };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let doy = (153 * mm + 2) / 5;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    ((days + 4).rem_euclid(7)) as u32
}

fn center(s: &str, width: usize) -> String {
    let pad = width.saturating_sub(s.len()) / 2;
    format!("{}{}", " ".repeat(pad), s)
}

/// The rows of one month, each 20 columns wide (padded): title, weekday names, up to 6 weeks.
pub fn month_rows(y: i64, m: u32, monday: bool, with_year: bool) -> Vec<String> {
    let title = if with_year {
        format!("{} {}", MONTHS[m as usize - 1], y)
    } else {
        MONTHS[m as usize - 1].to_string()
    };
    let names = if monday { "Mo Tu We Th Fr Sa Su" } else { "Su Mo Tu We Th Fr Sa" };
    let mut rows = vec![pad20(&center(&title, 20)), names.to_string()];
    let mut col = first_weekday(y, m);
    if monday {
        col = (col + 6) % 7;
    }
    let mut line = "   ".repeat(col as usize);
    for d in 1..=days_in_month(y, m) {
        line.push_str(&format!("{d:2}"));
        col += 1;
        if col == 7 {
            rows.push(pad20(&line));
            line.clear();
            col = 0;
        } else {
            line.push(' ');
        }
    }
    if !line.is_empty() {
        rows.push(pad20(line.trim_end()));
    }
    while rows.len() < 8 {
        rows.push(pad20(""));
    }
    rows
}

fn pad20(s: &str) -> String {
    format!("{s:<20}")
}

pub fn render_month(y: i64, m: u32, monday: bool) -> String {
    let mut out = String::new();
    for r in month_rows(y, m, monday, true) {
        let t = r.trim_end();
        if t.is_empty() {
            continue;
        }
        out.push_str(t);
        out.push('\n');
    }
    out
}

pub fn render_year(y: i64, monday: bool) -> String {
    let mut out = String::new();
    out.push_str(center(&y.to_string(), 64).trim_end());
    out.push_str("\n\n");
    for q in 0..4 {
        let blocks: Vec<Vec<String>> =
            (0..3).map(|i| month_rows(y, (q * 3 + i + 1) as u32, monday, false)).collect();
        for r in 0..8 {
            let line = blocks.iter().map(|b| b[r].as_str()).collect::<Vec<_>>().join("  ");
            let t = line.trim_end();
            if r == 7 && t.is_empty() {
                continue;
            }
            out.push_str(t);
            out.push('\n');
        }
        if q < 3 {
            out.push('\n');
        }
    }
    out
}

fn now_year_month() -> (i64, u32) {
    // SAFETY: `t` and `tm` are valid for the calls; localtime_r fills `tm`.
    unsafe {
        let t = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&t, &mut tm);
        (tm.tm_year as i64 + 1900, tm.tm_mon as u32 + 1)
    }
}

fn parse_year(s: &str) -> Option<i64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<i64>().ok().filter(|y| (1..=9999).contains(y))
}

/// The applet entry point (args[0] is the applet name); returns the status.
pub fn uumain(args: impl Iterator<Item = OsString>) -> i32 {
    let args: Vec<String> = args.skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    let mut monday = false;
    let mut ops: Vec<&str> = Vec::new();
    for a in &args {
        match a.as_str() {
            "-m" => monday = true,
            s if s.starts_with('-') && s.len() > 1 => {
                eprintln!("cal: illegal option -- {}\n{USAGE}", s.chars().nth(1).unwrap_or('-'));
                return 1;
            }
            s => ops.push(s),
        }
    }
    let text = match ops.as_slice() {
        [] => {
            let (y, m) = now_year_month();
            render_month(y, m, monday)
        }
        [y] => match parse_year(y) {
            Some(y) => render_year(y, monday),
            None => {
                eprintln!("cal: illegal year value: use 1-9999");
                return 1;
            }
        },
        [m, y] => {
            let Some(y) = parse_year(y) else {
                eprintln!("cal: illegal year value: use 1-9999");
                return 1;
            };
            match m.parse::<u32>() {
                Ok(m) if (1..=12).contains(&m) => render_month(y, m, monday),
                _ => {
                    eprintln!("cal: illegal month value: use 1-12");
                    return 1;
                }
            }
        }
        _ => {
            eprintln!("{USAGE}");
            return 1;
        }
    };
    let _ = std::io::stdout().write_all(text.as_bytes());
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weekday_of_known_dates() {
        assert_eq!(first_weekday(1970, 1), 4); // Thursday
        assert_eq!(first_weekday(2000, 1), 6); // Saturday
        assert_eq!(first_weekday(2024, 2), 4); // Thursday
        assert_eq!(first_weekday(2026, 12), 2); // Tuesday
    }

    #[test]
    fn leap_months() {
        assert_eq!(days_in_month(2024, 2), 29);
        assert_eq!(days_in_month(1900, 2), 28);
        assert_eq!(days_in_month(2000, 2), 29);
    }
}
