//! Timestamps (05 §7).

/// Whether this is a timestamp: exactly `YYYY-MM-DDTHH:MM:SS.sssZ`, of a date
/// that exists. As strings, they sort by time.
pub fn is_timestamp(s: &str) -> bool {
    const FORM: &[u8] = b"0000-00-00T00:00:00.000Z";
    let b = s.as_bytes();
    let formed = b.len() == FORM.len() && b.iter().zip(FORM).all(|(c, f)| if *f == b'0' { c.is_ascii_digit() } else { c == f });
    if !formed {
        return false;
    }
    let number = |from: usize, to: usize| b[from..to].iter().fold(0, |n, d| n * 10 + u32::from(d - b'0'));
    let (year, month, day) = (number(0, 4), number(5, 7), number(8, 10));
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=days).contains(&day) && number(11, 13) < 24 && number(14, 16) < 60 && number(17, 19) < 60
}

/// The milliseconds of a timestamp since 1970, which must be one.
pub fn millis(timestamp: &str) -> i64 {
    debug_assert!(is_timestamp(timestamp));
    let number = |from: usize, to: usize| timestamp[from..to].parse::<i64>().unwrap_or(0);
    // Days since March 1 of year 0, so that a leap day is a year's last.
    let (year, month) = (number(0, 4), number(5, 7));
    let (year, month) = if month > 2 { (year, month - 3) } else { (year - 1, month + 9) };
    let days = year * 365 + year.div_euclid(4) - year.div_euclid(100) + year.div_euclid(400) + (month * 153 + 2) / 5 + number(8, 10) - 1 - 719_468;
    (((days * 24 + number(11, 13)) * 60 + number(14, 16)) * 60 + number(17, 19)) * 1000 + number(20, 23)
}

/// The timestamp of so many milliseconds since 1970, kept to the years that timestamps have.
pub fn timestamp(millis: i64) -> String {
    let millis = millis.clamp(-62_167_219_200_000, 253_402_300_799_999);
    let days = millis.div_euclid(86_400_000) + 719_468;
    let ms = millis.rem_euclid(86_400_000);
    let era = days.div_euclid(146_097);
    let day = days.rem_euclid(146_097);
    let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let date = day - (153 * month + 2) / 5 + 1;
    let (year, month) = (year + era * 400 + i64::from(month >= 10), if month < 10 { month + 3 } else { month - 9 });
    format!("{year:04}-{month:02}-{date:02}T{:02}:{:02}:{:02}.{:03}Z", ms / 3_600_000, ms / 60_000 % 60, ms / 1000 % 60, ms % 1000)
}

#[cfg(test)]
mod tests {
    use super::{is_timestamp, millis, timestamp};

    #[test]
    fn goes_to_milliseconds_and_back() {
        for (s, n) in [
            ("1970-01-01T00:00:00.000Z", 0),
            ("0000-01-01T00:00:00.000Z", -62_167_219_200_000),
            ("9999-12-31T23:59:59.999Z", 253_402_300_799_999),
            ("2000-02-29T12:34:56.789Z", 951_827_696_789),
            ("2026-12-14T18:09:58.412Z", 1_797_271_798_412),
        ] {
            assert_eq!((millis(s), timestamp(n).as_str()), (n, s));
        }
        for day in 0..3_652_425 / 7 {
            let n = -62_167_219_200_000 + day * 7 * 86_400_000;
            assert!(is_timestamp(&timestamp(n)) && millis(&timestamp(n)) == n);
        }
    }

    #[test]
    fn takes_only_dates_that_exist() {
        for s in ["0000-02-29T00:00:00.000Z", "9999-12-31T23:59:59.999Z", "2000-02-29T00:00:00.000Z"] {
            assert!(is_timestamp(s), "{s}");
        }
        for s in ["1900-02-29T00:00:00.000Z", "2026-04-31T00:00:00.000Z", "2026-00-01T00:00:00.000Z", "2026-01-00T00:00:00.000Z", "2026-01-01T24:00:00.000Z", ""] {
            assert!(!is_timestamp(s), "{s}");
        }
    }
}
