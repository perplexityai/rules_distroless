//! Conversions of dates. All times are in seconds since 1970.

/// Returns the time of a date in UTC, if it is valid.
pub fn unix_time(
    year: i64,
    month: i64,
    day: i64,
    hour: i64,
    minute: i64,
    second: i64,
) -> Option<i64> {
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        2 => 28 + i64::from(leap),
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return None,
    };
    let valid = (1..=days_in_month).contains(&day)
        && (0..24).contains(&hour)
        && (0..60).contains(&minute)
        && (0..60).contains(&second);
    if !valid {
        return None;
    }
    // Count days in a year that starts in March, so that a leap day is the last one.
    let year = if month <= 2 { year - 1 } else { year };
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let days =
        year * 365 + year.div_euclid(4) - year.div_euclid(100) + year.div_euclid(400) + day_of_year
            - 719_468;
    Some(days * 86400 + hour * 3600 + minute * 60 + second)
}

/// Formats a time like 2024-01-31T12:00:00Z.
pub fn format(time: i64) -> String {
    let second = time.rem_euclid(86400);
    let days = time.div_euclid(86400) + 719_468;
    // A cycle of the calendar has 400 years, which are 146097 days.
    let (cycle, day) = (days.div_euclid(146_097), days.rem_euclid(146_097));
    let year = (day - day / 1460 + day / 36524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let day = day - (153 * month + 2) / 5 + 1;
    let month = if month < 10 { month + 3 } else { month - 9 };
    let year = cycle * 400 + year + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        second / 3600,
        second / 60 % 60,
        second % 60
    )
}

/// Parses a time like "Sat, 13 Jan 2024 10:01:02 UTC", which Release files have.
pub fn parse_release(text: &str) -> Option<i64> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (_, rest) = text.split_once(", ")?;
    let [day, month, year, clock, _zone] = rest.split_whitespace().collect::<Vec<_>>()[..] else {
        return None;
    };
    let month = MONTHS.iter().position(|m| m.eq_ignore_ascii_case(month))? as i64 + 1;
    let [hour, minute, second] = clock.split(':').collect::<Vec<_>>()[..] else {
        return None;
    };
    let number = |s: &str| s.parse::<u32>().ok().map(i64::from);
    unix_time(
        number(year)?,
        month,
        number(day)?,
        number(hour)?,
        number(minute)?,
        number(second)?,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        for (time, text) in [
            (0, "1970-01-01T00:00:00Z"),
            (-1, "1969-12-31T23:59:59Z"),
            (951_782_399, "2000-02-28T23:59:59Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (1_704_067_200, "2024-01-01T00:00:00Z"),
            (4_107_542_400, "2100-03-01T00:00:00Z"),
        ] {
            assert_eq!(format(time), text);
            let part = |from: usize, to: usize| text[from..to].parse().unwrap();
            assert_eq!(
                unix_time(
                    part(0, 4),
                    part(5, 7),
                    part(8, 10),
                    part(11, 13),
                    part(14, 16),
                    part(17, 19)
                ),
                Some(time)
            );
        }
        assert_eq!(unix_time(2100, 2, 29, 0, 0, 0), None);
    }

    #[test]
    fn release_dates() {
        assert_eq!(
            parse_release("Mon, 01 Jan 2024 00:00:10 UTC"),
            Some(1_704_067_210)
        );
        for bad in [
            "",
            "2024-01-01",
            "Mon, 01 Foo 2024 00:00:10 UTC",
            "Mon, 01 Jan 2024 25:00:10 UTC",
        ] {
            assert_eq!(parse_release(bad), None, "{bad}");
        }
    }
}
