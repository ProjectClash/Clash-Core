//! How a moment is written.

use std::time::{SystemTime, UNIX_EPOCH};

/// A moment as year, month, day and seconds of the day, with nanoseconds. All in UTC. None before 1970.
fn civil(moment: SystemTime) -> (u64, u64, u64, u64, u32) {
    let since = moment.duration_since(UNIX_EPOCH).unwrap_or_default();
    let (days, seconds) = (since.as_secs() / 86400, since.as_secs() % 86400);
    // Years that begin in March have their leap day at the end, and 400 of them have the same days again.
    let days = days + 719_468;
    let (era, day) = (days / 146_097, days % 146_097);
    let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let date = day - (153 * month + 2) / 5 + 1;
    let month = if month < 10 { month + 3 } else { month - 9 };
    let year = year + era * 400 + u64::from(month <= 2);
    (year, month, date, seconds, since.subsec_nanos())
}

/// Writes a moment as `2006-01-02T15:04:05.000000000Z`.
#[must_use]
pub fn written(moment: SystemTime) -> String {
    let (year, month, date, seconds, nanos) = civil(moment);
    let (hours, minutes, seconds) = (seconds / 3600, seconds / 60 % 60, seconds % 60);
    format!("{year:04}-{month:02}-{date:02}T{hours:02}:{minutes:02}:{seconds:02}.{nanos:09}Z")
}

/// Writes a moment as HTTP does: `Mon, 02 Jan 2006 15:04:05 GMT`.
pub(crate) fn for_http(moment: SystemTime) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (year, month, date, seconds, _) = civil(moment);
    let days = moment
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / 86400;
    let (day, month) = (DAYS[(days % 7) as usize], MONTHS[(month - 1) as usize]);
    let (hours, minutes, seconds) = (seconds / 3600, seconds / 60 % 60, seconds % 60);
    format!("{day}, {date:02} {month} {year:04} {hours:02}:{minutes:02}:{seconds:02} GMT")
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn moments_have_a_day() {
        let moment = UNIX_EPOCH + Duration::from_secs(784_111_777);
        assert_eq!(super::for_http(moment), "Sun, 06 Nov 1994 08:49:37 GMT");
    }

    #[test]
    fn moments_have_a_date() {
        for (seconds, nanos, want) in [
            (0, 0, "1970-01-01T00:00:00.000000000Z"),
            (951_782_400, 5, "2000-02-29T00:00:00.000000005Z"),
            (951_868_799, 0, "2000-02-29T23:59:59.000000000Z"),
            (1_798_761_600, 0, "2027-01-01T00:00:00.000000000Z"),
            (4_107_542_400, 0, "2100-03-01T00:00:00.000000000Z"),
        ] {
            let moment = UNIX_EPOCH + Duration::new(seconds, nanos);
            assert_eq!(super::written(moment), want);
        }
    }
}
