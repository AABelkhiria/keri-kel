//! How long each escrow keeps what waits in it.

use keri_protocol::event::timestamp::Timestamp;

/// Seconds each escrow keeps an entry after it was first escrowed; `None` keeps it for good.
///
/// The default is keripy's: twenty minutes for out-of-order events and events waiting for a local
/// delegator's approval, five minutes for queries, an hour for everything else, and no limit for
/// misfits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct EscrowLifetimes {
    /// keripy's `TimeoutOOE`.
    pub out_of_order: Option<u64>,
    /// keripy's `TimeoutPSE`.
    pub partially_signed: Option<u64>,
    /// keripy's `TimeoutPWE`.
    pub partially_witnessed: Option<u64>,
    /// keripy's `TimeoutPWE`, which its partially delegated escrow uses too.
    pub partially_delegated: Option<u64>,
    /// keripy's `TimeoutLDE`.
    pub likely_duplicitous: Option<u64>,
    /// keripy's `TimeoutOOE`, which its delegables escrow uses too.
    pub delegable: Option<u64>,
    /// keripy never drops a misfit.
    pub misfit: Option<u64>,
    /// keripy's `TimeoutUWE`, `TimeoutURE` and `TimeoutVRE`.
    pub receipts: Option<u64>,
    /// keripy's `Revery.TimeoutRPE`.
    pub replies: Option<u64>,
    /// keripy's `TimeoutQNF`.
    pub queries: Option<u64>,
}

impl EscrowLifetimes {
    /// Returns keripy's lifetimes.
    #[must_use]
    pub const fn keripy() -> Self {
        Self {
            out_of_order: Some(1200),
            partially_signed: Some(3600),
            partially_witnessed: Some(3600),
            partially_delegated: Some(3600),
            likely_duplicitous: Some(3600),
            delegable: Some(1200),
            misfit: None,
            receipts: Some(3600),
            replies: Some(3600),
            queries: Some(300),
        }
    }
}

impl Default for EscrowLifetimes {
    fn default() -> Self {
        Self::keripy()
    }
}

const DAY: i64 = 86_400;

/// Days since 1970-01-01 of a civil date.
const fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let shifted = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * shifted + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// The civil date of a day count since 1970-01-01.
const fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let days = days + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 { shifted + 3 } else { shifted - 9 };
    let year = year_of_era + era * 400;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

/// Returns the timestamp `seconds` before `now`, at the same offset, or `None` when the calendar
/// does not reach that far back.
pub(crate) fn before(now: &Timestamp, seconds: u64) -> Option<Timestamp> {
    let text = now.as_str();
    let field = |range: core::ops::Range<usize>| text.get(range)?.parse::<i64>().ok();
    let days = days_from_civil(field(0..4)?, field(5..7)?, field(8..10)?);
    let of_day = field(11..13)? * 3600 + field(14..16)? * 60 + field(17..19)?;
    let total = days
        .checked_mul(DAY)?
        .checked_add(of_day)?
        .checked_sub(i64::try_from(seconds).ok()?)?;
    let (year, month, day) = civil_from_days(total.div_euclid(DAY));
    if !(0..=9999).contains(&year) {
        return None;
    }
    let of_day = total.rem_euclid(DAY);
    let rest = text.get(19..)?;
    Timestamp::parse(&format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}{rest}",
        of_day / 3600,
        of_day % 3600 / 60,
        of_day % 60
    ))
    .ok()
}

#[cfg(test)]
mod tests {
    use keri_protocol::event::timestamp::Timestamp;

    use super::before;

    fn earlier(now: &str, seconds: u64) -> Option<String> {
        before(&Timestamp::parse(now).ok()?, seconds).map(Timestamp::into_string)
    }

    #[test]
    fn subtracts_within_and_across_days() {
        let now = "2021-01-01T00:00:00.123456+00:00";
        assert_eq!(earlier(now, 0).as_deref(), Some(now));
        assert_eq!(earlier(now, 1).as_deref(), Some("2020-12-31T23:59:59.123456+00:00"));
        assert_eq!(earlier(now, 3600).as_deref(), Some("2020-12-31T23:00:00.123456+00:00"));
        assert_eq!(
            earlier("2024-03-01T00:20:00.000000+02:00", 1200).as_deref(),
            Some("2024-03-01T00:00:00.000000+02:00")
        );
        assert_eq!(
            earlier("2024-03-01T00:00:00.000000+00:00", 86_400).as_deref(),
            Some("2024-02-29T00:00:00.000000+00:00")
        );
        assert_eq!(
            earlier("2100-03-01T00:00:00.000000+00:00", 86_400).as_deref(),
            Some("2100-02-28T00:00:00.000000+00:00")
        );
        assert_eq!(
            earlier("2022-01-01T00:00:00.000000+00:00", 365 * 86_400).as_deref(),
            Some("2021-01-01T00:00:00.000000+00:00")
        );
    }

    #[test]
    fn stops_at_the_first_year() {
        assert_eq!(earlier("0000-01-01T00:00:00.000000+00:00", 1), None);
        assert_eq!(earlier("2021-01-01T00:00:00.000000+00:00", u64::MAX), None);
    }
}
