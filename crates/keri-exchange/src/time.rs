//! Timestamps as instants.

use keri_protocol::event::timestamp::Timestamp;

/// Days since 1970-01-01 of a civil date.
fn days(year: i64, month: i64, day: i64) -> Option<i64> {
    let year = if month <= 2 { year.checked_sub(1)? } else { year };
    let era = year.div_euclid(400);
    let of_era = year.rem_euclid(400);
    let shifted = if month > 2 {
        month.checked_sub(3)?
    } else {
        month.checked_add(9)?
    };
    let of_year = shifted
        .checked_mul(153)?
        .checked_add(2)?
        .div_euclid(5)
        .checked_add(day)?
        .checked_sub(1)?;
    let day_of_era = of_era
        .checked_mul(365)?
        .checked_add(of_era.div_euclid(4))?
        .checked_sub(of_era.div_euclid(100))?
        .checked_add(of_year)?;
    era.checked_mul(146_097)?.checked_add(day_of_era)?.checked_sub(719_468)
}

/// Microseconds since 1970-01-01T00:00:00Z.
pub(crate) fn instant(timestamp: &Timestamp) -> Option<i64> {
    let text = timestamp.as_str();
    let number = |range: core::ops::Range<usize>| text.get(range)?.parse::<i64>().ok();
    let seconds = days(number(0..4)?, number(5..7)?, number(8..10)?)?
        .checked_mul(86_400)?
        .checked_add(number(11..13)?.checked_mul(3600)?)?
        .checked_add(number(14..16)?.checked_mul(60)?)?
        .checked_add(number(17..19)?)?;
    let offset = number(27..29)?
        .checked_mul(3600)?
        .checked_add(number(30..32)?.checked_mul(60)?)?;
    let seconds = match text.get(26..27)? {
        "-" => seconds.checked_add(offset)?,
        _ => seconds.checked_sub(offset)?,
    };
    seconds.checked_mul(1_000_000)?.checked_add(number(20..26)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str) -> Option<i64> {
        instant(&Timestamp::parse(text).ok()?)
    }

    #[test]
    fn a_timestamp_is_an_instant() {
        assert_eq!(at("1970-01-01T00:00:00.000000+00:00"), Some(0));
        assert_eq!(at("2021-01-01T00:00:10.000001+00:00"), Some(1_609_459_210_000_001));
        assert_eq!(at("2024-02-29T12:00:00.000000+00:00"), Some(1_709_208_000_000_000));
        assert_eq!(
            at("2021-01-01T02:00:00.000000+02:00"),
            at("2021-01-01T00:00:00.000000+00:00")
        );
        assert_eq!(
            at("2020-12-31T19:00:00.000000-05:00"),
            at("2021-01-01T00:00:00.000000+00:00")
        );
    }
}
