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
