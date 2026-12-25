use super::*;

#[test]
fn a_name_round_trips_and_fits_a_moniker() {
    let n = ProfileName {
        pid: 0xffff_ffff,
        created: u64::MAX,
        unique: 0x0123_4567_89ab_cdef,
    };
    let s = n.to_string();
    assert_eq!(
        s,
        "Vlinder.Lysis.Plugin.ffffffff.ffffffffffffffff.0123456789abcdef"
    );
    assert!(s.len() <= MAX_MONIKER, "{}", s.len());
    assert_eq!(ProfileName::parse(&s), Some(n));
    let small = ProfileName {
        pid: 8,
        created: 1,
        unique: 2,
    };
    assert_eq!(
        small.to_string(),
        "Vlinder.Lysis.Plugin.8.0000000000000001.0000000000000002"
    );
    assert_eq!(ProfileName::parse(&small.to_string()), Some(small));
}

#[test]
fn only_a_name_lysis_makes_is_ours() {
    for other in [
        "",
        "Vlinder.Lysis.Plugin",
        "Vlinder.Lysis.Plugin.",
        // The shared profile an earlier build made, and its per-start names
        // before they carried their owner: removed by name, never swept.
        "Vlinder.Lysis.Plugin.0123456789abcdef",
        "vlinder.lysis.plugin.8.000000000000000g.0000000000000002",
        "Vlinder.Lysis.Plugin.0.0000000000000001.0000000000000002",
        "Vlinder.Lysis.Plugin.4.0000000000000001.0000000000000002",
        "Vlinder.Lysis.Plügin.8.0000000000000001.0000000000000002",
        "Vlinder.Lysis.Plugin.8.0000000000000001",
        "Vlinder.Lysis.Plugin.8.0000000000000001.0000000000000002.3",
        "Vlinder.Lysis.Plugin.04.0000000000000001.0000000000000002",
        "Vlinder.Lysis.Plugin.8.000000000000001.0000000000000002",
        "Vlinder.Lysis.Plugin.8.0000000000000001.00000000000000002",
        "Vlinder.Lysis.Plugin.8.000000000000000A.0000000000000002",
        "Vlinder.Lysis.Plugin.+4.0000000000000001.0000000000000002",
        "Vlinder.Lysis.Plugin.100000000.0000000000000001.0000000000000002",
        "Vlinder.Lysis.Plugin..0000000000000001.0000000000000002",
        "Microsoft.WindowsCalculator_8wekyb3d8bbwe",
    ] {
        assert_eq!(ProfileName::parse(other), None, "{other}");
    }
    let lower = ProfileName::parse("vlinder.lysis.plugin.8.0000000000000001.0000000000000002");
    assert_eq!(
        lower,
        Some(ProfileName {
            pid: 8,
            created: 1,
            unique: 2
        }),
        "Windows may keep the name in lower case"
    );
}

#[test]
fn a_profile_is_swept_only_when_its_owner_is_gone() {
    assert!(Owner::Gone.orphans());
    assert!(!Owner::Running.orphans());
    assert!(!Owner::Unknown.orphans());
}

#[test]
fn an_owner_is_gone_only_when_it_surely_is() {
    let t = 7;
    let opened = |created, ended| Look::Opened { created, ended };
    assert_eq!(
        Owner::of(Look::OpenFailed(87), t),
        Owner::Gone,
        "no such process"
    );
    assert_eq!(
        Owner::of(Look::OpenFailed(5), t),
        Owner::Unknown,
        "access denied"
    );
    assert_eq!(
        Owner::of(opened(Some(8), Some(false)), t),
        Owner::Gone,
        "id used again"
    );
    assert_eq!(
        Owner::of(opened(Some(8), None), t),
        Owner::Gone,
        "id used again"
    );
    assert_eq!(
        Owner::of(opened(Some(t), Some(true)), t),
        Owner::Gone,
        "ended"
    );
    assert_eq!(Owner::of(opened(Some(t), Some(false)), t), Owner::Running);
    assert_eq!(Owner::of(opened(Some(t), None), t), Owner::Unknown);
    assert_eq!(Owner::of(opened(None, Some(true)), t), Owner::Unknown);
}
