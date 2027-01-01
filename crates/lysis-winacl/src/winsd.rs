//! A check of a Windows security descriptor in its self-relative form, in
//! plain Rust, so a reader on any system can refuse a malformed one before
//! Windows sees it.
//!
//! What passes is what lysis writes: revision 1, self-relative, an owner,
//! a group and an access list (DACL), each whole inside the octets, no
//! audit list (SACL), and an access list of allowed and denied entries
//! only, each with a whole SID. A descriptor with no access list, or a
//! null one, is refused: Windows reads either as letting anyone do
//! anything.

/// `SE_DACL_PRESENT`.
const DACL_PRESENT: u16 = 0x0004;
/// `SE_SACL_PRESENT`.
const SACL_PRESENT: u16 = 0x0010;
/// `SE_SELF_RELATIVE`.
const SELF_RELATIVE: u16 = 0x8000;
/// The fixed part: revision, padding, control and four offsets.
const HEADER: usize = 20;
/// An ACL's header: revision, padding, size, count and padding.
const ACL_HEADER: usize = 8;
/// `ACCESS_ALLOWED_ACE_TYPE` and `ACCESS_DENIED_ACE_TYPE`.
const SIMPLE_ACES: [u8; 2] = [0, 1];
/// Most sub-authorities a SID may have.
const MAX_SUB_AUTHORITIES: usize = 15;

/// What is wrong with `sd`, if anything.
#[must_use]
pub fn problem(sd: &[u8]) -> Option<&'static str> {
    check(sd).err()
}

fn check(sd: &[u8]) -> Result<(), &'static str> {
    if sd.len() < HEADER {
        return Err("it is shorter than its header");
    }
    if sd[0] != 1 {
        return Err("its revision isn't 1");
    }
    let control = u16::from_le_bytes([sd[2], sd[3]]);
    if control & SELF_RELATIVE == 0 {
        return Err("it isn't self-relative");
    }
    let [owner, group, sacl, dacl] = [4, 8, 12, 16].map(|at| offset(sd, at));
    if sacl != 0 || control & SACL_PRESENT != 0 {
        return Err("it has an audit list, which lysis doesn't record");
    }
    if owner == 0 {
        return Err("it has no owner");
    }
    if group == 0 {
        return Err("it has no group");
    }
    sid(sd, owner)?;
    sid(sd, group)?;
    match (control & DACL_PRESENT != 0, dacl) {
        (false, 0) => Err("it has no access list, which would let anyone do anything"),
        (true, 0) => Err("it has a null access list, which would let anyone do anything"),
        (true, at) => acl(sd, at),
        (false, _) => Err("it has an access list its control doesn't mark present"),
    }
}

/// The offset at `at`, as a `usize`.
fn offset(sd: &[u8], at: usize) -> usize {
    let raw = u32::from_le_bytes([sd[at], sd[at + 1], sd[at + 2], sd[at + 3]]);
    usize::try_from(raw).unwrap_or(usize::MAX)
}

/// The part of `sd` from `at`, at least `len` octets, or why not.
fn part(sd: &[u8], at: usize, len: usize) -> Result<&[u8], &'static str> {
    if at < HEADER {
        return Err("a part of it overlaps its header");
    }
    sd.get(at..)
        .filter(|rest| rest.len() >= len)
        .ok_or("a part of it runs past its end")
}

/// Check the SID at `at` in `sd`, and give its length.
fn sid(sd: &[u8], at: usize) -> Result<usize, &'static str> {
    let head = part(sd, at, 8)?;
    if head[0] != 1 {
        return Err("a SID's revision isn't 1");
    }
    let n = usize::from(head[1]);
    if n > MAX_SUB_AUTHORITIES {
        return Err("a SID has more than 15 sub-authorities");
    }
    let len = 8 + 4 * n;
    part(sd, at, len)?;
    Ok(len)
}

/// Check the access list at `at` in `sd`.
fn acl(sd: &[u8], at: usize) -> Result<(), &'static str> {
    let head = part(sd, at, ACL_HEADER)?;
    if !matches!(head[0], 2 | 4) {
        return Err("an access list's revision isn't 2 or 4");
    }
    let size = usize::from(u16::from_le_bytes([head[2], head[3]]));
    let count = u16::from_le_bytes([head[4], head[5]]);
    if size < ACL_HEADER {
        return Err("an access list is shorter than its header");
    }
    let list = &part(sd, at, size)?[..size];
    let mut pos = ACL_HEADER;
    for _ in 0..count {
        let ace = list
            .get(pos..pos + 4)
            .ok_or("an access list has fewer entries than it counts")?;
        let len = usize::from(u16::from_le_bytes([ace[2], ace[3]]));
        if !SIMPLE_ACES.contains(&ace[0]) {
            return Err("an access list has an entry that isn't allowed or denied");
        }
        if len < 8 || len % 4 != 0 || pos + len > size {
            return Err("an access list's entry has a bad size");
        }
        // The entry's SID, after its header and access mask, must lie
        // inside the entry.
        let sid_len = sid(sd, at + pos + 8)?;
        if 8 + sid_len > len {
            return Err("an access list's entry is shorter than its SID");
        }
        pos += len;
    }
    Ok(())
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    /// S-1-5-18 (SYSTEM).
    const SYSTEM: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];

    /// A descriptor with an owner, a group and a DACL of `aces` (type and
    /// SID each), as Windows writes one.
    fn descriptor(aces: &[(u8, &[u8])]) -> Vec<u8> {
        let mut acl = vec![2, 0, 0, 0, 0, 0, 0, 0];
        for (kind, sid) in aces {
            let len = u16::try_from(8 + sid.len()).expect("small");
            acl.extend([*kind, 0]);
            acl.extend(len.to_le_bytes());
            acl.extend(0x001f_01ffu32.to_le_bytes());
            acl.extend(*sid);
        }
        let size = u16::try_from(acl.len()).expect("small");
        acl[2..4].copy_from_slice(&size.to_le_bytes());
        let count = u16::try_from(aces.len()).expect("small");
        acl[4..6].copy_from_slice(&count.to_le_bytes());
        let owner = 20u32;
        let group = owner + 12;
        let dacl = group + 12;
        let mut sd = vec![1, 0];
        sd.extend((SELF_RELATIVE | DACL_PRESENT).to_le_bytes());
        for o in [owner, group, 0, dacl] {
            sd.extend(o.to_le_bytes());
        }
        sd.extend(SYSTEM);
        sd.extend(SYSTEM);
        sd.extend(acl);
        sd
    }

    #[test]
    fn what_windows_writes_passes() {
        assert_eq!(problem(&descriptor(&[(0, &SYSTEM), (1, &SYSTEM)])), None);
        assert_eq!(problem(&descriptor(&[])), None);
    }

    #[test]
    fn a_missing_part_is_refused() {
        let good = descriptor(&[(0, &SYSTEM)]);
        let with = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut d = good.clone();
            f(&mut d);
            problem(&d).expect("refused")
        };
        assert!(with(&|d| d[4..8].fill(0)).contains("no owner"));
        assert!(with(&|d| d[8..12].fill(0)).contains("no group"));
        let no_dacl = |d: &mut Vec<u8>| {
            d[2..4].copy_from_slice(&SELF_RELATIVE.to_le_bytes());
            d[16..20].fill(0);
        };
        assert!(with(&no_dacl).contains("no access list"));
        assert!(with(&|d| d[16..20].fill(0)).contains("null access list"));
    }

    #[test]
    fn malformed_descriptors_are_refused() {
        let good = descriptor(&[(0, &SYSTEM)]);
        let with = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut d = good.clone();
            f(&mut d);
            problem(&d).expect("refused")
        };
        assert!(problem(&good[..10]).is_some());
        assert!(with(&|d| d[0] = 2).contains("revision"));
        assert!(with(&|d| d[3] = 0).contains("self-relative"));
        assert!(with(&|d| d[12] = 1).contains("audit"));
        assert!(with(&|d| d[2] |= 0x10).contains("audit"));
        assert!(with(&|d| d[4] = 2).contains("header"));
        assert!(with(&|d| d[4] = 250).contains("past its end"));
        assert!(with(&|d| d[20] = 2).contains("SID's revision"));
        assert!(with(&|d| d[21] = 16).contains("15 sub-authorities"));
        assert!(with(&|d| d[21] = 15).contains("past its end"));
        assert!(with(&|d| d[2] = 0).contains("doesn't mark"));
        let acl = 44;
        assert!(with(&|d| d[acl] = 3).contains("2 or 4"));
        assert!(with(&|d| d[acl + 2] = 4).contains("shorter than its header"));
        assert!(with(&|d| d[acl + 2] = 200).contains("past its end"));
        assert!(with(&|d| d[acl + 4] = 2).contains("fewer entries"));
        assert!(with(&|d| d[acl + 8] = 5).contains("allowed or denied"));
        assert!(with(&|d| d[acl + 10] = 6).contains("bad size"));
        assert!(with(&|d| d[acl + 10] = 40).contains("bad size"));
        assert!(with(&|d| d[acl + 10] = 12).contains("shorter than its SID"));
        assert!(with(&|d| d[acl + 16] = 7).contains("SID's revision"));
    }
}
