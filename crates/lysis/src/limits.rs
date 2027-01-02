//! Limits a reader applies to untrusted archives (see "Configurable values"
//! in `docs/design.md`). Each has a default and a hard ceiling. A caller can
//! lower any limit; raising one above its default is the caller's choice
//! (the CLI allows it only from the command line), and no limit goes above
//! its ceiling.

use crate::error::{Error, Result};

/// One limit's name, floor, default and ceiling.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LimitSpec {
    /// The setting's name, as in the config file and on the command line.
    pub name: &'static str,
    /// The lowest value that still lets the smallest valid archive be read.
    /// A lower one is refused, never taken as "no limit" or "the default".
    pub floor: u64,
    /// The built-in default.
    pub default: u64,
    /// The highest value this implementation accepts.
    pub ceiling: u64,
}

const KIB: u64 = 1 << 10;
const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

/// `max-header`: largest header record.
pub const MAX_HEADER: LimitSpec = LimitSpec {
    name: "max-header",
    floor: KIB,
    default: 64 * KIB,
    ceiling: MIB,
};
/// `max-blob-prefix`: largest part of a blob record read before its payload.
pub const MAX_BLOB_PREFIX: LimitSpec = LimitSpec {
    name: "max-blob-prefix",
    floor: KIB,
    default: 64 * KIB,
    ceiling: MIB,
};
/// `max-manifest`: largest manifest record.
pub const MAX_MANIFEST: LimitSpec = LimitSpec {
    name: "max-manifest",
    floor: KIB,
    default: GIB,
    ceiling: 16 * GIB,
};
/// `max-records`: most records a walk of the file visits.
pub const MAX_RECORDS: LimitSpec = LimitSpec {
    name: "max-records",
    floor: 3,
    default: 1 << 24,
    ceiling: 1 << 32,
};
/// `max-manifests`: most manifests in the chain, the first and one per
/// append. Opening an archive reads and holds every one, so this bounds
/// that work beside `max-manifest`, which bounds their size.
pub const MAX_MANIFESTS: LimitSpec = LimitSpec {
    name: "max-manifests",
    floor: 1,
    default: 1 << 16,
    ceiling: 1 << 24,
};
/// `max-link-hops`: most symbolic links followed on the way to one link's
/// target, as Linux's 40, which also stops links that loop.
pub const MAX_LINK_HOPS: LimitSpec = LimitSpec {
    name: "max-link-hops",
    floor: 1,
    default: 40,
    ceiling: 255,
};
/// `max-xattr-size`: largest value of one extended attribute, or of one
/// Windows security descriptor.
pub const MAX_XATTR_SIZE: LimitSpec = LimitSpec {
    name: "max-xattr-size",
    floor: 1024,
    default: 64 * 1024,
    ceiling: 64 * 1024 * 1024,
};
/// `max-xattrs`: most extended attributes on one entry.
pub const MAX_XATTRS: LimitSpec = LimitSpec {
    name: "max-xattrs",
    floor: 1,
    default: 1024,
    ceiling: 65_536,
};
/// `max-streams`: most alternate data streams on one entry.
pub const MAX_STREAMS: LimitSpec = LimitSpec {
    name: "max-streams",
    floor: 1,
    default: 64,
    ceiling: 65_536,
};
/// `max-zstd-window-log`: largest zstd window, as a power of two, per decode.
pub const MAX_ZSTD_WINDOW_LOG: LimitSpec = LimitSpec {
    name: "max-zstd-window-log",
    floor: 10,
    default: 27,
    ceiling: 31,
};
/// `max-xz-memory`: most memory one xz decode may use. The floor leaves room
/// for the smallest dictionary and the decoder's overhead.
pub const MAX_XZ_MEMORY: LimitSpec = LimitSpec {
    name: "max-xz-memory",
    floor: 2 * MIB,
    default: GIB,
    ceiling: 4 * GIB,
};

/// `max-plugin-steps`: most entries in the table of plugin steps, across
/// the whole chain of manifests.
pub const MAX_PLUGIN_STEPS: LimitSpec = LimitSpec {
    name: "max-plugin-steps",
    floor: 1,
    default: 1 << 16,
    ceiling: 1 << 24,
};

/// `max-plugin-stream`: the most octets a plugin step is given or gives
/// back at once. A plugin undoes a whole part or prepped stream in memory,
/// so this bounds what reading an archive with plugins holds: at most about
/// four times this at once while a plugin codec part is undone (the
/// stream so far, the part's payload, the host's copy it sends, and the
/// output), three for a prep step, and less for a built-in part.
pub const MAX_PLUGIN_STREAM: LimitSpec = LimitSpec {
    name: "max-plugin-stream",
    floor: KIB,
    default: GIB,
    ceiling: 64 * GIB,
};

/// `max-key-epoch`: largest key epoch record, read before any of its slots
/// is checked: 16 password slots take about 2 KiB, and room is left for
/// recipient slots.
pub const MAX_KEY_EPOCH: LimitSpec = LimitSpec {
    name: "max-key-epoch",
    floor: KIB,
    default: MIB,
    ceiling: 16 * MIB,
};

/// `argon2-max-memory`: most memory, in octets, one password slot's
/// Argon2id may ask for. Never below what the default profile needs.
pub const ARGON2_MAX_MEMORY: LimitSpec = LimitSpec {
    name: "argon2-max-memory",
    floor: 2 * GIB,
    default: 4 * GIB,
    ceiling: 64 * GIB,
};

/// `argon2-max-iterations`: most passes one password slot's Argon2id may
/// ask for.
pub const ARGON2_MAX_ITERATIONS: LimitSpec = LimitSpec {
    name: "argon2-max-iterations",
    floor: 1,
    default: 16,
    ceiling: 256,
};

/// `argon2-max-parallelism`: most lanes one password slot's Argon2id may ask
/// for. Never below what the default profile needs.
pub const ARGON2_MAX_PARALLELISM: LimitSpec = LimitSpec {
    name: "argon2-max-parallelism",
    floor: 4,
    default: 64,
    ceiling: 255,
};

/// `argon2-budget`: memory, in octets, times passes, over every password
/// slot one open checks. Never below what the default profile needs.
pub const ARGON2_BUDGET: LimitSpec = LimitSpec {
    name: "argon2-budget",
    floor: 2 * GIB,
    default: 64 * GIB,
    ceiling: 1 << 40,
};

/// How many password limits there are.
pub const PASSWORD_COUNT: usize = 4;

/// Every password limit, in the order of
/// [`crate::crypt::PasswordLimits::values`].
pub const PASSWORD_ALL: [LimitSpec; PASSWORD_COUNT] = [
    ARGON2_MAX_MEMORY,
    ARGON2_MAX_ITERATIONS,
    ARGON2_MAX_PARALLELISM,
    ARGON2_BUDGET,
];

/// Check `value` against `spec`'s floor and ceiling.
///
/// # Errors
/// [`Error::Usage`] naming the limit when it is out of range.
pub fn check_one(spec: &LimitSpec, value: u64) -> Result<()> {
    if value < spec.floor {
        return Err(Error::Usage(format!(
            "{} is {value}, below its floor of {}",
            spec.name, spec.floor
        )));
    }
    if value > spec.ceiling {
        return Err(Error::Usage(format!(
            "{} is {value}, above its ceiling of {}",
            spec.name, spec.ceiling
        )));
    }
    Ok(())
}

/// How many limits there are.
pub const COUNT: usize = 14;

/// Every limit, for listing and for checking a configuration.
pub const ALL: [LimitSpec; COUNT] = [
    MAX_HEADER,
    MAX_BLOB_PREFIX,
    MAX_MANIFEST,
    MAX_RECORDS,
    MAX_ZSTD_WINDOW_LOG,
    MAX_XZ_MEMORY,
    MAX_PLUGIN_STEPS,
    MAX_PLUGIN_STREAM,
    MAX_KEY_EPOCH,
    MAX_MANIFESTS,
    MAX_LINK_HOPS,
    MAX_XATTR_SIZE,
    MAX_XATTRS,
    MAX_STREAMS,
];

/// The limits a reader applies.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReaderLimits {
    /// See [`MAX_HEADER`].
    pub max_header: u64,
    /// See [`MAX_BLOB_PREFIX`].
    pub max_blob_prefix: u64,
    /// See [`MAX_MANIFEST`].
    pub max_manifest: u64,
    /// See [`MAX_RECORDS`].
    pub max_records: u64,
    /// See [`MAX_ZSTD_WINDOW_LOG`].
    pub max_zstd_window_log: u64,
    /// See [`MAX_XZ_MEMORY`].
    pub max_xz_memory: u64,
    /// See [`MAX_PLUGIN_STEPS`].
    pub max_plugin_steps: u64,
    /// See [`MAX_PLUGIN_STREAM`].
    pub max_plugin_stream: u64,
    /// See [`MAX_KEY_EPOCH`].
    pub max_key_epoch: u64,
    /// See [`MAX_MANIFESTS`].
    pub max_manifests: u64,
    /// See [`MAX_LINK_HOPS`].
    pub max_link_hops: u64,
    /// See [`MAX_XATTR_SIZE`].
    pub max_xattr_size: u64,
    /// See [`MAX_XATTRS`].
    pub max_xattrs: u64,
    /// See [`MAX_STREAMS`].
    pub max_streams: u64,
}

impl Default for ReaderLimits {
    fn default() -> Self {
        Self {
            max_header: MAX_HEADER.default,
            max_blob_prefix: MAX_BLOB_PREFIX.default,
            max_manifest: MAX_MANIFEST.default,
            max_records: MAX_RECORDS.default,
            max_zstd_window_log: MAX_ZSTD_WINDOW_LOG.default,
            max_xz_memory: MAX_XZ_MEMORY.default,
            max_plugin_steps: MAX_PLUGIN_STEPS.default,
            max_plugin_stream: MAX_PLUGIN_STREAM.default,
            max_key_epoch: MAX_KEY_EPOCH.default,
            max_manifests: MAX_MANIFESTS.default,
            max_link_hops: MAX_LINK_HOPS.default,
            max_xattr_size: MAX_XATTR_SIZE.default,
            max_xattrs: MAX_XATTRS.default,
            max_streams: MAX_STREAMS.default,
        }
    }
}

impl ReaderLimits {
    /// Each limit with its spec, in the order of [`ALL`].
    #[must_use]
    pub fn values(&self) -> [(LimitSpec, u64); COUNT] {
        [
            (MAX_HEADER, self.max_header),
            (MAX_BLOB_PREFIX, self.max_blob_prefix),
            (MAX_MANIFEST, self.max_manifest),
            (MAX_RECORDS, self.max_records),
            (MAX_ZSTD_WINDOW_LOG, self.max_zstd_window_log),
            (MAX_XZ_MEMORY, self.max_xz_memory),
            (MAX_PLUGIN_STEPS, self.max_plugin_steps),
            (MAX_PLUGIN_STREAM, self.max_plugin_stream),
            (MAX_KEY_EPOCH, self.max_key_epoch),
            (MAX_MANIFESTS, self.max_manifests),
            (MAX_LINK_HOPS, self.max_link_hops),
            (MAX_XATTR_SIZE, self.max_xattr_size),
            (MAX_XATTRS, self.max_xattrs),
            (MAX_STREAMS, self.max_streams),
        ]
    }

    /// Limits from values in the order of [`ALL`], the inverse of
    /// [`Self::values`].
    #[must_use]
    pub const fn from_values(v: [u64; COUNT]) -> Self {
        Self {
            max_header: v[0],
            max_blob_prefix: v[1],
            max_manifest: v[2],
            max_records: v[3],
            max_zstd_window_log: v[4],
            max_xz_memory: v[5],
            max_plugin_steps: v[6],
            max_plugin_stream: v[7],
            max_key_epoch: v[8],
            max_manifests: v[9],
            max_link_hops: v[10],
            max_xattr_size: v[11],
            max_xattrs: v[12],
            max_streams: v[13],
        }
    }

    /// Check that every limit is between its floor and its ceiling.
    ///
    /// # Errors
    /// [`Error::Usage`] naming the first limit out of range.
    pub fn check(&self) -> Result<()> {
        self.values()
            .iter()
            .try_for_each(|(spec, value)| check_one(spec, *value))
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn values_round_trip() {
        let l = ReaderLimits::from_values([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]);
        let v: Vec<u64> = l.values().iter().map(|x| x.1).collect();
        assert_eq!(v, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]);
        for (i, (spec, _)) in l.values().iter().enumerate() {
            assert_eq!(*spec, ALL[i]);
        }
    }

    #[test]
    fn the_defaults_are_within_their_ceilings() {
        let d = ReaderLimits::default();
        d.check().expect("defaults pass");
        for (spec, value) in d.values() {
            assert_eq!(value, spec.default, "{}", spec.name);
            assert!(
                spec.floor <= spec.default && spec.default <= spec.ceiling,
                "{}",
                spec.name
            );
        }
        assert_eq!(ALL.map(|s| s.name), d.values().map(|(s, _)| s.name));
    }

    #[test]
    fn a_limit_above_its_ceiling_is_refused() {
        let l = ReaderLimits {
            max_zstd_window_log: 32,
            ..ReaderLimits::default()
        };
        let err = l.check().expect_err("ceiling").to_string();
        assert!(err.contains("max-zstd-window-log"), "{err}");
        assert!(err.contains("ceiling"), "{err}");
        let zero = ReaderLimits {
            max_zstd_window_log: 0,
            ..ReaderLimits::default()
        };
        let err = zero.check().expect_err("floor").to_string();
        assert!(err.contains("below its floor of 10"), "{err}");
    }
}
