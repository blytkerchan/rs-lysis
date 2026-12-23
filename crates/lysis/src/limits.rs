//! Limits a reader applies to untrusted archives (see "Configurable values"
//! in `docs/design.md`). Each has a default and a hard ceiling. A caller can
//! lower any limit; raising one above its default is the caller's choice
//! (the CLI allows it only from the command line), and no limit goes above
//! its ceiling.

use crate::error::{Error, Result};

/// One limit's name, default and ceiling.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LimitSpec {
    /// The setting's name, as in the config file and on the command line.
    pub name: &'static str,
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
    default: 64 * KIB,
    ceiling: MIB,
};
/// `max-blob-prefix`: largest part of a blob record read before its payload.
pub const MAX_BLOB_PREFIX: LimitSpec = LimitSpec {
    name: "max-blob-prefix",
    default: 64 * KIB,
    ceiling: MIB,
};
/// `max-manifest`: largest manifest record.
pub const MAX_MANIFEST: LimitSpec = LimitSpec {
    name: "max-manifest",
    default: GIB,
    ceiling: 16 * GIB,
};
/// `max-records`: most records a walk of the file visits.
pub const MAX_RECORDS: LimitSpec = LimitSpec {
    name: "max-records",
    default: 1 << 24,
    ceiling: 1 << 32,
};
/// `max-zstd-window-log`: largest zstd window, as a power of two, per decode.
pub const MAX_ZSTD_WINDOW_LOG: LimitSpec = LimitSpec {
    name: "max-zstd-window-log",
    default: 27,
    ceiling: 31,
};
/// `max-xz-memory`: most memory one xz decode may use.
pub const MAX_XZ_MEMORY: LimitSpec = LimitSpec {
    name: "max-xz-memory",
    default: GIB,
    ceiling: 4 * GIB,
};

/// Every limit, for listing and for checking a configuration.
pub const ALL: [LimitSpec; 6] = [
    MAX_HEADER,
    MAX_BLOB_PREFIX,
    MAX_MANIFEST,
    MAX_RECORDS,
    MAX_ZSTD_WINDOW_LOG,
    MAX_XZ_MEMORY,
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
        }
    }
}

impl ReaderLimits {
    /// Each limit with its spec, in the order of [`ALL`].
    #[must_use]
    pub fn values(&self) -> [(LimitSpec, u64); 6] {
        [
            (MAX_HEADER, self.max_header),
            (MAX_BLOB_PREFIX, self.max_blob_prefix),
            (MAX_MANIFEST, self.max_manifest),
            (MAX_RECORDS, self.max_records),
            (MAX_ZSTD_WINDOW_LOG, self.max_zstd_window_log),
            (MAX_XZ_MEMORY, self.max_xz_memory),
        ]
    }

    /// Check that no limit is above its ceiling.
    ///
    /// # Errors
    /// [`Error::Usage`] naming the first limit above its ceiling.
    pub fn check(&self) -> Result<()> {
        for (spec, value) in self.values() {
            if value > spec.ceiling {
                return Err(Error::Usage(format!(
                    "{} is {value}, above its ceiling of {}",
                    spec.name, spec.ceiling
                )));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn the_defaults_are_within_their_ceilings() {
        let d = ReaderLimits::default();
        d.check().expect("defaults pass");
        for (spec, value) in d.values() {
            assert_eq!(value, spec.default, "{}", spec.name);
            assert!(spec.default <= spec.ceiling, "{}", spec.name);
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
    }
}
