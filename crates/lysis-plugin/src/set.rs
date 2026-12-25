//! The installed plugins: which are accepted, and which one serves an id.
//!
//! Each plugin has its own folder under the plugin folder, named for the
//! plugin, holding its program and `<name>.lysplugin`, its DER signed
//! manifest ("Signed plugins" in `docs/design.md`). Scanning checks every
//! manifest with `lysis-trust`, picks this platform's binary and checks its
//! digest. Then, for each id and format version, the plugin with the
//! highest `versionNumber` that reads it serves it.
//!
//! Refused, and named in the message:
//!
//! - a folder whose manifest fails its check, and with it every build of
//!   an installed plugin whose id it claims, so damaging the newest file
//!   doesn't bring back an older build while the file still names the
//!   plugin (a file destroyed beyond that, or deleted, can't be told from
//!   no file: the trust policy's minimum `versionNumber` is what keeps an
//!   older build out then);
//! - two builds of one plugin with the same `versionNumber`;
//! - two plugins whose ids nest, one at or under the other, so no id has
//!   two owners and each id's role is plain.
//!
//! Only regular files are read, never through a link, and a named pipe or
//! a device is refused without blocking. The digest is checked when the
//! folder is scanned, and again each time the plugin starts, on the copy of
//! its program that it then runs (`lysis_spawn::Program`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use der::asn1::ObjectIdentifier;
use lysis_trust::{AcceptedPlugin, TrustLimits, TrustPolicy, TrustStore};

/// Whether this build can trust developer roots (the `dev-roots` feature).
pub use lysis_trust::DEV_ROOTS;

/// The Rust target triple this build is for, as manifests name platforms.
pub const PLATFORM: &str = env!("LYSIS_TARGET");

/// The suffix of a program file on this platform.
pub const EXE_SUFFIX: &str = std::env::consts::EXE_SUFFIX;

/// The extension of a signed manifest file.
pub const MANIFEST_EXTENSION: &str = "lysplugin";

/// The extension of a CRL file beside a plugin.
pub const CRL_EXTENSION: &str = "crl";

/// What trust checks apply when scanning.
#[derive(Clone, Debug)]
pub struct Trust {
    /// The roots plugin signers and timestamp authorities chain to, and the
    /// CRLs from the config: [`TrustStore::default`] in a release. CRLs in a
    /// plugin's folder are added for that plugin.
    pub store: TrustStore,
    /// The owner's policy.
    pub policy: TrustPolicy,
    /// The limits on what is read.
    pub limits: TrustLimits,
    /// The most plugin folders read (`max-plugins`, default 256); the rest
    /// are refused.
    pub max_plugins: usize,
    /// The largest plugin program, in octets (`max-plugin-program`, default
    /// 256 MiB).
    pub max_program: u64,
}

impl Default for Trust {
    fn default() -> Self {
        Self {
            store: TrustStore::default(),
            policy: TrustPolicy::default(),
            limits: TrustLimits::default(),
            max_plugins: 256,
            max_program: 256 << 20,
        }
    }
}

/// An accepted plugin and its program.
#[derive(Clone, Debug)]
pub struct InstalledPlugin {
    accepted: AcceptedPlugin,
    program: PathBuf,
    /// Its signed digest for this platform's binary.
    digest: Vec<u8>,
    /// `max-plugin-program`, for the copy made when it starts.
    max_program: u64,
}

impl InstalledPlugin {
    /// What its signed manifest says.
    #[must_use]
    pub const fn accepted(&self) -> &AcceptedPlugin {
        &self.accepted
    }

    /// Its program, whose digest matched the manifest when it was scanned.
    /// It is checked again, as a copy, each time it starts.
    #[must_use]
    pub fn program(&self) -> &Path {
        &self.program
    }

    /// The digest its signed manifest gives this platform's binary.
    #[must_use]
    pub fn digest(&self) -> &[u8] {
        &self.digest
    }

    /// The largest program it may have (`max-plugin-program`).
    #[must_use]
    pub const fn max_program(&self) -> u64 {
        self.max_program
    }
}

/// Why no plugin serves an id.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NotAvailable {
    /// No accepted plugin offers it (or reads that format).
    Missing(String),
    /// The plugin that offers it was refused.
    Refused(String),
}

impl fmt::Display for NotAvailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(m) | Self::Refused(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for NotAvailable {}

/// The plugins in a plugin folder.
#[derive(Clone, Debug, Default)]
pub struct PluginSet {
    plugins: Vec<InstalledPlugin>,
    /// Plugin ids refused as a whole, and why.
    refused_plugins: BTreeMap<ObjectIdentifier, String>,
    /// Each folder that was refused, and why.
    refusals: Vec<(PathBuf, String)>,
}

impl PluginSet {
    /// Scan `dir` at `now`. A folder that can't be used is listed in
    /// [`PluginSet::refusals`]; only failing to read `dir` itself is an
    /// error.
    ///
    /// # Errors
    /// When `dir` can't be read.
    pub fn scan(dir: &Path, trust: &Trust, now: SystemTime) -> std::io::Result<Self> {
        let mut entries: Vec<PathBuf> = fs::read_dir(dir)?
            .map(|e| e.map(|e| e.path()))
            .collect::<std::io::Result<_>>()?;
        entries.sort();
        let mut set = Self::default();
        let mut accepted = Vec::new();
        let mut claims = Vec::new();
        for (i, folder) in entries.into_iter().enumerate() {
            if i >= trust.max_plugins {
                let why = format!(
                    "is past the first {} plugin folders (max-plugins)",
                    trust.max_plugins
                );
                set.refusals.push((folder, why));
                continue;
            }
            match install(&folder, trust, now) {
                Ok(p) => accepted.push(p),
                Err((why, claimed)) => {
                    if let Some(id) = claimed {
                        claims.push((id, format!("{}: {why}", folder.display())));
                    }
                    set.refusals.push((folder, why));
                }
            }
        }
        set.settle(accepted, claims);
        Ok(set)
    }

    fn refuse_plugin(&mut self, id: ObjectIdentifier, why: String) {
        self.refused_plugins.entry(id).or_insert(why);
    }

    /// Refuse every build of a plugin that a failed folder claims to be,
    /// repeated versions, and plugins whose ids nest. A failed folder's
    /// claim counts only for an id an accepted build has exactly, so an
    /// unsigned file can't refuse a whole arc.
    fn settle(&mut self, accepted: Vec<InstalledPlugin>, claims: Vec<(ObjectIdentifier, String)>) {
        let ids: BTreeSet<ObjectIdentifier> =
            accepted.iter().map(|p| *p.accepted.plugin_id()).collect();
        for (id, why) in claims {
            if ids.contains(&id) {
                self.refuse_plugin(id, why);
            }
        }
        let mut versions: BTreeMap<(ObjectIdentifier, u64), Vec<PathBuf>> = BTreeMap::new();
        for p in &accepted {
            let a = &p.accepted;
            versions
                .entry((*a.plugin_id(), a.version_number()))
                .or_default()
                .push(p.program.clone());
        }
        for ((id, version), programs) in &versions {
            if programs.len() > 1 {
                self.refuse_plugin(
                    *id,
                    format!(
                        "plugin {id} is installed twice with versionNumber {version}: {}",
                        list(programs.iter().map(|p| p.display().to_string()))
                    ),
                );
            }
        }
        for inner in &ids {
            for outer in ids
                .iter()
                .filter(|o| *o != inner && lysis_trust::oids::is_under_or_at(inner, o))
            {
                let why = format!("plugin {inner} nests inside plugin {outer}");
                self.refuse_plugin(*inner, why.clone());
                self.refuse_plugin(*outer, why);
            }
        }
        self.plugins = accepted
            .into_iter()
            .filter(|p| !self.refused_plugins.contains_key(p.accepted.plugin_id()))
            .collect();
    }

    /// The accepted plugins, in no particular order.
    #[must_use]
    pub fn plugins(&self) -> &[InstalledPlugin] {
        &self.plugins
    }

    /// Each folder that was refused, and why.
    #[must_use]
    pub fn refusals(&self) -> &[(PathBuf, String)] {
        &self.refusals
    }

    /// The plugin that decodes `id` in `format_version`: of the accepted
    /// plugins that offer it and read that format, the one with the highest
    /// `versionNumber`.
    ///
    /// # Errors
    /// When the plugin that offers `id` was refused, or none reads that
    /// format.
    pub fn for_reading(
        &self,
        id: &ObjectIdentifier,
        format_version: u64,
    ) -> Result<&InstalledPlugin, NotAvailable> {
        self.refused_for(id)?;
        self.plugins
            .iter()
            .filter(|p| {
                p.accepted
                    .transform(id)
                    .is_some_and(|t| t.reads.contains(&format_version))
            })
            .max_by_key(|p| p.accepted.version_number())
            .ok_or_else(|| {
                NotAvailable::Missing(format!(
                    "needs a plugin that reads format {format_version} of {id}"
                ))
            })
    }

    /// The plugin that writes `id`: of the accepted plugins that offer it,
    /// the one with the highest `versionNumber`.
    ///
    /// # Errors
    /// When the plugin that offers `id` was refused, or none offers it.
    pub fn for_writing(&self, id: &ObjectIdentifier) -> Result<&InstalledPlugin, NotAvailable> {
        self.refused_for(id)?;
        self.plugins
            .iter()
            .filter(|p| p.accepted.transform(id).is_some())
            .max_by_key(|p| p.accepted.version_number())
            .ok_or_else(|| NotAvailable::Missing(format!("needs a plugin that offers {id}")))
    }

    /// Whether a refused plugin's arc holds `id`: then nothing serves it,
    /// rather than whatever else might.
    fn refused_for(&self, id: &ObjectIdentifier) -> Result<(), NotAvailable> {
        match self
            .refused_plugins
            .iter()
            .find(|(plugin, _)| lysis_trust::oids::is_under_or_at(id, plugin))
        {
            Some((_, why)) => Err(NotAvailable::Refused(why.clone())),
            None => Ok(()),
        }
    }
}

fn list(items: impl Iterator<Item = String>) -> String {
    items.collect::<Vec<_>>().join(" and ")
}

pub use lysis_trust::good_name;

/// Check one folder. On refusal, why and the plugin id it claims, if any.
fn install(
    folder: &Path,
    trust: &Trust,
    now: SystemTime,
) -> Result<InstalledPlugin, (String, Option<ObjectIdentifier>)> {
    let name = folder
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| good_name(n))
        .ok_or_else(|| {
            (
                "isn't a plugin folder name (a-z, 0-9, '-', '_', '.')".to_owned(),
                None,
            )
        })?;
    if !fs::symlink_metadata(folder).is_ok_and(|m| m.is_dir()) {
        return Err(("isn't a folder".to_owned(), None));
    }
    let manifest_path = folder.join(format!("{name}.{MANIFEST_EXTENSION}"));
    let bytes = read_limited(
        &manifest_path,
        trust.limits.max_plugin_manifest,
        "max-plugin-manifest",
    )
    .map_err(|e| (format!("can't read {name}.{MANIFEST_EXTENSION}: {e}"), None))?;
    let claim = lysis_trust::claimed_plugin(&bytes, &trust.limits);
    let fail = |why: String| (why, claim.as_ref().map(|c| c.plugin_id));
    // The cheap check first: a manifest for another plugin costs no
    // signature checks.
    if let Some(c) = claim.as_ref().filter(|c| c.name != name) {
        return Err(fail(format!(
            "its manifest names the plugin {}, not {name}",
            if lysis_trust::good_name(&c.name) {
                c.name.as_str()
            } else {
                "(not a plugin name)"
            }
        )));
    }
    let mut store = trust.store.clone();
    store
        .crls
        .extend(crls_beside(folder, name, &trust.limits).map_err(fail)?);
    let accepted = lysis_trust::accept(&bytes, &store, &trust.policy, &trust.limits, now)
        .map_err(|e| fail(e.to_string()))?;
    let Some(binary) = accepted.binary(PLATFORM) else {
        return Err(fail(format!("its manifest has no binary for {PLATFORM}")));
    };
    let program = folder.join(format!("{name}{EXE_SUFFIX}"));
    let digest = digest_file(&program, accepted.digest_algorithm(), trust.max_program)
        .map_err(|e| fail(format!("can't read its program: {e}")))?;
    if digest != binary.digest.digest.as_bytes() {
        return Err(fail(format!(
            "its program's digest doesn't match its signed manifest for {PLATFORM}"
        )));
    }
    // Absolute, but not resolved: on Windows `canonicalize` gives a verbatim
    // path, and the plugin's own folder stays its working folder.
    let program =
        std::path::absolute(&program).map_err(|e| fail(format!("can't find its program: {e}")))?;
    let digest = binary.digest.digest.as_bytes().to_vec();
    Ok(InstalledPlugin {
        accepted,
        program,
        digest,
        max_program: trust.max_program,
    })
}

/// The `*.crl` files in a plugin's folder (the extension in any case), in
/// name order, never the plugin's own program or manifest: regular files
/// only, each at most `max-crl` octets. Listing stops at one more than
/// `max-crls`, so that count is refused without reading every entry; an
/// entry that can't be read refuses the plugin, so no revocation is lost.
fn crls_beside(folder: &Path, name: &str, limits: &TrustLimits) -> Result<Vec<Vec<u8>>, String> {
    let program = format!("{name}{EXE_SUFFIX}");
    let manifest = format!("{name}.{MANIFEST_EXTENSION}");
    let mut paths = Vec::new();
    for entry in fs::read_dir(folder).map_err(|e| format!("can't list its folder: {e}"))? {
        let path = entry
            .map_err(|e| format!("can't list its folder: {e}"))?
            .path();
        let file = path.file_name().map(|n| n.to_string_lossy().into_owned());
        let is_crl = path
            .extension()
            .is_some_and(|x| x.eq_ignore_ascii_case(CRL_EXTENSION));
        let own = |f: &str| f.eq_ignore_ascii_case(&program) || f.eq_ignore_ascii_case(&manifest);
        if is_crl && file.as_deref().is_some_and(|f| !own(f)) {
            paths.push(path);
            if paths.len() > limits.max_crls {
                return Err(format!(
                    "its folder holds more than {} CRL files (max-crls)",
                    limits.max_crls
                ));
            }
        }
    }
    paths.sort();
    paths
        .iter()
        .map(|p| {
            read_limited(p, limits.max_crl, "max-crl").map_err(|e| {
                format!(
                    "can't read {}: {e}",
                    p.file_name()
                        .map_or_else(String::new, |n| n.to_string_lossy().into_owned())
                )
            })
        })
        .collect()
}

/// Open `path` for reading only if it is a regular file: never through a
/// link, and without blocking on a named pipe or opening a device.
pub(crate) fn open_regular(path: &Path) -> std::io::Result<fs::File> {
    let not_regular = || std::io::Error::other("it isn't a regular file");
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(not_regular());
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
        options.custom_flags(i32::try_from(flags.bits()).unwrap_or(0));
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(not_regular());
    }
    Ok(file)
}

/// Read a regular file of at most `max` octets; `setting` names the limit.
fn read_limited(path: &Path, max: usize, setting: &str) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let limit = u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1);
    open_regular(path)?.take(limit).read_to_end(&mut out)?;
    if out.len() > max {
        return Err(std::io::Error::other(format!(
            "it is larger than {max} octets ({setting})"
        )));
    }
    Ok(out)
}

/// The digest of a regular file of at most `max` octets.
fn digest_file(
    path: &Path,
    alg: lysis_trust::algs::DigestAlgorithm,
    max: u64,
) -> std::io::Result<Vec<u8>> {
    let mut h = alg.hasher();
    let mut f = open_regular(path)?.take(max.saturating_add(1));
    let mut buf = vec![0; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            return Ok(h.finalize());
        }
        total = total.saturating_add(n as u64);
        if total > max {
            return Err(std::io::Error::other(format!(
                "it is larger than {max} octets (max-plugin-program)"
            )));
        }
        h.update(&buf[..n]);
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn platform_is_known() {
        assert!(!PLATFORM.is_empty());
    }

    #[test]
    fn not_available_shows_its_message() {
        assert_eq!(NotAvailable::Missing("m".into()).to_string(), "m");
        assert_eq!(NotAvailable::Refused("r".into()).to_string(), "r");
    }
}
