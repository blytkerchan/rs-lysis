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
//!   the plugin it claims to be, so damaging the newest file never brings
//!   back an older build;
//! - two builds of one plugin with the same `versionNumber`;
//! - two plugins that offer one id.
//!
//! The digest is checked when the folder is scanned. Running exactly the
//! copy whose digest was checked comes with the sandbox (step 4d).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use der::asn1::ObjectIdentifier;
use lysis_trust::{AcceptedPlugin, Roots, TrustLimits, TrustPolicy};

/// The Rust target triple this build is for, as manifests name platforms.
pub const PLATFORM: &str = env!("LYSIS_TARGET");

/// The suffix of a program file on this platform.
pub const EXE_SUFFIX: &str = std::env::consts::EXE_SUFFIX;

/// The extension of a signed manifest file.
pub const MANIFEST_EXTENSION: &str = "lysplugin";

/// What trust checks apply when scanning.
#[derive(Clone, Debug)]
pub struct Trust {
    /// The roots a chain may end at: [`Roots::builtin`] in a release.
    pub roots: Roots,
    /// The owner's policy.
    pub policy: TrustPolicy,
    /// The limits on what is read.
    pub limits: TrustLimits,
}

impl Default for Trust {
    fn default() -> Self {
        Self {
            roots: Roots::builtin(),
            policy: TrustPolicy::default(),
            limits: TrustLimits::default(),
        }
    }
}

/// An accepted plugin and its program.
#[derive(Clone, Debug)]
pub struct InstalledPlugin {
    accepted: AcceptedPlugin,
    program: PathBuf,
}

impl InstalledPlugin {
    /// What its signed manifest says.
    #[must_use]
    pub const fn accepted(&self) -> &AcceptedPlugin {
        &self.accepted
    }

    /// Its program, whose digest matched the manifest when it was scanned.
    #[must_use]
    pub fn program(&self) -> &Path {
        &self.program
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
        for folder in entries {
            match install(&folder, trust, now) {
                Ok(p) => accepted.push(p),
                Err((why, claimed)) => {
                    if let Some(id) = claimed {
                        set.refuse_plugin(id, format!("{}: {why}", folder.display()));
                    }
                    set.refusals.push((folder, why));
                }
            }
        }
        set.settle(accepted);
        Ok(set)
    }

    fn refuse_plugin(&mut self, id: ObjectIdentifier, why: String) {
        self.refused_plugins.entry(id).or_insert(why);
    }

    /// Drop builds of refused plugins, then refuse repeated versions and ids
    /// offered by two plugins.
    fn settle(&mut self, accepted: Vec<InstalledPlugin>) {
        let mut versions: BTreeMap<(ObjectIdentifier, u64), Vec<PathBuf>> = BTreeMap::new();
        let mut offers: BTreeMap<ObjectIdentifier, BTreeSet<ObjectIdentifier>> = BTreeMap::new();
        for p in &accepted {
            let a = &p.accepted;
            versions
                .entry((*a.plugin_id(), a.version_number()))
                .or_default()
                .push(p.program.clone());
            for t in a.transforms() {
                offers.entry(t.id).or_default().insert(*a.plugin_id());
            }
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
        for (transform, plugins) in &offers {
            if plugins.len() > 1 {
                let why = format!(
                    "{transform} is offered by two plugins: {}",
                    list(plugins.iter().map(ToString::to_string))
                );
                for id in plugins {
                    self.refuse_plugin(*id, why.clone());
                }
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

/// Whether `name` can be a folder and program name on every platform: 1 to
/// 64 of `a-z`, `0-9`, `-`, `_` and `.`, starting with a letter or digit.
#[must_use]
pub fn good_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b))
}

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
    let bytes = read_limited(&manifest_path, trust.limits.max_plugin_manifest)
        .map_err(|e| (format!("can't read {name}.{MANIFEST_EXTENSION}: {e}"), None))?;
    let claimed = lysis_trust::claimed_plugin(&bytes, &trust.limits).map(|(id, _)| id);
    let fail = |why: String| (why, claimed);
    let accepted = lysis_trust::accept(&bytes, &trust.roots, &trust.policy, &trust.limits, now)
        .map_err(|e| fail(e.to_string()))?;
    if accepted.name() != name {
        return Err(fail(format!(
            "its manifest names the plugin {}, not {name}",
            accepted.name()
        )));
    }
    let Some(binary) = accepted.binary(PLATFORM) else {
        return Err(fail(format!("its manifest has no binary for {PLATFORM}")));
    };
    let program = folder.join(format!("{name}{EXE_SUFFIX}"));
    let digest = digest_file(&program, accepted.digest_algorithm())
        .map_err(|e| fail(format!("can't read its program: {e}")))?;
    if digest != binary.digest.digest.as_bytes() {
        return Err(fail(format!(
            "its program's digest doesn't match its signed manifest for {PLATFORM}"
        )));
    }
    let program =
        fs::canonicalize(&program).map_err(|e| fail(format!("can't find its program: {e}")))?;
    Ok(InstalledPlugin { accepted, program })
}

/// Read a file of at most `max` octets.
fn read_limited(path: &Path, max: usize) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let limit = u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1);
    fs::File::open(path)?.take(limit).read_to_end(&mut out)?;
    if out.len() > max {
        return Err(std::io::Error::other(format!(
            "it is larger than {max} octets (max-plugin-manifest)"
        )));
    }
    Ok(out)
}

fn digest_file(path: &Path, alg: lysis_trust::algs::DigestAlgorithm) -> std::io::Result<Vec<u8>> {
    let mut h = alg.hasher();
    let mut f = fs::File::open(path)?;
    let mut buf = vec![0; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            return Ok(h.finalize());
        }
        h.update(&buf[..n]);
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert!(good_name("lysis-preflate"));
        assert!(good_name("a.b_c-1"));
        assert!(!good_name(""));
        assert!(!good_name(".hidden"));
        assert!(!good_name("-x"));
        assert!(!good_name("Upper"));
        assert!(!good_name("a/b"));
        assert!(!good_name(&"a".repeat(65)));
        assert!(!PLATFORM.is_empty());
    }

    #[test]
    fn not_available_shows_its_message() {
        assert_eq!(NotAvailable::Missing("m".into()).to_string(), "m");
        assert_eq!(NotAvailable::Refused("r".into()).to_string(), "r");
    }
}
