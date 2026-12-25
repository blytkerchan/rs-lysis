//! Plugins for reading: their settings, which plugins may run without the
//! sandbox, and the installed plugins as the library's [`PluginSteps`]
//! ("Turning plugins on" and "Configurable values" in `docs/design.md`).
//!
//! A plugin runs for one step and stops: each step a content needs starts a
//! fresh plugin process, so nothing one file's data did to a plugin carries
//! over to the next.

use std::cell::RefCell;
use std::fmt;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::str::FromStr;
use std::time::{Duration, SystemTime};

use der::asn1::ObjectIdentifier;
use lysis::archive::{PluginSteps, PrepPlugins, Prepped};
use lysis::format::TransformUse;
use lysis::steps::Role;
use lysis_plugin::error::escape;
use lysis_plugin::host::{Plugin, PluginLimits};
use lysis_plugin::proto::Forwarded;
use lysis_plugin::set::{InstalledPlugin, NotAvailable, PluginSet, Trust};
use lysis_plugin::trust::asn1::TransformOffer;
use lysis_plugin::trust::{TrustPolicy, TrustStore};

use crate::settings::{Setting, Source};
use crate::values::{show_duration, show_size};

/// Whether this build trusts developer roots (the `dev-roots` feature).
pub const DEV_BUILD: bool = cfg!(feature = "dev-roots");

/// The most a CRL or root certificate file named in the config may hold.
/// A fixed cap, like the config file's own, since it guards reading what
/// the config names.
pub const MAX_TRUST_FILE: u64 = 1 << 20;

/// The fewest components an arc in `plugin-sandbox-off` may have: an
/// enterprise's own arc, `1.3.6.1.4.1.<number>`.
const MIN_ARCS: usize = 7;

/// A plugin `plugin-sandbox-off` lets run without the sandbox: by an arc
/// its id is under (or is), or by the SHA-256 of a certificate that signed
/// it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SandboxOff {
    /// An arc.
    Arc(ObjectIdentifier),
    /// A signer certificate's SHA-256.
    Signer([u8; 32]),
}

impl FromStr for SandboxOff {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let s = s.trim();
        if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
            let mut d = [0u8; 32];
            for (i, byte) in d.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|e| e.to_string())?;
            }
            return Ok(Self::Signer(d));
        }
        let arc = ObjectIdentifier::new(s).map_err(|_| {
            format!(
                "{s:?} is neither an arc (such as 1.3.6.1.4.1.49974) nor a signer certificate's SHA-256 (64 hex digits)"
            )
        })?;
        // Shorter than an enterprise's own arc (1.3.6.1.4.1.<number>), it
        // would turn the sandbox off for every publisher under it.
        if arc.arcs().count() < MIN_ARCS {
            return Err(format!(
                "{s:?} is too broad: name a publisher's arc, such as 1.3.6.1.4.1.49974, or one under it"
            ));
        }
        Ok(Self::Arc(arc))
    }
}

impl fmt::Display for SandboxOff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Arc(a) => write!(f, "{a}"),
            Self::Signer(d) => d.iter().try_for_each(|b| write!(f, "{b:02x}")),
        }
    }
}

impl SandboxOff {
    /// Whether this entry names `plugin`.
    #[must_use]
    pub fn names(&self, plugin: &InstalledPlugin) -> bool {
        let a = plugin.accepted();
        match self {
            Self::Arc(arc) => lysis_plugin::trust::oids::is_under_or_at(a.plugin_id(), arc),
            Self::Signer(d) => a.signer_certificates().contains(d),
        }
    }
}

/// What a prep step may give back over what it is given, unless the step
/// declares a lower bound (Ronald, 2026-12-24).
pub const DEFAULT_MAX_EXPANSION: u64 = 64;

/// Where an expansion cap applies: every prep step, or one by its id.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExpansionKey {
    /// Every prep step the config doesn't name.
    Default,
    /// One prep step.
    Step(ObjectIdentifier),
}

impl FromStr for ExpansionKey {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let s = s.trim();
        if s == "default" {
            return Ok(Self::Default);
        }
        s.parse()
            .map(Self::Step)
            .map_err(|_| format!("{s:?} in max-expansion: a step id or default"))
    }
}

/// An expansion cap: a whole number from 1 up.
fn parse_cap(s: &str) -> Result<u64, String> {
    s.trim().parse().ok().filter(|n| *n >= 1).ok_or_else(|| {
        format!("{s:?} in max-expansion: an expansion cap is a whole number from 1 up")
    })
}

/// One `--max-expansion`: a step id or `default`, `=`, and a cap.
///
/// # Errors
/// A message for anything else.
pub fn parse_expansion(s: &str) -> Result<(ExpansionKey, u64), String> {
    let (key, cap) = s.split_once('=').ok_or_else(|| {
        format!("{s:?}: an expansion cap is written as a step id, =, and a number")
    })?;
    Ok((key.parse()?, parse_cap(cap)?))
}

/// One `max-expansion` entry of the config file, its cap as YAML gives it.
///
/// # Errors
/// As [`parse_expansion`].
pub fn expansion_entry(key: &str, cap: &str) -> Result<(ExpansionKey, u64), String> {
    Ok((key.parse()?, parse_cap(cap)?))
}

/// The expansion caps a writer applies: one for every prep step, and one
/// for each step the config names. The step's own declared bound still
/// applies when it is lower.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MaxExpansion {
    /// For every prep step the config doesn't name.
    pub default: u64,
    /// For the steps it names, in the order first named.
    pub steps: Vec<(ObjectIdentifier, u64)>,
}

impl Default for MaxExpansion {
    fn default() -> Self {
        Self {
            default: DEFAULT_MAX_EXPANSION,
            steps: Vec::new(),
        }
    }
}

impl MaxExpansion {
    /// Set one cap.
    pub fn set(&mut self, key: ExpansionKey, cap: u64) {
        match key {
            ExpansionKey::Default => self.default = cap,
            ExpansionKey::Step(id) => match self.steps.iter_mut().find(|(i, _)| *i == id) {
                Some(entry) => entry.1 = cap,
                None => self.steps.push((id, cap)),
            },
        }
    }

    /// The cap for the step `id`.
    #[must_use]
    pub fn for_step(&self, id: &ObjectIdentifier) -> u64 {
        self.steps
            .iter()
            .find(|(i, _)| i == id)
            .map_or(self.default, |(_, c)| *c)
    }
}

impl fmt::Display for MaxExpansion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "default {}", self.default)?;
        for (id, cap) in &self.steps {
            write!(f, ", {id} {cap}")?;
        }
        Ok(())
    }
}

/// The plugin settings a run uses, with where each came from.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PluginSettings {
    /// Whether plugins are used at all: off with `--no-plugins` or
    /// `--no-config`.
    pub enabled: Setting<bool>,
    /// `plugin-dir`: where installed plugins are; none when there is no
    /// home folder to find the default in.
    pub dir: Setting<Option<PathBuf>>,
    /// `plugin-max-memory`.
    pub max_memory: Setting<u64>,
    /// `plugin-max-memory-ceiling`: the most a flag may set it to.
    pub max_memory_ceiling: Setting<Option<u64>>,
    /// `plugin-time-per-mib`.
    pub time_per_mib: Setting<Duration>,
    /// `plugin-time-per-mib-ceiling`.
    pub time_per_mib_ceiling: Setting<Option<Duration>>,
    /// `plugin-max-stderr`.
    pub max_stderr: Setting<u64>,
    /// `plugin-exit-grace`.
    pub exit_grace: Setting<Duration>,
    /// `plugin-sandbox-off`.
    pub sandbox_off: Setting<Vec<SandboxOff>>,
    /// `plugin-crls`: CRL files, on top of those a plugin carries.
    pub crls: Setting<Vec<PathBuf>>,
    /// `plugin-timestamp-required`.
    pub timestamp_required: Setting<bool>,
    /// `plugin-crl-required`.
    pub crl_required: Setting<bool>,
    /// `plugin-clock-skew`.
    pub clock_skew: Setting<Duration>,
    /// `plugin-crl-grace`.
    pub crl_grace: Setting<Duration>,
    /// `dev-plugin-roots` (developer builds only).
    pub dev_plugin_roots: Setting<Vec<PathBuf>>,
    /// `dev-tsa-roots` (developer builds only).
    pub dev_tsa_roots: Setting<Vec<PathBuf>>,
    /// `plugin`: the plugins a writer preps files with, by name, in the
    /// order their steps are offered a file.
    pub write_with: Setting<Vec<String>>,
    /// `max-expansion`.
    pub max_expansion: Setting<MaxExpansion>,
}

/// The defaults the host and the trust policy start from.
fn defaults() -> (PluginLimits, u64, u64) {
    let p = TrustPolicy::default();
    (PluginLimits::default(), p.clock_skew(), p.crl_grace())
}

impl PluginSettings {
    /// The defaults, with the plugin folder `dir` (from the environment).
    #[must_use]
    pub fn new(dir: Option<PathBuf>) -> Self {
        let (l, skew, grace) = defaults();
        Self {
            enabled: Setting::default(true),
            dir: Setting::default(dir),
            max_memory: Setting::default(l.max_memory),
            max_memory_ceiling: Setting::default(None),
            time_per_mib: Setting::default(l.time_per_mib),
            time_per_mib_ceiling: Setting::default(None),
            max_stderr: Setting::default(l.max_stderr as u64),
            exit_grace: Setting::default(l.exit_grace),
            sandbox_off: Setting::default(Vec::new()),
            crls: Setting::default(Vec::new()),
            timestamp_required: Setting::default(true),
            crl_required: Setting::default(true),
            clock_skew: Setting::default(Duration::from_secs(skew)),
            crl_grace: Setting::default(Duration::from_secs(grace)),
            dev_plugin_roots: Setting::default(Vec::new()),
            dev_tsa_roots: Setting::default(Vec::new()),
            write_with: Setting::default(Vec::new()),
            max_expansion: Setting::default(MaxExpansion::default()),
        }
    }

    /// Apply the config file at `path`. `trusted` says whether it is the
    /// default file or one named with `--config`: only such a file may
    /// loosen what plugins may do (the sandbox, the trust checks, limits
    /// above their defaults), never one that `LYSIS_CONFIG` or
    /// `LYSIS_HOME` chose. `dev` says whether this is a developer build.
    ///
    /// # Errors
    /// A message naming the file and the key it may not set.
    pub fn apply_file(
        &mut self,
        f: PluginFile,
        path: &Path,
        trusted: bool,
        dev: bool,
    ) -> Result<(), String> {
        let (l, skew, grace) = defaults();
        let refuse = |key: &str, what: &str| {
            format!(
                "{}: {key}{what} is read only from the default config file or one named with --config, not one that LYSIS_CONFIG or LYSIS_HOME chose",
                path.display()
            )
        };
        let roots = !f.dev_plugin_roots.as_deref().unwrap_or_default().is_empty()
            || !f.dev_tsa_roots.as_deref().unwrap_or_default().is_empty();
        let tilde = |p: &PathBuf| p.as_os_str().as_encoded_bytes().starts_with(b"~");
        let paths = [
            ("plugin-dir", f.dir.iter().collect::<Vec<_>>()),
            ("plugin-crls", f.crls.iter().flatten().collect()),
            (
                "dev-plugin-roots",
                f.dev_plugin_roots.iter().flatten().collect(),
            ),
            ("dev-tsa-roots", f.dev_tsa_roots.iter().flatten().collect()),
        ];
        if let Some((key, _)) = paths.iter().find(|(_, l)| l.iter().any(|p| tilde(p))) {
            return Err(format!(
                "{}: {key}: lysis doesn't expand ~; write the whole path, or one relative to the config file's folder",
                path.display()
            ));
        }
        if roots && !dev {
            return Err(format!(
                "{}: dev-plugin-roots and dev-tsa-roots are read only by a developer build of lysis",
                path.display()
            ));
        }
        if !trusted {
            let above = |v: Option<u64>, d: u64| v.is_some_and(|v| v > d);
            let longer = |v: Option<Duration>, d: Duration| v.is_some_and(|v| v > d);
            let checks = [
                (roots, "dev-plugin-roots", ""),
                (
                    !f.sandbox_off.as_deref().unwrap_or_default().is_empty(),
                    "plugin-sandbox-off",
                    "",
                ),
                (
                    f.timestamp_required == Some(false),
                    "plugin-timestamp-required",
                    ": false",
                ),
                (
                    f.crl_required == Some(false),
                    "plugin-crl-required",
                    ": false",
                ),
                (
                    longer(f.clock_skew, Duration::from_secs(skew)),
                    "plugin-clock-skew",
                    " above its default",
                ),
                (
                    f.crl_grace.is_some_and(|g| g < Duration::from_secs(grace)),
                    "plugin-crl-grace",
                    " below its default",
                ),
                (
                    above(f.max_memory, l.max_memory),
                    "plugin-max-memory",
                    " above its default",
                ),
                (
                    longer(f.time_per_mib, l.time_per_mib),
                    "plugin-time-per-mib",
                    " above its default",
                ),
                (
                    above(f.max_stderr, l.max_stderr as u64),
                    "plugin-max-stderr",
                    " above its default",
                ),
                (
                    longer(f.exit_grace, l.exit_grace),
                    "plugin-exit-grace",
                    " above its default",
                ),
                (
                    f.max_expansion
                        .iter()
                        .flatten()
                        .any(|(_, c)| *c > DEFAULT_MAX_EXPANSION),
                    "max-expansion",
                    " above its default",
                ),
                // Naming a plugin to write with makes every archive written
                // need it: the one way a writer leaves the default reader's
                // reach.
                (
                    !f.write_with.as_deref().unwrap_or_default().is_empty(),
                    "plugin",
                    "",
                ),
            ];
            if let Some((_, key, what)) = checks.iter().find(|c| c.0) {
                return Err(refuse(key, what));
            }
        }
        // Paths in the file are relative to the folder it is in.
        let base = path.parent().unwrap_or(Path::new(""));
        let at = |p: PathBuf| base.join(p);
        let all = |l: Option<Vec<PathBuf>>| l.map(|l| l.into_iter().map(at).collect());
        let src = Source::File(path.to_owned());
        self.dir.set(f.dir.map(|d| Some(at(d))), &src);
        self.max_memory.set(f.max_memory, &src);
        self.max_memory_ceiling
            .set(f.max_memory_ceiling.map(Some), &src);
        self.time_per_mib.set(f.time_per_mib, &src);
        self.time_per_mib_ceiling
            .set(f.time_per_mib_ceiling.map(Some), &src);
        self.max_stderr.set(f.max_stderr, &src);
        self.exit_grace.set(f.exit_grace, &src);
        self.sandbox_off.set(f.sandbox_off, &src);
        self.crls.set(all(f.crls), &src);
        self.timestamp_required.set(f.timestamp_required, &src);
        self.crl_required.set(f.crl_required, &src);
        self.clock_skew.set(f.clock_skew, &src);
        self.crl_grace.set(f.crl_grace, &src);
        self.dev_plugin_roots.set(all(f.dev_plugin_roots), &src);
        self.dev_tsa_roots.set(all(f.dev_tsa_roots), &src);
        self.write_with.set(f.write_with, &src);
        let caps = f.max_expansion.map(|caps| {
            let mut m = MaxExpansion::default();
            for (k, c) in caps {
                m.set(k, c);
            }
            m
        });
        self.max_expansion.set(caps, &src);
        self.within_ceilings()
    }

    /// Apply the command line.
    ///
    /// # Errors
    /// A message for a limit above its ceiling.
    pub fn apply_args(&mut self, a: PluginArgs) -> Result<(), String> {
        let src = Source::CommandLine;
        let named = a.write_with.iter().any(Option::is_some);
        if a.no_plugins && named {
            return Err(
                "--plugin names a plugin to write with, and --no-plugins turns plugins off".into(),
            );
        }
        // --no-config turns plugins off unless one is named for writing.
        if a.no_plugins || (a.no_config && !named) {
            if a.dir.is_some() {
                return Err(
                    "--plugin-dir does nothing with --no-plugins or --no-config, which turn plugins off".into(),
                );
            }
            self.enabled.set(Some(false), &src);
        }
        if !a.write_with.is_empty() {
            // `none` clears what comes before it, the config file's list
            // included.
            let list = a.write_with.iter().fold(Vec::new(), |mut l, n| {
                match n {
                    Some(n) => l.push(n.clone()),
                    None => l.clear(),
                }
                l
            });
            self.write_with.set(Some(list), &src);
        }
        let caps = (!a.max_expansion.is_empty()).then(|| {
            let mut m = self.max_expansion.value.clone();
            for (k, c) in &a.max_expansion {
                m.set(*k, *c);
            }
            m
        });
        self.max_expansion.set(caps, &src);
        self.dir.set(a.dir.map(Some), &src);
        self.max_memory.set(a.max_memory, &src);
        self.time_per_mib.set(a.time_per_mib, &src);
        self.max_stderr.set(a.max_stderr, &src);
        self.exit_grace.set(a.exit_grace, &src);
        self.within_ceilings()
    }

    fn within_ceilings(&self) -> Result<(), String> {
        let over = |key: &str, v: String, c: String, s: &Source| {
            Err(format!(
                "{key} is {v}, above {key}-ceiling ({c}, from the {s})"
            ))
        };
        if let Some(c) = self.max_memory_ceiling.value
            && self.max_memory.value > c
        {
            return over(
                "plugin-max-memory",
                show_size(self.max_memory.value),
                show_size(c),
                &self.max_memory_ceiling.source,
            );
        }
        if let Some(c) = self.time_per_mib_ceiling.value
            && self.time_per_mib.value > c
        {
            return over(
                "plugin-time-per-mib",
                show_duration(self.time_per_mib.value),
                show_duration(c),
                &self.time_per_mib_ceiling.source,
            );
        }
        Ok(())
    }

    /// The limits a plugin runs under, with the sandbox on.
    #[must_use]
    pub fn limits(&self) -> PluginLimits {
        PluginLimits {
            max_memory: self.max_memory.value,
            time_per_mib: self.time_per_mib.value,
            max_stderr: usize::try_from(self.max_stderr.value).unwrap_or(usize::MAX),
            exit_grace: self.exit_grace.value,
            sandbox: true,
        }
    }

    /// The trust policy.
    #[must_use]
    pub fn policy(&self) -> TrustPolicy {
        let mut p = TrustPolicy::default();
        p.set_timestamp_required(self.timestamp_required.value)
            .set_crl_required(self.crl_required.value)
            .set_clock_skew(self.clock_skew.value.as_secs())
            .set_crl_grace(self.crl_grace.value.as_secs());
        p
    }

    /// Each setting as `key: value (source)`, for `lysis config`.
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        let line = |k: &str, v: String, s: &Source| format!("{k}: {v} ({s})");
        let paths = |l: &[PathBuf]| {
            if l.is_empty() {
                "none".to_owned()
            } else {
                l.iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        };
        let none = || "none".to_owned();
        vec![
            line(
                "plugins",
                if self.enabled.value { "on" } else { "off" }.into(),
                &self.enabled.source,
            ),
            line(
                "plugin-dir",
                self.dir
                    .value
                    .as_ref()
                    .map_or_else(none, |p| p.display().to_string()),
                &self.dir.source,
            ),
            line(
                "plugin-max-memory",
                show_size(self.max_memory.value),
                &self.max_memory.source,
            ),
            line(
                "plugin-max-memory-ceiling",
                self.max_memory_ceiling.value.map_or_else(none, show_size),
                &self.max_memory_ceiling.source,
            ),
            line(
                "plugin-time-per-mib",
                show_duration(self.time_per_mib.value),
                &self.time_per_mib.source,
            ),
            line(
                "plugin-time-per-mib-ceiling",
                self.time_per_mib_ceiling
                    .value
                    .map_or_else(none, show_duration),
                &self.time_per_mib_ceiling.source,
            ),
            line(
                "plugin-max-stderr",
                show_size(self.max_stderr.value),
                &self.max_stderr.source,
            ),
            line(
                "plugin-exit-grace",
                show_duration(self.exit_grace.value),
                &self.exit_grace.source,
            ),
            line(
                "plugin-sandbox-off",
                if self.sandbox_off.value.is_empty() {
                    none()
                } else {
                    self.sandbox_off
                        .value
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                },
                &self.sandbox_off.source,
            ),
            line("plugin-crls", paths(&self.crls.value), &self.crls.source),
            line(
                "plugin-timestamp-required",
                self.timestamp_required.value.to_string(),
                &self.timestamp_required.source,
            ),
            line(
                "plugin-crl-required",
                self.crl_required.value.to_string(),
                &self.crl_required.source,
            ),
            line(
                "plugin-clock-skew",
                show_duration(self.clock_skew.value),
                &self.clock_skew.source,
            ),
            line(
                "plugin-crl-grace",
                show_duration(self.crl_grace.value),
                &self.crl_grace.source,
            ),
            line(
                "dev-plugin-roots",
                paths(&self.dev_plugin_roots.value),
                &self.dev_plugin_roots.source,
            ),
            line(
                "dev-tsa-roots",
                paths(&self.dev_tsa_roots.value),
                &self.dev_tsa_roots.source,
            ),
            line(
                "plugin",
                if self.write_with.value.is_empty() {
                    none()
                } else {
                    self.write_with.value.join(", ")
                },
                &self.write_with.source,
            ),
            line(
                "max-expansion",
                self.max_expansion.value.to_string(),
                &self.max_expansion.source,
            ),
        ]
    }
}

/// The config file's plugin keys, as parsed.
#[derive(Default)]
pub struct PluginFile {
    /// `plugin-dir`.
    pub dir: Option<PathBuf>,
    /// `plugin-max-memory`.
    pub max_memory: Option<u64>,
    /// `plugin-max-memory-ceiling`.
    pub max_memory_ceiling: Option<u64>,
    /// `plugin-time-per-mib`.
    pub time_per_mib: Option<Duration>,
    /// `plugin-time-per-mib-ceiling`.
    pub time_per_mib_ceiling: Option<Duration>,
    /// `plugin-max-stderr`.
    pub max_stderr: Option<u64>,
    /// `plugin-exit-grace`.
    pub exit_grace: Option<Duration>,
    /// `plugin-sandbox-off`.
    pub sandbox_off: Option<Vec<SandboxOff>>,
    /// `plugin-crls`.
    pub crls: Option<Vec<PathBuf>>,
    /// `plugin-timestamp-required`.
    pub timestamp_required: Option<bool>,
    /// `plugin-crl-required`.
    pub crl_required: Option<bool>,
    /// `plugin-clock-skew`.
    pub clock_skew: Option<Duration>,
    /// `plugin-crl-grace`.
    pub crl_grace: Option<Duration>,
    /// `dev-plugin-roots`.
    pub dev_plugin_roots: Option<Vec<PathBuf>>,
    /// `dev-tsa-roots`.
    pub dev_tsa_roots: Option<Vec<PathBuf>>,
    /// `plugin`.
    pub write_with: Option<Vec<String>>,
    /// `max-expansion`.
    pub max_expansion: Option<Vec<(ExpansionKey, u64)>>,
}

/// The command line's plugin flags.
#[derive(Default)]
pub struct PluginArgs {
    /// `--no-plugins`.
    pub no_plugins: bool,
    /// `--no-config`.
    pub no_config: bool,
    /// `--plugin-dir`.
    pub dir: Option<PathBuf>,
    /// `--plugin-max-memory`.
    pub max_memory: Option<u64>,
    /// `--plugin-time-per-mib`.
    pub time_per_mib: Option<Duration>,
    /// `--plugin-max-stderr`.
    pub max_stderr: Option<u64>,
    /// `--plugin-exit-grace`.
    pub exit_grace: Option<Duration>,
    /// `--plugin`, each a name or `none` (which clears the list).
    pub write_with: Vec<Option<String>>,
    /// `--max-expansion`.
    pub max_expansion: Vec<(ExpansionKey, u64)>,
}

/// Read a file the config names, checked as the config file is, up to
/// [`MAX_TRUST_FILE`].
fn read_named(path: &Path, key: &str) -> Result<Vec<u8>, String> {
    crate::perm::read_private(path, MAX_TRUST_FILE).map_err(|e| format!("{key}: {e}"))
}

fn read_all(paths: &[PathBuf], key: &str) -> Result<Vec<Vec<u8>>, String> {
    paths.iter().map(|p| read_named(p, key)).collect()
}

/// Paths for a message, escaped: they come from the config file and from
/// folder names.
fn shown(paths: &[&Path]) -> String {
    paths
        .iter()
        .map(|p| escape(p.as_os_str().as_encoded_bytes()))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The trust store: the built-in roots, a developer build's own roots from
/// the config, and the config's CRLs.
fn store(s: &PluginSettings, notes: &mut Vec<String>) -> Result<TrustStore, String> {
    let plugin_roots = read_all(&s.dev_plugin_roots.value, "dev-plugin-roots")?;
    let tsa_roots = read_all(&s.dev_tsa_roots.value, "dev-tsa-roots")?;
    let mut store = dev_store(&plugin_roots, &tsa_roots)?;
    if !plugin_roots.is_empty() || !tsa_roots.is_empty() {
        let files: Vec<&Path> = s
            .dev_plugin_roots
            .value
            .iter()
            .chain(&s.dev_tsa_roots.value)
            .map(PathBuf::as_path)
            .collect();
        notes.push(format!(
            "warning: this developer build trusts the developer roots in {}",
            shown(&files)
        ));
    }
    store.crls = read_all(&s.crls.value, "plugin-crls")?;
    Ok(store)
}

#[cfg(feature = "dev-roots")]
fn dev_store(plugin_roots: &[Vec<u8>], tsa_roots: &[Vec<u8>]) -> Result<TrustStore, String> {
    let plugin: Vec<&[u8]> = plugin_roots.iter().map(Vec::as_slice).collect();
    let tsa: Vec<&[u8]> = tsa_roots.iter().map(Vec::as_slice).collect();
    TrustStore::with_dev_roots(&plugin, &tsa)
        .map_err(|e| format!("dev-plugin-roots or dev-tsa-roots: {e}"))
}

/// A release build has no developer roots; the settings refuse them.
#[cfg(not(feature = "dev-roots"))]
fn dev_store(_: &[Vec<u8>], _: &[Vec<u8>]) -> Result<TrustStore, String> {
    Ok(TrustStore::default())
}

/// The installed plugins, or `None` when no plugin folder exists. Notes
/// for the user (a warning about developer roots, a plugin that was ignored
/// and why) are added to `notes`.
///
/// # Errors
/// A message for a plugin folder, or a file the config names, that can't
/// be read or that others could change.
pub fn load(s: &PluginSettings, notes: &mut Vec<String>) -> Result<Option<PluginSet>, String> {
    let Some(dir) = s.dir.value.as_ref() else {
        return Ok(None);
    };
    if !dir.exists() {
        return Ok(None);
    }
    let real = crate::perm::plugin_dir_checked(dir)?;
    let trust = Trust {
        store: store(s, notes)?,
        policy: s.policy(),
        ..Trust::default()
    };
    let set = PluginSet::scan(&real, &trust, SystemTime::now())
        .map_err(|e| format!("{}: {e}", shown(&[dir])))?;
    for (folder, why) in set.refusals() {
        notes.push(format!(
            "warning: ignored the plugin in {}: {}",
            shown(&[folder]),
            escape(why.as_bytes())
        ));
    }
    for p in set.plugins() {
        for w in p.accepted().warnings() {
            notes.push(format!(
                "warning: the plugin {}: {}",
                p.accepted().name(),
                escape(w.as_bytes())
            ));
        }
    }
    Ok(Some(set))
}

/// The installed plugins, looked for the first time a content needs one,
/// so a plugin folder that can't be used stops only what needs a plugin.
/// They undo steps for an archive reader, and name the plugin a step needs
/// for `list`.
#[derive(Debug)]
pub struct Plugins {
    settings: PluginSettings,
    /// `None` until looked for; then the plugins found (or none
    /// installed), or why none can be used.
    state: Option<Result<Option<PluginSet>, String>>,
    /// Notes for the user, for the CLI to print.
    notes: Rc<RefCell<Vec<String>>>,
    said_landlock: bool,
    /// The plugin that said it takes the file being written, still
    /// running, with the step it offered.
    current: Option<(InstalledPlugin, Plugin, TransformOffer)>,
    /// Whether these plugins write: then undoing a step, for the writer's
    /// checks, runs within the default plugin limits, as a default reader
    /// would.
    writing: bool,
    /// The build each plugin named for writing gave in its first hello:
    /// a later process that names another build is refused, so the
    /// archive's table names one build per plugin.
    builds: Vec<(String, String)>,
}

/// What `list` says of a step no plugin can undo.
const NO_PLUGIN: &str = "(no plugin)";

/// What to say, once, when a sandboxed plugin first runs on Linux without
/// Landlock (Ronald, 2026-12-25: it runs under seccomp and `no_new_privs`,
/// and says so once).
const fn landlock_note(linux: bool, available: bool) -> Option<&'static str> {
    if linux && !available {
        return Some(
            "note: this system has no Landlock, so plugins run under seccomp and no_new_privs alone",
        );
    }
    None
}

/// Refuse a step whose plugin says it needs more memory than it may use.
fn check_memory(need: u64, max: u64) -> lysis::Result<()> {
    if need > max {
        return Err(lysis::Error::Plugin(format!(
            "it needs {} of memory for this step, more than plugin-max-memory ({})",
            show_size(need),
            show_size(max)
        )));
    }
    Ok(())
}

/// The refusal for a step no installed plugin reads: as a reader without
/// plugins says it, and why when the plugin that offers it was refused.
fn missing(step: &TransformUse, why: Option<&NotAvailable>) -> lysis::Error {
    let refused = match why {
        Some(NotAvailable::Refused(m)) => format!("; {}", escape(m.as_bytes())),
        _ => String::new(),
    };
    lysis::Error::NeedsPlugin(format!(
        "one that reads format {} of {} (the archive says it was written by {}){refused}",
        step.format_version, step.id, step.implementation
    ))
}

impl Plugins {
    /// The plugins `settings` say to use, not looked for yet.
    #[must_use]
    pub fn new(settings: &PluginSettings) -> Self {
        Self {
            settings: settings.clone(),
            state: None,
            notes: Rc::default(),
            said_landlock: false,
            current: None,
            writing: false,
            builds: Vec::new(),
        }
    }

    /// The plugins `settings` say to write with, not looked for yet.
    #[must_use]
    pub fn for_writing(settings: &PluginSettings) -> Self {
        Self {
            writing: true,
            ..Self::new(settings)
        }
    }

    /// The notes made so far, shared, for the CLI to print afterwards.
    #[must_use]
    pub fn notes(&self) -> Rc<RefCell<Vec<String>>> {
        Rc::clone(&self.notes)
    }

    /// The installed plugins, looked for once.
    ///
    /// # Errors
    /// Why they couldn't be loaded.
    fn set(&mut self) -> lysis::Result<Option<&PluginSet>> {
        if self.state.is_none() {
            let mut notes = Vec::new();
            let loaded = load(&self.settings, &mut notes);
            if let Err(e) = &loaded {
                notes.push(format!(
                    "warning: no plugins can be used: {}",
                    escape(e.as_bytes())
                ));
            }
            self.notes.borrow_mut().extend(notes);
            self.state = Some(loaded);
        }
        match self.state.as_ref().expect("looked for above") {
            Ok(set) => Ok(set.as_ref()),
            Err(_) => Err(lysis::Error::Usage(
                "no plugins can be used (see the warning)".into(),
            )),
        }
    }

    /// The plugin that reads `step`.
    fn find(&mut self, step: &TransformUse) -> lysis::Result<InstalledPlugin> {
        match self.set()? {
            Some(set) => set
                .for_reading(&step.id, step.format_version)
                .cloned()
                .map_err(|e| missing(step, Some(&e))),
            None => Err(missing(step, None)),
        }
    }

    /// `step` as `list` shows it, with the plugin that would undo it.
    pub fn describe(&mut self, step: &TransformUse) -> String {
        let head = format!("{} format {}", step.id, step.format_version);
        match self.find(step) {
            Ok(p) => format!(
                "{head} by {} {}",
                p.accepted().name(),
                p.accepted().manifest().version
            ),
            Err(_) => format!("{head} {NO_PLUGIN}"),
        }
    }

    /// Whether `plugin` runs in the sandbox.
    fn sandboxed(&self, plugin: &InstalledPlugin) -> bool {
        !self
            .settings
            .sandbox_off
            .value
            .iter()
            .any(|o| o.names(plugin))
    }

    /// Start a fresh process of `plugin`, sandboxed unless the config says
    /// otherwise, under `limits`.
    fn start(
        &mut self,
        plugin: &InstalledPlugin,
        limits: PluginLimits,
    ) -> lysis_plugin::Result<Plugin> {
        let limits = PluginLimits {
            sandbox: self.sandboxed(plugin),
            ..limits
        };
        if limits.sandbox && !self.said_landlock {
            self.said_landlock = true;
            if let Some(n) =
                landlock_note(cfg!(target_os = "linux"), lysis_spawn::landlock_available())
            {
                self.notes.borrow_mut().push(n.into());
            }
        }
        Plugin::start(plugin, &[], limits)
    }

    fn run(
        &mut self,
        plugin: &InstalledPlugin,
        step: &TransformUse,
        params: &[u8],
        input: &[u8],
        output_size: u64,
    ) -> lysis_plugin::Result<lysis::Result<Vec<u8>>> {
        let mut limits = self.settings.limits();
        if self.writing {
            // What a writer keeps, a default reader must be able to undo.
            let d = PluginLimits::default();
            limits.max_memory = limits.max_memory.min(d.max_memory);
            limits.time_per_mib = limits.time_per_mib.min(d.time_per_mib);
        }
        let max_memory = limits.max_memory;
        let mut p = self.start(plugin, limits)?;
        let need = p.memory(&step.id, step.format_version, params)?;
        if let Err(e) = check_memory(need, max_memory) {
            return Ok(Err(e));
        }
        let out = p.inverse(&step.id, step.format_version, params, input, output_size)?;
        p.finish()?;
        Ok(Ok(out))
    }
}

/// `step` as `list` shows it when plugins are off.
#[must_use]
pub fn describe_off(step: &TransformUse) -> String {
    format!("{} format {} (plugins off)", step.id, step.format_version)
}

impl PluginSteps for Plugins {
    // The role isn't needed: the reader resolved it from the step's id.
    fn undo(
        &mut self,
        step: &TransformUse,
        _role: Role,
        params: &[u8],
        input: &[u8],
        output_size: u64,
    ) -> lysis::Result<Vec<u8>> {
        let plugin = self.find(step)?;
        let named = |e: &dyn fmt::Display| {
            lysis::Error::Plugin(format!(
                "{} {}: {e}",
                plugin.accepted().name(),
                plugin.accepted().manifest().version
            ))
        };
        self.run(&plugin, step, params, input, output_size)
            .map_err(|e| named(&e))?
            .map_err(|e| match e {
                lysis::Error::Plugin(m) => named(&m),
                e => e,
            })
    }

    fn check(&mut self, step: &TransformUse, _role: Role) -> lysis::Result<()> {
        self.find(step).map(|_| ())
    }
}

/// The prep steps `plugin` offers: the ids under its own `{ pluginId 2 }`.
fn prep_offers(plugin: &InstalledPlugin) -> Vec<TransformOffer> {
    let m = plugin.accepted().manifest();
    let mut arc: Vec<u32> = m.plugin_id.arcs().collect();
    arc.push(2);
    m.transforms
        .iter()
        .filter(|t| t.id.arcs().collect::<Vec<_>>().starts_with(&arc))
        .cloned()
        .collect()
}

/// A plugin's name and version, as errors name it.
fn plugin_name(plugin: &InstalledPlugin) -> String {
    format!(
        "{} {}",
        plugin.accepted().name(),
        plugin.accepted().manifest().version
    )
}

impl Plugins {
    /// The plugins `plugin` names, in its order: for each name, the
    /// accepted build with the highest `versionNumber`.
    ///
    /// # Errors
    /// A message naming the first that isn't installed, was refused, or
    /// offers no prep step.
    fn writers(&mut self) -> Result<Vec<InstalledPlugin>, String> {
        let names = self.settings.write_with.value.clone();
        let set = self.set().map_err(|e| e.to_string())?;
        let mut out = Vec::with_capacity(names.len());
        for name in &names {
            let found = set.and_then(|set| {
                set.plugins()
                    .iter()
                    .filter(|p| p.accepted().name() == name)
                    .max_by_key(|p| p.accepted().version_number())
            });
            let Some(p) = found else {
                let why = set
                    .into_iter()
                    .flat_map(PluginSet::refusals)
                    .find(|(folder, _)| folder.file_name().is_some_and(|f| f == name.as_str()))
                    .map(|(_, why)| format!(": it was refused: {}", escape(why.as_bytes())))
                    .unwrap_or_default();
                return Err(format!(
                    "no installed plugin named {} can write{why}",
                    escape(name.as_bytes())
                ));
            };
            if prep_offers(p).is_empty() {
                return Err(format!(
                    "the plugin {} offers no prep step to write with",
                    plugin_name(p)
                ));
            }
            out.push(p.clone());
        }
        Ok(out)
    }

    /// Check, before anything is written, that every plugin named for
    /// writing is installed, accepted and offers a prep step.
    ///
    /// # Errors
    /// A message naming the first that doesn't.
    pub fn check_writing(&mut self) -> Result<(), String> {
        self.writers().map(|_| ())
    }

    /// Stop the plugin that took the last file, if it is still running.
    fn stop_current(&mut self) {
        self.current = None;
    }
}

/// An error a plugin gave while writing, naming the plugin.
fn named_error(plugin: &InstalledPlugin, e: &dyn fmt::Display) -> lysis::Error {
    lysis::Error::Plugin(format!("{}: {e}", plugin_name(plugin)))
}

impl PrepPlugins for Plugins {
    fn takes(&mut self, path: &str, head: &[u8]) -> lysis::Result<Option<TransformUse>> {
        self.stop_current();
        let writers = self.writers().map_err(lysis::Error::Plugin)?;
        for plugin in writers {
            let limits = self.settings.limits();
            let mut p = self
                .start(&plugin, limits)
                .map_err(|e| named_error(&plugin, &e))?;
            let name = plugin.accepted().name().to_owned();
            let build = p.hello().implementation.clone();
            match self.builds.iter().find(|(n, _)| *n == name) {
                Some((_, first)) if *first != build => {
                    return Err(named_error(
                        &plugin,
                        &format!(
                            "it says it is the build {}, where it said {} before",
                            escape(build.as_bytes()),
                            escape(first.as_bytes())
                        ),
                    ));
                }
                Some(_) => {}
                None => self.builds.push((name, build)),
            }
            for offer in prep_offers(&plugin) {
                if p.takes(&offer.id, path, head)
                    .map_err(|e| named_error(&plugin, &e))?
                {
                    // The format version from the signed manifest, never
                    // the hello; the build from the hello, for people.
                    let step = TransformUse {
                        id: offer.id,
                        format_version: offer.writes,
                        implementation: p.hello().implementation.clone(),
                    };
                    self.current = Some((plugin, p, offer));
                    return Ok(Some(step));
                }
            }
            p.finish().map_err(|e| named_error(&plugin, &e))?;
        }
        Ok(None)
    }

    fn release(&mut self) {
        self.stop_current();
    }

    fn prep(
        &mut self,
        step: &TransformUse,
        input: &[u8],
        output_limit: u64,
    ) -> lysis::Result<Option<Prepped>> {
        let Some((plugin, mut p, offer)) = self.current.take().filter(|c| c.2.id == step.id) else {
            return Err(lysis::Error::Usage(
                "a prep step is used only for the file it took".into(),
            ));
        };
        // The config's cap, never above the step's own bound.
        let cap = self
            .settings
            .max_expansion
            .value
            .for_step(&step.id)
            .min(offer.max_expansion.unwrap_or(u64::MAX));
        let limit = (input.len() as u64).saturating_mul(cap).min(output_limit);
        let out = p
            .forward(&step.id, input, limit)
            .map_err(|e| named_error(&plugin, &e))?;
        p.finish().map_err(|e| named_error(&plugin, &e))?;
        Ok(match out {
            Forwarded::Declined => None,
            Forwarded::Output { params, data } => Some(Prepped { params, data }),
        })
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn sandbox_off_names_an_arc_or_a_signer() {
        let arc: SandboxOff = "1.3.6.1.4.1.49974".parse().expect("arc");
        assert_eq!(arc.to_string(), "1.3.6.1.4.1.49974");
        let hex = "ab".repeat(32);
        let signer: SandboxOff = hex.parse().expect("signer");
        assert_eq!(signer, SandboxOff::Signer([0xab; 32]));
        assert_eq!(signer.to_string(), hex);
        for bad in ["", "vlinder", "1", &"zz".repeat(32)] {
            assert!(bad.parse::<SandboxOff>().is_err(), "{bad}");
        }
        let e = "1.3".parse::<SandboxOff>().expect_err("broad");
        assert!(e.contains("too broad"), "{e}");
    }

    #[test]
    fn missing_landlock_is_said_on_linux_only() {
        assert!(landlock_note(true, false).is_some_and(|n| n.contains("Landlock")));
        assert_eq!(landlock_note(true, true), None);
        assert_eq!(landlock_note(false, false), None);
    }

    #[test]
    fn memory_past_the_limit_is_refused() {
        check_memory(4096, 4096).expect("at the limit");
        let e = check_memory(4097, 4096).expect_err("over");
        assert!(e.to_string().contains("plugin-max-memory"), "{e}");
    }

    fn file() -> PluginFile {
        PluginFile::default()
    }

    #[test]
    fn only_a_trusted_file_loosens() {
        let p = Path::new("c.yml");
        let gb = 1 << 30;
        let loosen: Vec<(&str, PluginFile)> = vec![
            (
                "plugin-sandbox-off",
                PluginFile {
                    sandbox_off: Some(vec!["1.3.6.1.4.1.9".parse().expect("arc")]),
                    ..file()
                },
            ),
            (
                "plugin-timestamp-required",
                PluginFile {
                    timestamp_required: Some(false),
                    ..file()
                },
            ),
            (
                "plugin-crl-required",
                PluginFile {
                    crl_required: Some(false),
                    ..file()
                },
            ),
            (
                "plugin-clock-skew",
                PluginFile {
                    clock_skew: Some(Duration::from_secs(3600)),
                    ..file()
                },
            ),
            (
                "plugin-crl-grace",
                PluginFile {
                    crl_grace: Some(Duration::from_secs(1)),
                    ..file()
                },
            ),
            (
                "plugin-max-memory",
                PluginFile {
                    max_memory: Some(2 * gb),
                    ..file()
                },
            ),
            (
                "plugin-time-per-mib",
                PluginFile {
                    time_per_mib: Some(Duration::from_secs(600)),
                    ..file()
                },
            ),
            (
                "plugin-max-stderr",
                PluginFile {
                    max_stderr: Some(gb),
                    ..file()
                },
            ),
            (
                "plugin-exit-grace",
                PluginFile {
                    exit_grace: Some(Duration::from_secs(60)),
                    ..file()
                },
            ),
            (
                "dev-plugin-roots",
                PluginFile {
                    dev_tsa_roots: Some(vec!["r.der".into()]),
                    ..file()
                },
            ),
        ];
        for (key, f) in loosen {
            let mut s = PluginSettings::new(None);
            let e = s.apply_file(f, p, false, true).expect_err(key);
            assert!(e.contains(key) && e.contains("--config"), "{e}");
        }
        let mut s = PluginSettings::new(None);
        s.apply_file(
            PluginFile {
                sandbox_off: Some(vec!["1.3.6.1.4.1.9".parse().expect("arc")]),
                max_memory: Some(2 * gb),
                ..file()
            },
            p,
            true,
            false,
        )
        .expect("a trusted file may");
        assert_eq!(s.max_memory.value, 2 * gb);
        let mut s = PluginSettings::new(None);
        s.apply_file(
            PluginFile {
                dir: Some("plugins".into()),
                crls: Some(vec!["a.crl".into(), "/b.crl".into()]),
                ..file()
            },
            Path::new("/etc/lysis/config.yml"),
            true,
            false,
        )
        .expect("paths");
        assert_eq!(s.dir.value, Some(PathBuf::from("/etc/lysis/plugins")));
        assert_eq!(
            s.crls.value,
            [PathBuf::from("/etc/lysis/a.crl"), PathBuf::from("/b.crl")],
            "relative to the file's folder"
        );
        // Tightening is fine from any file.
        let mut s = PluginSettings::new(None);
        s.apply_file(
            PluginFile {
                max_memory: Some(gb / 2),
                timestamp_required: Some(true),
                crl_grace: Some(Duration::from_secs(30 * 86_400)),
                max_memory_ceiling: Some(gb),
                ..file()
            },
            p,
            false,
            false,
        )
        .expect("tightening");
        assert_eq!(s.max_memory.value, gb / 2);
    }

    #[test]
    fn a_path_with_a_tilde_is_refused() {
        for f in [
            PluginFile {
                dir: Some("~/plugins".into()),
                ..file()
            },
            PluginFile {
                dev_tsa_roots: Some(vec!["r.der".into(), "~x/r.der".into()]),
                ..file()
            },
        ] {
            let e = PluginSettings::new(None)
                .apply_file(f, Path::new("c.yml"), true, true)
                .expect_err("tilde");
            assert!(e.contains("doesn't expand ~"), "{e}");
        }
    }

    #[test]
    fn a_plugin_folder_with_plugins_off_is_refused() {
        let e = PluginSettings::new(None)
            .apply_args(PluginArgs {
                no_config: true,
                dir: Some("p".into()),
                ..PluginArgs::default()
            })
            .expect_err("both");
        assert!(e.contains("--plugin-dir does nothing"), "{e}");
    }

    #[test]
    fn a_release_build_refuses_developer_roots_from_any_file() {
        let mut s = PluginSettings::new(None);
        let e = s
            .apply_file(
                PluginFile {
                    dev_plugin_roots: Some(vec!["r.der".into()]),
                    ..file()
                },
                Path::new("c.yml"),
                true,
                false,
            )
            .expect_err("release");
        assert!(e.contains("developer build"), "{e}");
    }

    #[test]
    fn ceilings_bound_the_flags() {
        let mut s = PluginSettings::new(None);
        s.apply_file(
            PluginFile {
                max_memory_ceiling: Some(2 << 30),
                time_per_mib_ceiling: Some(Duration::from_secs(90)),
                ..file()
            },
            Path::new("c.yml"),
            true,
            false,
        )
        .expect("ceilings");
        s.apply_args(PluginArgs {
            max_memory: Some(2 << 30),
            ..PluginArgs::default()
        })
        .expect("at the ceiling");
        let e = s
            .apply_args(PluginArgs {
                max_memory: Some(3 << 30),
                ..PluginArgs::default()
            })
            .expect_err("memory");
        assert!(e.contains("plugin-max-memory-ceiling"), "{e}");
        let mut s2 = s.clone();
        s2.max_memory.value = 1;
        let e = s2
            .apply_args(PluginArgs {
                time_per_mib: Some(Duration::from_secs(91)),
                ..PluginArgs::default()
            })
            .expect_err("time");
        assert!(e.contains("plugin-time-per-mib-ceiling"), "{e}");
        let e = PluginSettings::new(None)
            .apply_file(
                PluginFile {
                    max_memory: Some(2 << 30),
                    max_memory_ceiling: Some(1 << 30),
                    ..file()
                },
                Path::new("c.yml"),
                true,
                false,
            )
            .expect_err("the file's own value");
        assert!(e.contains("ceiling"), "{e}");
    }

    #[test]
    fn no_plugins_and_no_config_turn_them_off() {
        for a in [
            PluginArgs {
                no_plugins: true,
                ..PluginArgs::default()
            },
            PluginArgs {
                no_config: true,
                ..PluginArgs::default()
            },
        ] {
            let mut s = PluginSettings::new(Some("p".into()));
            s.apply_args(a).expect("off");
            assert!(!s.enabled.value);
        }
    }

    fn step() -> TransformUse {
        TransformUse {
            id: "1.3.6.1.4.1.49974.1.0.1.2.99.1.1".parse().expect("oid"),
            format_version: 1,
            implementation: "x 1".into(),
        }
    }

    #[test]
    fn with_no_plugin_folder_every_step_needs_a_plugin() {
        let d = tempfile::tempdir().expect("dir");
        for s in [
            PluginSettings::new(Some(d.path().join("none"))),
            PluginSettings::new(None),
        ] {
            let mut p = Plugins::new(&s);
            let e = p.check(&step(), Role::Codec).expect_err("none");
            assert!(
                e.to_string()
                    .contains("needs a plugin: one that reads format 1"),
                "{e}"
            );
            assert!(p.describe(&step()).ends_with(NO_PLUGIN));
            assert!(p.undo(&step(), Role::Codec, &[], b"x", 1).is_err());
        }
        assert!(describe_off(&step()).ends_with("(plugins off)"));
    }

    #[test]
    fn a_plugin_folder_that_cant_be_used_stops_only_what_needs_a_plugin() {
        let d = tempfile::tempdir().expect("dir");
        let file = d.path().join("plugins");
        std::fs::write(&file, "not a folder").expect("write");
        let mut p = Plugins::new(&PluginSettings::new(Some(file)));
        let e = p.check(&step(), Role::Codec).expect_err("unusable");
        assert!(e.to_string().contains("no plugins can be used"), "{e}");
        // Looked for once: the second ask gives the same answer, one note.
        assert!(p.check(&step(), Role::Codec).is_err());
        let notes = p.notes();
        assert_eq!(notes.borrow().len(), 1, "{:?}", notes.borrow());
        assert!(notes.borrow()[0].contains("isn't a folder"));
    }

    #[test]
    fn files_the_config_names_are_read_checked() {
        let d = tempfile::tempdir().expect("dir");
        let e = read_named(&d.path().join("none.crl"), "plugin-crls").expect_err("gone");
        assert!(e.starts_with("plugin-crls: "), "{e}");
        let mut s = PluginSettings::new(None);
        s.crls.value = vec![d.path().join("none.crl")];
        assert!(store(&s, &mut Vec::new()).is_err());
    }

    #[test]
    fn a_refused_plugin_says_why() {
        let e = missing(&step(), Some(&NotAvailable::Refused("bad\u{1b}[0m".into())));
        let m = e.to_string();
        assert!(m.contains("; bad\\u{1b}[0m"), "{m}");
        assert!(!m.contains('\u{1b}'), "{m}");
    }

    #[test]
    fn expansion_caps_parse_and_apply() {
        let id: ObjectIdentifier = "1.3.6.1.4.1.49974.1.0.1.2.1.2.1".parse().expect("oid");
        assert_eq!(parse_expansion("default=8"), Ok((ExpansionKey::Default, 8)));
        assert_eq!(
            parse_expansion(&format!("{id}=3")),
            Ok((ExpansionKey::Step(id), 3))
        );
        for bad in ["default=0", "default=x", "1.2.3", "nope=2", "=4"] {
            assert!(parse_expansion(bad).is_err(), "{bad}");
        }
        assert!(expansion_entry("default", "0").is_err());
        let mut m = MaxExpansion::default();
        assert_eq!(m.for_step(&id), DEFAULT_MAX_EXPANSION);
        m.set(ExpansionKey::Step(id), 5);
        m.set(ExpansionKey::Step(id), 6);
        m.set(ExpansionKey::Default, 7);
        assert_eq!(m.for_step(&id), 6);
        assert_eq!(m.steps.len(), 1);
        assert_eq!(m.to_string(), format!("default 7, {id} 6"));
    }

    #[test]
    fn a_trusted_file_may_raise_an_expansion_cap() {
        let p = Path::new("c.yml");
        let raise = || PluginFile {
            max_expansion: Some(vec![(ExpansionKey::Default, 128)]),
            ..file()
        };
        let mut s = PluginSettings::new(None);
        let e = s.apply_file(raise(), p, false, false).expect_err("refused");
        assert!(e.contains("max-expansion above its default"), "{e}");
        s.apply_file(raise(), p, true, false).expect("trusted");
        assert_eq!(s.max_expansion.value.default, 128);
        let mut s = PluginSettings::new(None);
        let lower = PluginFile {
            max_expansion: Some(vec![(ExpansionKey::Default, 2)]),
            ..file()
        };
        s.apply_file(lower, p, false, false)
            .expect("lowering is fine");
        assert_eq!(s.max_expansion.value.default, 2);
        let name = || PluginFile {
            write_with: Some(vec!["lysis-preflate".into()]),
            ..file()
        };
        let e = s.apply_file(name(), p, false, false).expect_err("refused");
        assert!(e.contains(": plugin is read only"), "{e}");
        s.apply_file(name(), p, true, false).expect("trusted");
        assert_eq!(s.write_with.value, ["lysis-preflate"]);
    }

    #[test]
    fn plugin_flags_name_writers_and_caps() {
        let mut s = PluginSettings::new(None);
        s.write_with.value = vec!["from-file".into()];
        let a = PluginArgs {
            write_with: vec![Some("dropped".into()), None, Some("lysis-preflate".into())],
            max_expansion: vec![(ExpansionKey::Default, 99)],
            ..PluginArgs::default()
        };
        s.apply_args(a).expect("args");
        assert_eq!(s.write_with.value, ["lysis-preflate"]);
        assert_eq!(s.max_expansion.value.default, 99);
        assert!(s.enabled.value);
        let mut s = PluginSettings::new(None);
        let e = s
            .apply_args(PluginArgs {
                no_plugins: true,
                write_with: vec![Some("x".into())],
                ..PluginArgs::default()
            })
            .expect_err("refused");
        assert!(e.contains("--no-plugins"), "{e}");
        let mut s = PluginSettings::new(None);
        s.apply_args(PluginArgs {
            no_config: true,
            write_with: vec![Some("x".into())],
            ..PluginArgs::default()
        })
        .expect("named");
        assert!(s.enabled.value);
        let mut s = PluginSettings::new(None);
        s.apply_args(PluginArgs {
            no_config: true,
            write_with: vec![None],
            ..PluginArgs::default()
        })
        .expect("cleared");
        assert!(!s.enabled.value);
    }

    #[test]
    fn lines_show_every_setting() {
        let mut s = PluginSettings::new(None);
        s.sandbox_off.value = vec!["1.3.6.1.4.1.9".parse().expect("arc")];
        s.crls.value = vec!["a.crl".into(), "b.crl".into()];
        s.max_memory_ceiling.value = Some(1 << 30);
        s.time_per_mib_ceiling.value = Some(Duration::from_secs(5));
        let all = s.lines().join("\n");
        for want in [
            "plugins: on (default)",
            "plugin-dir: none (default)",
            "plugin-sandbox-off: 1.3.6.1.4.1.9 (default)",
            "plugin-crls: a.crl, b.crl",
            "plugin-max-memory-ceiling: 1GiB",
            "plugin-time-per-mib-ceiling: 5s",
            "dev-tsa-roots: none",
            "plugin: none (default)",
            "max-expansion: default 64 (default)",
        ] {
            assert!(all.contains(want), "{want} in {all}");
        }
    }
}
