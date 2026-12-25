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
use lysis::archive::PluginSteps;
use lysis::format::TransformUse;
use lysis::steps::Role;
use lysis_plugin::host::{Plugin, PluginLimits};
use lysis_plugin::set::{InstalledPlugin, PluginSet, Trust};
use lysis_plugin::trust::{TrustPolicy, TrustStore};

use crate::settings::{Setting, Source};
use crate::values::{show_duration, show_size};

/// Whether this build trusts developer roots (the `dev-roots` feature).
pub const DEV_BUILD: bool = cfg!(feature = "dev-roots");

/// The most a CRL or root certificate file named in the config may hold.
/// A fixed cap, like the config file's own, since it guards reading what
/// the config names.
pub const MAX_TRUST_FILE: u64 = 1 << 20;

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
        ObjectIdentifier::new(s).map(Self::Arc).map_err(|_| {
            format!(
                "{s:?} is neither an arc (such as 1.3.6.1.4.1.49974) nor a signer certificate's SHA-256 (64 hex digits)"
            )
        })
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
        self.within_ceilings()
    }

    /// Apply the command line.
    ///
    /// # Errors
    /// A message for a limit above its ceiling.
    pub fn apply_args(&mut self, a: PluginArgs) -> Result<(), String> {
        let src = Source::CommandLine;
        if a.no_plugins || a.no_config {
            self.enabled.set(Some(false), &src);
        }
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
}

/// Why plugins couldn't be loaded: a problem with the settings or the
/// files they name (`Usage`), or with reading the plugin folder.
#[derive(Debug, Eq, PartialEq)]
pub enum LoadError {
    /// The settings, or a file they name.
    Usage(String),
    /// The plugin folder can't be read.
    Failed(String),
}

/// Read a file the config names, up to [`MAX_TRUST_FILE`].
fn read_named(path: &Path, key: &str) -> Result<Vec<u8>, LoadError> {
    use std::io::Read;
    let bad = |e: &dyn fmt::Display| LoadError::Usage(format!("{key}: {}: {e}", path.display()));
    let f = std::fs::File::open(path).map_err(|e| bad(&e))?;
    let mut data = Vec::new();
    f.take(MAX_TRUST_FILE + 1)
        .read_to_end(&mut data)
        .map_err(|e| bad(&e))?;
    if data.len() as u64 > MAX_TRUST_FILE {
        return Err(bad(&format!("it holds more than {MAX_TRUST_FILE} bytes")));
    }
    Ok(data)
}

fn read_all(paths: &[PathBuf], key: &str) -> Result<Vec<Vec<u8>>, LoadError> {
    paths.iter().map(|p| read_named(p, key)).collect()
}

/// The trust store: the built-in roots, a developer build's own roots from
/// the config, and the config's CRLs.
fn store(s: &PluginSettings, notes: &mut Vec<String>) -> Result<TrustStore, LoadError> {
    let plugin_roots = read_all(&s.dev_plugin_roots.value, "dev-plugin-roots")?;
    let tsa_roots = read_all(&s.dev_tsa_roots.value, "dev-tsa-roots")?;
    let mut store = dev_store(&plugin_roots, &tsa_roots)?;
    if !plugin_roots.is_empty() || !tsa_roots.is_empty() {
        notes.push(format!(
            "warning: this developer build trusts the developer roots in {}",
            s.dev_plugin_roots
                .value
                .iter()
                .chain(&s.dev_tsa_roots.value)
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    store.crls = read_all(&s.crls.value, "plugin-crls")?;
    Ok(store)
}

#[cfg(feature = "dev-roots")]
fn dev_store(plugin_roots: &[Vec<u8>], tsa_roots: &[Vec<u8>]) -> Result<TrustStore, LoadError> {
    let plugin: Vec<&[u8]> = plugin_roots.iter().map(Vec::as_slice).collect();
    let tsa: Vec<&[u8]> = tsa_roots.iter().map(Vec::as_slice).collect();
    TrustStore::with_dev_roots(&plugin, &tsa)
        .map_err(|e| LoadError::Usage(format!("dev-plugin-roots or dev-tsa-roots: {e}")))
}

/// A release build has no developer roots; the settings refuse them.
#[cfg(not(feature = "dev-roots"))]
fn dev_store(_: &[Vec<u8>], _: &[Vec<u8>]) -> Result<TrustStore, LoadError> {
    Ok(TrustStore::default())
}

/// The installed plugins, or `None` when plugins are off or no plugin
/// folder exists. Notes for the user (a warning about developer roots, a
/// plugin folder that was ignored and why) are added to `notes`.
///
/// # Errors
/// See [`LoadError`].
pub fn load(s: &PluginSettings, notes: &mut Vec<String>) -> Result<Option<Installed>, LoadError> {
    let Some(dir) = s.dir.value.as_ref().filter(|_| s.enabled.value) else {
        return Ok(None);
    };
    if !dir.exists() {
        return Ok(None);
    }
    crate::perm::folder_checked(dir, "the plugin folder").map_err(LoadError::Usage)?;
    let trust = Trust {
        store: store(s, notes)?,
        policy: s.policy(),
        ..Trust::default()
    };
    let set = PluginSet::scan(dir, &trust, SystemTime::now())
        .map_err(|e| LoadError::Failed(format!("{}: {e}", dir.display())))?;
    for (folder, why) in set.refusals() {
        notes.push(format!(
            "warning: ignored the plugin in {}: {why}",
            folder.display()
        ));
    }
    Ok(Some(Installed {
        set,
        limits: s.limits(),
        sandbox_off: s.sandbox_off.value.clone(),
        notes: Rc::default(),
        said_landlock: false,
    }))
}

/// The installed plugins, undoing steps for an archive reader.
#[derive(Debug)]
pub struct Installed {
    set: PluginSet,
    limits: PluginLimits,
    sandbox_off: Vec<SandboxOff>,
    /// Notes made while reading, for the CLI to print.
    notes: Rc<RefCell<Vec<String>>>,
    said_landlock: bool,
}

/// The plugin a step needs, and whether it runs sandboxed: for listing.
#[must_use]
pub fn describe(plugins: Option<&Installed>, step: &TransformUse) -> String {
    let head = format!("{} format {}", step.id, step.format_version);
    match plugins.and_then(|p| p.set.for_reading(&step.id, step.format_version).ok()) {
        Some(p) => format!(
            "{head} by {} {}",
            p.accepted().name(),
            p.accepted().manifest().version
        ),
        None => format!("{head} (no plugin)"),
    }
}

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

impl Installed {
    /// The notes made so far, shared, for the CLI to print afterwards.
    #[must_use]
    pub fn notes(&self) -> Rc<RefCell<Vec<String>>> {
        Rc::clone(&self.notes)
    }

    /// Whether `plugin` runs in the sandbox.
    fn sandboxed(&self, plugin: &InstalledPlugin) -> bool {
        !self.sandbox_off.iter().any(|o| o.names(plugin))
    }

    fn run(
        &mut self,
        plugin: &InstalledPlugin,
        step: &TransformUse,
        params: &[u8],
        input: &[u8],
        output_size: u64,
    ) -> lysis_plugin::Result<lysis::Result<Vec<u8>>> {
        let limits = PluginLimits {
            sandbox: self.sandboxed(plugin),
            ..self.limits
        };
        if limits.sandbox && !self.said_landlock {
            self.said_landlock = true;
            if let Some(n) =
                landlock_note(cfg!(target_os = "linux"), lysis_spawn::landlock_available())
            {
                self.notes.borrow_mut().push(n.into());
            }
        }
        let mut p = Plugin::start(plugin, &[], limits)?;
        let need = p.memory(&step.id, step.format_version, params)?;
        if let Err(e) = check_memory(need, limits.max_memory) {
            return Ok(Err(e));
        }
        let out = p.inverse(&step.id, step.format_version, params, input, output_size)?;
        p.finish()?;
        Ok(Ok(out))
    }
}

impl PluginSteps for Installed {
    fn undo(
        &mut self,
        step: &TransformUse,
        _role: Role,
        params: &[u8],
        input: &[u8],
        output_size: u64,
    ) -> lysis::Result<Vec<u8>> {
        let plugin = self
            .set
            .for_reading(&step.id, step.format_version)
            .map_err(|e| {
                lysis::Error::NeedsPlugin(format!(
                    "{e} (the archive says it was written by {})",
                    step.implementation
                ))
            })?
            .clone();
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
                    sandbox_off: Some(vec!["1.2.3".parse().expect("arc")]),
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
                sandbox_off: Some(vec!["1.2.3".parse().expect("arc")]),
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
            assert!(matches!(load(&s, &mut Vec::new()), Ok(None)));
        }
    }

    #[test]
    fn a_missing_plugin_folder_is_no_plugins() {
        let d = tempfile::tempdir().expect("dir");
        let s = PluginSettings::new(Some(d.path().join("none")));
        assert!(matches!(load(&s, &mut Vec::new()), Ok(None)));
        assert!(matches!(
            load(&PluginSettings::new(None), &mut Vec::new()),
            Ok(None)
        ));
    }

    #[test]
    fn files_the_config_names_are_read_within_a_cap() {
        let d = tempfile::tempdir().expect("dir");
        let missing = d.path().join("none.crl");
        assert!(matches!(
            read_named(&missing, "plugin-crls"),
            Err(LoadError::Usage(m)) if m.contains("plugin-crls")
        ));
        let big = d.path().join("big.crl");
        std::fs::write(
            &big,
            vec![0u8; usize::try_from(MAX_TRUST_FILE).expect("small") + 1],
        )
        .expect("write");
        assert!(matches!(
            read_named(&big, "plugin-crls"),
            Err(LoadError::Usage(m)) if m.contains("more than")
        ));
    }

    #[test]
    fn lines_show_every_setting() {
        let mut s = PluginSettings::new(None);
        s.sandbox_off.value = vec!["1.2.3".parse().expect("arc")];
        s.crls.value = vec!["a.crl".into(), "b.crl".into()];
        s.max_memory_ceiling.value = Some(1 << 30);
        s.time_per_mib_ceiling.value = Some(Duration::from_secs(5));
        let all = s.lines().join("\n");
        for want in [
            "plugins: on (default)",
            "plugin-dir: none (default)",
            "plugin-sandbox-off: 1.2.3 (default)",
            "plugin-crls: a.crl, b.crl",
            "plugin-max-memory-ceiling: 1GiB",
            "plugin-time-per-mib-ceiling: 5s",
            "dev-tsa-roots: none",
        ] {
            assert!(all.contains(want), "{want} in {all}");
        }
    }
}
