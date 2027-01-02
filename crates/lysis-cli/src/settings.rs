//! The settings a run uses, from three layers: built-in defaults, the
//! config file, then the command line ("CLI configuration file" in
//! `docs/design.md`). Each setting comes from the highest layer that sets
//! it, and a list set in a higher layer replaces the lower one.
//!
//! A reader limit can be lowered anywhere, but goes above its default only
//! with its flag on the command line, so whoever controls the config file
//! can make a reader stricter, never looser.

use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::Args;
use lysis::HashAlgorithm;
use lysis::archive::{ChunkSizes, Chunking, Options, Record};
use lysis::codec::{CodecSettings, XzPreset};
use lysis::crypt::{Aead, Argon2Profile};
use lysis::format::Codec;
use lysis::limits::{self, LimitSpec, ReaderLimits};
use lysis::restore::{OwnerBy, Restore, Xattrs};
use serde::{Deserialize, Deserializer};

use crate::crypt::{CryptArgs, CryptFile, CryptSettings, parse_aead, parse_profile};
use crate::plugins::{
    DEV_BUILD, ExpansionKey, PluginArgs, PluginFile, PluginSettings, SandboxOff, expansion_entry,
    parse_expansion,
};
use crate::values::{
    parse_codec, parse_count, parse_duration, parse_hash, parse_percent, parse_preset, parse_size,
    show_codecs, show_preset, show_size,
};

/// What the program needs from its environment, so tests can supply it.
pub trait Env {
    /// An environment variable.
    fn var(&self, key: &str) -> Option<OsString>;
    /// The user's home folder.
    fn home(&self) -> Option<PathBuf>;
    /// A password typed at the terminal after `prompt`, without echo;
    /// `None` when there is no terminal to read it from.
    ///
    /// # Errors
    /// If the terminal can't be read.
    fn read_password(&self, prompt: &str) -> std::io::Result<Option<zeroize::Zeroizing<String>>>;
}

/// The real environment.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProcessEnv;

impl Env for ProcessEnv {
    fn var(&self, key: &str) -> Option<OsString> {
        std::env::var_os(key)
    }
    fn home(&self) -> Option<PathBuf> {
        std::env::home_dir()
    }
    fn read_password(&self, prompt: &str) -> std::io::Result<Option<zeroize::Zeroizing<String>>> {
        use std::io::IsTerminal as _;
        // Run from a script, a pipe or a service, there is no one to type.
        if !std::io::stdin().is_terminal() {
            return Ok(None);
        }
        rpassword::prompt_password(prompt).map(|p| Some(zeroize::Zeroizing::new(p)))
    }
}

/// Where a setting's value came from.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Source {
    /// The built-in default.
    Default,
    /// The config file at this path.
    File(PathBuf),
    /// A command-line flag.
    CommandLine,
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Default => f.write_str("default"),
            Self::File(p) => write!(f, "config file {}", p.display()),
            Self::CommandLine => f.write_str("command line"),
        }
    }
}

/// A value and where it came from.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Setting<T> {
    /// The value.
    pub value: T,
    /// Where it came from.
    pub source: Source,
}

impl<T> Setting<T> {
    pub(crate) const fn default(value: T) -> Self {
        Self {
            value,
            source: Source::Default,
        }
    }

    pub(crate) fn set(&mut self, value: Option<T>, source: &Source) {
        if let Some(v) = value {
            self.value = v;
            self.source = source.clone();
        }
    }
}

/// The settings flags every command takes.
#[derive(Args, Clone, Debug, Default)]
pub struct SettingArgs {
    /// Read settings from this file instead of the default one.
    #[arg(long, value_name = "FILE", conflicts_with = "no_config")]
    pub config: Option<PathBuf>,
    /// Read no config file: only defaults and these flags apply.
    #[arg(long)]
    pub no_config: bool,
    /// The hash for digests in a new archive.
    #[arg(long, value_parser = parse_hash)]
    pub hash: Option<HashAlgorithm>,
    /// A codec never to try; repeat for more. `none` clears the config
    /// file's list.
    #[arg(long = "exclude-codec", value_name = "CODEC", value_parser = parse_exclude)]
    pub exclude_codec: Vec<Option<Codec>>,
    /// How much smaller an experimental codec must be to win, in percent.
    #[arg(long, value_name = "PERCENT", value_parser = parse_percent)]
    pub experimental_margin: Option<u32>,
    /// The zstd level.
    #[arg(long, value_name = "LEVEL")]
    pub zstd_level: Option<u32>,
    /// The level of the second zstd candidate, with long-distance matching.
    #[arg(long, value_name = "LEVEL")]
    pub zstd_ultra_level: Option<u32>,
    /// The zstd level every manifest is compressed at.
    #[arg(long, value_name = "LEVEL")]
    pub manifest_zstd_level: Option<u32>,
    /// The largest zstd window the writer uses, as a power of two.
    #[arg(long, value_name = "LOG")]
    pub zstd_window_log_max: Option<u32>,
    /// The xz preset, such as 9e.
    #[arg(long, value_name = "PRESET", value_parser = parse_preset)]
    pub xz_preset: Option<XzPreset>,
    /// The largest xz dictionary.
    #[arg(long, value_name = "SIZE", value_parser = parse_size)]
    pub xz_dict_max: Option<u64>,
    /// Keep symbolic links that lead inside the archive (`store`), or
    /// leave them out (`skip`).
    #[arg(long, value_name = "store|skip", value_parser = parse_inside_links)]
    pub inside_links: Option<bool>,
    /// Store a copy of the file that a symbolic link out of the archive
    /// points to in its place (`copy`, the default), leave the link out and
    /// name it (`skip`), or stop with an error (`error`).
    #[arg(long, value_name = "copy|skip|error", value_parser = parse_outside_links)]
    pub outside_links: Option<OutsideLinks>,
    /// Don't follow a symbolic link out of the archive: the same as
    /// `--outside-links skip`.
    #[arg(long, conflicts_with = "outside_links")]
    pub no_follow_links: bool,
    /// What `create` and `append` record of each entry: a list of times,
    /// owner, names, mode and win-attributes, or none.
    #[arg(long, value_name = "LIST", value_parser = parse_record)]
    pub record_metadata: Option<Record>,
    /// What `extract` sets back: a list of times, mode and win-attributes,
    /// or none.
    #[arg(long, value_name = "LIST", value_parser = parse_restore)]
    pub restore_metadata: Option<Restore>,
    /// Record names of one file as hard links on create, and make them as
    /// hard links on extract: the default.
    #[arg(long, conflicts_with = "no_hard_links")]
    pub hard_links: bool,
    /// Record every name of a file as a plain file on create, and make
    /// copies on extract, whatever the config file says.
    #[arg(long)]
    pub no_hard_links: bool,
    /// Keep the download addresses a mark of the web names (`keep`, the
    /// default), or record and put on marks as plain marks of their zones
    /// (`drop`), on create, append and extract.
    #[arg(long, value_name = "keep|drop", value_parser = parse_mark_addresses)]
    pub mark_addresses: Option<bool>,
    /// The same as `--mark-addresses drop`.
    #[arg(long, conflicts_with = "mark_addresses")]
    pub drop_mark_addresses: bool,
    /// Set back the set-id and sticky bits too, the set-id bits only for
    /// an entry that ends up owned by its recorded owner or group.
    #[arg(long, conflicts_with = "no_preserve_setid")]
    pub preserve_setid: bool,
    /// Leave the set-id and sticky bits off, whatever the config file says.
    #[arg(long)]
    pub no_preserve_setid: bool,
    /// Set the recorded permission bits exactly, without the umask, as
    /// `extract` does by default when run as root.
    #[arg(long, conflicts_with = "no_same_permissions")]
    pub same_permissions: bool,
    /// Take the umask's bits away from the recorded permission bits, even
    /// as root.
    #[arg(long)]
    pub no_same_permissions: bool,
    /// Set back each entry's owner and group, as `extract` does by default
    /// when run as root.
    #[arg(long, conflicts_with = "no_same_owner")]
    pub same_owner: bool,
    /// Leave owners and groups as they are, even as root.
    #[arg(long)]
    pub no_same_owner: bool,
    /// Find an owner or group by its recorded name, then by its id
    /// (`name`), or by its id alone (`id`).
    #[arg(long, value_name = "name|id", value_parser = parse_owner_by)]
    pub owner_by: Option<OwnerBy>,
    /// Which extended attributes `extract` sets back: the `user.` ones
    /// (`user`), every one (`all`), or none.
    #[arg(long, value_name = "user|all|none", value_parser = parse_xattrs)]
    pub xattrs: Option<Xattrs>,
    /// How many candidates run at once.
    #[arg(long, value_name = "N")]
    pub jobs: Option<usize>,
    /// Store each file whole: no block-level dedup.
    #[arg(long)]
    pub no_chunking: bool,
    /// The smallest file that is cut into chunks. Any `--chunk-` flag turns
    /// chunking on, whatever the config file says.
    #[arg(long, value_name = "SIZE", value_parser = parse_size, conflicts_with = "no_chunking")]
    pub chunk_threshold: Option<u64>,
    /// The smallest chunk, except a stream's last.
    #[arg(long, value_name = "SIZE", value_parser = parse_size, conflicts_with = "no_chunking")]
    pub chunk_min: Option<u64>,
    /// The average chunk the chunker aims for.
    #[arg(long, value_name = "SIZE", value_parser = parse_size, conflicts_with = "no_chunking")]
    pub chunk_avg: Option<u64>,
    /// The largest chunk.
    #[arg(long, value_name = "SIZE", value_parser = parse_size, conflicts_with = "no_chunking")]
    pub chunk_max: Option<u64>,
    /// Where temp files go.
    #[arg(long, value_name = "DIR")]
    pub temp_dir: Option<PathBuf>,
    /// The reader limits.
    #[command(flatten)]
    pub limit_args: LimitArgs,
    /// Use no plugins, even installed ones.
    #[arg(long)]
    pub no_plugins: bool,
    /// Where installed plugins are.
    #[arg(long, value_name = "DIR")]
    pub plugin_dir: Option<PathBuf>,
    /// The most memory a plugin may use.
    #[arg(long, value_name = "SIZE", value_parser = parse_size)]
    pub plugin_max_memory: Option<u64>,
    /// How long a plugin may take for each MiB it is given or gives back.
    #[arg(long, value_name = "TIME", value_parser = parse_duration)]
    pub plugin_time_per_mib: Option<Duration>,
    /// How much of a plugin's error output is kept.
    #[arg(long, value_name = "SIZE", value_parser = parse_size)]
    pub plugin_max_stderr: Option<u64>,
    /// How long, once a plugin is stopped, to wait for the rest of its
    /// error output.
    #[arg(long, value_name = "TIME", value_parser = parse_duration)]
    pub plugin_exit_grace: Option<Duration>,
    /// A plugin to prep files with when writing; repeat for more. `none`
    /// clears the config file's list.
    #[arg(long = "plugin", value_name = "NAME", value_parser = parse_plugin_name)]
    pub plugin: Vec<Option<String>>,
    /// The most a prep step may give back for each octet it is given, as a
    /// step id or `default`, `=`, and a number; repeat for more.
    #[arg(long = "max-expansion", value_name = "STEP=N", value_parser = parse_expansion)]
    pub max_expansion: Vec<(ExpansionKey, u64)>,
    #[command(flatten)]
    pub crypt: CryptArgs,
}

fn parse_plugin_name(s: &str) -> Result<Option<String>, String> {
    match s.trim() {
        "" => Err("a plugin's name can't be empty".into()),
        "none" => Ok(None),
        n => Ok(Some(n.to_owned())),
    }
}

fn parse_exclude(s: &str) -> Result<Option<Codec>, String> {
    if s.trim() == "none" {
        Ok(None)
    } else {
        parse_codec(s).map(Some)
    }
}

/// The reader limit flags, apart from [`SettingArgs`] so clap's code for
/// each stays small.
#[derive(Args, Clone, Debug, Default)]
pub struct LimitArgs {
    /// Reader limit: largest header record.
    #[arg(long, value_name = "SIZE", value_parser = parse_size)]
    pub max_header: Option<u64>,
    /// Reader limit: largest part of a blob record read before its payload.
    #[arg(long, value_name = "SIZE", value_parser = parse_size)]
    pub max_blob_prefix: Option<u64>,
    /// Reader limit: largest manifest record.
    #[arg(long, value_name = "SIZE", value_parser = parse_size)]
    pub max_manifest: Option<u64>,
    /// Reader limit: most records a walk of the file visits.
    #[arg(long, value_name = "N", value_parser = parse_count)]
    pub max_records: Option<u64>,
    /// Reader limit: largest zstd window per decode, as a power of two.
    #[arg(long, value_name = "LOG", value_parser = parse_count)]
    pub max_zstd_window_log: Option<u64>,
    /// Reader limit: most memory one xz decode may use.
    #[arg(long, value_name = "SIZE", value_parser = parse_size)]
    pub max_xz_memory: Option<u64>,
    /// Reader limit: most entries in the table of plugin steps.
    #[arg(long, value_name = "N", value_parser = parse_count)]
    pub max_plugin_steps: Option<u64>,
    /// Reader limit: most a plugin step is given or gives back at once.
    #[arg(long, value_name = "SIZE", value_parser = parse_size)]
    pub max_plugin_stream: Option<u64>,
    /// Reader limit: largest key epoch record of an encrypted archive.
    #[arg(long, value_name = "SIZE", value_parser = parse_size)]
    pub max_key_epoch: Option<u64>,
    /// Reader limit: most manifests in the chain, one per append.
    #[arg(long, value_name = "N", value_parser = parse_count)]
    pub max_manifests: Option<u64>,
    /// Reader limit: most symbolic links on the way to one link's target.
    #[arg(long, value_name = "N", value_parser = parse_count)]
    pub max_link_hops: Option<u64>,
    /// Reader limit: largest extended attribute or security descriptor.
    #[arg(long, value_name = "SIZE", value_parser = parse_size)]
    pub max_xattr_size: Option<u64>,
    /// Reader limit: most extended attributes on one entry.
    #[arg(long, value_name = "N", value_parser = parse_count)]
    pub max_xattrs: Option<u64>,
    /// Reader limit: most alternate data streams on one entry.
    #[arg(long, value_name = "N", value_parser = parse_count)]
    pub max_streams: Option<u64>,
}

impl SettingArgs {
    const fn limits(&self) -> [Option<u64>; limits::COUNT] {
        self.limit_args.limits()
    }
}

impl LimitArgs {
    const fn limits(&self) -> [Option<u64>; limits::COUNT] {
        [
            self.max_header,
            self.max_blob_prefix,
            self.max_manifest,
            self.max_records,
            self.max_zstd_window_log,
            self.max_xz_memory,
            self.max_plugin_steps,
            self.max_plugin_stream,
            self.max_key_epoch,
            self.max_manifests,
            self.max_link_hops,
            self.max_xattr_size,
            self.max_xattrs,
            self.max_streams,
        ]
    }
}

impl SettingArgs {
    fn plugins(&self) -> PluginArgs {
        PluginArgs {
            no_plugins: self.no_plugins,
            no_config: self.no_config,
            dir: self.plugin_dir.clone(),
            max_memory: self.plugin_max_memory,
            time_per_mib: self.plugin_time_per_mib,
            max_stderr: self.plugin_max_stderr,
            exit_grace: self.plugin_exit_grace,
            write_with: self.plugin.clone(),
            max_expansion: self.max_expansion.clone(),
        }
    }
}

/// A config file value, as YAML gives it: a number or a string.
#[derive(Deserialize)]
#[serde(untagged)]
enum Raw {
    Number(u64),
    Text(String),
}

impl Raw {
    fn text(self) -> String {
        match self {
            Self::Number(n) => n.to_string(),
            Self::Text(s) => s,
        }
    }
}

/// A value the config file spells as the command line does, parsed with
/// the command line's parser so a bad one is reported with its line.
macro_rules! file_value {
    ($name:ident, $ty:ty, $parse:expr) => {
        struct $name($ty);
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let text = Raw::deserialize(d)?.text();
                $parse(&text).map(Self).map_err(serde::de::Error::custom)
            }
        }
    };
}

file_value!(SizeValue, u64, parse_size);
file_value!(CountValue, u64, parse_count);
file_value!(PercentValue, u32, parse_percent);
file_value!(PresetValue, XzPreset, parse_preset);
file_value!(HashValue, HashAlgorithm, parse_hash);
file_value!(InsideLinksValue, bool, parse_inside_links);
file_value!(OutsideLinksValue, OutsideLinks, parse_outside_links);
file_value!(MarkAddressesValue, bool, parse_mark_addresses);
file_value!(OwnerByValue, OwnerBy, parse_owner_by);
file_value!(XattrsValue, Xattrs, parse_xattrs);

fn parse_xattrs(s: &str) -> Result<Xattrs, String> {
    s.parse()
}

fn parse_record(s: &str) -> Result<Record, String> {
    s.parse()
}

fn parse_restore(s: &str) -> Result<Restore, String> {
    s.parse()
}

fn parse_owner_by(s: &str) -> Result<OwnerBy, String> {
    s.parse()
}

/// A config file list of names, such as `[times, mode]`, as the
/// comma-separated list a flag takes; an empty list is `none`.
fn list_text(l: &[String]) -> String {
    if l.is_empty() {
        "none".into()
    } else {
        l.join(",")
    }
}

/// What `create` and `append` do with a symbolic link that leads out of the
/// archive: `outside-links`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutsideLinks {
    /// Leave it out, and name it.
    Skip,
    /// Stop the run.
    Error,
    /// Store a copy of the file it points to at its path.
    Copy,
}

impl OutsideLinks {
    /// The setting's name in the config file.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Skip => "skip",
            Self::Error => "error",
            Self::Copy => "copy",
        }
    }
}

/// `store` keeps links inside the archive, `skip` leaves them out.
fn parse_inside_links(s: &str) -> Result<bool, String> {
    match s.trim() {
        "store" => Ok(true),
        "skip" => Ok(false),
        _ => Err(format!("{s:?} isn't store or skip")),
    }
}

/// `keep` keeps a mark of the web's download addresses, `drop` leaves them
/// out.
fn parse_mark_addresses(s: &str) -> Result<bool, String> {
    match s.trim() {
        "keep" => Ok(true),
        "drop" => Ok(false),
        _ => Err(format!("{s:?} isn't keep or drop")),
    }
}

/// `error` refuses a link out of the archive, `skip` leaves it out, `copy`
/// stores the file it points to.
fn parse_outside_links(s: &str) -> Result<OutsideLinks, String> {
    match s.trim() {
        "error" => Ok(OutsideLinks::Error),
        "skip" => Ok(OutsideLinks::Skip),
        "copy" => Ok(OutsideLinks::Copy),
        _ => Err(format!("{s:?} isn't skip, error or copy")),
    }
}
file_value!(CodecValue, Codec, parse_codec);
file_value!(DurationValue, Duration, parse_duration);
file_value!(SandboxOffValue, SandboxOff, |s: &str| s
    .parse::<SandboxOff>());
file_value!(ProfileValue, Argon2Profile, parse_profile);
file_value!(AeadValue, Aead, parse_aead);

/// The config file's `max-expansion`: a map from a step id or `default` to
/// a cap.
struct ExpansionMap(Vec<(ExpansionKey, u64)>);

impl<'de> Deserialize<'de> for ExpansionMap {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = std::collections::BTreeMap::<String, Raw>::deserialize(d)?;
        raw.into_iter()
            .map(|(k, v)| expansion_entry(&k, &v.text()))
            .collect::<Result<_, _>>()
            .map(Self)
            .map_err(serde::de::Error::custom)
    }
}

/// The config file's `chunking` block.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct ChunkingFile {
    enabled: Option<bool>,
    threshold: Option<SizeValue>,
    min: Option<SizeValue>,
    avg: Option<SizeValue>,
    max: Option<SizeValue>,
}

/// The config file. Keys are the long flag names; an unknown key is an
/// error.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct FileSettings {
    hash: Option<HashValue>,
    exclude_codec: Option<Vec<CodecValue>>,
    experimental_margin: Option<PercentValue>,
    zstd_level: Option<u32>,
    zstd_ultra_level: Option<u32>,
    manifest_zstd_level: Option<u32>,
    zstd_window_log_max: Option<u32>,
    xz_preset: Option<PresetValue>,
    xz_dict_max: Option<SizeValue>,
    inside_links: Option<InsideLinksValue>,
    outside_links: Option<OutsideLinksValue>,
    record_metadata: Option<NameList>,
    restore_metadata: Option<NameList>,
    preserve_setid: Option<bool>,
    hard_links: Option<bool>,
    mark_addresses: Option<MarkAddressesValue>,
    same_permissions: Option<bool>,
    same_owner: Option<bool>,
    owner_by: Option<OwnerByValue>,
    xattrs: Option<XattrsValue>,
    jobs: Option<usize>,
    temp_dir: Option<PathBuf>,
    chunking: Option<ChunkingFile>,
    max_header: Option<SizeValue>,
    max_blob_prefix: Option<SizeValue>,
    max_manifest: Option<SizeValue>,
    max_records: Option<CountValue>,
    max_zstd_window_log: Option<CountValue>,
    max_xz_memory: Option<SizeValue>,
    max_plugin_steps: Option<CountValue>,
    max_plugin_stream: Option<SizeValue>,
    max_key_epoch: Option<SizeValue>,
    max_manifests: Option<CountValue>,
    max_link_hops: Option<CountValue>,
    max_xattr_size: Option<SizeValue>,
    max_xattrs: Option<CountValue>,
    max_streams: Option<CountValue>,
    plugin_dir: Option<PathBuf>,
    plugin_max_memory: Option<SizeValue>,
    plugin_max_memory_ceiling: Option<SizeValue>,
    plugin_time_per_mib: Option<DurationValue>,
    plugin_time_per_mib_ceiling: Option<DurationValue>,
    plugin_max_stderr: Option<SizeValue>,
    plugin_exit_grace: Option<DurationValue>,
    plugin_sandbox_off: Option<Vec<SandboxOffValue>>,
    plugin_crls: Option<Vec<PathBuf>>,
    plugin_timestamp_required: Option<bool>,
    plugin_crl_required: Option<bool>,
    plugin_clock_skew: Option<DurationValue>,
    plugin_crl_grace: Option<DurationValue>,
    dev_plugin_roots: Option<Vec<PathBuf>>,
    dev_tsa_roots: Option<Vec<PathBuf>>,
    plugin: Option<Vec<String>>,
    max_expansion: Option<ExpansionMap>,
    argon2_profile: Option<ProfileValue>,
    argon2_memory: Option<SizeValue>,
    argon2_iterations: Option<CountValue>,
    argon2_parallelism: Option<CountValue>,
    aead: Option<AeadValue>,
    segment_size: Option<SizeValue>,
    argon2_max_memory: Option<SizeValue>,
    argon2_max_iterations: Option<CountValue>,
    argon2_max_parallelism: Option<CountValue>,
    argon2_budget: Option<SizeValue>,
}

impl FileSettings {
    /// The encryption keys, taken out.
    fn crypt(&mut self) -> CryptFile {
        let size = |v: Option<SizeValue>| v.map(|v| v.0);
        let count = |v: Option<CountValue>| v.map(|v| v.0);
        CryptFile {
            profile: self.argon2_profile.take().map(|v| v.0),
            memory: size(self.argon2_memory.take()),
            iterations: count(self.argon2_iterations.take()),
            parallelism: count(self.argon2_parallelism.take()),
            aead: self.aead.take().map(|v| v.0),
            segment_size: size(self.segment_size.take()),
            limits: [
                size(self.argon2_max_memory.take()),
                count(self.argon2_max_iterations.take()),
                count(self.argon2_max_parallelism.take()),
                size(self.argon2_budget.take()),
            ],
        }
    }

    /// The plugin keys, taken out.
    fn plugins(&mut self) -> PluginFile {
        let size = |v: Option<SizeValue>| v.map(|v| v.0);
        let time = |v: Option<DurationValue>| v.map(|v| v.0);
        PluginFile {
            dir: self.plugin_dir.take(),
            max_memory: size(self.plugin_max_memory.take()),
            max_memory_ceiling: size(self.plugin_max_memory_ceiling.take()),
            time_per_mib: time(self.plugin_time_per_mib.take()),
            time_per_mib_ceiling: time(self.plugin_time_per_mib_ceiling.take()),
            max_stderr: size(self.plugin_max_stderr.take()),
            exit_grace: time(self.plugin_exit_grace.take()),
            sandbox_off: self
                .plugin_sandbox_off
                .take()
                .map(|l| l.into_iter().map(|v| v.0).collect()),
            crls: self.plugin_crls.take(),
            timestamp_required: self.plugin_timestamp_required.take(),
            crl_required: self.plugin_crl_required.take(),
            clock_skew: time(self.plugin_clock_skew.take()),
            crl_grace: time(self.plugin_crl_grace.take()),
            dev_plugin_roots: self.dev_plugin_roots.take(),
            dev_tsa_roots: self.dev_tsa_roots.take(),
            write_with: self.plugin.take(),
            max_expansion: self.max_expansion.take().map(|m| m.0),
        }
    }

    fn limits(&self) -> [Option<u64>; limits::COUNT] {
        [
            self.max_header.as_ref().map(|v| v.0),
            self.max_blob_prefix.as_ref().map(|v| v.0),
            self.max_manifest.as_ref().map(|v| v.0),
            self.max_records.as_ref().map(|v| v.0),
            self.max_zstd_window_log.as_ref().map(|v| v.0),
            self.max_xz_memory.as_ref().map(|v| v.0),
            self.max_plugin_steps.as_ref().map(|v| v.0),
            self.max_plugin_stream.as_ref().map(|v| v.0),
            self.max_key_epoch.as_ref().map(|v| v.0),
            self.max_manifests.as_ref().map(|v| v.0),
            self.max_link_hops.as_ref().map(|v| v.0),
            self.max_xattr_size.as_ref().map(|v| v.0),
            self.max_xattrs.as_ref().map(|v| v.0),
            self.max_streams.as_ref().map(|v| v.0),
        ]
    }
}

/// Where the config file is and whether it must exist.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigPath {
    /// The path.
    pub path: PathBuf,
    /// Whether it was named (by `--config` or `LYSIS_CONFIG`), so must
    /// exist.
    pub named: bool,
    /// Whether it may loosen what plugins may do: the default file
    /// (`~/.lysis/config.yml`) or one named with `--config`, never one that
    /// `LYSIS_CONFIG` or `LYSIS_HOME` chose.
    pub trusted: bool,
}

/// The config file a run reads, or none: `--config`, then `LYSIS_CONFIG`,
/// then `LYSIS_HOME/config.yml`, then `~/.lysis/config.yml`.
#[must_use]
pub fn config_path(args: &SettingArgs, env: &dyn Env) -> Option<ConfigPath> {
    let set = |k: &str| env.var(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    if args.no_config {
        None
    } else if let Some(p) = &args.config {
        Some(ConfigPath {
            path: p.clone(),
            named: true,
            trusted: true,
        })
    } else if let Some(p) = set("LYSIS_CONFIG") {
        Some(ConfigPath {
            path: p,
            named: true,
            trusted: false,
        })
    } else if let Some(dir) = set("LYSIS_HOME") {
        Some(ConfigPath {
            path: dir.join("config.yml"),
            named: false,
            trusted: false,
        })
    } else {
        env.home().map(|h| ConfigPath {
            path: h.join(".lysis").join("config.yml"),
            named: false,
            trusted: true,
        })
    }
}

/// Where installed plugins are by default: `LYSIS_HOME/plugins`, then
/// `~/.lysis/plugins`.
#[must_use]
pub fn default_plugin_dir(env: &dyn Env) -> Option<PathBuf> {
    env.var("LYSIS_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| env.home().map(|h| h.join(".lysis")))
        .map(|d| d.join("plugins"))
}

/// Every setting a run uses, with where each came from.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Settings {
    /// The config file that was read, if any.
    pub file: Option<PathBuf>,
    /// `hash`.
    pub hash: Setting<HashAlgorithm>,
    /// `exclude-codec`.
    pub exclude_codec: Setting<Vec<Codec>>,
    /// `experimental-margin`.
    pub experimental_margin: Setting<u32>,
    /// `zstd-level`.
    pub zstd_level: Setting<u32>,
    /// `zstd-ultra-level`.
    pub zstd_ultra_level: Setting<u32>,
    /// `manifest-zstd-level`.
    pub manifest_zstd_level: Setting<u32>,
    /// `zstd-window-log-max`.
    pub zstd_window_log_max: Setting<u32>,
    /// `xz-preset`.
    pub xz_preset: Setting<XzPreset>,
    /// `xz-dict-max`.
    pub xz_dict_max: Setting<u64>,
    /// `inside-links`: whether links inside the archive are kept.
    pub inside_links: Setting<bool>,
    /// `outside-links`: what becomes of a link out of the archive.
    pub outside_links: Setting<OutsideLinks>,
    /// `record-metadata`: what `create` and `append` record.
    pub record_metadata: Setting<Record>,
    /// `restore-metadata`: what `extract` sets back.
    pub restore_metadata: Setting<Restore>,
    /// `preserve-setid`: whether `extract` sets back the set-id and sticky
    /// bits.
    pub preserve_setid: Setting<bool>,
    /// `hard-links`: whether names of one file are recorded, and made, as
    /// hard links.
    pub hard_links: Setting<bool>,
    /// `mark-addresses`: whether a mark of the web keeps the download
    /// addresses it names.
    pub mark_addresses: Setting<bool>,
    /// `same-permissions`: whether `extract` sets the permission bits
    /// exactly, without the umask; `None` means when run as root.
    pub same_permissions: Setting<Option<bool>>,
    /// `same-owner`: whether `extract` sets back owners; `None` means when
    /// run as root.
    pub same_owner: Setting<Option<bool>>,
    /// `owner-by`: how `extract` finds an owner here.
    pub owner_by: Setting<OwnerBy>,
    /// `xattrs`: which extended attributes `extract` sets back.
    pub xattrs: Setting<Xattrs>,
    /// `jobs`.
    pub jobs: Setting<usize>,
    /// `temp-dir`.
    pub temp_dir: Setting<Option<PathBuf>>,
    /// The `chunking` block and the chunk flags.
    pub chunking: ChunkSettings,
    /// The reader limits, in the order of [`limits::ALL`].
    pub limits: [Setting<u64>; limits::COUNT],
    /// The plugin settings.
    pub plugins: PluginSettings,
    /// The encryption settings and password limits.
    pub crypt: CryptSettings,
}

impl Default for Settings {
    fn default() -> Self {
        let o = Options::default();
        let c = &o.codec_settings;
        Self {
            file: None,
            hash: Setting::default(o.hash),
            exclude_codec: Setting::default(o.exclude_codecs.clone()),
            experimental_margin: Setting::default(o.experimental_margin),
            zstd_level: Setting::default(c.zstd_level),
            zstd_ultra_level: Setting::default(c.zstd_ultra_level),
            manifest_zstd_level: Setting::default(c.manifest_zstd_level),
            zstd_window_log_max: Setting::default(c.zstd_window_log_max),
            xz_preset: Setting::default(c.xz_preset),
            xz_dict_max: Setting::default(u64::from(c.xz_dict_max)),
            inside_links: Setting::default(true),
            outside_links: Setting::default(OutsideLinks::Copy),
            record_metadata: Setting::default(o.record),
            restore_metadata: Setting::default(Restore::default()),
            preserve_setid: Setting::default(false),
            hard_links: Setting::default(true),
            mark_addresses: Setting::default(true),
            same_permissions: Setting::default(None),
            same_owner: Setting::default(None),
            owner_by: Setting::default(OwnerBy::Name),
            xattrs: Setting::default(Xattrs::User),
            jobs: Setting::default(o.jobs),
            temp_dir: Setting::default(None),
            chunking: ChunkSettings::default(),
            limits: limits::ALL.map(|spec| Setting::default(spec.default)),
            plugins: PluginSettings::new(None),
            crypt: CryptSettings::default(),
        }
    }
}

impl Settings {
    /// The settings from the defaults, the config file `args` and `env`
    /// point to, and `args`.
    ///
    /// # Errors
    /// A message for a config file that can't be read, is writable by
    /// others, or is invalid; for a reader limit the file raises; and for
    /// any setting out of range.
    pub fn resolve(args: &SettingArgs, env: &dyn Env) -> Result<Self, String> {
        let mut s = Self {
            plugins: PluginSettings::new(default_plugin_dir(env)),
            ..Self::default()
        };
        if let Some(cp) = config_path(args, env)
            && let Some(mut file) = read_file(&cp)?
        {
            s.plugins
                .apply_file(file.plugins(), &cp.path, cp.trusted, DEV_BUILD)?;
            s.crypt.apply_file(file.crypt(), &cp.path, cp.trusted)?;
            s.apply_file(file, &cp.path)?;
            s.file = Some(cp.path);
        }
        s.apply_args(args);
        s.plugins.apply_args(args.plugins())?;
        s.crypt.apply_args(&args.crypt);
        s.crypt.check()?;
        s.chunking.check()?;
        s.options().check().map_err(|e| e.to_string())?;
        s.limits().check().map_err(|e| e.to_string())?;
        Ok(s)
    }

    fn apply_file(&mut self, f: FileSettings, path: &Path) -> Result<(), String> {
        for ((spec, value), setting) in limits::ALL.iter().zip(f.limits()).zip(&self.limits) {
            if let Some(v) = value.filter(|v| *v > setting.value) {
                return Err(raise_refused(spec, v, path));
            }
        }
        let src = Source::File(path.to_owned());
        for (setting, value) in self.limits.iter_mut().zip(f.limits()) {
            setting.set(value, &src);
        }
        self.hash.set(f.hash.map(|v| v.0), &src);
        self.exclude_codec.set(
            f.exclude_codec
                .map(|list| list.into_iter().map(|v| v.0).collect()),
            &src,
        );
        self.experimental_margin
            .set(f.experimental_margin.map(|v| v.0), &src);
        self.zstd_level.set(f.zstd_level, &src);
        self.zstd_ultra_level.set(f.zstd_ultra_level, &src);
        self.manifest_zstd_level.set(f.manifest_zstd_level, &src);
        self.zstd_window_log_max.set(f.zstd_window_log_max, &src);
        self.xz_preset.set(f.xz_preset.map(|v| v.0), &src);
        self.xz_dict_max.set(f.xz_dict_max.map(|v| v.0), &src);
        self.inside_links.set(f.inside_links.map(|v| v.0), &src);
        self.outside_links.set(f.outside_links.map(|v| v.0), &src);
        let bad = |what: &'static str| move |e: String| format!("{}: {what}: {e}", path.display());
        let record = f.record_metadata.map(|l| list_text(&l.0).parse::<Record>());
        self.record_metadata
            .set(record.transpose().map_err(bad("record-metadata"))?, &src);
        let restore = f
            .restore_metadata
            .map(|l| list_text(&l.0).parse::<Restore>());
        self.restore_metadata
            .set(restore.transpose().map_err(bad("restore-metadata"))?, &src);
        self.preserve_setid.set(f.preserve_setid, &src);
        self.hard_links.set(f.hard_links, &src);
        self.mark_addresses.set(f.mark_addresses.map(|v| v.0), &src);
        self.same_permissions
            .set(f.same_permissions.map(Some), &src);
        self.same_owner.set(f.same_owner.map(Some), &src);
        self.owner_by.set(f.owner_by.map(|v| v.0), &src);
        self.xattrs.set(f.xattrs.map(|v| v.0), &src);
        self.jobs.set(f.jobs, &src);
        self.temp_dir.set(f.temp_dir.map(Some), &src);
        let c = f.chunking.unwrap_or_default();
        let size = |v: Option<SizeValue>| v.map(|v| v.0);
        self.chunking.enabled.set(c.enabled, &src);
        self.chunking.threshold.set(size(c.threshold), &src);
        self.chunking.min.set(size(c.min), &src);
        self.chunking.avg.set(size(c.avg), &src);
        self.chunking.max.set(size(c.max), &src);
        Ok(())
    }

    fn apply_args(&mut self, a: &SettingArgs) {
        let src = Source::CommandLine;
        self.hash.set(a.hash, &src);
        if !a.exclude_codec.is_empty() {
            let list = a.exclude_codec.iter().flatten().copied().collect();
            self.exclude_codec.set(Some(list), &src);
        }
        self.experimental_margin.set(a.experimental_margin, &src);
        self.zstd_level.set(a.zstd_level, &src);
        self.zstd_ultra_level.set(a.zstd_ultra_level, &src);
        self.manifest_zstd_level.set(a.manifest_zstd_level, &src);
        self.zstd_window_log_max.set(a.zstd_window_log_max, &src);
        self.xz_preset.set(a.xz_preset, &src);
        self.xz_dict_max.set(a.xz_dict_max, &src);
        self.inside_links.set(a.inside_links, &src);
        let no_follow = a.no_follow_links.then_some(OutsideLinks::Skip);
        self.outside_links.set(a.outside_links.or(no_follow), &src);
        self.record_metadata.set(a.record_metadata, &src);
        self.restore_metadata.set(a.restore_metadata, &src);
        self.preserve_setid
            .set(on_off(a.preserve_setid, a.no_preserve_setid), &src);
        self.hard_links
            .set(on_off(a.hard_links, a.no_hard_links), &src);
        let drop = a.drop_mark_addresses.then_some(false);
        self.mark_addresses.set(a.mark_addresses.or(drop), &src);
        self.same_permissions.set(
            on_off(a.same_permissions, a.no_same_permissions).map(Some),
            &src,
        );
        self.same_owner
            .set(on_off(a.same_owner, a.no_same_owner).map(Some), &src);
        self.owner_by.set(a.owner_by, &src);
        self.xattrs.set(a.xattrs, &src);
        self.jobs.set(a.jobs, &src);
        self.temp_dir.set(a.temp_dir.clone().map(Some), &src);
        let sized = [a.chunk_threshold, a.chunk_min, a.chunk_avg, a.chunk_max]
            .iter()
            .any(Option::is_some);
        let enabled = match (a.no_chunking, sized) {
            (true, _) => Some(false),
            (false, true) => Some(true),
            (false, false) => None,
        };
        self.chunking.enabled.set(enabled, &src);
        self.chunking.threshold.set(a.chunk_threshold, &src);
        self.chunking.min.set(a.chunk_min, &src);
        self.chunking.avg.set(a.chunk_avg, &src);
        self.chunking.max.set(a.chunk_max, &src);
        for (setting, value) in self.limits.iter_mut().zip(a.limits()) {
            setting.set(value, &src);
        }
    }

    /// The writer's options.
    #[must_use]
    pub fn options(&self) -> Options {
        Options {
            hash: self.hash.value,
            exclude_codecs: self.exclude_codec.value.clone(),
            experimental_margin: self.experimental_margin.value,
            codec_settings: CodecSettings {
                zstd_level: self.zstd_level.value,
                zstd_ultra_level: self.zstd_ultra_level.value,
                manifest_zstd_level: self.manifest_zstd_level.value,
                zstd_window_log_max: self.zstd_window_log_max.value,
                xz_preset: self.xz_preset.value,
                xz_dict_max: u32::try_from(self.xz_dict_max.value).unwrap_or(u32::MAX),
            },
            jobs: self.jobs.value,
            temp_dir: self.temp_dir.value.clone(),
            // A writer stays within the reader's default, whatever a flag
            // raises the reader's own limit to.
            max_plugin_stream: self
                .limits()
                .max_plugin_stream
                .min(limits::MAX_PLUGIN_STREAM.default),
            max_link_hops: self
                .limits()
                .max_link_hops
                .min(limits::MAX_LINK_HOPS.default),
            max_xattr_size: self
                .limits()
                .max_xattr_size
                .min(limits::MAX_XATTR_SIZE.default),
            max_xattrs: self.limits().max_xattrs.min(limits::MAX_XATTRS.default),
            max_streams: self.limits().max_streams.min(limits::MAX_STREAMS.default),
            chunking: self.chunking.options(),
            encryption: None,
            record: self.record_metadata.value,
            hard_links: self.hard_links.value,
            drop_mark_addresses: !self.mark_addresses.value,
        }
    }

    /// What `extract` sets back, `root` saying whether it runs as root and
    /// `umask` giving its umask.
    #[must_use]
    pub fn restore(&self, root: bool, umask: u32) -> Restore {
        let owner = self.same_owner.value.unwrap_or(root);
        Restore {
            setid: self.preserve_setid.value,
            owner: owner.then_some(self.owner_by.value),
            same_permissions: self.same_permissions.value.unwrap_or(root),
            umask,
            xattrs: self.xattrs.value,
            ..self.restore_metadata.value
        }
    }

    /// The reader's limits.
    #[must_use]
    pub fn limits(&self) -> ReaderLimits {
        ReaderLimits::from_values(self.limits.each_ref().map(|s| s.value))
    }

    /// Each setting as `key: value (source)`, as `lysis config` shows them.
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        let line = |k: &str, v: String, s: &Source| format!("{k}: {v} ({s})");
        let mut out = vec![
            line("hash", self.hash.value.name().into(), &self.hash.source),
            line(
                "exclude-codec",
                show_codecs(&self.exclude_codec.value),
                &self.exclude_codec.source,
            ),
            line(
                "experimental-margin",
                format!("{}%", self.experimental_margin.value),
                &self.experimental_margin.source,
            ),
            line(
                "zstd-level",
                self.zstd_level.value.to_string(),
                &self.zstd_level.source,
            ),
            line(
                "zstd-ultra-level",
                self.zstd_ultra_level.value.to_string(),
                &self.zstd_ultra_level.source,
            ),
            line(
                "manifest-zstd-level",
                self.manifest_zstd_level.value.to_string(),
                &self.manifest_zstd_level.source,
            ),
            line(
                "zstd-window-log-max",
                self.zstd_window_log_max.value.to_string(),
                &self.zstd_window_log_max.source,
            ),
            line(
                "xz-preset",
                show_preset(self.xz_preset.value),
                &self.xz_preset.source,
            ),
            line(
                "xz-dict-max",
                show_size(self.xz_dict_max.value),
                &self.xz_dict_max.source,
            ),
            line(
                "inside-links",
                (if self.inside_links.value {
                    "store"
                } else {
                    "skip"
                })
                .into(),
                &self.inside_links.source,
            ),
            line(
                "outside-links",
                self.outside_links.value.name().into(),
                &self.outside_links.source,
            ),
            line(
                "record-metadata",
                show_names(&self.record_metadata.value.names()),
                &self.record_metadata.source,
            ),
            line(
                "restore-metadata",
                show_names(&self.restore_metadata.value.names()),
                &self.restore_metadata.source,
            ),
            line(
                "hard-links",
                self.hard_links.value.to_string(),
                &self.hard_links.source,
            ),
            line(
                "mark-addresses",
                (if self.mark_addresses.value {
                    "keep"
                } else {
                    "drop"
                })
                .into(),
                &self.mark_addresses.source,
            ),
            line(
                "preserve-setid",
                self.preserve_setid.value.to_string(),
                &self.preserve_setid.source,
            ),
            line(
                "same-permissions",
                when_root(self.same_permissions.value),
                &self.same_permissions.source,
            ),
            line(
                "same-owner",
                when_root(self.same_owner.value),
                &self.same_owner.source,
            ),
            line(
                "owner-by",
                self.owner_by.value.name().into(),
                &self.owner_by.source,
            ),
            line(
                "xattrs",
                self.xattrs.value.name().into(),
                &self.xattrs.source,
            ),
            line("jobs", self.jobs.value.to_string(), &self.jobs.source),
            line(
                "temp-dir",
                self.temp_dir.value.as_ref().map_or_else(
                    || "the system's temp folder".into(),
                    |p| p.display().to_string(),
                ),
                &self.temp_dir.source,
            ),
        ];
        out.extend(self.chunking.lines());
        for (spec, s) in limits::ALL.iter().zip(&self.limits) {
            out.push(line(spec.name, show_limit(spec, s.value), &s.source));
        }
        out.extend(self.plugins.lines());
        out.extend(self.crypt.lines());
        out
    }
}

/// A setting that is on by default as root, for `config`.
fn when_root(value: Option<bool>) -> String {
    value.map_or_else(|| "when run as root".into(), |v| v.to_string())
}

/// The setting a pair of flags such as `--same-owner` and
/// `--no-same-owner` gives, if either is there.
const fn on_off(on: bool, off: bool) -> Option<bool> {
    if on {
        Some(true)
    } else if off {
        Some(false)
    } else {
        None
    }
}

/// A config file list of names: a YAML list, or one name on its own such
/// as `none`.
struct NameList(Vec<String>);

impl<'de> Deserialize<'de> for NameList {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum OneOrMany {
            One(String),
            Many(Vec<String>),
        }
        Ok(Self(match OneOrMany::deserialize(d)? {
            OneOrMany::One(s) => vec![s],
            OneOrMany::Many(v) => v,
        }))
    }
}

/// A list of names for `config`, or `none`.
fn show_names(names: &[&str]) -> String {
    if names.is_empty() {
        "none".into()
    } else {
        names.join(", ")
    }
}

/// The chunk settings, each with where it came from.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChunkSettings {
    /// `chunking.enabled`, or `--no-chunking`.
    pub enabled: Setting<bool>,
    /// `chunking.threshold`, or `--chunk-threshold`.
    pub threshold: Setting<u64>,
    /// `chunking.min`, or `--chunk-min`.
    pub min: Setting<u64>,
    /// `chunking.avg`, or `--chunk-avg`.
    pub avg: Setting<u64>,
    /// `chunking.max`, or `--chunk-max`.
    pub max: Setting<u64>,
}

impl Default for ChunkSettings {
    fn default() -> Self {
        let d = ChunkSizes::default();
        Self {
            enabled: Setting::default(true),
            threshold: Setting::default(d.threshold),
            min: Setting::default(d.min),
            avg: Setting::default(d.avg),
            max: Setting::default(d.max),
        }
    }
}

impl ChunkSettings {
    /// The writer's chunking: unset when chunking is on and no size was
    /// set, so an append cuts with the sizes its archive records.
    fn options(&self) -> Option<Chunking> {
        let sizes = [&self.threshold, &self.min, &self.avg, &self.max];
        if self.enabled.value && sizes.iter().all(|s| s.source == Source::Default) {
            None
        } else if self.enabled.value {
            Some(Chunking::On(ChunkSizes {
                threshold: self.threshold.value,
                min: self.min.value,
                avg: self.avg.value,
                max: self.max.value,
            }))
        } else {
            Some(Chunking::Off)
        }
    }

    /// Check the sizes, naming each and where it came from, since some may
    /// be defaults the user never set.
    fn check(&self) -> Result<(), String> {
        let Some(Chunking::On(sizes)) = self.options() else {
            return Ok(());
        };
        sizes
            .check()
            .map_err(|e| format!("{e}; the chunk sizes are {}", self.lines()[1..].join(", ")))
    }

    fn lines(&self) -> Vec<String> {
        let on = if self.enabled.value { "on" } else { "off" };
        let mut out = vec![format!("chunking: {on} ({})", self.enabled.source)];
        for (k, s) in [
            ("threshold", &self.threshold),
            ("min", &self.min),
            ("avg", &self.avg),
            ("max", &self.max),
        ] {
            out.push(format!(
                "chunking.{k}: {} ({})",
                show_size(s.value),
                s.source
            ));
        }
        out
    }
}

/// A limit's value: a size, except for the two that are counts.
fn show_limit(spec: &LimitSpec, v: u64) -> String {
    if [
        limits::MAX_RECORDS,
        limits::MAX_ZSTD_WINDOW_LOG,
        limits::MAX_PLUGIN_STEPS,
        limits::MAX_MANIFESTS,
        limits::MAX_LINK_HOPS,
        limits::ARGON2_MAX_ITERATIONS,
        limits::ARGON2_MAX_PARALLELISM,
    ]
    .contains(spec)
    {
        v.to_string()
    } else {
        show_size(v)
    }
}

pub(crate) fn raise_refused(spec: &LimitSpec, v: u64, path: &Path) -> String {
    format!(
        "{}: {} is {}, but a config file can only lower a reader limit, to at most its default of {}; pass --{} on the command line to raise it",
        path.display(),
        spec.name,
        show_limit(spec, v),
        show_limit(spec, spec.default),
        spec.name
    )
}

/// The config file's settings, or `None` when the default file is missing.
fn read_file(cp: &ConfigPath) -> Result<Option<FileSettings>, String> {
    let Some(text) = crate::perm::read_config(&cp.path, cp.named)? else {
        return Ok(None);
    };
    serde_saphyr::from_str(&text)
        .map(Some)
        .map_err(|e| format!("{}: {e}", cp.path.display()))
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::HashMap;
    use std::fs;

    use super::*;

    #[derive(Default)]
    struct FakeEnv {
        vars: HashMap<&'static str, OsString>,
        home: Option<PathBuf>,
    }

    impl Env for FakeEnv {
        fn var(&self, key: &str) -> Option<OsString> {
            self.vars.get(key).cloned()
        }
        fn home(&self) -> Option<PathBuf> {
            self.home.clone()
        }
        fn read_password(&self, _: &str) -> std::io::Result<Option<zeroize::Zeroizing<String>>> {
            Ok(None)
        }
    }

    fn env_with_home(home: &Path) -> FakeEnv {
        FakeEnv {
            home: Some(home.to_owned()),
            ..FakeEnv::default()
        }
    }

    /// A private config file holding `text` under `home/.lysis`.
    fn config(home: &Path, text: &str) -> PathBuf {
        let dir = home.join(".lysis");
        fs::create_dir_all(&dir).expect("mkdir");
        let f = dir.join("config.yml");
        fs::write(&f, text).expect("write");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(home, fs::Permissions::from_mode(0o700)).expect("chmod");
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod");
            fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).expect("chmod");
        }
        f
    }

    #[test]
    fn the_config_file_is_found_in_order() {
        let mut env = FakeEnv::default();
        let args = SettingArgs::default();
        assert_eq!(config_path(&args, &env), None);
        env.home = Some(PathBuf::from("/h"));
        let p = config_path(&args, &env).expect("home");
        assert_eq!(p.path, Path::new("/h/.lysis/config.yml"));
        assert!(!p.named && p.trusted);
        assert_eq!(
            default_plugin_dir(&env),
            Some(PathBuf::from("/h/.lysis/plugins"))
        );
        env.vars.insert("LYSIS_HOME", "/lh".into());
        let p = config_path(&args, &env).expect("lysis home");
        assert_eq!(p.path, Path::new("/lh/config.yml"));
        assert!(!p.trusted, "LYSIS_HOME chose it");
        assert_eq!(default_plugin_dir(&env), Some(PathBuf::from("/lh/plugins")));
        env.vars.insert("LYSIS_CONFIG", "".into());
        assert!(!config_path(&args, &env).expect("empty is unset").named);
        env.vars.insert("LYSIS_CONFIG", "/c.yml".into());
        let p = config_path(&args, &env).expect("env");
        assert_eq!((p.path.as_path(), p.named), (Path::new("/c.yml"), true));
        assert!(!p.trusted, "LYSIS_CONFIG chose it");
        let named = SettingArgs {
            config: Some("/flag.yml".into()),
            ..SettingArgs::default()
        };
        let p = config_path(&named, &env).expect("flag");
        assert_eq!(p.path, Path::new("/flag.yml"));
        assert!(p.trusted, "--config named it");
        let none = SettingArgs {
            no_config: true,
            ..SettingArgs::default()
        };
        assert_eq!(config_path(&none, &env), None);
    }

    #[test]
    fn with_no_file_the_defaults_apply() {
        let home = tempfile::tempdir().expect("home");
        let s = Settings::resolve(&SettingArgs::default(), &env_with_home(home.path()))
            .expect("defaults");
        assert_eq!(
            s,
            Settings {
                plugins: PluginSettings::new(Some(home.path().join(".lysis").join("plugins"))),
                ..Settings::default()
            }
        );
        assert_eq!(s.limits(), ReaderLimits::default());
        assert_eq!(s.options(), Options::default());
        let lines = s.lines();
        assert!(
            lines.contains(&"xz-preset: 9e (default)".to_owned()),
            "{lines:?}"
        );
        assert!(lines.contains(&"max-records: 16777216 (default)".to_owned()));
        assert!(lines.contains(&"max-manifest: 1GiB (default)".to_owned()));
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("temp-dir: the system's"))
        );
    }

    #[test]
    fn mark_addresses_come_from_the_file_and_the_flags() {
        let home = tempfile::tempdir().expect("home");
        config(home.path(), "mark-addresses: drop\n");
        let env = env_with_home(home.path());
        let s = Settings::resolve(&SettingArgs::default(), &env).expect("file");
        assert!(!s.mark_addresses.value);
        assert!(s.options().drop_mark_addresses);
        assert!(
            s.lines()
                .iter()
                .any(|l| l.starts_with("mark-addresses: drop (")),
            "{:?}",
            s.lines()
        );
        let keep = SettingArgs {
            mark_addresses: Some(true),
            ..SettingArgs::default()
        };
        let s = Settings::resolve(&keep, &env).expect("flag");
        assert!(s.mark_addresses.value);
        assert!(
            s.lines()
                .contains(&"mark-addresses: keep (command line)".to_owned())
        );
        let drop = SettingArgs {
            no_config: true,
            drop_mark_addresses: true,
            ..SettingArgs::default()
        };
        assert!(
            !Settings::resolve(&drop, &env)
                .expect("drop")
                .mark_addresses
                .value
        );
        assert_eq!(parse_mark_addresses(" keep "), Ok(true));
        assert!(parse_mark_addresses("maybe").is_err());
        config(home.path(), "mark-addresses: maybe\n");
        assert!(Settings::resolve(&SettingArgs::default(), &env).is_err());
    }

    #[test]
    fn the_file_overrides_defaults_and_flags_override_the_file() {
        let home = tempfile::tempdir().expect("home");
        let f = config(
            home.path(),
            "hash: sha3-256\nexclude-codec: [xz]\nexperimental-margin: 20%\nzstd-level: 5\n\
             zstd-ultra-level: 6\nzstd-window-log-max: 20\nxz-preset: 6\nxz-dict-max: 8MiB\n\
             jobs: 2\ntemp-dir: /var/tmp\nmax-header: 32KiB\nmax-blob-prefix: 32KiB\n\
             max-manifest: 256MiB\nmax-records: 1000\nmax-zstd-window-log: 20\nmax-xz-memory: 64MiB\n",
        );
        let env = env_with_home(home.path());
        let s = Settings::resolve(&SettingArgs::default(), &env).expect("file");
        assert_eq!(s.file.as_deref(), Some(f.as_path()));
        assert_eq!(s.hash.value, HashAlgorithm::Sha3_256);
        assert_eq!(s.hash.source, Source::File(f.clone()));
        assert_eq!(s.exclude_codec.value, [Codec::Xz]);
        assert_eq!(s.experimental_margin.value, 20);
        assert_eq!(
            s.xz_preset.value,
            XzPreset {
                level: 6,
                extreme: false
            }
        );
        assert_eq!(s.limits().max_manifest, 256 << 20);
        assert_eq!(s.options().temp_dir.as_deref(), Some(Path::new("/var/tmp")));
        assert!(
            s.lines()
                .contains(&format!("temp-dir: /var/tmp (config file {})", f.display()))
        );

        let args = SettingArgs {
            hash: Some(HashAlgorithm::Sha2_512),
            exclude_codec: vec![None],
            experimental_margin: Some(1),
            zstd_level: Some(3),
            zstd_ultra_level: Some(4),
            zstd_window_log_max: Some(21),
            xz_preset: Some(XzPreset {
                level: 1,
                extreme: true,
            }),
            xz_dict_max: Some(1 << 20),
            jobs: Some(1),
            temp_dir: Some("/tmp".into()),
            limit_args: LimitArgs {
                max_header: Some(1 << 20),
                max_blob_prefix: Some(2048),
                max_manifest: Some(2 << 30),
                max_records: Some(10),
                max_zstd_window_log: Some(31),
                max_xz_memory: Some(4 << 30),
                ..LimitArgs::default()
            },
            ..SettingArgs::default()
        };
        let s = Settings::resolve(&args, &env).expect("flags");
        assert_eq!(s.hash.value, HashAlgorithm::Sha2_512);
        assert_eq!(s.hash.source, Source::CommandLine);
        assert!(
            s.exclude_codec.value.is_empty(),
            "none clears the file's list"
        );
        assert_eq!(s.limits().max_manifest, 2 << 30, "a flag may raise a limit");
        assert_eq!(s.jobs.value, 1);
        let s = Settings::resolve(
            &SettingArgs {
                exclude_codec: vec![Some(Codec::Zstd), None, Some(Codec::Xz)],
                ..SettingArgs::default()
            },
            &env,
        )
        .expect("list");
        assert_eq!(s.exclude_codec.value, [Codec::Zstd, Codec::Xz]);
    }

    #[test]
    fn a_file_can_lower_a_limit_but_not_raise_it() {
        let home = tempfile::tempdir().expect("home");
        let env = env_with_home(home.path());
        config(home.path(), "max-records: 99999999999\n");
        let e = Settings::resolve(&SettingArgs::default(), &env).expect_err("raise");
        assert!(
            e.contains("only lower") && e.contains("--max-records"),
            "{e}"
        );
        assert!(e.contains("16777216"), "a count is shown as a number: {e}");
        config(home.path(), "max-xz-memory: 2GiB\n");
        let e = Settings::resolve(&SettingArgs::default(), &env).expect_err("raise");
        assert!(e.contains("1GiB"), "{e}");
        config(home.path(), "max-xz-memory: 1MiB\n");
        let e = Settings::resolve(&SettingArgs::default(), &env).expect_err("floor");
        assert!(e.contains("floor"), "{e}");
        let raised = SettingArgs {
            limit_args: LimitArgs {
                max_xz_memory: Some(8 << 30),
                ..LimitArgs::default()
            },
            no_config: true,
            ..SettingArgs::default()
        };
        let e = Settings::resolve(&raised, &env).expect_err("ceiling");
        assert!(e.contains("ceiling"), "{e}");
    }

    #[test]
    fn the_file_sets_the_encryption_and_lowers_the_password_limits() {
        let home = tempfile::tempdir().expect("home");
        let env = env_with_home(home.path());
        config(
            home.path(),
            "argon2-profile: owasp-46mib\nargon2-memory: 16MiB\nargon2-iterations: 3\nargon2-parallelism: 2\naead: aes-256-gcm-siv\nsegment-size: 64KiB\nargon2-max-memory: 3GiB\nargon2-max-iterations: 8\nargon2-max-parallelism: 16\nargon2-budget: 32GiB\n",
        );
        let s = Settings::resolve(&SettingArgs::default(), &env).expect("file");
        let c = &s.crypt;
        assert_eq!(c.profile.value, Argon2Profile::Owasp46Mib);
        assert_eq!(c.memory.value, Some(16 << 20));
        assert_eq!(c.segment_size.value, 64 << 10);
        let p = c.params([1; 32]);
        assert_eq!(
            (p.memory_kib, p.iterations, p.parallelism),
            (16 << 10, 3, 2)
        );
        let l = c.password_limits();
        assert_eq!(
            (l.max_memory_kib, l.max_iterations, l.max_parallelism),
            (3 << 20, 8, 16)
        );
        assert!(
            s.lines()
                .iter()
                .any(|line| line.starts_with("argon2-budget: 32GiB (config file")),
            "{:?}",
            s.lines()
        );
        // A file LYSIS_CONFIG chose may lower a limit, but not set a cost.
        let other = home.path().join("other.yml");
        fs::write(&other, "argon2-iterations: 4\n").expect("write");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&other, fs::Permissions::from_mode(0o600)).expect("chmod");
        }
        let mut chosen = env_with_home(home.path());
        chosen.vars.insert("LYSIS_CONFIG", other.clone().into());
        let e = Settings::resolve(&SettingArgs::default(), &chosen).expect_err("untrusted");
        assert!(e.contains("argon2-iterations sets how hard"), "{e}");
        fs::write(&other, "argon2-max-iterations: 4\n").expect("write");
        Settings::resolve(&SettingArgs::default(), &chosen).expect("a limit");
        config(home.path(), "argon2-max-iterations: 17\n");
        let e = Settings::resolve(&SettingArgs::default(), &env).expect_err("raise");
        assert!(e.contains("argon2-max-iterations is 17"), "{e}");
        config(home.path(), "aead: chacha20-poly1305\n");
        assert!(Settings::resolve(&SettingArgs::default(), &env).is_err());
    }

    #[test]
    fn a_file_that_raises_a_limit_is_refused_even_when_a_flag_sets_it() {
        let home = tempfile::tempdir().expect("home");
        config(home.path(), "max-manifest: 2GiB\n");
        let args = SettingArgs {
            limit_args: LimitArgs {
                max_manifest: Some(2 << 30),
                ..LimitArgs::default()
            },
            ..SettingArgs::default()
        };
        let e = Settings::resolve(&args, &env_with_home(home.path())).expect_err("file");
        assert!(e.contains("only lower"), "{e}");
    }

    #[test]
    fn bad_files_are_reported_with_the_file_and_line() {
        let home = tempfile::tempdir().expect("home");
        let env = env_with_home(home.path());
        for (text, want) in [
            ("jobs: 1\nexclude-codecs: [zstd]\n", "line 2"),
            ("max-manifest: 2XiB\n", "line 1"),
            ("hash: md5\n", "sha2-256"),
            ("xz-preset: [9]\n", "line 1"),
            ("jobs: 0\n", "jobs"),
        ] {
            let f = config(home.path(), text);
            let e = Settings::resolve(&SettingArgs::default(), &env).expect_err(text);
            assert!(e.contains(want), "{text:?}: {e}");
            if want.starts_with("line") {
                assert!(e.contains(&f.display().to_string()), "{e}");
            }
        }
        config(home.path(), "");
        Settings::resolve(&SettingArgs::default(), &env).expect("an empty file is fine");
    }

    #[test]
    fn a_named_file_must_exist_and_be_readable() {
        let d = tempfile::tempdir().expect("d");
        let missing = SettingArgs {
            config: Some(d.path().join("missing.yml")),
            ..SettingArgs::default()
        };
        let e = Settings::resolve(&missing, &FakeEnv::default()).expect_err("missing");
        assert!(e.contains("missing.yml"), "{e}");
        let folder = SettingArgs {
            config: Some(d.path().to_owned()),
            ..SettingArgs::default()
        };
        assert!(Settings::resolve(&folder, &FakeEnv::default()).is_err());
    }

    #[test]
    fn the_real_environment_answers() {
        let env = ProcessEnv;
        assert!(env.var("LYSIS_TEST_UNSET_VARIABLE").is_none());
        let _ = env.home();
        assert_eq!(Source::Default.to_string(), "default");
        assert_eq!(Source::CommandLine.to_string(), "command line");
        assert_eq!(Source::File("/c".into()).to_string(), "config file /c");
    }
}
