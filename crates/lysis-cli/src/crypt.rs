//! The encryption settings and the passwords a run uses ("Encryption" in
//! `docs/design.md`): the Argon2id profile or costs, the AEAD and the
//! segment size a new archive is sealed with, and the limits a reader holds
//! every password slot to before any Argon2id runs.
//!
//! Passwords never come from the command line or the config file: they are
//! read from the terminal, or from a file only the current user can read.

use std::path::{Path, PathBuf};

use clap::Args;
use lysis::crypt::{
    Aead, Argon2Profile, Argon2idParams, Decryption, Encryption, PasswordLimits, PasswordSpec,
    SEGMENT_DEFAULT, SEGMENT_MAX, SEGMENT_MIN, SlotCost, random_salt,
};
use lysis::limits::{self, LimitSpec};
use zeroize::Zeroizing;

use crate::settings::{Env, Setting, Source};
use crate::values::show_size;

/// The longest password a file may hold, not counting its last line break.
/// It is a fixed cap, not a setting, as the config file's is: it guards
/// reading the file that holds a secret.
pub const MAX_PASSWORD_FILE: u64 = 4096;

/// The most passwords one run takes, as an epoch holds at most 16 slots.
pub const MAX_PASSWORDS: usize = 16;

/// The password flags of `create`.
#[derive(Args, Clone, Debug, Default)]
pub struct PasswordArgs {
    /// Encrypt with a password read from the terminal, typed twice.
    #[arg(long)]
    pub password: bool,
    /// Encrypt with the password in this file, which only you may read; its
    /// last line break is not part of it. Repeat for more passwords.
    #[arg(long, value_name = "FILE")]
    pub password_file: Vec<PathBuf>,
}

/// The password flags of the commands that read an archive.
#[derive(Args, Clone, Debug, Default)]
pub struct ReadPasswordArgs {
    /// Open the archive with a password read from the terminal. Opening it
    /// needs the memory its slots were made with (2 GiB with the default
    /// profile); lysis says how much before it starts.
    #[arg(long)]
    pub password: bool,
    /// Open the archive with the password in this file, which only you may
    /// read; its last line break is not part of it. Repeat to try more.
    #[arg(long, value_name = "FILE")]
    pub password_file: Vec<PathBuf>,
    /// Try the passwords on this slot alone, counting from 1. A service
    /// that opens archives it didn't make should give it, since each slot
    /// tried is one more guess at its password.
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u64).range(1..))]
    pub slot: Option<u64>,
}

/// The encryption flags every command takes, as settings `lysis config`
/// shows.
#[derive(Args, Clone, Debug, Default)]
pub struct CryptArgs {
    /// The Argon2id profile of a new archive's password slots.
    #[arg(long, value_name = "PROFILE", value_parser = parse_profile)]
    pub argon2_profile: Option<Argon2Profile>,
    /// Argon2id memory, in place of the profile's.
    #[arg(long, value_name = "SIZE", value_parser = crate::values::parse_size)]
    pub argon2_memory: Option<u64>,
    /// Argon2id passes, in place of the profile's.
    #[arg(long, value_name = "N", value_parser = crate::values::parse_count)]
    pub argon2_iterations: Option<u64>,
    /// Argon2id lanes, in place of the profile's.
    #[arg(long, value_name = "N", value_parser = crate::values::parse_count)]
    pub argon2_parallelism: Option<u64>,
    /// The AEAD a new archive is sealed with.
    #[arg(long, value_name = "AEAD", value_parser = parse_aead)]
    pub aead: Option<Aead>,
    /// Plaintext octets per sealed segment.
    #[arg(long, value_name = "SIZE", value_parser = crate::values::parse_size)]
    pub segment_size: Option<u64>,
    /// Password limit: most memory one slot's Argon2id may ask for.
    #[arg(long, value_name = "SIZE", value_parser = crate::values::parse_size)]
    pub argon2_max_memory: Option<u64>,
    /// Password limit: most Argon2id passes one slot may ask for.
    #[arg(long, value_name = "N", value_parser = crate::values::parse_count)]
    pub argon2_max_iterations: Option<u64>,
    /// Password limit: most Argon2id lanes one slot may ask for.
    #[arg(long, value_name = "N", value_parser = crate::values::parse_count)]
    pub argon2_max_parallelism: Option<u64>,
    /// Password limit: memory times passes over every slot one open checks.
    #[arg(long, value_name = "SIZE", value_parser = crate::values::parse_size)]
    pub argon2_budget: Option<u64>,
}

impl CryptArgs {
    /// The flag that sets how a new archive is encrypted, if any is given.
    #[must_use]
    pub fn writer_flag(&self) -> Option<&'static str> {
        [
            (self.argon2_profile.is_some(), "--argon2-profile"),
            (self.argon2_memory.is_some(), "--argon2-memory"),
            (self.argon2_iterations.is_some(), "--argon2-iterations"),
            (self.argon2_parallelism.is_some(), "--argon2-parallelism"),
            (self.aead.is_some(), "--aead"),
            (self.segment_size.is_some(), "--segment-size"),
        ]
        .into_iter()
        .find_map(|(set, name)| set.then_some(name))
    }

    const fn limits(&self) -> [Option<u64>; limits::PASSWORD_COUNT] {
        [
            self.argon2_max_memory,
            self.argon2_max_iterations,
            self.argon2_max_parallelism,
            self.argon2_budget,
        ]
    }
}

/// An Argon2id profile by its name.
///
/// # Errors
/// A message listing the profiles.
pub fn parse_profile(s: &str) -> Result<Argon2Profile, String> {
    Argon2Profile::by_name(s.trim()).map_err(|_| {
        let names: Vec<&str> = Argon2Profile::ALL.iter().map(|p| p.name()).collect();
        format!("{s:?} isn't an Argon2id profile; use {}", names.join(", "))
    })
}

/// An AEAD by its name. Only one is supported for now.
///
/// # Errors
/// A message naming the one this version seals with.
pub fn parse_aead(s: &str) -> Result<Aead, String> {
    match s.trim() {
        "aes-256-gcm-siv" => Ok(Aead::Aes256GcmSiv),
        other => Err(format!(
            "{other:?} isn't supported; this version seals with aes-256-gcm-siv"
        )),
    }
}

const fn aead_name(a: Aead) -> &'static str {
    match a {
        Aead::Aes256GcmSiv => "aes-256-gcm-siv",
    }
}

/// The config file's encryption keys.
#[derive(Default)]
pub struct CryptFile {
    /// `argon2-profile`.
    pub profile: Option<Argon2Profile>,
    /// `argon2-memory`.
    pub memory: Option<u64>,
    /// `argon2-iterations`.
    pub iterations: Option<u64>,
    /// `argon2-parallelism`.
    pub parallelism: Option<u64>,
    /// `aead`.
    pub aead: Option<Aead>,
    /// `segment-size`.
    pub segment_size: Option<u64>,
    /// The password limits, in the order of [`limits::PASSWORD_ALL`].
    pub limits: [Option<u64>; limits::PASSWORD_COUNT],
}

/// The encryption settings, each with where it came from.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CryptSettings {
    /// `argon2-profile`.
    pub profile: Setting<Argon2Profile>,
    /// `argon2-memory`, in octets, when it overrides the profile.
    pub memory: Setting<Option<u64>>,
    /// `argon2-iterations`, when it overrides the profile.
    pub iterations: Setting<Option<u64>>,
    /// `argon2-parallelism`, when it overrides the profile.
    pub parallelism: Setting<Option<u64>>,
    /// `aead`.
    pub aead: Setting<Aead>,
    /// `segment-size`.
    pub segment_size: Setting<u64>,
    /// The password limits, in the order of [`limits::PASSWORD_ALL`].
    pub limits: [Setting<u64>; limits::PASSWORD_COUNT],
}

impl Default for CryptSettings {
    fn default() -> Self {
        Self {
            profile: Setting::default(Argon2Profile::default()),
            memory: Setting::default(None),
            iterations: Setting::default(None),
            parallelism: Setting::default(None),
            aead: Setting::default(Aead::Aes256GcmSiv),
            segment_size: Setting::default(SEGMENT_DEFAULT),
            limits: limits::PASSWORD_ALL.map(|s| Setting::default(s.default)),
        }
    }
}

impl CryptSettings {
    /// Take the config file's keys at `path`. A password limit can only be
    /// lowered here, and the Argon2id costs, which say how hard a new
    /// archive's password is to guess, come only from a `trusted` file:
    /// the default one, or one `--config` names.
    ///
    /// # Errors
    /// A message for a limit the file raises, or a cost an untrusted file
    /// sets.
    pub fn apply_file(&mut self, f: CryptFile, path: &Path, trusted: bool) -> Result<(), String> {
        let costs = [
            (f.profile.is_some(), "argon2-profile"),
            (f.memory.is_some(), "argon2-memory"),
            (f.iterations.is_some(), "argon2-iterations"),
            (f.parallelism.is_some(), "argon2-parallelism"),
        ];
        if let (false, Some((_, key))) = (trusted, costs.iter().find(|(set, _)| *set)) {
            return Err(format!(
                "{}: {key} sets how hard a new archive's password is to guess, so only the default config file or one --config names may set it",
                path.display()
            ));
        }
        for ((spec, value), setting) in limits::PASSWORD_ALL.iter().zip(f.limits).zip(&self.limits)
        {
            if let Some(v) = value.filter(|v| *v > setting.value) {
                return Err(crate::settings::raise_refused(spec, v, path));
            }
        }
        let src = Source::File(path.to_owned());
        for (setting, value) in self.limits.iter_mut().zip(f.limits) {
            setting.set(value, &src);
        }
        self.profile.set(f.profile, &src);
        self.memory.set(f.memory.map(Some), &src);
        self.iterations.set(f.iterations.map(Some), &src);
        self.parallelism.set(f.parallelism.map(Some), &src);
        self.aead.set(f.aead, &src);
        self.segment_size.set(f.segment_size, &src);
        Ok(())
    }

    /// Take the command line's flags.
    pub fn apply_args(&mut self, a: &CryptArgs) {
        let src = Source::CommandLine;
        for (setting, value) in self.limits.iter_mut().zip(a.limits()) {
            setting.set(value, &src);
        }
        self.profile.set(a.argon2_profile, &src);
        self.memory.set(a.argon2_memory.map(Some), &src);
        self.iterations.set(a.argon2_iterations.map(Some), &src);
        self.parallelism.set(a.argon2_parallelism.map(Some), &src);
        self.aead.set(a.aead, &src);
        self.segment_size.set(a.segment_size, &src);
    }

    /// Check that every password limit is between its floor and ceiling.
    ///
    /// # Errors
    /// A message naming the first limit out of range.
    pub fn check(&self) -> Result<(), String> {
        self.password_limits()
            .check_range()
            .map_err(|e| e.to_string())?;
        if let Some(m) = self.memory.value.filter(|m| m % 1024 != 0) {
            return Err(format!(
                "argon2-memory is {m} octets; it must be a whole number of KiB"
            ));
        }
        let p = self.params([0; 32]);
        p.check().map_err(|e| match e {
            lysis::Error::Format(m) => m,
            e => e.to_string(),
        })?;
        // Never weaker than every built-in profile, which the profiles'
        // own costs set rather than a number of its own.
        let (weakest, floor) = Argon2Profile::ALL
            .iter()
            .map(|pr| {
                let (m, i, _) = pr.costs();
                (pr.name(), m.saturating_mul(i))
            })
            .min_by_key(|(_, cost)| *cost)
            .unwrap_or(("", 0));
        let cost = p.memory_kib.saturating_mul(p.iterations);
        if cost < floor {
            return Err(format!(
                "the Argon2id costs ({} KiB, {} passes) are weaker than every built-in profile; the weakest is {weakest}, at {} KiB-passes",
                p.memory_kib, p.iterations, floor
            ));
        }
        let seg = self.segment_size.value;
        if !(SEGMENT_MIN..=SEGMENT_MAX).contains(&seg) {
            return Err(format!(
                "segment-size is {}, but it must be {} to {}",
                show_size(seg),
                show_size(SEGMENT_MIN),
                show_size(SEGMENT_MAX)
            ));
        }
        Ok(())
    }

    /// The limits every password slot is held to.
    #[must_use]
    pub fn password_limits(&self) -> PasswordLimits {
        PasswordLimits::from_values(self.limits.each_ref().map(|s| s.value))
    }

    /// The Argon2id parameters of a new slot, with `salt`: the profile's,
    /// with any cost set on its own in their place.
    #[must_use]
    pub fn params(&self, salt: [u8; 32]) -> Argon2idParams {
        let mut p = self.profile.value.params(salt);
        if let Some(m) = self.memory.value {
            // A whole number of KiB, as `check` holds it to.
            p.memory_kib = m / 1024;
        }
        if let Some(i) = self.iterations.value {
            p.iterations = i;
        }
        if let Some(l) = self.parallelism.value {
            p.parallelism = l;
        }
        p
    }

    /// What a new archive is encrypted with: a slot for each of
    /// `passwords`, each with a fresh salt.
    ///
    /// # Errors
    /// A message for a random generator that fails, or for settings the
    /// library refuses, such as costs over the password limits.
    pub fn encryption(&self, passwords: &[Zeroizing<Vec<u8>>]) -> Result<Encryption, String> {
        let specs = passwords
            .iter()
            .map(|p| {
                random_salt()
                    .map(|salt| PasswordSpec::new(p, self.params(salt)))
                    .map_err(|e| e.to_string())
            })
            .collect::<Result<Vec<_>, _>>()?;
        let enc = Encryption {
            limits: self.password_limits(),
            aead: self.aead.value,
            segment_size: self.segment_size.value,
            ..Encryption::new(specs)
        };
        enc.check().map_err(|e| e.to_string())?;
        Ok(enc)
    }

    /// How a reader opens an archive with `passwords`, on `slot` alone if
    /// given.
    #[must_use]
    pub fn decryption(
        &self,
        passwords: Vec<Zeroizing<Vec<u8>>>,
        slot: Option<usize>,
    ) -> Decryption {
        Decryption {
            passwords,
            keys: Vec::new(),
            limits: self.password_limits(),
            required: false,
            slot,
        }
    }

    /// Each setting as `key: value (source)`, as `lysis config` shows them.
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        let line = |k: &str, v: String, s: &Source| format!("{k}: {v} ({s})");
        let profile = |what: &str| format!("the profile's ({what})");
        let (m, i, l) = self.profile.value.costs();
        let mut out = vec![
            line(
                "argon2-profile",
                self.profile.value.name().into(),
                &self.profile.source,
            ),
            line(
                "argon2-memory",
                self.memory
                    .value
                    .map_or_else(|| profile(&show_size(m * 1024)), show_size),
                &self.memory.source,
            ),
            line(
                "argon2-iterations",
                self.iterations
                    .value
                    .map_or_else(|| profile(&i.to_string()), |v| v.to_string()),
                &self.iterations.source,
            ),
            line(
                "argon2-parallelism",
                self.parallelism
                    .value
                    .map_or_else(|| profile(&l.to_string()), |v| v.to_string()),
                &self.parallelism.source,
            ),
            line("aead", aead_name(self.aead.value).into(), &self.aead.source),
            line(
                "segment-size",
                show_size(self.segment_size.value),
                &self.segment_size.source,
            ),
        ];
        for (spec, s) in limits::PASSWORD_ALL.iter().zip(&self.limits) {
            out.push(line(
                spec.name,
                show_password_limit(spec, s.value),
                &s.source,
            ));
        }
        out
    }
}

/// A password limit as `lysis config` shows it: memory and the budget as
/// sizes, the others as numbers.
#[must_use]
pub fn show_password_limit(spec: &LimitSpec, v: u64) -> String {
    if [limits::ARGON2_MAX_MEMORY, limits::ARGON2_BUDGET].contains(spec) {
        show_size(v)
    } else {
        v.to_string()
    }
}

/// The passwords `password` and `files` give: the terminal's first, typed
/// twice when `confirm`, then each file's.
///
/// # Errors
/// A message for no terminal, passwords that don't match, an empty
/// password, or a file that can't be read or that others can read.
pub fn passwords(
    password: bool,
    files: &[PathBuf],
    confirm: bool,
    env: &dyn Env,
) -> Result<Vec<Zeroizing<Vec<u8>>>, PasswordError> {
    let count = files.len() + usize::from(password);
    if count > MAX_PASSWORDS {
        return Err(PasswordError::Usage(format!(
            "{count} passwords given; an archive takes at most {MAX_PASSWORDS}"
        )));
    }
    let mut out = Vec::new();
    if password {
        let first = typed(env, "Password: ")?;
        if first.is_empty() {
            return Err(PasswordError::Usage("the password is empty".into()));
        }
        // A terminal that isn't set to UTF-8 gives octets the reader
        // replaces, so two different passwords could read the same.
        if first.contains(char::REPLACEMENT_CHARACTER) {
            return Err(PasswordError::Usage(
                "the password isn't valid UTF-8; set the terminal to UTF-8, or use --password-file"
                    .into(),
            ));
        }
        if confirm && *typed(env, "The same password again: ")? != *first {
            return Err(PasswordError::Usage("the two passwords don't match".into()));
        }
        out.push(Zeroizing::new(first.as_bytes().to_vec()));
    }
    for f in files {
        out.push(password_file(f).map_err(PasswordError::Usage)?);
    }
    Ok(out)
}

/// Why the passwords couldn't be had: a problem with what was given, or a
/// terminal that couldn't be read.
#[derive(Debug, Eq, PartialEq)]
pub enum PasswordError {
    /// The flags or the files given.
    Usage(String),
    /// The terminal.
    Io(String),
}

/// A password typed at the terminal after `prompt`.
fn typed(env: &dyn Env, prompt: &str) -> Result<Zeroizing<String>, PasswordError> {
    env.read_password(prompt)
        .map_err(|e| PasswordError::Io(format!("reading the password: {e}")))?
        .ok_or_else(|| {
            PasswordError::Usage(
                "--password reads the password from a terminal, and there is none; use --password-file"
                    .into(),
            )
        })
}

/// The password in the file at `path`: checked as the config file is, and
/// readable by no one else, without its last line break.
///
/// # Errors
/// A message naming the file.
pub fn password_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let shown = path.display();
    // Room for the longest password and a CR LF after it.
    let mut data = crate::perm::read_secret(path, MAX_PASSWORD_FILE + 2)?;
    if data.ends_with(b"\r\n") {
        let keep = data.len() - 2;
        data.truncate(keep);
    } else if data.ends_with(b"\n") {
        data.pop();
    }
    if data.len() as u64 > MAX_PASSWORD_FILE {
        return Err(format!(
            "{shown}: the password is longer than {MAX_PASSWORD_FILE} bytes"
        ));
    }
    // What the terminal can type, so a file and --password agree: UTF-8,
    // with no byte order mark (some editors and shells write one) and no
    // NUL (as UTF-16 has).
    if [&b"\xEF\xBB\xBF"[..], b"\xFF\xFE", b"\xFE\xFF"]
        .iter()
        .any(|bom| data.starts_with(bom))
    {
        return Err(format!(
            "{shown}: it starts with a byte order mark; save it as UTF-8 without one"
        ));
    }
    if data.contains(&0) || std::str::from_utf8(&data).is_err() {
        return Err(format!(
            "{shown}: it isn't UTF-8 text; save the password as UTF-8"
        ));
    }
    if data.is_empty() {
        return Err(format!("{shown}: it holds no password"));
    }
    Ok(data)
}

/// Whether every one of `costs` passes `limits`, so the open will try them.
#[must_use]
pub fn within(costs: &[SlotCost], limits: &PasswordLimits) -> bool {
    let mut spent = 0;
    costs
        .iter()
        .all(|c| limits.check(&c.params, &mut spent).is_ok())
}

/// A size in a sentence: `12 MiB`, where the config file writes `12MiB`.
fn spoken_size(n: u64) -> String {
    let shown = show_size(n);
    let split = shown
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(shown.len());
    let (digits, unit) = shown.split_at(split);
    if unit.is_empty() {
        format!("{digits} bytes")
    } else {
        format!("{digits} {unit}")
    }
}

/// What opening an archive with these slots needs, as a note before any
/// Argon2id runs.
#[must_use]
pub fn memory_note(costs: &[SlotCost], chosen: Option<usize>) -> String {
    let most = costs
        .iter()
        .map(|c| c.params.memory_kib)
        .max()
        .unwrap_or(0)
        .saturating_mul(1024);
    match (chosen, costs.len()) {
        (Some(n), _) => format!("slot {n} needs {} of memory", spoken_size(most)),
        (None, 0 | 1) => format!("the password slot needs {} of memory", spoken_size(most)),
        (None, k) => format!(
            "the {k} password slots need up to {} of memory",
            spoken_size(most)
        ),
    }
}
