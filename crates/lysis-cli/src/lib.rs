//! The `lysis` command: it parses arguments and settings, calls the
//! `lysis` library and prints the results. No pipeline, codec or format
//! logic lives here ("Library first, thin CLI" in `docs/design.md`).
//!
//! Exit codes: 0 when the command did what it was asked, 1 when it
//! couldn't (a damaged archive, a file in the way, an I/O error), and 2 for
//! a problem with the command line or the config file.

#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

pub mod crypt;
pub mod perm;
pub mod plugins;
pub mod settings;
pub mod values;

use std::ffi::OsString;
use std::fs::File;
use std::io::{BufReader, Write};
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use lysis::archive::{ArchiveReader, ArchiveWriter, Options, Outcome, PrepOutcome};
use lysis::crypt::Decryption;
use lysis::format::{StepId, TransformUse};
use lysis::steps::Role;
use lysis_plugin::error::escape;

use lysis::files::{self, ExtractOptions};

use crate::crypt::{PasswordArgs, ReadPasswordArgs};
use crate::plugins::{DEV_BUILD, Plugins};
use crate::settings::{Env, OutsideLinks, SettingArgs, Settings};

/// The command line.
#[derive(Debug, Parser)]
#[command(
    name = "lysis",
    about = "An archiver that keeps each file in whichever codec makes it smallest",
    disable_version_flag = true,
    arg_required_else_help = true
)]
struct Cli {
    /// Print the version.
    #[arg(short = 'V', long)]
    version: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Make a new archive from files and folders.
    Create {
        /// The archive to write. It must not exist yet.
        #[arg(short, long, value_name = "ARCHIVE")]
        output: PathBuf,
        /// Read the paths relative to this folder.
        #[arg(short = 'C', long, value_name = "DIR", default_value = ".")]
        directory: PathBuf,
        /// Files and folders to add, relative to the current folder (or -C).
        #[arg(required = true, value_name = "PATH")]
        paths: Vec<PathBuf>,
        #[command(flatten)]
        password: PasswordArgs,
        #[command(flatten)]
        settings: SettingArgs,
    },
    /// Add files and folders to an archive that exists: what is new or
    /// changed is stored, and nothing written before changes.
    Append {
        /// The archive.
        archive: PathBuf,
        /// Read the paths relative to this folder.
        #[arg(short = 'C', long, value_name = "DIR", default_value = ".")]
        directory: PathBuf,
        /// Files and folders to add, relative to the current folder (or -C).
        #[arg(required = true, value_name = "PATH")]
        paths: Vec<PathBuf>,
        /// Also remove, under the paths given, every file the archive holds
        /// that is no longer on disk. Its name and data stay readable in the
        /// archive file.
        #[arg(long)]
        mirror: bool,
        #[command(flatten)]
        password: ReadPasswordArgs,
        #[command(flatten)]
        settings: SettingArgs,
    },
    /// Rename a file, or a folder with everything under it, in an archive.
    /// Nothing is compressed again. The old name stays readable in the
    /// archive file.
    Rename {
        /// The archive.
        archive: PathBuf,
        /// The path in the archive.
        old: String,
        /// Its new path.
        new: String,
        #[command(flatten)]
        password: ReadPasswordArgs,
        #[command(flatten)]
        settings: SettingArgs,
    },
    /// Remove files, or folders with everything under them, from an
    /// archive. Their names and data stay readable in the archive file.
    Remove {
        /// The archive.
        archive: PathBuf,
        /// Paths in the archive.
        #[arg(required = true, value_name = "PATH")]
        paths: Vec<String>,
        /// Keep the folder a path was in as an empty folder when nothing
        /// is left in it.
        #[arg(long)]
        keep_folder: bool,
        #[command(flatten)]
        password: ReadPasswordArgs,
        #[command(flatten)]
        settings: SettingArgs,
    },
    /// List the files in an archive, with their sizes and codecs.
    List {
        /// The archive.
        archive: PathBuf,
        /// List what each append changed instead: one line per path, with
        /// the append's number (1 is the first), and added, replaced or
        /// removed.
        #[arg(long)]
        history: bool,
        #[command(flatten)]
        password: ReadPasswordArgs,
        #[command(flatten)]
        settings: SettingArgs,
    },
    /// Extract files from an archive.
    Extract {
        /// The archive.
        archive: PathBuf,
        /// Extract into this folder.
        #[arg(short = 'C', long, value_name = "DIR", default_value = ".")]
        directory: PathBuf,
        /// Replace files that already exist.
        #[arg(long)]
        overwrite: bool,
        /// Files or folders in the archive to extract; all when none.
        #[arg(value_name = "PATH")]
        paths: Vec<String>,
        /// Extract the file or folder OLD under NEW, leaving the archive as
        /// it is; the first `=` splits them. Repeat for more.
        #[arg(long = "as", value_name = "OLD=NEW", value_parser = parse_as)]
        renames: Vec<(String, String)>,
        /// Make the archive's symbolic links (`make`), or leave them out
        /// (`skip`), as where links can't be made.
        #[arg(long, value_enum, default_value = "make")]
        links: LinksOnExtract,
        #[command(flatten)]
        password: ReadPasswordArgs,
        #[command(flatten)]
        settings: SettingArgs,
    },
    /// Check every manifest and every file in an archive.
    Verify {
        /// The archive.
        archive: PathBuf,
        #[command(flatten)]
        password: ReadPasswordArgs,
        #[command(flatten)]
        settings: SettingArgs,
    },
    /// Show the settings a run would use and where each came from.
    Config {
        #[command(flatten)]
        settings: SettingArgs,
    },
}

/// Exit code for a command that couldn't do what it was asked.
pub const FAILED: u8 = 1;
/// Exit code for a problem with the command line or the config file.
pub const USAGE: u8 = 2;

/// Why a command stopped, with its exit code.
struct Stop(u8, String);

/// What extract does with the archive's symbolic links.
#[derive(Clone, Copy, Debug, Eq, PartialEq, clap::ValueEnum)]
enum LinksOnExtract {
    /// Make them.
    Make,
    /// Leave them out.
    Skip,
}

type Done = Result<(), Stop>;

fn failed(e: impl std::fmt::Display) -> Stop {
    Stop(FAILED, e.to_string())
}

fn usage(e: impl std::fmt::Display) -> Stop {
    Stop(USAGE, e.to_string())
}

/// Run `lysis` with `args` (the program name first), and return its exit
/// code.
pub fn run(args: Vec<OsString>, env: &dyn Env, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let cli = match Cli::try_parse_from(args) {
        Ok(c) => c,
        Err(e) => {
            // A failed write to the terminal leaves nothing better to do.
            return if e.use_stderr() {
                let _ = write!(err, "{}", e.render());
                USAGE
            } else {
                let _ = write!(out, "{}", e.render());
                0
            };
        }
    };
    let result = match cli.command {
        _ if cli.version => version(out, DEV_BUILD),
        Some(command) => dispatch(command, env, out, err),
        None => Err(usage("a command is needed; see lysis --help")),
    };
    match result {
        Ok(()) => 0,
        Err(Stop(code, message)) => {
            let _ = writeln!(err, "lysis: {message}");
            code
        }
    }
}

fn version(out: &mut dyn Write, dev: bool) -> Done {
    writeln!(out, "{}", lysis::version_line()).map_err(failed)?;
    if dev {
        writeln!(
            out,
            "This is a developer build: it trusts the plugin and timestamp roots that the config file names in dev-plugin-roots and dev-tsa-roots. Never use it for archives you didn't make."
        )
        .map_err(failed)?;
    }
    Ok(())
}

fn dispatch(command: Command, env: &dyn Env, out: &mut dyn Write, err: &mut dyn Write) -> Done {
    let resolve = |a: &SettingArgs| Settings::resolve(a, env).map_err(usage);
    // --plugin turns plugins on even with --no-config, so only the
    // commands that write (or show settings) take it.
    let reading = |a: &SettingArgs| {
        if a.plugin.iter().any(Option::is_some) {
            Err(usage(
                "--plugin names a plugin to write with; only create and config take it",
            ))
        } else {
            resolve(a)
        }
    };
    // The settings and how to open an archive with the passwords given.
    let opening = |a: &SettingArgs, p: &ReadPasswordArgs| {
        let s = reading(a)?;
        let dec = decryption(&s, p, env)?;
        Ok::<_, Stop>((s, dec))
    };
    match command {
        Command::Create {
            output,
            directory,
            paths,
            password,
            settings,
        } => {
            let s = resolve(&settings)?;
            let passwords = crypt::passwords(password.password, &password.password_file, true, env)
                .map_err(password_stop)?;
            let mut opts = s.options();
            if passwords.is_empty() {
                if let Some(flag) = settings.crypt.writer_flag() {
                    return Err(usage(format!(
                        "{flag} sets how a password encrypts the archive; give --password or --password-file too"
                    )));
                }
            } else {
                opts.encryption = Some(s.crypt.encryption(&passwords).map_err(usage)?);
            }
            create(&s, opts, &output, &directory, &paths, out, err)
        }
        Command::List {
            archive,
            history,
            password,
            settings,
        } => {
            let (s, dec) = opening(&settings, &password)?;
            if history {
                list_history(&s, &dec, &archive, out, err)
            } else {
                list(&s, &dec, &archive, out, err)
            }
        }
        Command::Append {
            archive,
            directory,
            paths,
            mirror,
            password,
            settings,
        } => {
            let (s, dec) = opening(&settings, &password)?;
            let change = Change::Add {
                base: &directory,
                paths: &paths,
                mirror,
            };
            append(&s, dec, &archive, &change, out, err)
        }
        Command::Rename {
            archive,
            old,
            new,
            password,
            settings,
        } => {
            let (s, dec) = opening(&settings, &password)?;
            append(&s, dec, &archive, &Change::Rename(&old, &new), out, err)
        }
        Command::Remove {
            archive,
            paths,
            keep_folder,
            password,
            settings,
        } => {
            let (s, dec) = opening(&settings, &password)?;
            let change = Change::Remove(&paths, keep_folder);
            append(&s, dec, &archive, &change, out, err)
        }
        Command::Extract {
            archive,
            directory,
            overwrite,
            paths,
            renames,
            links,
            password,
            settings,
        } => {
            let (s, dec) = opening(&settings, &password)?;
            let opts = ExtractOptions {
                paths,
                overwrite,
                renames,
                skip_links: links == LinksOnExtract::Skip,
                restore: s.restore(running_as_root(), umask()),
                copy_hard_links: !s.hard_links.value,
                mark_of_the_web: mark_of_the_web(&archive),
            };
            extract(&s, &dec, &archive, &directory, &opts, out, err)
        }
        Command::Verify {
            archive,
            password,
            settings,
        } => {
            let (s, dec) = opening(&settings, &password)?;
            verify(&s, &dec, &archive, out, err)
        }
        Command::Config { settings } => show_config(&resolve(&settings)?, out),
    }
}

/// A problem with the passwords given is a usage error; a terminal that
/// couldn't be read is a failure.
fn password_stop(e: crypt::PasswordError) -> Stop {
    match e {
        crypt::PasswordError::Usage(m) => usage(m),
        crypt::PasswordError::Io(m) => failed(m),
    }
}

/// How the readers open an archive with the passwords `p` gives.
fn decryption(s: &Settings, p: &ReadPasswordArgs, env: &dyn Env) -> Result<Decryption, Stop> {
    if p.slot.is_some() && !p.password && p.password_file.is_empty() {
        return Err(usage(
            "--slot picks the slot a password is tried on; give --password or --password-file too",
        ));
    }
    let passwords =
        crypt::passwords(p.password, &p.password_file, false, env).map_err(password_stop)?;
    let slot = p.slot.map(|n| usize::try_from(n).unwrap_or(usize::MAX));
    Ok(s.crypt.decryption(passwords, slot))
}

fn create(
    s: &Settings,
    opts: Options,
    output: &Path,
    base: &Path,
    paths: &[PathBuf],
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Done {
    let found = files::collect_in(base, paths).map_err(|e| match e {
        lysis::Error::Usage(_) => usage(e),
        _ => failed(e),
    })?;
    if output.exists() {
        return Err(failed(format!("{} already exists", output.display())));
    }
    for (path, why) in &found.skipped {
        writeln!(err, "lysis: skipped {}: {why}", path.display()).map_err(failed)?;
    }
    if found.files.is_empty() && found.folders.is_empty() && found.links.is_empty() {
        return Err(failed(
            "nothing to archive: no regular files, folders or links under those paths",
        ));
    }
    // A plugin named for writing must be there before anything is written.
    let mut prep = (s.plugins.enabled.value && !s.plugins.write_with.value.is_empty())
        .then(|| Plugins::for_writing(&s.plugins));
    let notes = prep.as_ref().map(Plugins::notes);
    if let Some(p) = prep.as_mut()
        && let Err(e) = p.check_writing()
    {
        say_notes(&notes, err)?;
        return Err(failed(e));
    }
    let prepping = prep.is_some();
    let encrypted = opts.encryption.as_ref().map(|e| e.passwords.len());
    let written = write_archive(opts, output, (&found, LinkRules::of(s)), prep, err);
    say_notes(&notes, err)?;
    let (size, report, links) = written?;
    let mut needs: Vec<TransformUse> = Vec::new();
    let mut prepped = 0usize;
    for f in &report.files {
        let Outcome::Written { prep: Some(p), .. } = &f.outcome else {
            continue;
        };
        match &p.outcome {
            PrepOutcome::Won { .. } => {
                prepped += 1;
                if let Some(step) = &p.step
                    && !needs.contains(step)
                {
                    needs.push(step.clone());
                }
            }
            PrepOutcome::NotUsed(why) => {
                writeln!(
                    err,
                    "lysis: note: {}: not prepped: {}",
                    f.path,
                    escape(why.as_bytes())
                )
                .map_err(failed)?;
            }
            // A prepped candidate that was smaller but didn't round-trip.
            PrepOutcome::Lost { .. } => {
                if let Outcome::Written { fallbacks, .. } = &f.outcome
                    && let Some((_, why)) =
                        fallbacks.iter().find(|(_, w)| w.starts_with("prepped: "))
                {
                    writeln!(
                        err,
                        "lysis: note: {}: not prepped: {}",
                        f.path,
                        escape(why.as_bytes())
                    )
                    .map_err(failed)?;
                }
            }
        }
    }
    let written = report
        .files
        .iter()
        .filter(|f| matches!(f.outcome, Outcome::Written { .. }))
        .count();
    let bytes: u64 = report.files.iter().map(|f| f.size).sum();
    let prepped = if prepping {
        format!(", {prepped} prepped by a plugin")
    } else {
        String::new()
    };
    let chunks = chunk_counts(&report.files).map_or_else(String::new, |(stored, reused)| {
        format!(" ({stored} chunks stored, {reused} reused)")
    });
    if let (n, Some(first)) = &report.left_out {
        let what = if *n == 1 {
            "1 metadata item".into()
        } else {
            format!("{n} metadata items")
        };
        writeln!(
            err,
            "lysis: note: left out {what} the archive can't hold; the first: {first}"
        )
        .map_err(failed)?;
    }
    for path in &report.stored_whole {
        writeln!(
            err,
            "lysis: note: {}: stored whole: cutting it would take more chunks than the archive can list",
            escape(path.as_bytes())
        )
        .map_err(failed)?;
    }
    writeln!(
        out,
        "{}: {} files{}{}, {written} compressed{prepped}{chunks}, {} already in the archive; {bytes} bytes in, {size} bytes written",
        output.display(),
        report.files.len(),
        folders_note(found.folders.len()),
        put_links_note(links),
        report.files.len() - written,
    )
    .map_err(failed)?;
    if let Some(n) = encrypted {
        let plural = if n == 1 { "" } else { "s" };
        writeln!(out, "encrypted with {n} password{plural}").map_err(failed)?;
    }
    for step in &needs {
        writeln!(out, "reading this archive needs {}", need_line(step)).map_err(failed)?;
    }
    if !found.skipped.is_empty() {
        writeln!(out, "skipped {} paths (see above)", found.skipped.len()).map_err(failed)?;
    }
    Ok(())
}

/// How many chunks a run stored and reused, when it cut any file.
fn chunk_counts(files: &[lysis::archive::FileReport]) -> Option<(usize, usize)> {
    let mut seen = false;
    let (mut stored, mut reused) = (0, 0);
    for f in files {
        match &f.outcome {
            Outcome::Written {
                chunks: Some(c), ..
            } => {
                seen = true;
                stored += c.new;
                reused += c.reused;
            }
            Outcome::ChunksFound { chunks, .. } => {
                seen = true;
                reused += chunks;
            }
            _ => {}
        }
    }
    seen.then_some((stored, reused))
}

/// A plugin step an archive needs, as create and list name it.
fn need_line(step: &TransformUse) -> String {
    format!(
        "the plugin step {} format {} ({})",
        step.id,
        step.format_version,
        escape(step.implementation.as_bytes())
    )
}

/// Write the archive at `output` from `files`, prepping them with `prep`
/// when it is given, and return its size and the writer's report.
fn write_archive(
    opts: Options,
    output: &Path,
    (found, rules): (&files::Collected, LinkRules),
    prep: Option<Plugins>,
    err: &mut dyn Write,
) -> Result<(u64, lysis::archive::Report, LinkCounts), Stop> {
    let folder = match output.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let tmp = tempfile::NamedTempFile::new_in(folder)
        .map_err(|e| failed(format!("{}: {e}", folder.display())))?;
    let mut writer = ArchiveWriter::create(tmp, opts).map_err(failed)?;
    if let Some(p) = prep {
        writer.set_prep_plugins(Box::new(p));
    }
    for f in &found.files {
        writer
            .add_file(&f.archive_path, &f.path, f.meta.clone())
            .map_err(|e| failed(format!("{}: {e}", f.path.display())))?;
    }
    for f in &found.folders {
        writer
            .add_folder_from(&f.archive_path, &f.path, f.meta.clone())
            .map_err(|e| failed(format!("{}: {e}", f.archive_path)))?;
    }
    let links = put_links(
        &mut writer,
        found,
        links_to_add(found, rules, None),
        rules,
        err,
    )?;
    if writer.paths().next().is_none() {
        return Err(failed(
            "nothing to archive: every link under those paths was left out",
        ));
    }
    let (tmp, report) = writer.finish().map_err(failed)?;
    tmp.as_file().sync_all().map_err(failed)?;
    let size = tmp.as_file().metadata().map_err(failed)?.len();
    tmp.persist_noclobber(output)
        .map_err(|e| failed(format!("{}: {}", output.display(), e.error)))?;
    Ok((size, report, links))
}

/// How a run keeps symbolic links: `inside-links`, `outside-links`, and the
/// most links a link may go through.
#[derive(Clone, Copy, Debug)]
struct LinkRules {
    /// Keep links that lead inside the archive.
    store: bool,
    /// What becomes of a link that leads out of the archive.
    outside: OutsideLinks,
    /// `max-link-hops`, as the writer uses it.
    max_hops: u64,
}

impl LinkRules {
    fn of(s: &Settings) -> Self {
        Self {
            store: s.inside_links.value,
            outside: s.outside_links.value,
            max_hops: s.options().max_link_hops,
        }
    }
}

/// A link left out: where it is, and why.
struct LeftOut {
    at: String,
    /// What to say on standard error; nothing when links are left out by
    /// `inside-links`.
    said: Option<String>,
    /// Whether it leads out of the archive, which `outside-links: error`
    /// refuses.
    outside: bool,
    /// The folder it was in, with what is recorded about it, to keep as an
    /// empty folder if nothing else is left in it.
    folder: Option<(String, lysis::archive::FileMeta)>,
}

/// A file to store in the place of a link out of the archive.
struct CopyOut {
    at: String,
    /// The link on disk, followed.
    source: PathBuf,
    /// The link's target text, to name it.
    target: String,
    /// The folder it was in, kept if the copy can't be made after all.
    folder: Option<(String, lysis::archive::FileMeta)>,
}

/// The links of a run: those to add, those left out before the writer sees
/// them, and files to store in the place of links out of the archive.
struct Planned<'a> {
    add: Vec<&'a files::SourceLink>,
    left: Vec<LeftOut>,
    copies: Vec<CopyOut>,
}

/// Whether `target`, the target of the link at `path`, climbs above the
/// archive's root on its own: more `..` before its first name than folders
/// above the link. Any other link that leads out goes through one of these.
fn climbs_out(path: &str, target: &str) -> bool {
    let depth = path.matches('/').count();
    let ups = target
        .split('/')
        .filter(|c| *c != ".")
        .take_while(|c| *c == "..")
        .count();
    ups > depth
}

/// The links of `found` to add as `rules` says, those left out before the
/// writer sees them, and those to copy. A link out of the archive (absolute,
/// or climbing above the root on its own) goes by `outside-links`, whatever
/// `inside-links` says; one inside is left out when `rules` leave links out,
/// and one the format can't hold is named. `archive` is the archive being
/// appended to, never copied into itself.
fn links_to_add<'a>(
    found: &'a files::Collected,
    rules: LinkRules,
    archive: Option<&Path>,
) -> Planned<'a> {
    let mut planned = Planned {
        add: Vec::new(),
        left: Vec::new(),
        copies: Vec::new(),
    };
    for l in &found.links {
        let at = escape(l.archive_path.as_bytes());
        let absolute = l.target.starts_with('/') || Path::new(&l.target).is_absolute();
        let problem = lysis::links::target_problem(&l.target);
        let outside = absolute || (problem.is_none() && climbs_out(&l.archive_path, &l.target));
        let skipped = |said: Option<String>, outside: bool| LeftOut {
            at: l.archive_path.clone(),
            said,
            outside,
            folder: folder_of(l),
        };
        if outside && rules.outside == OutsideLinks::Copy {
            match copy_problem(l, archive) {
                None => planned.copies.push(CopyOut {
                    at: l.archive_path.clone(),
                    source: l.path.clone(),
                    target: l.target.clone(),
                    folder: folder_of(l),
                }),
                Some(why) => planned
                    .left
                    .push(skipped(Some(format!("skipped {at}: {why}")), false)),
            }
        } else if outside {
            let said = format!("skipped {at}: it leads out of the archive");
            planned.left.push(skipped(Some(said), true));
        } else if !rules.store {
            planned.left.push(skipped(None, false));
        } else if let Some(why) = problem {
            planned
                .left
                .push(skipped(Some(format!("skipped {at}: {why}")), false));
        } else {
            planned.add.push(l);
        }
    }
    planned
}

/// Why the file that `l` points to, out of the archive, isn't copied, if it
/// isn't: only a regular file is, never one on another computer, under
/// `/proc`, `/sys` or `/dev`, or the archive itself.
fn copy_problem(l: &files::SourceLink, archive: Option<&Path>) -> Option<String> {
    if l.target.starts_with("//") {
        return Some("it leads to another computer, which is never followed".into());
    }
    let meta = match std::fs::metadata(&l.path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Some("it points to nothing on disk".into());
        }
        Err(e) => return Some(format!("the file it points to can't be read: {e}")),
        Ok(m) => m,
    };
    let canonical = std::fs::canonicalize(&l.path).ok();
    if meta.is_dir() {
        Some("it points to a folder, and only a file is copied".into())
    } else if !meta.is_file() {
        Some("it points to something that isn't a file".into())
    } else if canonical.as_deref().is_some_and(pseudo_file) {
        Some("it points into /proc, /sys or /dev".into())
    } else if archive.is_some_and(|a| {
        std::fs::canonicalize(a).is_ok_and(|a| canonical.as_deref() == Some(a.as_path()))
    }) {
        Some("it points to the archive itself".into())
    } else {
        None
    }
}

/// Whether `path`, canonical, is under a file system the kernel makes up.
#[cfg(target_os = "linux")]
fn pseudo_file(path: &Path) -> bool {
    ["/proc", "/sys", "/dev"]
        .iter()
        .any(|root| path.starts_with(root))
}

/// No such file systems are known here.
#[cfg(not(target_os = "linux"))]
const fn pseudo_file(_path: &Path) -> bool {
    false
}

/// The folder `link` was found in, if it was walked.
fn folder_of(link: &files::SourceLink) -> Option<(String, lysis::archive::FileMeta)> {
    let meta = link.folder.clone()?;
    let (parent, _) = link.archive_path.rsplit_once('/')?;
    Some((parent.to_owned(), meta))
}

/// Add to `left` the links the writer dropped, then say what was left out
/// on `err`, or stop on the first that leads outside when `rules` say so.
/// A dropped link that the archive held before this run is removed from it.
/// Gives the folders to keep empty.
fn left_out(
    found: &files::Collected,
    mut left: Vec<LeftOut>,
    dropped: Vec<(String, lysis::links::LinkProblem)>,
    rules: LinkRules,
    err: &mut dyn Write,
) -> Result<Vec<(String, lysis::archive::FileMeta)>, Stop> {
    for (path, problem) in dropped {
        let why = match problem {
            lysis::links::LinkProblem::Outside => "it leads out of the archive".to_owned(),
            lysis::links::LinkProblem::TooManyLinks => {
                format!("it goes through more than {} links", rules.max_hops)
            }
        };
        let source = found.links.iter().find(|l| l.archive_path == path);
        let (verb, folder) = match source {
            Some(l) => ("skipped", folder_of(l)),
            // Its folder in the archive, which it may have been alone in.
            None => (
                "removed",
                path.rsplit_once('/')
                    .map(|(f, _)| (f.to_owned(), lysis::archive::FileMeta::default())),
            ),
        };
        left.push(LeftOut {
            said: Some(format!("{verb} {}: {why}", escape(path.as_bytes()))),
            at: path,
            outside: true,
            folder,
        });
    }
    if rules.outside == OutsideLinks::Error
        && let Some(l) = left.iter().find(|l| l.outside)
    {
        return Err(failed(format!(
            "{}, and outside-links is error",
            l.said.as_deref().unwrap_or(&l.at)
        )));
    }
    for said in left.iter().filter_map(|l| l.said.as_ref()) {
        writeln!(err, "lysis: {said}").map_err(failed)?;
    }
    Ok(left.into_iter().filter_map(|l| l.folder).collect())
}

/// Store each of `copies` with `add`, from one open of the file, no more
/// than its size when opened and only if it is a regular file then; say on
/// `err` what was copied, or why not. Gives how many were, and the folders
/// to keep empty for those that weren't.
fn store_copies(
    copies: Vec<CopyOut>,
    add: &mut dyn FnMut(
        &str,
        &mut dyn std::io::Read,
        lysis::archive::FileMeta,
    ) -> lysis::Result<()>,
    err: &mut dyn Write,
) -> Result<(usize, Vec<(String, lysis::archive::FileMeta)>), Stop> {
    use std::io::Read;
    let mut stored = 0;
    let mut folders = Vec::new();
    for c in copies {
        let at = escape(c.at.as_bytes());
        let opened = open_copy(&c.source).and_then(|f| {
            let meta = f.metadata()?;
            Ok((f, meta))
        });
        match opened {
            Ok((file, meta)) if meta.is_file() => {
                let recorded = files::meta_of_open(&file, &meta);
                add(&c.at, &mut file.take(meta.len()), recorded)
                    .map_err(|e| failed(format!("{}: {e}", c.source.display())))?;
                writeln!(
                    err,
                    "lysis: copied {at}: the link leads out of the archive, to {}, so the file it points to is stored in its place",
                    escape(c.target.as_bytes())
                )
                .map_err(failed)?;
                stored += 1;
            }
            Ok(_) => {
                writeln!(
                    err,
                    "lysis: skipped {at}: it points to something that isn't a file"
                )
                .map_err(failed)?;
                folders.extend(c.folder);
            }
            Err(e) => {
                writeln!(
                    err,
                    "lysis: skipped {at}: the file it points to can't be read: {e}"
                )
                .map_err(failed)?;
                folders.extend(c.folder);
            }
        }
    }
    Ok((stored, folders))
}

/// Open the file a link points to, without waiting on a pipe or a device
/// that took its place.
#[cfg(unix)]
fn open_copy(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    let flags = rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::NOCTTY;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits().cast_signed())
        .open(path)
}

/// Open the file a link points to.
#[cfg(not(unix))]
fn open_copy(path: &Path) -> std::io::Result<File> {
    File::open(path)
}

/// How many links a run kept as links, and how many it stored as copies.
#[derive(Clone, Copy, Debug, Default)]
struct LinkCounts {
    links: usize,
    copies: usize,
}

/// Add `planned`'s links to `w`, and its copies first, so that a link
/// through a link out of the archive leads to the copy; say on `err` what
/// was left out and what leads to nothing, and give what went in.
fn put_links<F: std::io::Read + Write + std::io::Seek>(
    w: &mut ArchiveWriter<F>,
    found: &files::Collected,
    Planned { add, left, copies }: Planned<'_>,
    rules: LinkRules,
    err: &mut dyn Write,
) -> Result<LinkCounts, Stop> {
    let (copied, mut folders) =
        store_copies(copies, &mut |at, r, meta| w.add_reader(at, r, meta), err)?;
    for l in &add {
        w.add_link(&l.archive_path, &l.target, l.meta.clone())
            .map_err(|e| failed(format!("{}: {e}", l.path.display())))?;
    }
    let dropped = w.drop_bad_links();
    let gone: std::collections::HashSet<&str> = dropped.iter().map(|(p, _)| p.as_str()).collect();
    let kept = add
        .iter()
        .filter(|l| !gone.contains(l.archive_path.as_str()))
        .count();
    folders.extend(left_out(found, left, dropped, rules, err)?);
    for (folder, meta) in folders {
        w.keep_folder(&folder, meta).map_err(failed)?;
    }
    dangling_notes(&w.dangling_links(), err)?;
    Ok(LinkCounts {
        links: kept,
        copies: copied,
    })
}

/// For `append --mirror`: take away what `w` holds where a link of `left`
/// was left out, since the disk no longer has it, and add its path to
/// `removed`.
fn mirror_left_out(
    w: &mut ArchiveWriter<File>,
    left: &[LeftOut],
    removed: &mut Vec<String>,
) -> lysis::Result<()> {
    let held: std::collections::HashSet<String> = w.paths().map(str::to_owned).collect();
    for l in left.iter().filter(|l| held.contains(&l.at)) {
        w.remove(&l.at)?;
        removed.push(l.at.clone());
    }
    removed.sort();
    Ok(())
}

/// Say which links lead to nothing the archive holds: kept, but named.
fn dangling_notes(dangling: &[String], err: &mut dyn Write) -> Done {
    for p in dangling {
        writeln!(
            err,
            "lysis: note: {}: the link leads to nothing in the archive",
            escape(p.as_bytes())
        )
        .map_err(failed)?;
    }
    Ok(())
}

/// Open `archive`, with `dec`'s passwords if any. Before any Argon2id
/// runs, say on `err` how much memory the slots to be tried need.
fn open(
    s: &Settings,
    dec: &Decryption,
    archive: &Path,
    err: &mut dyn Write,
) -> Result<ArchiveReader<BufReader<File>>, Stop> {
    let shown = archive.display();
    let file = File::open(archive).map_err(|e| failed(format!("{shown}: {e}")))?;
    let mut file = BufReader::new(file);
    if !dec.passwords.is_empty() {
        // Only a note: the open itself checks everything, so it reports
        // any other problem.
        match lysis::container::slot_costs(&mut file, &s.limits(), dec.slot) {
            // Slots the limits refuse aren't tried, so the open says why.
            // A master key slot costs nothing and lists no cost.
            Ok(Some(costs)) if !costs.is_empty() && crypt::within(&costs, &dec.limits) => {
                writeln!(err, "lysis: note: {}", crypt::memory_note(&costs, dec.slot))
                    .map_err(failed)?;
            }
            Err(lysis::Error::Usage(m)) => return Err(usage(format!("{shown}: {m}"))),
            Ok(_) | Err(_) => {}
        }
    }
    let mut r = ArchiveReader::open_with(file, s.limits(), dec)
        .map_err(|e| failed(format!("{shown}: {e}")))?;
    r.set_temp_dir(s.temp_dir.value.clone());
    Ok(r)
}

/// The installed plugins, if plugins are on: looked for only when a step
/// needs one.
fn plugins(s: &Settings) -> Option<Plugins> {
    s.plugins.enabled.value.then(|| Plugins::new(&s.plugins))
}

fn say(notes: &[String], err: &mut dyn Write) -> Done {
    for n in notes {
        writeln!(err, "lysis: {n}").map_err(failed)?;
    }
    Ok(())
}

/// The notes the plugins made while reading.
type Notes = Option<std::rc::Rc<std::cell::RefCell<Vec<String>>>>;

/// The archive's reader, undoing plugin steps with the installed plugins
/// if any, and the notes those plugins will make.
fn reader(
    s: &Settings,
    dec: &Decryption,
    archive: &Path,
    err: &mut dyn Write,
) -> Result<(ArchiveReader<BufReader<File>>, Notes), Stop> {
    let mut r = open(s, dec, archive, err)?;
    let plugins = plugins(s);
    let notes = plugins.as_ref().map(Plugins::notes);
    if let Some(p) = plugins {
        r.set_plugins(Box::new(p));
    }
    Ok((r, notes))
}

fn say_notes(notes: &Notes, err: &mut dyn Write) -> Done {
    notes.as_ref().map_or(Ok(()), |n| say(&n.borrow(), err))
}

/// A content's steps, as `list` shows them: each prep step, then its codecs.
fn steps_of(
    r: &mut ArchiveReader<BufReader<File>>,
    entry: &lysis::format::FileEntry,
    plugins: &mut Option<Plugins>,
    needs: &mut Vec<TransformUse>,
) -> lysis::Result<String> {
    let mut steps = Vec::new();
    let prep: Vec<StepId> = r
        .content(entry)
        .map(|c| c.prep.iter().map(|p| p.kind.clone()).collect())
        .unwrap_or_default();
    for kind in prep {
        steps.push(name_step(r, &kind, Role::Prep, plugins, needs)?);
    }
    let mut codecs = Vec::new();
    for part in r.parts(entry)? {
        codecs.push(name_step(
            r,
            &part.codec.codec,
            Role::Codec,
            plugins,
            needs,
        )?);
    }
    if !codecs.is_empty() {
        steps.push(codecs.join("+"));
    }
    Ok(if steps.is_empty() {
        "-".to_owned()
    } else {
        steps.join(", then ")
    })
}

fn name_step(
    r: &mut ArchiveReader<BufReader<File>>,
    id: &StepId,
    role: Role,
    plugins: &mut Option<Plugins>,
    needs: &mut Vec<TransformUse>,
) -> lysis::Result<String> {
    match id {
        StepId::Plugin(i) => {
            let step = r.plugin_step(*i, role)?;
            if !needs.contains(&step) {
                needs.push(step.clone());
            }
            Ok(plugins
                .as_mut()
                .map_or_else(|| plugins::describe_off(&step), |p| p.describe(&step)))
        }
        _ => r.codec_name(id),
    }
}

fn list(
    s: &Settings,
    dec: &Decryption,
    archive: &Path,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Done {
    let mut r = open(s, dec, archive, err)?;
    let mut installed = plugins(s);
    let notes = installed.as_ref().map(Plugins::notes);
    let mut needs = Vec::new();
    let listed = list_entries(&mut r, &mut installed, &mut needs, out);
    say_notes(&notes, err)?;
    listed?;
    // An archive a plugin helped write says so, since a reader without
    // that plugin can't read those files.
    for step in &needs {
        writeln!(
            err,
            "lysis: note: reading this archive needs {}",
            need_line(step)
        )
        .map_err(failed)?;
    }
    Ok(())
}

/// The archive file's own mark of the web, its `Zone.Identifier` stream,
/// on Windows: what Windows put on it when it came from the internet.
#[cfg(windows)]
fn mark_of_the_web(archive: &Path) -> Option<Vec<u8>> {
    let mut stream = archive.as_os_str().to_owned();
    stream.push(":");
    stream.push(lysis::files::ZONE_IDENTIFIER);
    std::fs::read(stream).ok()
}

/// Only Windows marks files from the internet.
#[cfg(not(windows))]
const fn mark_of_the_web(_archive: &Path) -> Option<Vec<u8>> {
    None
}

fn parse_as(s: &str) -> Result<(String, String), String> {
    match s.split_once('=') {
        Some((old, new)) if !old.is_empty() && !new.is_empty() => {
            Ok((old.trim_end_matches('/').to_owned(), new.to_owned()))
        }
        _ => Err("give OLD=NEW: a path in the archive, then where to put it".into()),
    }
}

/// What one append does.
enum Change<'a> {
    /// Add the files under `paths`, read relative to `base`; with `mirror`,
    /// remove what is gone from disk under them.
    Add {
        base: &'a Path,
        paths: &'a [PathBuf],
        mirror: bool,
    },
    Rename(&'a str, &'a str),
    /// Remove the paths; with `true`, keep each one's folder as an empty
    /// folder when nothing is left in it.
    Remove(&'a [String], bool),
}

/// Append `change` to `archive`, opened with `dec`. On any failure the
/// file is cut back to where the append started, so it reads as before.
fn append(
    s: &Settings,
    dec: Decryption,
    archive: &Path,
    change: &Change<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Done {
    let shown = archive.display();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(archive)
        .map_err(|e| failed(format!("{shown}: {e}")))?;
    // One writer at a time: another append between this one's start and a
    // cut-back would be cut off with it.
    file.try_lock().map_err(|e| match e {
        std::fs::TryLockError::WouldBlock => {
            failed(format!("{shown}: another lysis is writing to this archive"))
        }
        std::fs::TryLockError::Error(e) => failed(format!("{shown}: {e}")),
    })?;
    // Collected before anything is written, so a bad path writes nothing.
    let found = match change {
        Change::Add { base, paths, .. } => {
            let mut found = files::collect_in(base, paths).map_err(|e| match e {
                lysis::Error::Usage(_) => usage(e),
                _ => failed(e),
            })?;
            let me = file.metadata().map_err(failed)?;
            let (mine, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut found.files)
                .into_iter()
                .partition(|f| same_file(&me, archive, &f.path));
            found.files = rest;
            found.skipped.extend(
                mine.into_iter()
                    .map(|f| (f.path, "it is the archive itself".to_owned())),
            );
            for (path, why) in &found.skipped {
                writeln!(err, "lysis: skipped {}: {why}", path.display()).map_err(failed)?;
            }
            Some(found)
        }
        _ => None,
    };
    append_collected(s, dec, (file, archive), change, found.as_ref(), out, err)
}

/// Whether `path` is the archive whose metadata is `me`: the same file,
/// whatever name reaches it.
#[cfg(unix)]
fn same_file(me: &std::fs::Metadata, _archive: &Path, path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).is_ok_and(|m| m.dev() == me.dev() && m.ino() == me.ino())
}

/// Whether `path` is the archive: by its canonical path, on systems with
/// no file ids in the standard library.
#[cfg(not(unix))]
fn same_file(_me: &std::fs::Metadata, archive: &Path, path: &Path) -> bool {
    std::fs::canonicalize(archive).is_ok_and(|a| std::fs::canonicalize(path).is_ok_and(|p| p == a))
}

/// Do `change` in an append to the locked `file` at `archive`, and say what
/// it did; on any failure, cut the file back to its length before.
fn append_collected(
    s: &Settings,
    dec: Decryption,
    (file, archive): (File, &Path),
    change: &Change<'_>,
    found: Option<&files::Collected>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Done {
    let shown = archive.display();
    let start = file.metadata().map_err(failed)?.len();
    let keep = file.try_clone().map_err(failed)?;
    let (size, summary, removed) = match append_to(s, dec, (file, archive), change, found, err) {
        Ok(d) => d,
        Err(e) => {
            // Cut back to the old trailer: the archive reads as it did.
            let grown = keep.metadata().map(|m| m.len() != start);
            if !matches!(grown, Ok(false)) {
                keep.set_len(start)
                    .and_then(|()| keep.sync_all())
                    .map_err(|c| {
                        failed(format!("{shown}: {e}; and cutting it back failed: {c}"))
                    })?;
            }
            return Err(failed(format!("{shown}: {e}")));
        }
    };
    writeln!(out, "{shown}: {summary}; {} bytes added", size - start).map_err(failed)?;
    for p in &removed {
        writeln!(err, "lysis: removed {}", escape(p.as_bytes())).map_err(failed)?;
    }
    if !removed.is_empty() || matches!(change, Change::Rename(..)) {
        writeln!(
            err,
            "lysis: note: the old names and the data are still in the archive file, readable by anyone who can read it; list --history shows them"
        )
        .map_err(failed)?;
    }
    Ok(())
}

/// The paths under `roots` that the archive holds and that are no longer on
/// disk under `base`: not there, or with a file where a folder on its way
/// was, or a folder now where a file was (one with something collected in
/// it). One that is there but wasn't collected (a name the format refuses,
/// a socket) is still there, so it stays; a link left out is
/// [`put_links`]'s to take away.
fn gone_from_disk<'a>(
    held: impl Iterator<Item = &'a str>,
    files: &[&str],
    roots: &[String],
    base: &Path,
    found: &files::Collected,
) -> Vec<String> {
    let collected: Vec<&str> = found
        .files
        .iter()
        .map(|f| f.archive_path.as_str())
        .chain(found.folders.iter().map(|f| f.archive_path.as_str()))
        .collect();
    held.filter(|p| roots.iter().any(|r| r.is_empty() || at_or_under(p, r)))
        .filter(|p| {
            let gone = gone_on_disk(base, p);
            gone || (files.contains(p) && collected.iter().any(|c| c != p && at_or_under(c, p)))
        })
        .map(str::to_owned)
        .collect()
}

/// Whether the archive path `p` is no longer on disk under `base`: not
/// there, or a folder on its way is now a file or a link, which is never
/// followed.
fn gone_on_disk(base: &Path, p: &str) -> bool {
    let mut at = base.to_owned();
    let parts: Vec<&str> = p.split('/').collect();
    for (i, part) in parts.iter().enumerate() {
        at.push(part);
        match std::fs::symlink_metadata(&at) {
            // A folder that can't be read keeps what the archive has.
            Err(e) => {
                return matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                );
            }
            Ok(m) if i + 1 < parts.len() && !m.is_dir() => return true,
            Ok(_) => {}
        }
    }
    false
}

/// Do `change` in an append to `file`; give the new size, a summary and
/// the paths it removed.
fn append_to(
    s: &Settings,
    dec: Decryption,
    (file, archive): (File, &Path),
    change: &Change<'_>,
    found: Option<&files::Collected>,
    err: &mut dyn Write,
) -> Result<(u64, String, Vec<String>), lysis::Error> {
    let rules = LinkRules::of(s);
    let mut w = ArchiveWriter::append_decrypting(file, s.options(), dec)?;
    let (summary, removed) = match change {
        Change::Add {
            base,
            paths,
            mirror,
        } => {
            let found = found.expect("collected");
            let mut removed = Vec::new();
            if *mirror {
                let roots: Vec<String> = paths
                    .iter()
                    .map(|p| files::archive_path_of(p))
                    .collect::<lysis::Result<_>>()?;
                let files: Vec<&str> = w.paths().filter(|p| !w.is_folder(p)).collect();
                removed = gone_from_disk(w.paths(), &files, &roots, base, found);
                for p in &removed {
                    w.remove(p)?;
                }
            }
            w.plan_hard_links(&found.files);
            for f in &found.files {
                w.add_file(&f.archive_path, &f.path, f.meta.clone())
                    .map_err(|e| lysis::Error::Usage(format!("{}: {e}", f.path.display())))?;
            }
            // Every folder found; one whose metadata didn't change isn't
            // listed in the delta again.
            let folders = found.folders.len();
            for f in &found.folders {
                w.add_folder_from(&f.archive_path, &f.path, f.meta.clone())?;
            }
            let planned = links_to_add(found, rules, Some(archive));
            if *mirror {
                mirror_left_out(&mut w, &planned.left, &mut removed)?;
            }
            let links = put_links(&mut w, found, planned, rules, err)
                .map_err(|stop| lysis::Error::Usage(stop.1))?;
            let (file, report) = w.finish().map_err(|e| e.error)?;
            let written = report
                .files
                .iter()
                .filter(|f| matches!(f.outcome, Outcome::Written { .. }))
                .count();
            let n = report.files.len();
            file.sync_all()?;
            let size = file.metadata()?.len();
            let summary = format!(
                "{n} files{}{}, {written} compressed, {} already in the archive, {} removed",
                folders_note(folders),
                put_links_note(links),
                n - written,
                removed.len()
            );
            return Ok((size, summary, removed));
        }
        Change::Rename(old, new) => {
            let moved = w.rename(old.trim_end_matches('/'), new)?;
            let n = moved.len();
            (format!("renamed {n} path{}", plural(n)), Vec::new())
        }
        Change::Remove(paths, keep) => {
            let mut gone: Vec<String> = Vec::new();
            let mut roots: Vec<&str> = Vec::new();
            // In order, so a folder comes before the paths in it, which it
            // takes away too: a path under one already named is no error.
            let mut wanted: Vec<&str> = paths.iter().map(|p| p.trim_end_matches('/')).collect();
            wanted.sort_unstable();
            for p in wanted {
                if !roots.iter().any(|r| at_or_under(p, r)) {
                    gone.extend(w.remove_tree(p)?);
                    roots.push(p);
                }
            }
            let mut kept = 0usize;
            if !*keep {
                // A folder the removal leaves with nothing in it goes too,
                // deepest first; --keep-folder keeps it.
                let parents: std::collections::BTreeSet<&str> = roots
                    .iter()
                    .flat_map(|p| p.match_indices('/').map(|(i, _)| &p[..i]))
                    .collect();
                let mut parents: Vec<&str> = parents.into_iter().collect();
                parents.sort_by_key(|p| std::cmp::Reverse(p.len()));
                for parent in parents {
                    if w.is_folder(parent) && !w.holds_under(parent) {
                        w.remove(parent)?;
                        gone.push(parent.to_owned());
                    }
                }
                gone.sort();
            } else {
                // Not a folder that was itself named, or one inside it.
                let parents: std::collections::BTreeSet<&str> = roots
                    .iter()
                    .filter_map(|p| p.rsplit_once('/').map(|(parent, _)| parent))
                    .filter(|parent| !roots.iter().any(|r| at_or_under(parent, r)))
                    .collect();
                for parent in parents {
                    if w.keep_folder(parent, lysis::archive::FileMeta::default())? {
                        kept += 1;
                    }
                }
            }
            let n = gone.len();
            (
                format!("removed {n} path{}{}", plural(n), folders_note(kept)),
                gone,
            )
        }
    };
    let (file, _) = w.finish().map_err(|e| e.error)?;
    file.sync_all()?;
    Ok((file.metadata()?.len(), summary, removed))
}

/// Whether `path` is `root` or lies under it.
fn at_or_under(path: &str, root: &str) -> bool {
    path == root || path.strip_prefix(root).is_some_and(|t| t.starts_with('/'))
}

fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

/// ", N links" for a summary, or nothing when there are none.
fn links_note(n: usize) -> String {
    if n == 0 {
        String::new()
    } else {
        format!(", {n} link{}", plural(n))
    }
}

/// ", N links, M copied from a link" for a create's or an append's summary.
fn put_links_note(n: LinkCounts) -> String {
    let copies = if n.copies == 0 {
        String::new()
    } else {
        format!(", {} copied from a link", n.copies)
    };
    format!("{}{copies}", links_note(n.links))
}

/// ", N folders" for a summary, or nothing when there are none.
fn folders_note(n: usize) -> String {
    if n == 0 {
        String::new()
    } else {
        format!(", {n} folder{}", plural(n))
    }
}

/// List what each append changed, oldest first.
fn list_history(
    s: &Settings,
    dec: &Decryption,
    archive: &Path,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Done {
    let r = open(s, dec, archive, err)?;
    for (n, delta) in r.container().history().iter().enumerate() {
        let n = n + 1;
        for (change, paths) in [
            ("added", &delta.added),
            ("replaced", &delta.replaced),
            ("removed", &delta.removed),
        ] {
            for path in paths {
                writeln!(out, "{n}\t{change}\t{path}").map_err(failed)?;
            }
        }
    }
    Ok(())
}

/// List every entry, and gather in `needs` the plugin steps they use.
fn list_entries(
    r: &mut ArchiveReader<BufReader<File>>,
    plugins: &mut Option<Plugins>,
    needs: &mut Vec<TransformUse>,
    out: &mut dyn Write,
) -> Done {
    // Folders and links, each line with the path it sorts by. A folder is
    // empty when no path lies under it.
    let all: std::collections::BTreeSet<&str> = r
        .entries()
        .iter()
        .map(|e| e.path.as_str())
        .chain(r.folders().iter().map(|f| f.path.as_str()))
        .chain(r.links().iter().map(|l| l.path.as_str()))
        .collect();
    let empty = |p: &str| {
        let under = format!("{p}/");
        !all.range(under.as_str()..)
            .next()
            .is_some_and(|q| q.starts_with(&under))
    };
    let mut others: Vec<(String, String)> = r
        .folders()
        .iter()
        .map(|f| {
            let what = if empty(&f.path) {
                "empty folder"
            } else {
                "folder"
            };
            (f.path.clone(), format!("{}/\t0\t{what}", f.path))
        })
        .chain(r.links().iter().map(|l| {
            (
                l.path.clone(),
                format!("{} -> {}\t0\tlink", l.path, l.target),
            )
        }))
        .collect();
    others.sort_unstable();
    let mut others = others.into_iter().peekable();
    // Each link group's first name, in listing order.
    let mut firsts: std::collections::BTreeMap<u64, String> = std::collections::BTreeMap::new();
    for entry in r.entries().to_vec() {
        // The lists are sorted: merge them, so the listing is in order.
        while let Some((_, line)) = others.next_if(|(p, _)| *p < entry.path) {
            writeln!(out, "{line}").map_err(failed)?;
        }
        let parts = r.parts(&entry).map_err(failed)?;
        let size: u64 = parts.iter().map(|p| p.decoded_size).sum();
        let size = r.content(&entry).map_or(size, |c| c.original_size);
        let first = entry
            .link_group
            .map(|g| firsts.entry(g).or_insert_with(|| entry.path.clone()))
            .filter(|first| **first != entry.path);
        let steps = match first {
            Some(first) => format!("hard link to {first}"),
            None => steps_of(r, &entry, plugins, needs)
                .map_err(|e| failed(format!("{}: {e}", entry.path)))?,
        };
        writeln!(out, "{}\t{size}\t{steps}", entry.path).map_err(failed)?;
    }
    for (_, line) in others {
        writeln!(out, "{line}").map_err(failed)?;
    }
    Ok(())
}

fn extract(
    s: &Settings,
    dec: &Decryption,
    archive: &Path,
    dir: &Path,
    opts: &ExtractOptions,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Done {
    let (mut r, notes) = reader(s, dec, archive, err)?;
    let report = r.extract_to(dir, opts).map_err(failed);
    say_notes(&notes, err)?;
    let report = report?;
    for n in &report.notes {
        writeln!(err, "lysis: note: {n}").map_err(failed)?;
    }
    writeln!(
        out,
        "extracted {} files{}{}, {} bytes",
        report.files,
        folders_note(report.folders),
        links_note(report.links),
        report.bytes
    )
    .map_err(failed)
}

/// Whether this runs as root, which sets back owners by default.
#[cfg(unix)]
fn running_as_root() -> bool {
    rustix::process::geteuid().is_root()
}

/// Windows has no root; owners are set back only when asked.
#[cfg(not(unix))]
const fn running_as_root() -> bool {
    false
}

/// This process's umask. Reading it means setting it and setting it back,
/// which is safe here: extract runs it before any other thread.
#[cfg(unix)]
fn umask() -> u32 {
    use rustix::fs::Mode;
    let old = rustix::process::umask(Mode::from_raw_mode(0o022));
    rustix::process::umask(old);
    old.bits()
}

/// Windows has no umask.
#[cfg(not(unix))]
const fn umask() -> u32 {
    0
}

fn verify(
    s: &Settings,
    dec: &Decryption,
    archive: &Path,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Done {
    let (mut r, notes) = reader(s, dec, archive, err)?;
    let v = r
        .verify()
        .map_err(|e| failed(format!("{}: {e}", archive.display())));
    say_notes(&notes, err)?;
    let v = v?;
    writeln!(
        out,
        "{}: verified {} manifests, {} contents, {} bytes",
        archive.display(),
        v.manifests,
        v.contents,
        v.bytes
    )
    .map_err(failed)
}

fn show_config(s: &Settings, out: &mut dyn Write) -> Done {
    let file = s
        .file
        .as_ref()
        .map_or_else(|| "none".to_owned(), |p| p.display().to_string());
    writeln!(out, "# config file: {file}").map_err(failed)?;
    for line in s.lines() {
        writeln!(out, "{line}").map_err(failed)?;
    }
    Ok(())
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::fs;
    use std::io;

    use super::*;

    struct NoEnv;
    impl Env for NoEnv {
        fn var(&self, _: &str) -> Option<OsString> {
            None
        }
        fn home(&self) -> Option<PathBuf> {
            None
        }
        fn read_password(&self, _: &str) -> io::Result<Option<zeroize::Zeroizing<String>>> {
            Ok(None)
        }
    }

    /// A terminal where these passwords are typed, in order, or that fails
    /// once they run out.
    struct Typed(std::cell::RefCell<Vec<&'static str>>);
    impl Env for Typed {
        fn var(&self, _: &str) -> Option<OsString> {
            None
        }
        fn home(&self) -> Option<PathBuf> {
            None
        }
        fn read_password(&self, _: &str) -> io::Result<Option<zeroize::Zeroizing<String>>> {
            let mut left = self.0.borrow_mut();
            if left.is_empty() {
                return Err(io::Error::other("the terminal closed"));
            }
            Ok(Some(zeroize::Zeroizing::new(left.remove(0).to_owned())))
        }
    }

    struct Broken;
    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("closed"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn lysis(args: &[&str]) -> (u8, String, String) {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let argv = std::iter::once("lysis")
            .chain(args.iter().copied())
            .map(OsString::from)
            .collect();
        let code = run(argv, &NoEnv, &mut out, &mut err);
        (
            code,
            String::from_utf8(out).expect("utf-8"),
            String::from_utf8(err).expect("utf-8"),
        )
    }

    fn p(path: &Path) -> String {
        path.display().to_string()
    }

    /// A folder with `in/a.txt` and `in/empty`, and where an archive of it
    /// goes.
    fn tree() -> (tempfile::TempDir, PathBuf) {
        let d = tempfile::tempdir().expect("d");
        fs::create_dir_all(d.path().join("in")).expect("mkdir");
        fs::write(
            d.path().join("in/a.txt"),
            "hello hello hello hello".repeat(50),
        )
        .expect("a");
        fs::write(d.path().join("in/empty"), b"").expect("empty");
        let out = d.path().join("out.lys");
        (d, out)
    }

    /// A command with quick codec settings after it.
    fn fast<'a>(command: &[&'a str]) -> Vec<&'a str> {
        let mut v = command.to_vec();
        v.extend([
            "--zstd-level",
            "1",
            "--zstd-ultra-level",
            "1",
            "--exclude-codec",
            "xz",
        ]);
        v
    }

    #[test]
    fn a_failed_append_is_cut_back_and_a_second_writer_waits() {
        let (d, out) = tree();
        let dir = p(d.path());
        let arch = p(&out);
        let (code, _, e) = lysis(&fast(&[
            "create",
            "--no-config",
            "-C",
            &dir,
            "-o",
            &arch,
            "in",
        ]));
        assert_eq!(code, 0, "{e}");
        let before = fs::read(&out).expect("read");
        fs::write(
            d.path().join("big.txt"),
            "words and more words ".repeat(400),
        )
        .expect("big");
        let found = files::Collected {
            files: vec![
                files::SourceFile {
                    archive_path: "big.txt".into(),
                    path: d.path().join("big.txt"),
                    meta: lysis::archive::FileMeta::default(),
                },
                // Gone by the time it is read: the append fails after the
                // first file's blob is written.
                files::SourceFile {
                    archive_path: "gone.txt".into(),
                    path: d.path().join("gone.txt"),
                    meta: lysis::archive::FileMeta::default(),
                },
            ],
            folders: vec![],
            links: vec![],
            skipped: vec![],
        };
        let s = Settings::resolve(&SettingArgs::default(), &NoEnv).expect("settings");
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&out)
            .expect("open");
        let paths = [PathBuf::from(".")];
        let change = Change::Add {
            base: d.path(),
            paths: &paths,
            mirror: false,
        };
        let (mut o, mut e) = (Vec::new(), Vec::new());
        let r = append_collected(
            &s,
            Decryption::default(),
            (file, &out),
            &change,
            Some(&found),
            &mut o,
            &mut e,
        );
        let Err(Stop(code, why)) = r else {
            panic!("the append should fail")
        };
        assert_eq!(code, FAILED, "{why}");
        assert!(why.contains("gone.txt"), "{why}");
        assert_eq!(fs::read(&out).expect("read"), before, "cut back");
        // While one append holds the archive, another is refused.
        let held = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&out)
            .expect("open");
        held.lock().expect("lock");
        let (code, _, e) = lysis(&["remove", "--no-config", &arch, "in/a.txt"]);
        assert_eq!(code, FAILED, "{e}");
        assert!(e.contains("another lysis is writing"), "{e}");
        drop(held);
        assert_eq!(fs::read(&out).expect("read"), before);
    }

    #[test]
    fn mirror_keeps_what_is_on_disk_but_not_collected() {
        let (d, out) = tree();
        let dir = p(d.path());
        let arch = p(&out);
        let (code, _, e) = lysis(&fast(&[
            "create",
            "--no-config",
            "-C",
            &dir,
            "-o",
            &arch,
            "in",
        ]));
        assert_eq!(code, 0, "{e}");
        // in/a.txt is now a link to a file elsewhere: not followed, it is
        // skipped, and so taken out of the archive.
        #[cfg(unix)]
        {
            fs::rename(d.path().join("in/a.txt"), d.path().join("a-real.txt")).expect("mv");
            std::os::unix::fs::symlink(d.path().join("a-real.txt"), d.path().join("in/a.txt"))
                .expect("link");
            let (code, o, e) = lysis(&fast(&[
                "append",
                "--no-config",
                "--mirror",
                "--no-follow-links",
                "-C",
                &dir,
                &arch,
                "in",
            ]));
            assert_eq!(code, 0, "{e}");
            assert!(o.contains("1 removed"), "{o}");
            assert!(e.contains("skipped in/a.txt"), "{e}");
            // Followed, the file it points to takes its place again.
            let (code, o, e) = lysis(&fast(&[
                "append",
                "--no-config",
                "--mirror",
                "-C",
                &dir,
                &arch,
                "in",
            ]));
            assert_eq!(code, 0, "{e}");
            assert!(o.contains("0 removed"), "{o}");
            assert!(e.contains("copied in/a.txt"), "{e}");
        }
        // A removal named twice, or under one already named, is done once;
        // a trailing slash names the folder.
        let (code, o, e) = lysis(&["remove", "--no-config", &arch, "in/", "in/a.txt", "in"]);
        assert_eq!(code, 0, "{e}");
        assert!(o.contains("removed 3 paths"), "{o}");
        assert!(e.contains("lysis: removed in/empty"), "{e}");
        let (code, _, e) = lysis(&["rename", "--no-config", &arch, "in/", "x"]);
        assert_eq!(code, FAILED, "{e}");
        assert!(e.contains("isn't in the archive"), "{e}");
    }

    #[test]
    fn append_rename_and_remove_in_process() {
        let (d, out) = tree();
        let dir = p(d.path());
        let arch = p(&out);
        let ok = |args: &[&str]| {
            let (code, o, e) = lysis(args);
            assert_eq!(code, 0, "{args:?}: {o}{e}");
            (o, e)
        };
        ok(&fast(&[
            "create",
            "--no-config",
            "-C",
            &dir,
            "-o",
            &arch,
            "in",
        ]));
        fs::write(d.path().join("in/b.txt"), b"bee").expect("b");
        fs::remove_file(d.path().join("in/empty")).expect("rm");
        let (o, e) = ok(&fast(&[
            "append",
            "--no-config",
            "--mirror",
            "-C",
            &dir,
            &arch,
            "in",
        ]));
        assert!(o.contains("1 removed"), "{o}");
        assert!(e.contains("still in the archive file"), "{e}");
        // A mirror of the whole folder, given as ".", also removes.
        fs::remove_file(d.path().join("in/b.txt")).expect("rm");
        let (o, e) = ok(&fast(&[
            "append",
            "--no-config",
            "--mirror",
            "-C",
            &dir,
            &arch,
            ".",
        ]));
        assert!(o.contains("1 removed"), "{o}");
        assert!(e.contains("it is the archive itself"), "{e}");
        let (o, _) = ok(&["rename", "--no-config", &arch, "in", "out"]);
        assert!(o.contains("renamed 2 paths;"), "{o}");
        let (o, _) = ok(&["list", "--no-config", &arch]);
        assert!(o.starts_with("out/\t0\tfolder\nout/a.txt\t"), "{o}");
        // A failed append leaves the archive as it was.
        let before = fs::read(&out).expect("read");
        let (code, _, e) = lysis(&["remove", "--no-config", &arch, "out/a.txt", "nothing"]);
        assert_eq!(code, FAILED, "{e}");
        assert!(e.contains("isn't in the archive"), "{e}");
        assert_eq!(fs::read(&out).expect("read"), before);
        let (o, _) = ok(&["remove", "--no-config", &arch, "out/"]);
        assert!(o.contains("removed 2 paths;"), "{o}");
        // --as wants OLD=NEW.
        for bad in ["x", "=y", "x="] {
            let (code, _, e) = lysis(&["extract", "--no-config", &arch, "--as", bad]);
            assert_eq!(code, USAGE, "{bad}: {e}");
            assert!(e.contains("OLD=NEW"), "{e}");
        }
        // Appending to a file that isn't there, or with a path outside the
        // folder, writes nothing.
        let (code, _, e) = lysis(&["append", "--no-config", "nowhere.lys", "-C", &dir, "in"]);
        assert_eq!(code, FAILED, "{e}");
        let (code, _, e) = lysis(&["append", "--no-config", &arch, "-C", &dir, "../x"]);
        assert_eq!(code, USAGE, "{e}");
        assert_eq!(plural(2), "s");
    }

    #[test]
    fn version_help_and_bad_arguments() {
        let (code, out, _) = lysis(&["--version"]);
        assert_eq!(
            (code, out.lines().next()),
            (0, Some(lysis::version_line().as_str()))
        );
        let (code, out, _) = lysis(&["--help"]);
        assert_eq!(code, 0);
        assert!(out.contains("create"), "{out}");
        let (code, _, err) = lysis(&[]);
        assert_eq!(code, USAGE);
        assert!(err.contains("Usage"), "{err}");
        let (code, _, err) = lysis(&["-V", "--frobnicate"]);
        assert_eq!(code, USAGE);
        assert!(err.contains("frobnicate"), "{err}");
        let (code, _, err) = lysis(&["list", "x.lys", "--hash", "md5"]);
        assert_eq!(code, USAGE);
        assert!(err.contains("md5"), "{err}");
    }

    /// Takes `left` writes, then fails.
    struct FailsAfter(usize);
    impl Write for FailsAfter {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            if self.0 == 0 {
                return Err(io::Error::other("closed"));
            }
            self.0 -= 1;
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_developer_build_says_so_in_its_version() {
        let mut out = Vec::new();
        assert!(version(&mut out, true).is_ok());
        let text = String::from_utf8(out).expect("utf-8");
        assert!(text.contains("developer build"), "{text}");
        let mut out = Vec::new();
        assert!(version(&mut out, false).is_ok());
        assert_eq!(out.iter().filter(|b| **b == b'\n').count(), 1);
        // The version line written, the note not.
        assert!(version(&mut FailsAfter(2), true).is_err());
        assert!(say(&["a note".into()], &mut Broken).is_err());
    }

    #[test]
    fn a_broken_output_is_a_failure() {
        let argv = ["lysis", "--version"].map(OsString::from).to_vec();
        assert_eq!(run(argv, &NoEnv, &mut Broken, &mut Vec::new()), FAILED);
        let argv = ["lysis", "--help"].map(OsString::from).to_vec();
        assert_eq!(run(argv, &NoEnv, &mut Broken, &mut Broken), 0);
        let argv = ["lysis"].map(OsString::from).to_vec();
        assert_eq!(run(argv, &NoEnv, &mut Vec::new(), &mut Broken), USAGE);
    }

    #[test]
    fn create_list_extract_verify() {
        let (d, out) = tree();
        let (code, msg, err) = lysis(&fast(&["create", "-o", &p(&out), "-C", &p(d.path()), "in"]));
        assert_eq!(code, 0, "{err}");
        assert!(msg.contains("2 files"), "{msg}");
        let (code, list, _) = lysis(&["list", &p(&out)]);
        assert_eq!(code, 0);
        assert!(list.contains("in/a.txt\t1150\tzstd"), "{list}");
        assert!(list.contains("in/empty\t0\t"), "{list}");
        let dest = d.path().join("restored");
        let (code, msg, err) = lysis(&["extract", &p(&out), "-C", &p(&dest)]);
        assert_eq!(code, 0, "{err}");
        assert!(msg.contains("extracted 2 files"), "{msg}");
        assert_eq!(
            fs::read(dest.join("in/a.txt")).expect("a"),
            fs::read(d.path().join("in/a.txt")).expect("a")
        );
        let (code, _, err) = lysis(&["extract", &p(&out), "-C", &p(&dest)]);
        assert_eq!(code, FAILED);
        assert!(err.contains("already exists"), "{err}");
        let (code, msg, _) = lysis(&["verify", &p(&out)]);
        assert_eq!(code, 0);
        assert!(msg.contains("2 contents"), "{msg}");
        let (code, _, err) = lysis(&fast(&["create", "-o", &p(&out), "-C", &p(d.path()), "in"]));
        assert_eq!(code, FAILED);
        assert!(err.contains("already exists"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn copies_are_read_once_and_only_from_a_regular_file() {
        let d = tempfile::tempdir().expect("d");
        fs::write(d.path().join("f"), b"file").expect("f");
        let fifo = d.path().join("fifo");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .expect("mkfifo")
                .success()
        );
        let copy = |name: &str| CopyOut {
            at: format!("in/{name}"),
            source: d.path().join(name),
            target: format!("../../{name}"),
            folder: Some(("in".into(), lysis::archive::FileMeta::default())),
        };
        let mut got = Vec::new();
        let mut err = Vec::new();
        let (stored, folders) = store_copies(
            vec![copy("f"), copy("fifo"), copy("gone")],
            &mut |at, r, _| {
                let mut bytes = Vec::new();
                r.read_to_end(&mut bytes)?;
                got.push((at.to_owned(), bytes));
                Ok(())
            },
            &mut err,
        )
        .unwrap_or_else(|stop| panic!("{}", stop.1));
        let err = String::from_utf8(err).expect("utf-8");
        assert_eq!(stored, 1);
        assert_eq!(got, [("in/f".to_owned(), b"file".to_vec())]);
        assert_eq!(folders.len(), 2, "{err}");
        assert!(
            err.contains("copied in/f: the link leads out of the archive, to ../../f"),
            "{err}"
        );
        assert!(
            err.contains("skipped in/fifo: it points to something that isn't a file"),
            "{err}"
        );
        assert!(
            err.contains("skipped in/gone: the file it points to can't be read"),
            "{err}"
        );
        assert!(climbs_out("in/l", "../../x") && !climbs_out("in/l", "../x"));
        assert!(!climbs_out("l", "./x") && climbs_out("l", "./../x"));
    }

    #[test]
    fn create_refuses_paths_outside_and_names_what_it_skips() {
        let (d, out) = tree();
        let (code, _, err) = lysis(&["create", "-o", &p(&out), "-C", &p(d.path()), "../x"]);
        assert_eq!(code, USAGE);
        assert!(err.contains("relative"), "{err}");
        let (code, _, err) = lysis(&["create", "-o", &p(&out), "-C", &p(d.path()), "missing"]);
        assert_eq!(code, USAGE, "{err}");
        let (code, _, err) = lysis(&["create", "-o", &p(&out), "-C", &p(d.path()), "in/empty"]);
        assert_eq!(code, 0, "{err}");
        fs::remove_file(&out).expect("rm");
        #[cfg(unix)]
        {
            // A link given alone is kept, and one that leads out leaves
            // nothing to archive.
            std::os::unix::fs::symlink("a.txt", d.path().join("in/link")).expect("link");
            let (code, _, err) = lysis(&["create", "-o", &p(&out), "-C", &p(d.path()), "in/link"]);
            assert_eq!(code, 0, "{err}");
            assert!(err.contains("leads to nothing"), "{err}");
            fs::remove_file(&out).expect("rm");
            std::os::unix::fs::symlink("../../lysis-no-such-file", d.path().join("in/out"))
                .expect("link");
            let (code, _, err) = lysis(&[
                "create",
                "--no-follow-links",
                "-o",
                &p(&out),
                "-C",
                &p(d.path()),
                "in/out",
            ]);
            assert_eq!(code, FAILED, "{err}");
            assert!(err.contains("nothing to archive"), "{err}");
            assert!(!out.exists());
            let (code, _, err) = lysis(&fast(&[
                "create",
                "--no-follow-links",
                "-o",
                &p(&out),
                "-C",
                &p(d.path()),
                "in",
            ]));
            assert_eq!(code, 0, "{err}");
            assert!(err.contains("skipped in/out: it leads out"), "{err}");
        }
    }

    #[test]
    fn create_reports_a_file_it_cant_read_or_write() {
        let (d, _) = tree();
        let nowhere = d.path().join("no/such/folder/out.lys");
        let (code, _, err) = lysis(&fast(&[
            "create",
            "-o",
            &p(&nowhere),
            "-C",
            &p(d.path()),
            "in",
        ]));
        assert_eq!(code, FAILED);
        assert!(err.contains("folder"), "{err}");
    }

    #[test]
    fn a_damaged_or_missing_archive_fails() {
        let (d, out) = tree();
        let (code, _, err) = lysis(&["list", &p(&out)]);
        assert_eq!(code, FAILED);
        assert!(err.contains("out.lys"), "{err}");
        lysis(&fast(&["create", "-o", &p(&out), "-C", &p(d.path()), "in"]));
        let mut bytes = fs::read(&out).expect("read");
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0x55;
        let bad = d.path().join("bad.lys");
        fs::write(&bad, &bytes).expect("write");
        let (code, _, _) = lysis(&["verify", &p(&bad)]);
        assert_eq!(code, FAILED);
        let (code, _, err) = lysis(&["extract", &p(&out), "-C", &p(d.path()), "nope"]);
        assert_eq!(code, FAILED);
        assert!(err.contains("isn't in the archive"), "{err}");
        // Every folder now carries its metadata, and on Windows its
        // descriptor, so the cap leaves room for those.
        let (code, _, err) = lysis(&["list", "--max-manifest", "64KiB", &p(&out)]);
        assert_eq!(code, 0, "{err}");
        fs::write(&bad, b"not an archive").expect("write");
        let (code, _, _) = lysis(&["list", &p(&bad)]);
        assert_eq!(code, FAILED);
    }

    fn lysis_typing(args: &[&str], typed: &[&'static str]) -> (u8, String, String) {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let argv = std::iter::once("lysis")
            .chain(args.iter().copied())
            .map(OsString::from)
            .collect();
        let env = Typed(std::cell::RefCell::new(typed.to_vec()));
        let code = run(argv, &env, &mut out, &mut err);
        (
            code,
            String::from_utf8(out).expect("utf-8"),
            String::from_utf8(err).expect("utf-8"),
        )
    }

    #[test]
    fn a_password_typed_twice_locks_the_archive_and_once_opens_it() {
        let (d, out) = tree();
        let base = p(d.path());
        let archive = p(&out);
        let create = fast(&[
            "create",
            "--no-config",
            "--argon2-profile",
            "owasp-12mib",
            "--password",
            "-o",
            &archive,
            "-C",
            &base,
            "in",
        ]);
        let (code, _, err) = lysis_typing(&create, &["pw", "other"]);
        assert_eq!(code, USAGE, "{err}");
        assert!(err.contains("don't match"), "{err}");
        let (code, _, err) = lysis_typing(&create, &[""]);
        assert_eq!(code, USAGE, "{err}");
        assert!(err.contains("empty"), "{err}");
        let (code, _, err) = lysis_typing(&create, &["pw"]);
        assert_eq!(code, FAILED, "{err}");
        assert!(err.contains("the terminal closed"), "{err}");
        let (code, _, err) = lysis_typing(&create, &["p\u{fffd}w"]);
        assert_eq!(code, USAGE, "{err}");
        assert!(err.contains("isn't valid UTF-8"), "{err}");
        let (code, stdout, err) = lysis_typing(&create, &["pw", "pw"]);
        assert_eq!(code, 0, "{err}");
        assert!(stdout.contains("encrypted with 1 password\n"), "{stdout}");
        let list = ["list", "--no-config", "--password", &archive];
        let (code, stdout, err) = lysis_typing(&list, &["pw"]);
        assert_eq!(code, 0, "{err}");
        assert!(stdout.contains("a.txt"), "{stdout}");
        assert!(err.contains("the password slot needs 12 MiB"), "{err}");
        let (code, _, err) = lysis_typing(&list, &["wrong"]);
        assert_eq!(code, FAILED, "{err}");
        let (code, _, err) = lysis(&list);
        assert_eq!(code, USAGE, "{err}");
        assert!(err.contains("there is none"), "{err}");
    }

    #[test]
    fn two_password_files_and_the_encryption_settings() {
        let (d, out) = tree();
        let base = p(d.path());
        let archive = p(&out);
        let mut files = Vec::new();
        for (name, pw) in [("one", "first"), ("two", "second")] {
            let f = d.path().join(name);
            fs::write(&f, pw).expect("write");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).expect("chmod");
            }
            files.push(p(&f));
        }
        let (code, stdout, err) = lysis(&fast(&[
            "create",
            "--no-config",
            "--argon2-profile",
            "owasp-12mib",
            "--argon2-memory",
            "16MiB",
            "--argon2-iterations",
            "3",
            "--argon2-parallelism",
            "2",
            "--aead",
            "aes-256-gcm-siv",
            "--password-file",
            &files[0],
            "--password-file",
            &files[1],
            "-o",
            &archive,
            "-C",
            &base,
            "in",
        ]));
        assert_eq!(code, 0, "{err}");
        assert!(stdout.contains("encrypted with 2 passwords"), "{stdout}");
        let (code, _, err) = lysis(&[
            "verify",
            "--no-config",
            "--password-file",
            &files[1],
            "--slot",
            "2",
            &archive,
        ]);
        assert_eq!(code, 0, "{err}");
        assert!(err.contains("slot 2 needs 16 MiB"), "{err}");
        // A slot past the limits gets no memory note: the open names the
        // limit instead.
        let (code, _, err) = lysis(&[
            "verify",
            "--no-config",
            "--argon2-max-iterations",
            "2",
            "--password-file",
            &files[1],
            &archive,
        ]);
        assert_eq!(code, FAILED, "{err}");
        assert!(
            err.contains("argon2-max-iterations") && !err.contains("needs"),
            "{err}"
        );
        let (code, _, err) = lysis(&["verify", "--no-config", "--slot", "2", &archive]);
        assert_eq!(code, USAGE, "{err}");
        assert!(err.contains("--slot picks"), "{err}");
        let (code, stdout, _) = lysis(&[
            "config",
            "--no-config",
            "--aead",
            "aes-256-gcm-siv",
            "--argon2-memory",
            "16MiB",
            "--argon2-iterations",
            "3",
            "--argon2-parallelism",
            "2",
            "--argon2-max-iterations",
            "8",
        ]);
        assert_eq!(code, 0);
        for want in [
            "aead: aes-256-gcm-siv (command line)",
            "argon2-memory: 16MiB (command line)",
            "argon2-iterations: 3 (command line)",
            "argon2-parallelism: 2 (command line)",
            "argon2-max-iterations: 8 (command line)",
        ] {
            assert!(stdout.contains(want), "{want}: {stdout}");
        }
        let (_, stdout, _) = lysis(&["config", "--no-config"]);
        assert!(
            stdout.contains("argon2-memory: the profile's (2GiB) (default)"),
            "{stdout}"
        );
        let (code, _, err) = lysis(&["config", "--no-config", "--argon2-budget", "1GiB"]);
        assert_eq!(code, USAGE, "{err}");
        assert!(err.contains("argon2-budget"), "{err}");
        for (args, why) in [
            (&["--argon2-memory", "1500"][..], "whole number of KiB"),
            (
                &["--argon2-iterations", "0"][..],
                "iterations must be at least 1",
            ),
            (
                &["--argon2-memory", "8KiB", "--argon2-parallelism", "1"][..],
                "weaker than every built-in profile",
            ),
            (&["--segment-size", "0"][..], "segment-size is 0"),
        ] {
            let mut v = vec!["config", "--no-config"];
            v.extend(args);
            let (code, _, err) = lysis(&v);
            assert_eq!(code, USAGE, "{err}");
            assert!(err.contains(why) && !err.contains("not a valid"), "{err}");
        }
        let (code, _, err) = lysis(&fast(&[
            "create",
            "--no-config",
            "--argon2-profile",
            "owasp-12mib",
            "-o",
            &archive,
            "-C",
            &base,
            "in",
        ]));
        assert_eq!(code, USAGE, "{err}");
        assert!(
            err.contains("--argon2-profile sets how a password"),
            "{err}"
        );
        let many: Vec<String> = (0..17)
            .flat_map(|_| ["--password-file".to_owned(), files[0].clone()])
            .collect();
        let mut v = vec!["list", "--no-config"];
        v.extend(many.iter().map(String::as_str));
        v.push(&archive);
        let (code, _, err) = lysis(&v);
        assert_eq!(code, USAGE, "{err}");
        assert!(err.contains("at most 16"), "{err}");
        let (code, _, err) = lysis(&["config", "--no-config", "--argon2-profile", "fast"]);
        assert_eq!(code, USAGE, "{err}");
        assert!(err.contains("owasp-12mib"), "{err}");
    }

    #[test]
    fn the_memory_note_names_the_slots_and_their_need() {
        let cost = |slot, memory_kib| lysis::crypt::SlotCost {
            slot,
            params: lysis::crypt::Argon2idParams {
                memory_kib,
                ..lysis::crypt::Argon2idParams::new([0; 32])
            },
        };
        assert_eq!(
            crypt::memory_note(&[cost(1, 12_288), cost(2, 47_104)], None),
            "the 2 password slots need up to 46 MiB of memory"
        );
        assert_eq!(
            crypt::memory_note(&[cost(3, 1)], Some(3)),
            "slot 3 needs 1 KiB of memory"
        );
        assert_eq!(
            crypt::memory_note(&[cost(1, 0)], None),
            "the password slot needs 0 bytes of memory"
        );
    }

    #[test]
    fn password_files_lose_their_last_line_break_and_must_hold_one() {
        let d = tempfile::tempdir().expect("d");
        let f = d.path().join("pw");
        for (text, want) in [
            (&b"pw\r\n"[..], &b"pw"[..]),
            (b"pw\n", b"pw"),
            (b"pw", b"pw"),
            (b"p w\n\n", b"p w\n"),
        ] {
            fs::write(&f, text).expect("write");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).expect("chmod");
            }
            assert_eq!(&crypt::password_file(&f).expect("read")[..], want);
        }
        fs::write(&f, "\r\n").expect("write");
        let e = crypt::password_file(&f).expect_err("empty");
        assert!(e.contains("holds no password"), "{e}");
        let big = "x".repeat(usize::try_from(crypt::MAX_PASSWORD_FILE).expect("small") + 1);
        fs::write(&f, big).expect("write");
        let e = crypt::password_file(&f).expect_err("big");
        assert!(e.contains("longer than"), "{e}");
        let longest = "x".repeat(usize::try_from(crypt::MAX_PASSWORD_FILE).expect("small"));
        fs::write(&f, format!("{longest}\r\n")).expect("write");
        assert_eq!(
            crypt::password_file(&f).expect("longest").len(),
            longest.len()
        );
        fs::write(&f, format!("{longest}xxx")).expect("write");
        let e = crypt::password_file(&f).expect_err("over the read");
        assert!(e.contains("more than"), "{e}");
        for (text, why) in [
            (&b"\xEF\xBB\xBFpw\n"[..], "byte order mark"),
            (b"\xFF\xFEp\0w\0", "byte order mark"),
            (b"p\0w", "isn't UTF-8"),
            (b"p\xC3w", "isn't UTF-8"),
        ] {
            fs::write(&f, text).expect("write");
            let e = crypt::password_file(&f).expect_err(why);
            assert!(e.contains(why), "{e}");
        }
    }

    #[test]
    fn config_shows_each_setting_and_the_file() {
        let (code, out, _) = lysis(&["config", "--jobs", "3"]);
        assert_eq!(code, 0);
        assert!(out.starts_with("# config file: none"), "{out}");
        assert!(out.contains("jobs: 3 (command line)"), "{out}");
        let (code, _, err) = lysis(&["config", "--jobs", "0"]);
        assert_eq!(code, USAGE);
        assert!(err.contains("jobs"), "{err}");
        let d = tempfile::tempdir().expect("d");
        let f = d.path().join("c.yml");
        fs::write(&f, "jobs: 2\n").expect("write");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(d.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
            fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).expect("chmod");
        }
        let (code, out, err) = lysis(&["config", "--config", &p(&f)]);
        assert_eq!(code, 0, "{err}");
        assert!(
            out.starts_with(&format!("# config file: {}", p(&f))),
            "{out}"
        );
        let argv = ["lysis", "config"].map(OsString::from).to_vec();
        assert_eq!(run(argv, &NoEnv, &mut Broken, &mut Vec::new()), FAILED);
    }

    #[test]
    fn folders_in_process() {
        let d = tempfile::tempdir().expect("d");
        fs::create_dir_all(d.path().join("only/a")).expect("a");
        fs::create_dir_all(d.path().join("only/z")).expect("z");
        let dir = p(d.path());
        let arch = p(&d.path().join("out.lys"));
        let ok = |args: &[&str]| {
            let (code, o, e) = lysis(args);
            assert_eq!(code, 0, "{args:?}: {o}{e}");
            (o, e)
        };
        // An archive of folders alone.
        let (o, _) = ok(&fast(&[
            "create",
            "--no-config",
            "-C",
            &dir,
            "-o",
            &arch,
            "only",
        ]));
        assert!(o.contains("0 files, 3 folders"), "{o}");
        fs::write(d.path().join("only/m.txt"), b"m").expect("m");
        fs::write(d.path().join("top.txt"), b"t").expect("top");
        let (o, _) = ok(&fast(&[
            "append",
            "--no-config",
            "-C",
            &dir,
            &arch,
            "only",
            "top.txt",
        ]));
        assert!(o.contains("2 files, 3 folders"), "{o}");
        // Folders listed in order among the files, before and after them.
        let (o, _) = ok(&["list", "--no-config", &arch]);
        let names: Vec<&str> = o
            .lines()
            .map(|l| l.split('\t').next().unwrap_or(""))
            .collect();
        assert_eq!(
            names,
            ["only/", "only/a/", "only/m.txt", "only/z/", "top.txt"]
        );
        // A path at the top has no folder to keep.
        let (o, _) = ok(&["remove", "--no-config", "--keep-folder", &arch, "top.txt"]);
        assert!(o.contains("removed 1 path;"), "{o}");
        let (o, _) = ok(&[
            "remove",
            "--no-config",
            "--keep-folder",
            &arch,
            "only/m.txt",
            "only/a",
            "only/z/",
        ]);
        // "only" keeps the entry it has.
        assert!(o.contains("removed 3 paths;"), "{o}");
        let out = d.path().join("restored");
        let (o, _) = ok(&["extract", "--no-config", &arch, "-C", &p(&out)]);
        assert!(o.contains("extracted 0 files, 1 folder,"), "{o}");
        assert!(out.join("only").is_dir());
        // A root with nothing in it and no name of its own: nothing to do.
        let empty = d.path().join("empty");
        fs::create_dir(&empty).expect("empty");
        let x = p(&d.path().join("x.lys"));
        let (code, _, e) = lysis(&["create", "--no-config", "-C", &p(&empty), "-o", &x, "."]);
        assert_eq!(code, FAILED, "{e}");
        assert!(e.contains("nothing to archive"), "{e}");
    }

    #[cfg(unix)]
    #[test]
    fn links_in_process() {
        let d = tempfile::tempdir().expect("d");
        fs::create_dir_all(d.path().join("t/odd")).expect("odd");
        fs::write(d.path().join("t/a.txt"), b"alpha").expect("a");
        let link = |at: &str, to: &str| {
            std::os::unix::fs::symlink(to, d.path().join(at)).expect("link");
        };
        link("t/l", "a.txt");
        link("t/none", "nothing");
        link("t/bad", "a\\b");
        let dir = p(d.path());
        let arch = p(&d.path().join("out.lys"));
        let ok = |args: &[&str]| {
            let (code, o, e) = lysis(args);
            assert_eq!(code, 0, "{args:?}: {o}{e}");
            (o, e)
        };
        let (o, e) = ok(&fast(&[
            "create",
            "--no-config",
            "-C",
            &dir,
            "-o",
            &arch,
            "t",
        ]));
        assert!(
            o.contains("1 file, 1 empty folder, 2 links") || o.contains("2 links"),
            "{o}"
        );
        assert!(e.contains("t/none: the link leads to nothing"), "{e}");
        assert!(e.contains("skipped t/bad: bad link target"), "{e}");
        // An append that finds a link out of the archive in a folder keeps
        // the folder empty, or stops when that is an error.
        link("t/odd/out", "../../..");
        link("t/odd/loop", "loop");
        let before = fs::read(d.path().join("out.lys")).expect("read");
        let (code, _, e) = lysis(&fast(&[
            "append",
            "--no-config",
            "--outside-links",
            "error",
            "-C",
            &dir,
            &arch,
            "t",
        ]));
        assert_eq!(code, FAILED, "{e}");
        assert!(e.contains("outside-links is error"), "{e}");
        assert_eq!(fs::read(d.path().join("out.lys")).expect("read"), before);
        let (o, e) = ok(&fast(&["append", "--no-config", "-C", &dir, &arch, "t"]));
        assert!(
            e.contains("skipped t/odd/out: it points to a folder"),
            "{e}"
        );
        assert!(
            e.contains("skipped t/odd/loop: it goes through more than 40 links"),
            "{e}"
        );
        assert!(o.contains("removed"), "{o}");
        let (o, _) = ok(&["list", "--no-config", &arch]);
        assert!(o.contains("t/odd/\t0\tempty folder"), "{o}");
        assert!(o.contains("t/l -> a.txt\t0\tlink"), "{o}");
        let out = d.path().join("restored");
        let (o, _) = ok(&["extract", "--no-config", &arch, "-C", &p(&out)]);
        assert!(o.contains("2 links"), "{o}");
        // Links can be left out altogether.
        let none = d.path().join("none.lys");
        let (code, _, e) = lysis(&fast(&[
            "create",
            "--no-config",
            "--inside-links",
            "skip",
            "-C",
            &dir,
            "-o",
            &p(&none),
            "t/l",
        ]));
        assert_eq!(code, FAILED, "{e}");
        assert!(e.contains("nothing to archive"), "{e}");
        assert!(!none.exists());
    }
}
