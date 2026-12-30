//! The `lysis` command: it parses arguments and settings, calls the
//! `lysis` library and prints the results. No pipeline, codec or format
//! logic lives here ("Library first, thin CLI" in `docs/design.md`).
//!
//! Exit codes: 0 when the command did what it was asked, 1 when it
//! couldn't (a damaged archive, a file in the way, an I/O error), and 2 for
//! a problem with the command line or the config file.

#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

pub mod perm;
pub mod plugins;
pub mod settings;
pub mod values;

use std::ffi::OsString;
use std::fs::File;
use std::io::{BufReader, Write};
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use lysis::archive::{ArchiveReader, ArchiveWriter, Outcome, PrepOutcome};
use lysis::format::{StepId, TransformUse};
use lysis::steps::Role;
use lysis_plugin::error::escape;

use lysis::files::{self, ExtractOptions};

use crate::plugins::{DEV_BUILD, Plugins};
use crate::settings::{Env, SettingArgs, Settings};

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
        settings: SettingArgs,
    },
    /// List the files in an archive, with their sizes and codecs.
    List {
        /// The archive.
        archive: PathBuf,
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
        #[command(flatten)]
        settings: SettingArgs,
    },
    /// Check every manifest and every file in an archive.
    Verify {
        /// The archive.
        archive: PathBuf,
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
    match command {
        Command::Create {
            output,
            directory,
            paths,
            settings,
        } => create(&resolve(&settings)?, &output, &directory, &paths, out, err),
        Command::List { archive, settings } => list(&reading(&settings)?, &archive, out, err),
        Command::Extract {
            archive,
            directory,
            overwrite,
            paths,
            settings,
        } => {
            let opts = ExtractOptions { paths, overwrite };
            extract(&reading(&settings)?, &archive, &directory, &opts, out, err)
        }
        Command::Verify { archive, settings } => verify(&reading(&settings)?, &archive, out, err),
        Command::Config { settings } => show_config(&resolve(&settings)?, out),
    }
}

fn create(
    s: &Settings,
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
    if found.files.is_empty() {
        return Err(failed(
            "nothing to archive: no regular files under those paths",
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
    let written = write_archive(s, output, &found.files, prep);
    say_notes(&notes, err)?;
    let (size, report) = written?;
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
        "{}: {} files, {written} compressed{prepped}{chunks}, {} already in the archive; {bytes} bytes in, {size} bytes written",
        output.display(),
        report.files.len(),
        report.files.len() - written,
    )
    .map_err(failed)?;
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
    s: &Settings,
    output: &Path,
    files: &[files::SourceFile],
    prep: Option<Plugins>,
) -> Result<(u64, lysis::archive::Report), Stop> {
    let folder = match output.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let tmp = tempfile::NamedTempFile::new_in(folder)
        .map_err(|e| failed(format!("{}: {e}", folder.display())))?;
    let mut writer = ArchiveWriter::create(tmp, s.options()).map_err(failed)?;
    if let Some(p) = prep {
        writer.set_prep_plugins(Box::new(p));
    }
    for f in files {
        writer
            .add_file(&f.archive_path, &f.path, f.meta)
            .map_err(|e| failed(format!("{}: {e}", f.path.display())))?;
    }
    let (tmp, report) = writer.finish().map_err(failed)?;
    tmp.as_file().sync_all().map_err(failed)?;
    let size = tmp.as_file().metadata().map_err(failed)?.len();
    tmp.persist_noclobber(output)
        .map_err(|e| failed(format!("{}: {}", output.display(), e.error)))?;
    Ok((size, report))
}

fn open(s: &Settings, archive: &Path) -> Result<ArchiveReader<BufReader<File>>, Stop> {
    let file = File::open(archive).map_err(|e| failed(format!("{}: {e}", archive.display())))?;
    let mut r = ArchiveReader::open(BufReader::new(file), s.limits())
        .map_err(|e| failed(format!("{}: {e}", archive.display())))?;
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
fn reader(s: &Settings, archive: &Path) -> Result<(ArchiveReader<BufReader<File>>, Notes), Stop> {
    let mut r = open(s, archive)?;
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

fn list(s: &Settings, archive: &Path, out: &mut dyn Write, err: &mut dyn Write) -> Done {
    let mut r = open(s, archive)?;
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

/// List every entry, and gather in `needs` the plugin steps they use.
fn list_entries(
    r: &mut ArchiveReader<BufReader<File>>,
    plugins: &mut Option<Plugins>,
    needs: &mut Vec<TransformUse>,
    out: &mut dyn Write,
) -> Done {
    for entry in r.entries().to_vec() {
        let parts = r.parts(&entry).map_err(failed)?;
        let size: u64 = parts.iter().map(|p| p.decoded_size).sum();
        let size = r.content(&entry).map_or(size, |c| c.original_size);
        let steps = steps_of(r, &entry, plugins, needs)
            .map_err(|e| failed(format!("{}: {e}", entry.path)))?;
        writeln!(out, "{}\t{size}\t{steps}", entry.path).map_err(failed)?;
    }
    Ok(())
}

fn extract(
    s: &Settings,
    archive: &Path,
    dir: &Path,
    opts: &ExtractOptions,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Done {
    let (mut r, notes) = reader(s, archive)?;
    let report = r.extract_to(dir, opts).map_err(failed);
    say_notes(&notes, err)?;
    let report = report?;
    writeln!(
        out,
        "extracted {} files, {} bytes",
        report.files, report.bytes
    )
    .map_err(failed)
}

fn verify(s: &Settings, archive: &Path, out: &mut dyn Write, err: &mut dyn Write) -> Done {
    let (mut r, notes) = reader(s, archive)?;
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
            std::os::unix::fs::symlink("a.txt", d.path().join("in/link")).expect("link");
            let (code, _, err) = lysis(&["create", "-o", &p(&out), "-C", &p(d.path()), "in/link"]);
            assert_eq!(code, FAILED, "{err}");
            assert!(err.contains("nothing to archive"), "{err}");
            assert!(!out.exists());
            let (code, msg, err) =
                lysis(&fast(&["create", "-o", &p(&out), "-C", &p(d.path()), "in"]));
            assert_eq!(code, 0, "{err}");
            assert!(err.contains("skipped") && err.contains("symbolic"), "{err}");
            assert!(msg.contains("skipped 1 paths"), "{msg}");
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
        let (code, _, err) = lysis(&["list", "--max-manifest", "1KiB", &p(&out)]);
        assert_eq!(code, 0, "{err}");
        fs::write(&bad, b"not an archive").expect("write");
        let (code, _, _) = lysis(&["list", &p(&bad)]);
        assert_eq!(code, FAILED);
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
}
