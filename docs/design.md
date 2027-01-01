# Lysis: design (draft 2)

Lysis is an open experiment in lossless archiving, written in Rust. For each file it undoes compression that is already inside it, tries several compressors, keeps the smallest result and checks that the result restores to the exact original. It writes one archive file that can hold many files, in a DER-based format that stores identical content only once.

Status: design checked against current crate documentation on 2026-12-19. Scaffolding is up for review in <https://github.com/blytkerchan/rs-lysis> (no compression code yet). Licence: Apache-2.0.

## Bottom line

- The design holds up. Every piece exists as a Rust crate, and every licence is compatible with Apache-2.0, except cmix (GPL-3.0), which stays shelved and can only ever be called as a separate program.
- **OpenZL is the weak point for long-term archives, so it is a plugin** (Ronald, 2026-12-24: "it's experimental, so it would make sense to move out to a plugin"). It is pre-1.0 (v0.2.0 is the latest release), its own README says the API and compressed format are still subject to change, and the only promise is that release-tagged payloads stay decodable "for at least the next several years". The Rust bindings are third-party. So OpenZL is not built into Lysis: it is `lysis-openzl`, a Vlinder plugin signed like any other (`{ id-lysis-plugin 2 }`, its codec `{ id-lysis-plugin 2 1 1 }`), which also keeps its C++ build out of the main release. It is experimental: it only wins when it beats the best stable codec by at least 10% (configurable), and it can be excluded or left uninstalled. Every OpenZL blob's `transformsUsed` entry records the exact OpenZL version in its `impl`, as `lysis-openzl <version>; openzl <version>; <binding crate> <version>` (for example `lysis-openzl 0.1.0; openzl 0.3.0; openzl-sys 0.3.0`). The plugin takes the OpenZL version from the linked library at run time, not from its own metadata, and refuses to encode with a build that reports none; a change in OpenZL's format that the plugin can see is a new format version. A reader doesn't reject a blob over its OpenZL version (Ronald, 2026-12-20): the payload digest already checks the compressed bytes and the blob key checks the decoded ones. So a reader decodes with the installed plugin that reads that format version, and names the recorded version only when it can't reconstitute the original data, that is when decoding fails or the decoded bytes don't match the blob key. A reader without the plugin says it needs `lysis-openzl` and the recorded version. The recorded version is there so a restore years later knows exactly which decoder to find. After appends written by different builds, one archive can need several OpenZL versions, and `lysis list` and `lysis verify` report each one. The `impl` string is never used to find, download or run a decoder. Lysis can't require the decoder itself to travel with the archive unless the archive were self-extracting (Ronald, 2026-12-20); keeping a release next to an archive stays advice (see "Building for long-term restore").
- **Already-compressed media gains almost nothing.** Video, audio and JPEG shrink by a few percent at most; the gains are in text, structured data, PDFs and Office files. Deduplication in the format, of whole files and of blocks within files, helps wherever the same content appears more than once.
- preflate-rs's lower-level API hands back its uncompressed output and corrections, so Lysis can try its own compressors on them, with its own stream scanner (checked 2026-12-24). It depends on the LGPL-3.0 `cabac` crate, so it comes in as a plugin (see "Plugins").
- Optional encryption (new, for review): a random content key per epoch, wrapped by recipient slots that use Ronald's PQ/T hybrid protocol KEM with a Lysis label, a 256-bit salt and a 32-octet output, and by Argon2id password slots. Every algorithm is chosen by OID. A few points in the KEM paper need settling first; see "Encryption".
- Format decisions (Ronald, 2026-12-19): the archive is a sequence of DER records, so it streams and can be appended to; and the format version is a field in the header, so the format's object identifier never changes.

## Library first, thin CLI

All behaviour lives in the `lysis` library crate, with a public API that other software can embed. The `lysis` command is a separate `lysis-cli` crate that only parses arguments, calls the library and prints results. No pipeline, codec or format logic goes in the CLI.

Planned library API (shape, not final names):

- `ArchiveWriter::create(sink: impl Write, opts: Options)`, then `add_file(path, reader, metadata)` for each file, then `finish() -> Report`.
- `ArchiveReader::open(source: impl Read + Seek, limits: ReaderLimits)` (the resource limits a reader applies to untrusted archives; see "Configurable values"), with `entries()`, `extract(entry, sink)`, `extract_all(dir)` and `verify() -> Report`.
- `Options`:
  - `exclude_codecs: BTreeSet<CodecId>`: codecs never tried. Empty by default.
  - `hash: HashAlgorithm`: the hash for the content and blob digests the call writes (dedup keys, payload digests). SHA-2-256 (default), SHA-2-384, SHA-2-512, SHA-3-256, SHA-3-384 or SHA-3-512, the same set as the KEM. Recorded in the header's `digestAlgorithm` (left out when SHA-2-256), and every `Digest` names its own algorithm. The library takes the hash per call, so a library user can mix them; one hash per run is a CLI rule (see "One hash" below).
  - `experimental_margin: Percent`: how much smaller an experimental codec must be to win. Default 10%. See "Picking the winner".
  - `chunking: Chunking { enabled, threshold, min, avg, max }`: block-level deduplication, on by default, see "Deduplication".
  - `incompressible: Incompressible { enabled, sample, threshold }`: the short-circuit for already-compressed media. Defaults: on, a 4 MiB sample, 1%.
  - `codec_settings`: zstd level (19), the `--ultra` level (22), the largest zstd window the writer uses (2^27 by default; 2^30 at most, a writer policy), the xz preset (9, extreme), and how many candidates run at once (the number of cores).
  - `segment_size`: plaintext octets per sealed segment, 1 MiB by default, 4 KiB to 16 MiB as the format allows.
- `Report` holds sizes, the winning codec per file, dedup hits, prep steps and timings.
- Codecs and prep steps sit behind traits (`Codec`, `Prep`). Each codec declares whether it is stable or experimental. Each also sits behind a Cargo feature, so an embedder can leave out a codec or add one without forking. OpenZL is a plugin, not a built-in (see "Plugins").

Planned CLI (thin, one flag per option):

- `lysis create -o out.lys <paths...>`, `lysis list <archive>`, `lysis extract <archive> [-C dir] [paths...]`, `lysis verify <archive>`, `lysis --version`.
- `lysis rename <archive> OLD NEW` (Ronald, 2026-12-24, on the call; in the code from step 9b) renames a file, or a folder with everything under it, empty-folder entries included.
  - It is an append whose delta manifest removes the old paths and adds the new ones, pointing at the same contents and blobs, so nothing is decompressed or compressed again and the archive grows only by that small manifest.
  - `NEW` follows the usual path rules, and the result must pass the same checks a writer's manifest does: Lysis refuses a `NEW` that already exists, a rename of a folder into itself, and a result that would collide on extract (a file under a file's path, which the writer refuses too, or, when rename runs on Windows or macOS, two names that differ only by case). Windows' name rules apply only when rename runs on Windows, where a `NEW` that Windows can't create is refused, since that is the case rename is mostly for.
  - It is signed like any other append: `--sign` as for `create` and `append`, and once an archive is signed, a rename must be signed as well.
  - On an encrypted archive it needs a recipient key or password that opens the current epoch, because the manifest is sealed and its paths and keyed digests can only be read and rewritten with that epoch's content key; the new manifest is sealed in the same epoch. With only an encapsulation key there is nothing it can read, so it is refused.
- `lysis remove <archive> PATH...` (in the code from step 9b) removes files, or folders with everything under them. Like rename, it is an append, whose delta manifest lists those paths in `removed` (a folder as every path under it), signed like any other append and, on an encrypted archive, needing a key that opens the current epoch. If removing a folder's last file leaves a folder the user named only as a parent, that folder is dropped too; `--keep-folder` keeps it, adding a folder entry where there is none.
  - **Removing doesn't erase.** The removed files' blobs stay in the file, readable by anyone who can read the archive, through the earlier manifests in the chain. `remove` says so each time, and the docs say that the way to get rid of the data is `lysis compact`, which writes a new archive with only the live blobs, then deleting the old file.
- In the code (2026-12-31, step 9b): `lysis append ARCHIVE [-C dir] PATH... [--mirror]`, `lysis rename ARCHIVE OLD NEW` and `lysis remove ARCHIVE PATH...`, each one append, opened with the same password flags as `list`. `append` adds what is new or changed under the paths; with `--mirror` it first removes, under those paths, every file the archive holds that is no longer on disk (Ronald, 2026-12-30), so a nightly backup records deletions. It never adds the archive to itself, by any name that reaches the same file. `--mirror` removes only what is gone: an archived path that is still on disk but wasn't collected (a link, a name the format refuses) stays, and each removed path is named on standard error. Each of the three takes an exclusive lock on the archive first, so a second writer is refused while one runs, and a failed one cuts the file back to where it began, so it reads as before; one that is killed or loses power isn't cut back yet. `remove`, `--mirror` and `rename` say each time that the old names and the data are still in the archive file, and `list --history` shows them. `rename` refuses a `NEW` that exists, a folder into itself and a file that would also be a folder; on Windows and macOS it also refuses moving a name onto one that differs only by case, and on Windows a name Windows can't create, as extract there would, checking only the paths it moves so that names that already collide can be fixed one at a time; elsewhere case is left to extract on the system that folds it. Overlapping paths given to `remove` are removed once. The library has `ContainerWriter::remove_tree` and `rename`, the same on `ArchiveWriter`, and `ArchiveWriter::append_decrypting`. `extract --as OLD=NEW` (repeatable) extracts a file or folder under another name through every destination check, leaving the archive as it is; two `--as` that both rename one file are refused. `--keep-folder` came with step 9c. Not yet: signing (step 7); prep plugins in `append` (`--plugin` stays with `create`); and a `--mirror` that records a root that is gone altogether (today that is an error, as for `create`).
- In the code (2026-12-24):
  - `create` takes `-C dir` to read the paths relative to `dir`, as tar does. It writes the archive to a temp file beside it and moves it into place only once it has been read back. It never replaces an existing archive. The paths must be relative and stay inside the current folder (or `-C`).
  - Folders are walked in name order. Devices, sockets and names the format refuses (not NFC, for example) are skipped, and each one is named on stderr. Empty folders are kept (Ronald, 2026-12-24, on the call; in the code from step 9c), and from step 9f2 every folder is (Ronald, 2027-01-01: "When storing attributes, folders will need to be stored", and "Option 1", every folder an entry): each folder collect walks gets an entry in the manifest's `folders`, with its metadata, so extract gives back the same tree with each folder's times, owner, mode and attributes. A folder is empty when no entry lies under it, so one whose only contents were skipped (a device, or a link left out, say) is an empty folder. A folder with something under it and nothing left to record of it (with `record-metadata: none`) isn't listed, since the entries under it make it anyway.
  - **Folder entries** follow the file path rules (relative, `/`-separated, NFC, no `..`), are sorted by path with no duplicates, and carry the folder's modification time, mode and metadata when recorded. An entry is refused if it lies under a file or a link; since step 9f2 anything may lie under it. The collision checks on extract (a file or link against a path under it always, case-folding on macOS and Windows) cover them as they cover files.
  - **On extract** an empty folder is created the same way as the folders on a file's path: no symbolic link is followed, the mode is masked to 0o755, an existing folder is accepted, and an existing file is a collision. `--paths` selects empty folders by the same matching as files.
  - **On append** a delta lists again only a folder whose metadata changed, as for a file: a folder's modification time changes whenever its contents do, so a busy folder is listed again, at a few dozen octets. `lysis remove` takes away a folder entry the removal leaves with nothing under it, as before every folder had an entry, unless `--keep-folder`, which also adds an entry for a folder that has none.
  - **Step 9f2 (2027-01-01)**: `emptyFolders [5]` became `folders [5]`, at the same tag, as no release had shipped. The leaf rule went: a folder entry may have anything under it, and a file or a link still may not. Adding a file in a folder leaves the folder's entry, and a rename moves a folder entry with its tree. Extract makes every folder as it stages files, and sets their metadata last, once every file and link is in place, deepest first, so a read-only mode or a restrictive access list can't stop the rest and nothing moved in later changes a folder's time. Each folder is opened again then without following a link, and is taken for the one it made only if it is the same folder: on Unix the same device and inode, recorded when it was made, and owned by the user lysis runs as; on Windows the same volume and file id, not a reparse point. So another folder moved onto its name, even another of the extract's own, gets nothing. A folder's Windows descriptor is set exactly as recorded (`SetKernelObjectSecurity`), its inherited entries included, so nothing spreads to the files in it, whose own descriptors stay theirs. Only a folder the extract made gets metadata, as before. Extended attributes now go on before the mode, on folders and files alike, so a read-only mode can't stop them. On Windows each folder on the way is still checked by path before it is opened; opening each relative to its parent would close the last gap and is in the backlog with the same change for moving files into place. With `--paths`, the folders on the way to what lands, after any rename, get theirs too. `lysis list` shows every folder as `path/`, "folder" or "empty folder", the summaries count folders, and `lysis remove` counts and names the folders it drops.
  - In the code (2026-12-31, step 9c; step 9f2, above, replaced its leaf rules and `keep_folder`'s): `FolderEntry` in `emptyFolders [5]`, with the folder's modification time and mode when recorded (`meta` comes with step 9e). A delta may list a path as a file or as a folder, not both; either one takes the place of whatever had that path, so a folder that became a file on disk (or the other way round) is a replacement, not a removal, and `removed` may name either kind. After each delta the reader checks every path the delta adds or replaces: no file or entry under an empty folder, no entry under a file. The writer keeps the same rules as it goes: `add_folder` refuses a path with anything under it or a file above it, a file added inside an empty folder takes that folder's entry away, and `remove`, `remove_tree` and `rename` take and move entries as they do files (a rename also takes away an entry where the new path goes in). `keep_folder` adds an entry only when nothing is under the path, which is what `lysis append` uses for each folder it found empty on disk, so a folder that still holds archived files (without `--mirror`) gets no entry. Collect keeps a folder with nothing collected under it; one that is the root given as `.` has no name and is not kept. Extract makes each empty folder after staging the files and before moving any into place, checks it first like a file's destination (a folder already there is fine, a file or a link in its place is refused, and on Windows a name Windows refuses), and sets the time and the mode masked to 0o755 only on a folder it made. `lysis list` prints an empty folder as its path with a final `/`, size 0 and "empty folder", in path order among the files; `create`, `append`, `remove` and `extract` count empty folders in their summaries; `remove --keep-folder` adds an entry for the folder each removed path was in, when nothing is left in it. The summaries of `remove` and `rename` now count paths, not files, since a path may be an empty folder. After the Opus reviews (2026-12-31): the reader refuses a file over an empty-folder entry that an older delta left, not only one in the same delta; `remove` takes its paths in order, so a folder given after a path in it is no error, and `--keep-folder` never keeps a folder that was itself given, or one under it; `append --mirror` also removes a path that is gone because a folder on its way is now a file, and a file that is now a folder with something collected in it, so a path that changed kind on disk is replaced; `rename` checks names that fold to one another against empty folders too; and extract sets the time and the mode only on a folder that is still its own after it made it (on Unix owned by the user lysis runs as, on Windows not a reparse point, opened without following one). Not yet: reader limits on the number of entries and on path depth (an empty-folder entry costs only a few octets of DER, so `max-manifest` bounds them more loosely than it bounds files), proposed as configurable limits.
  - **Symbolic links** (Ronald, 2026-12-24, on the call: links inside the tree are captured, links that go outside it are never followed). In the code from step 9d: see its "In the code" bullet below.
    - A link inside the tree is stored as a link, never followed: the manifest's `links` gets a `LinkEntry` with its path and its target text, and extract creates the same link. Following it would store the same data twice, and could loop.
    - "Inside" is decided by resolving the target the way the operating system would, but against the archive's own entries rather than the disk: from the link's own folder, component by component, through any link already in the tree, up to `max-link-hops` links (default 40, as Linux), and `..` that would rise above the archive root counts as outside. An absolute target is always outside. A target that resolves inside but names nothing in the tree (a dangling link) is stored, with a warning.
    - A link that resolves outside the tree is followed by default (Ronald, 2026-12-31): the file it points to is stored at the link's path as a plain file, and named on stderr as copied, with its target; the summary counts the copies. A link leads out on its own when its target is absolute or has more `..` before its first name than folders above the link; any other link that leads out goes through one of those, so it stays a link and leads to the copy. Only a regular file is copied: a link out of the tree to a folder, to nothing, to a pipe or a device, to another computer (`//host/...`, never followed), under `/proc`, `/sys` or `/dev` on Linux, or to the archive being appended to, is skipped and named. The file is opened once, without waiting on a pipe, checked to be a regular file on that open, and read no further than its size then, so a file swapped in after the check can't stall or swell the run; one that can't be opened is skipped and named. `inside-links: skip` leaves links inside the tree out, not those out of it. `outside-links: copy | skip | error` (config key and flag) sets it, and `--no-follow-links` is `--outside-links skip`. No setting stores a link that points out of the tree, so an archive never holds one. A link inside the tree stays a link (`inside-links` below).
    - `inside-links: store | skip` (default `store`) lets a run leave links out.
    - A link's path follows the file path rules, and no file, empty folder or other link may lie under a link's path, so writing a file can never pass through a link. It records no mode (links have none that matters), but may record its modification time.
    - **On extract** each link is checked again, because the archive may be hostile: its target must resolve inside the extract root through the archive's own entries, by the same rule, or the archive is refused before anything is written. Links are created after every file, and never over anything that exists unless `--overwrite`, which replaces the link itself and never writes through it; extract already opens every folder on the way without following links. On Windows, where creating a link may need Developer Mode or a privilege, a link that can't be created is an error that names it, and `--links skip` extracts the rest.
    - **On append, rename and remove** a link is an entry like a file: a delta adds, replaces or removes it by path. Renaming a link keeps its target text; renaming a folder moves the links under it. Either way the result is checked again, and a rename that would make any link resolve outside the tree is refused.
    - In the code (2026-12-31, step 9d): `LinkEntry {path, target, modified, meta}` in `links [8]` (`meta`, its times and owner, from step 9e), and `removed` may name a link. A target holds 1 to 4096 octets, is relative, `/`-separated with no empty component, has no backslash, colon or control character and is in NFC; `.` is allowed anywhere, and `..` only before the first name. So a target climbs only from its link's own folder and then goes down, and whether it stays inside depends on nothing but that folder: on any system, whether or not it folds case or knows short names, and whether it applies `..` to the text (as Windows does) or after following links (as POSIX does). A `..` after a name would let a name that the archive reads as a plain folder, but a case-folding disk reads as a link, climb back out. It also means that removing a link never makes another one lead out: it leaves the others dangling at worst. One delta may not list a path as two kinds; a file, an empty folder or a link takes the place of whatever had its path. After each delta the reader checks that nothing lies under a link and that no link lies under a file or an empty folder; once the whole chain is applied it resolves every link (`lysis::links::Resolver`, over a `PathTree` of the paths), because a later delta can rename one, and refuses the archive if one leads above the root or through more than `max-link-hops` links (a new reader limit: 40 by default, 1 to 255; a loop counts as too many). Each link is resolved once and remembered as a node of the tree with, for a link that dangles, offsets into the targets for the names past it, never as a path, so the work and the memory are linear in the paths and the targets however long the chains. The writer keeps the same rules: `add_link` refuses a path with anything under it or a file or link above it; `remove` and `remove_tree` take links away, and `rename` moves them and refuses a move that would make a link lead out, leaving the archive as it was; `finish` refuses an archive with a link that leads out; `drop_bad_links` takes away the links that do, for a run that leaves them out; the writer uses `Options::max_link_hops` (at most the reader's default, so a default reader opens what is written; the CLI passes its `max-link-hops`); `link_problems` and `dangling_links` say which links lead out or to nothing. Collect reads each link's target without following it (`/` between components on Windows, so a drive or root still reads as absolute) and records the folder it was in. `create` and `append` add the links found when `inside-links` is `store`, the default; a link with an absolute target, or that the writer finds leads out, is stored as a copy of the file it points to (followed on disk) when `outside-links` is `copy`, the default, and otherwise, like one that goes through too many links, is skipped and named on standard error, or stops the run when `outside-links` is `error` (an append is then cut back, and `create` leaves no file); a target the format can't hold is skipped and named; a dangling link is kept with a note; a link that the archive held before an append and that now leads out is removed and named; a folder whose only entry was a link left out (by `inside-links: skip` too) is kept as an empty folder; and a `create` left with nothing once links are left out fails with "nothing to archive". `append --mirror` also removes a path when a folder on its way is now a file or a link, which it never follows, and what the archive holds at a path whose link on disk is now left out. Extract checks each link again as it will land, after `--paths` and `--as` (a rename moves a link but not its target text), so an archive with a link that would lead out of the extract root is refused before anything is written; a link whose target goes, past the paths the extract makes, through a link already on disk is refused too, since that link isn't the archive's (the walk stops at the first name that isn't there); on Windows a target with a name Windows reads as a device is refused, and one link is made and removed in the root before any file moves into place, so a Windows that refuses links leaves nothing behind; it checks each link's destination like a file's; and it makes the links after every file has moved into place: on Unix with `symlinkat` relative to the folder opened without following links, under a name of its own with its time set there, then renamed into place (replacing nothing without `--overwrite`; with it, a link or a file, never a folder, and never writing through a link); on Windows as a file or folder link, by what its target is in the archive, with an error that names it and points to `--links skip` when Windows refuses. `extract --links skip` makes none. `list` prints a link as `path -> target`, size 0 and "link", in path order; `create`, `append` and `extract` count links in their summaries.
  - **Metadata, for a faithful restore** (Ronald, 2026-12-24, on the call: delta manifests make Lysis a versioned backup, "let's make sure that it does keep the metadata it would need"). Each entry (file, empty folder or link) can carry an optional `meta [0] EntryMetadata`, beside the file's and folder's modification time and mode, so an archive stays portable: a field a system can't record is left out, and one a system can't restore is skipped. Times, ownership, modes and Windows attributes are in the code from step 9e, extended attributes, ACLs and Windows security descriptors from step 9f, hard links from step 9g.
    - **Times:** modification, access, creation (birth) and change time, each a `GeneralizedTime` with a fraction of a second down to the nanosecond (`lysis-der`'s `Time`), by DER's rules: `Z`, one to nine fraction digits, no trailing zero, no fraction at all for a whole second. A reader refuses any other form. The modification time uses it too. The change time (ctime) is recorded but never restored, because no system lets a program set it; the creation time is restored only on Windows, the only system that lets a program set it.
    - **Ownership:** owner and group, each a `Principal` of a numeric id and, when the system knows it, a name (at most 256 octets, no control characters). On Unix the names come from `/etc/passwd` and `/etc/group`, read once per run: the static musl build's own lookups read the same two files, so names only a directory service knows aren't found, and the id still is. On Windows the owner lives in the security descriptor (`winSecurity`, below).
    - **Permissions:** the full mode (`mode & 0o7777`), set-id and sticky bits included; a reader refuses a mode past 12 bits. On Windows, the file attributes a program can set: read-only, hidden, system and archive (0x27); a reader refuses others.
    - **Extended attributes** (name and value), and **ACLs** (in the code from step 9f): POSIX ACLs travel as their extended attributes (`system.posix_acl_access`, `system.posix_acl_default`, with their numeric ids as they are); a Windows security descriptor as its self-relative binary form, with the owner, group and access list (DACL) but no audit list (SACL), since reading one needs a privilege a backup rarely has; a macOS ACL is out of scope until there is a macOS build. On Linux, collect opens each regular file once, never through a link (`O_NOFOLLOW`), and takes its mode, owner, times and attributes (`flistxattr`, `fgetxattr`) from that one open file, with its device and inode; the writer refuses content from a file with any other device and inode. So a file, or a folder above it, swapped after the walk looked can't lend its entry another file's owner, set-id bits or file capability. A folder or link is read through `llistxattr` and `lgetxattr`, which never follow a link. A file system without attributes records none, and an attribute that can't be read for another reason is left out with the run's note, so a backup never loses an access list unnoticed. On Windows, it reads the descriptor of a file or folder through `lysis-winacl`, opening it as a reparse point, never through it; a link gets none, and a volume without access lists (FAT, exFAT) records none. POSIX ACL entries keep their numeric ids, and the descriptor holds the owner's SID, so `record-metadata` without `owner` still records who owns a file in them: leave out `xattrs` and `win-security` too for an archive meant to be shared. Every folder is an entry from step 9f2, so a folder with files under it keeps its metadata too, its default ACL included. Reader limits `max-xattr-size` (per value and per descriptor, default 64 KiB, ceiling 64 MiB) and `max-xattrs` (per entry, default 1,024, ceiling 65,536) bound them, and they count toward `max-manifest`. A reader refuses an empty list, names out of order or repeated, a name that is empty, over 255 octets or holds a NUL or other control character (it would reach a terminal in a note), a descriptor on a link, and a descriptor that isn't revision 1 and self-relative, lacks an owner, a group or an access list, has a null access list (Windows reads either as letting anyone do anything), has an audit list, or has a part (owner, group, access list, entry, SID) that runs outside its octets or an entry other than allowed or denied. `lysis_winacl::winsd` checks that in plain Rust, so a reader on any system refuses it before Windows sees it, and `set_security` runs the same check again, so no bytes reach Windows unchecked. The writer leaves out, with the run's note, an attribute whose name isn't UTF-8, anything a default reader would refuse, and attributes past its own `max-xattr-size` and `max-xattrs` (the reader's settings, capped at their defaults, as `max-link-hops` is).
    - **Hard links** (step 9g; Ronald, 2027-01-01, on a call): files that were one file on disk share a `linkGroup` number, from 1 up, and extract makes every later name of a group a hard link to the first, unless `--no-hard-links`. Their data is stored once either way, through deduplication. A later name is read only to check it is still its first name's file, and is recorded with the first name's time, mode and metadata, as the names of one file share them, so a file that changes while collect reads its names apart can't leave a group the reader refuses; a later name whose bytes differ is recorded as a plain file. The writer also checks every group before it writes a manifest, so it never leaves what its reader would refuse. Collect groups a regular file with more than one link by its device and inode on Unix, or its volume serial number and 128-bit file id on Windows (the 64-bit index isn't unique on ReFS), and only names it collects: a file whose other names are outside what is collected is a plain file. The archive holds no disk identity, so nothing about the source machine leaks: a group is only a number inside the archive. So an append can't add a name to an old group: an append that lists a group lists every name of it that it finds, with a new number, one more than any the archive as it stands uses, and an archive that already uses the largest number is refused; one that finds the group with the same names as the archive holds it keeps its number, and leaves it out as it leaves out any file that didn't change. A renamed name keeps its group, and removing a name leaves the others; a group left with one name extracts as a plain file. The reader checks every group of the chain as it stands: each file of a group must name the same content, with the same time, mode and lasting metadata, or the archive is refused, and a group number of 0 is refused. Extract stages the first name of each group it extracts as any file, with its metadata, and each later name as a hard link to that temp file, made relative to the folders it walked and never through a link (by path on Windows), and checked to be the same file as the temp file made (its device and inode, or volume and file id, recorded when it was made) before it moves into place. On Windows, security descriptors are applied once every name is in place, so a list can't stop a later name's move. An archive can make names it extracts share one file, so that a change through one shows in the others; `--no-hard-links` makes copies for an archive that isn't trusted that far. Where a link can't be made (another file system, FAT, a link limit, no permission) that name gets a copy, and one note counts them. With `--paths` or `--as`, only the names picked are linked, under their new names. `--no-hard-links` records every name as a plain file on create, and makes copies on extract; the config file's `hard-links: false` does both, and `--hard-links` overrides it. `lysis list` shows each later name as "hard link to" its group's first name.
    - **What the writer records** is a setting, `record-metadata` (config and flag; in the config a list or one name): it lists `times`, `owner` (the ids), `names`, `mode`, `win-attributes`, `xattrs` and `win-security`, or `none`, and the default is all of them, as a backup wants. Leaving names, extended attributes or ACLs out is the choice for an archive meant to be shared, because they can say more about the machine than the files do; the access and change times show when files were used, too. `names` is apart from `owner`, so an archive for sharing can keep the ids and drop the names, or the other way round. Metadata with nothing left in it isn't written, and a reader refuses an empty `EntryMetadata`. A time other than the modification time, or a name, that the format can't hold (a time before 1970, a name over 256 octets or with a control character) is left out, and the run goes on with one note that counts them and names the first, so one odd file can't stop a backup; a modification time the format can't hold still fails the run, as before.
    - **Deltas.** An append compares each entry with what the archive already lists, leaving out the access and change times: reading a file to hash it moves its access time, and its change time moves with its link count, so comparing them would list every entry again on every append. An entry whose only change is one of those keeps its older times.
    - **Forward compatibility.** A 9e reader's `EntryMetadata` has no field for tags 6 and 7, so it refuses an archive that uses them with a DER error. No reader from before 9f was released, so 9f adds no version gate for them.
    - **What extract restores** is a setting too, `restore-metadata`, listing `times`, `mode` and `win-attributes` (or `none`), all three by default: the modification and access times, all nine permission bits (Ronald, 2026-12-31: "All nine bits"), and the Windows attributes on Windows. As tar does, the bits are set exactly when running as root, and less the user's umask otherwise; `--same-permissions` (`same-permissions: true`) sets them exactly for anyone, and `--no-same-permissions` applies the umask even as root, so a user who extracts someone else's archive doesn't get files others can write unless they ask. A file the archive records no mode for gets 0o666 less the umask, as a new file does. The set-id and sticky bits come back only with `--preserve-setid` (or `preserve-setid: true`, which `--no-preserve-setid` overrides), and a set-id bit only for an entry that ends up owned by its recorded owner (set-uid) or group (set-gid): an archive's set-uid file never becomes set-uid for whoever runs the extract, root included, and each one left off is counted in a note. Ownership comes back when running as root or with `--same-owner` (`same-owner: true`), and `--no-same-owner` leaves it alone even as root; an owner is found by name first and then by id (`owner-by: name`), or by id alone (`owner-by: id`). Extract sets the owner first, since a change of owner clears the set-id bits, then the mode, the times and last the Windows attributes, since read-only would stop the rest; a folder gets them only when this extract made it, and a link gets its times and owner (and on Windows its attributes), never through it. A link's owner is set by its name, so only in a folder no one else can add, remove or rename names in (this user's, and not writable by others, or with the sticky bit): elsewhere another user could swap the name for a hard link to a file, and the owner change would land there. On Windows, `--overwrite` takes the read-only attribute off a file before replacing it. What can't be set back is told once per run, not once per entry: owner and group names this system doesn't know (each name counted once; their ids are used instead), owners the system won't let this user set, and set-id bits left off. An id of 4294967295 or more is refused by the reader, as `chown` reads it as "leave it as it is". Extended attributes come back by `--xattrs` (config `xattrs`): `user` (the default) sets back the `user.` namespace only, `all` the others too (`security.`, `trusted.`, `system.`, which hold ACLs, SELinux labels and file capabilities), and `none` none. They are set on the open temp file after the owner and mode and before the times, on a folder this extract made too, but never on a link, whose attributes would have to be set by name. With `all`, three kinds get a rule of their own (`lysis::xattrs::Kind`). An access list (`system.posix_acl_access`, `_default`, and any other `system.` attribute, such as an NFSv4 one) sets the permission bits too, so it comes back only when they are set exactly (as root, or with `--same-permissions`), or it would undo the umask; its named entries are numeric ids, and mean whoever has that id here. An SELinux label comes back with `all` as `tar --selinux` brings it back; a label of an entry-point type changes a program's domain when it runs, so `all` is for an archive as trusted as the system it lands on. An attribute that can grant privileges (a file capability, `trusted.`, and any `security.` or `system.` one but the SELinux label and the access lists) comes back only with `--preserve-setid`, and only on a regular file that ends up owned by its recorded owner, as a set-uid bit does (Ronald, 2027-01-01, for file capabilities: "Like set-id bits"; the rest are held to it too, since SMACK and overlay file systems read some of them as privileges). A capability gives root's powers whoever owns the file, so `--preserve-setid` as root trusts the archive with root. An overlay file system's own attributes (`user.overlay.`, `trusted.overlay.`) never come back: they can point a layer at other files. Each kind left off, and each attribute the system refuses, is counted in one note, the name shown escaped. On Windows the security descriptor is applied only with `--same-owner` (decided 2026-12-30), and only once its entry is in place: a file's right after it moves, on the handle still open from staging, and a folder's after every file and link, shallowest first, so an access list that keeps the extracting user out can't stop the extract or leave temp files behind, and no more handles stay open than folders with a descriptor. It is set on the open file, opened again for the rights it needs and never through a link, with its owner, group and access list, the access list protected from inheritance or not as recorded, so inherited entries come from the new parent. Extract enables the restore privilege for each descriptor where the user holds it, so an administrator can give any owner, and puts it back as it was after. When Windows refuses the owner or group, or won't open the file to change its owner, the access list is set without them and the owner counted with the others. Hard links are made always, unless `--no-hard-links` (see above).
    - **Growth.** A backup that appends forever only grows; the planned `lysis compact` (see "Appending") is how old versions are let go.
  - `extract` checks every destination before writing anything. It refuses two entries that would land on one file (a file `a` and a file `a/b`, and on macOS and Windows names that differ only in case), a file that exists (unless `--overwrite`), a folder on the way that is a symbolic link or a file, and, on Windows, names Windows can't create (`CON`, `COM¹`, `a?b`, a trailing dot or space).
  - **Windows names are only Windows' problem** (Ronald, 2026-12-24, on the call). The format and the writer accept such names on every system, and readers elsewhere extract them as they are. Only extract on Windows refuses one, and its error names the path and says how to get past it: `lysis rename` in the archive, or a new name for this extract only. That second way is `extract --as OLD=NEW` (repeatable, in the code from step 9b): it extracts `OLD` under `NEW` without changing the archive, so it works on an archive the user can't or doesn't want to write to, and `NEW` goes through every destination check, Windows' included.
  - Then it decodes every file into a temp file beside its destination and checks it. Only when all of them pass does any move into place, so a damaged archive leaves nothing behind: the temp files and the folders the extract made are removed.
  - On Unix the folders are opened one at a time from the destination with `O_NOFOLLOW`, and the temp files are made and renamed relative to those handles, so another user who can write in the destination can't redirect a file through a symbolic link while the extract runs. On Windows the walk is by path, checked again just before each move. A rename without `--overwrite` never replaces a file that appeared in the meantime.
  - Each file gets back what `restore-metadata` asks for, as the metadata item above says: by default its times and all nine permission bits, the set-id and sticky bits only with `--preserve-setid`.
  - `list` prints one line per file: path, size and codec, separated by tabs, with `+` between the codecs of a file in several parts. It decodes nothing.
- `--exclude-codec <name>`, repeatable, for example `--exclude-codec openzl`.
- `--experimental-margin <percent>`, default `10`.
- `--hash sha2-256|sha2-384|sha2-512|sha3-256|sha3-384|sha3-512`, default `sha2-256`. Only `create` takes it; adding to an existing archive uses the hash in its header.
- `--no-chunking`, `--chunk-threshold <size>`, `--chunk-min <size>`, `--chunk-avg <size>`, `--chunk-max <size>` (sizes take KiB/MiB suffixes).

### CLI configuration file

Decided by Ronald (2026-12-19): the CLI takes a YAML config file, and each layer overrides the one before it.

- **Precedence.** Built-in defaults, then the config file, then command-line arguments. Each setting comes from the highest layer that sets it. A list setting (`exclude-codec`, `recipient`) set in a higher layer replaces the lower one instead of adding to it, so the command line can always state exactly what a run uses.
- **Where the file is.** The first of these that applies:
  1. `--config <file>`.
  2. `LYSIS_CONFIG=<file>`.
  3. `LYSIS_HOME=<dir>`, read as `<dir>/config.yml`. `LYSIS_HOME` is also where later per-user files (such as key files) would go.
  4. `~/.lysis/config.yml` (on Windows, `%USERPROFILE%\.lysis\config.yml`).

  A file named by `--config` or `LYSIS_CONFIG` must exist. The default file may be missing, in which case only defaults and arguments apply. `--no-config` skips the file entirely, for scripts that must not depend on a user's settings.
- **Format.** Keys use the long flag names, so the file and the command line read the same:

  ```yaml
  hash: sha2-256
  exclude-codec: [openzl]
  experimental-margin: 10
  chunking:
    enabled: true
    threshold: 4MiB
    min: 256KiB
    avg: 1MiB
    max: 4MiB
  incompressible-sample: 4MiB
  incompressible-threshold: 1%
  zstd-level: 19
  zstd-ultra-level: 22
  zstd-window-log-max: 27
  xz-preset: 9e
  xz-dict-max: 64MiB
  jobs: 8
  segment-size: 1MiB
  # Reader limits can only be tightened here; see "Configurable values".
  max-manifest: 256MiB
  aead: aes-256-gcm-siv
  argon2-profile: rfc9106-high-memory
  recipient: [~/.lysis/backup.lyspub]
  ```

- **Configurable values** (Ronald, 2026-12-20: "I don't like hard-coded values"). Every tunable the writer or reader uses is a setting with a built-in default, with a config key and a long flag of the same name, and `lysis config` shows where each came from.
  - **Writer choices:** `hash`, `exclude-codec`, `experimental-margin` (10%), the chunking sizes (4 MiB, 256 KiB, 1 MiB, 4 MiB), `incompressible-check` (on), `incompressible-sample` (4 MiB), `incompressible-threshold` (1%), `zstd-level` (19), `zstd-ultra-level` (22), `zstd-window-log-max` (27), `xz-preset` (9e), `xz-dict-max` (64 MiB, what preset 9 uses), `jobs` (the number of cores), and, planned, `delta` (on), `delta-max-depth` (8), `delta-max-base` (128 MiB) and `delta-min-size` (4 KiB), `segment-size` (1 MiB; at 4 KiB the 16-octet tags add 0.4%), `aead`, and the Argon2id profile or parameters.
  - **Reader limits on untrusted archives**, each with its default and the implementation's hard ceiling:

    | Setting | Default | Ceiling |
    | --- | --- | --- |
    | `argon2-max-memory` | 4 GiB | 64 GiB |
    | `argon2-budget` (memory × iterations per open) | 64 GiB | 1 TiB |
    | `argon2-max-iterations` | 16 | 256 |
    | `argon2-max-parallelism` | 64 | 255 |
    | `pbkdf2-max-iterations` | 10,000,000 | 100,000,000 |
    | `max-header` | 64 KiB | 1 MiB |
    | `max-blob-prefix` (read before the payload) | 64 KiB | 1 MiB |
    | `max-manifest` | 1 GiB | 16 GiB |
    | `max-records` (a walk) | 16 million | 2^32 |
    | `max-plugin-steps` (entries in the chain's table of plugin steps) | 65,536 | 2^24 |
    | `max-manifests` (manifests in the chain, one per append; step 9a) | 65,536 | 2^24 |
    | `max-plugin-stream` (octets a plugin step is given or gives back at once) | 1 GiB | 64 GiB |
    | `max-key-epoch` (a key epoch record, read before its slots are checked) | 1 MiB | 16 MiB |
    | `max-signature-record` | 512 KiB | 2 MiB |
    | `max-segment` | 16 MiB | 16 MiB (the format's) |
    | `max-zstd-window-log` (per decode) | 27 | 31 |
    | `max-xz-memory` (per decode) | 1 GiB | 4 GiB |
    | `max-expansion` (output over input, per prep step when writing; per codec proposed) | 64 for a prep step, none for a codec (every step also stops at its recorded size) | the step's own bound (below) |
    | `max-link-hops` (links followed to resolve one link's target; step 9d) | 40 | 255 |
    | `max-xattr-size` (one extended attribute's value, or one security descriptor) | 64 KiB | 64 MiB |
    | `max-xattrs` (extended attributes per entry) | 1,024 | 65,536 |
    | `max-delta-depth` (bases decoded to restore one delta, planned) | 16 | 256 |
    | `plugin-max-memory` (per plugin process, proposed) | 1 GiB | none built in (below) |
    | `plugin-time-per-mib` (proposed) | 60 s | none built in (below) |
    | `plugin-max-stderr` (kept of one plugin's standard error, proposed) | 64 KiB | none built in |
    | `plugin-exit-grace` (wait for the rest of a stopped plugin's standard error, proposed) | 1 s | none built in |

  - **One rule for the limits.** Any limit can be lowered anywhere, except that the Argon2id memory and budget never go below what the default profile needs, so a default archive still opens. A limit goes above its default only with its flag on the command line, never from the config file or an environment variable, and never above its ceiling. So a config file, or whoever controls `LYSIS_CONFIG` and `LYSIS_HOME`, can make a reader stricter but never looser. The plugin limits are the exception, below.
  - **Plugin limits have no built-in ceiling** (Ronald, 2026-12-24: the 16 GiB was a number picked, not a fact). A plugin's memory and time are bounded by the job object or cgroup, not by what the format can describe, and a plugin like cmix can need far more than any number Lysis could pick. So the config file can raise `plugin-max-memory` and `plugin-time-per-mib` above their defaults, for all plugins or for one (`plugin-limits:` with an entry per plugin name), and can set its own ceiling for each (`plugin-max-memory-ceiling`, `plugin-time-per-mib-ceiling`) that no flag can pass. Like the trust keys, these are read only from the default config path or an explicit `--config`, never from a file that `LYSIS_CONFIG` or `LYSIS_HOME` chose. With no config, the defaults are also the ceilings, so a service that runs `--no-config` gets them and only them unless its flags say otherwise. The CLI refuses a config file that anyone but the current user can write to, since it can also name recipients and trusted signers (Ronald, 2026-12-20). On Unix the file must be owned by the current user with no group or other write permission, and so must the directory it is in (as ssh checks `~/.ssh`). On Windows its access list may grant write access only to the current user, SYSTEM and Administrators. The error names the file and what to change. A service that opens untrusted archives runs with `--no-config` and passes any limit it needs as a flag.
  - **Decoding memory.** The reader checks a zstd frame's window and an xz dictionary against its limits before decoding (libzstd refuses a window above 2^27 unless told otherwise), and the total across parallel jobs counts too. To make that check possible before decoding, each codec's `params` gets a defined DER encoding when the codec is implemented, so `list` and `extract` can show what a file needs, as they do for Argon2id.
  - **The writer stays within the defaults.** It checks its own output against the built-in reader limits and refuses to write beyond them unless its flag says to, because a default reader would refuse that archive. The one exception is a plugin the run names for writing (see "Plugins"), and the report says so.
  - **What stays fixed** is what the format fixes, because every reader must agree on it: the ranges in the ASN.1 module (segment size 4 KiB to 16 MiB, at most 256 slots per epoch, a codec `impl` string of at most 128 octets, one to eight signers), the exact sizes of digests, keys and signatures, and the trailer's 1,024-octet cap, which follows from its fixed shape. The limit of 16 password slots is a rule readers enforce, written as a comment in the module.
  - In the code (2026-12-24): the reader limits above that exist so far (`max-header`, `max-blob-prefix`, `max-manifest`, `max-records`, `max-zstd-window-log`, `max-xz-memory`, `max-plugin-steps`, and from step 4e1 `max-plugin-stream`) and the writer choices for the codecs that exist (`hash`, `exclude-codec`, `experimental-margin`, `zstd-level`, `zstd-ultra-level`, `zstd-window-log-max`, `xz-preset`, `xz-dict-max`, `jobs`) are settings, in the config file and as flags. So is `temp-dir`, where the writer's candidates and the reader's staged parts go (the system's temp folder by default). The other keys arrive with their features; until then the config file refuses them as unknown, so a key can't be set and silently ignored.
- **Strict.** An unknown key or a wrong type is an error that names the file and the line, so a typo can't silently fall back to a default. Passwords never go in the file; they come from the terminal or a file descriptor as before.
- **Seeing the result.** `lysis config` prints the settings a run would use and which layer each one came from.
- **Only the CLI reads it.** The library still takes `Options`; `lysis-cli` builds them from the three layers. Software that embeds the library is unaffected.
- **In the code (2026-12-24).**
  - `lysis-cli` is a library and a 10-line `main`. Its library parses the command line (clap) and the config file and calls `lysis`.
  - The config file and the flags read the same spellings: sizes in bytes or with `KiB`, `MiB`, `GiB` or `TiB`; percentages with or without `%`; xz presets such as `9e`. A bad value is reported with the file and the line.
  - `--exclude-codec none` clears a list the config file set.
  - A config file value above a limit's default is refused, even when a flag sets the same limit, because the file is wrong either way.
  - Exit codes: 0 when the command did what it was asked; 1 when it couldn't (a damaged archive, a file in the way, an I/O error); 2 for a problem with the command line or the config file.
  - The permission check opens the file once, and checks and reads that one open file, so it can't be swapped in between. On Unix the file must be a regular file owned by the current user with no group or other write. Every folder above it must be owned by the current user or root, with no group or other write unless it has the sticky bit (as `/tmp` does), both where the path names it and where a symbolic link really leads. A config file holds at most 1 MiB; that cap is fixed because it guards reading the settings themselves.
  - On Windows the file and its folder must be owned by the current user, SYSTEM or Administrators, and their access lists may grant write access (and, on the folder, the right to add or delete files) only to those. This needs the Win32 security API, which needs `unsafe` code. The workspace forbids `unsafe`, so that check lives in a crate of its own, `lysis-winacl`, which is empty on other systems (Ronald, 2026-12-23: "a separate crate is a good way to contain that"). The safe wrappers on crates.io (`windows-acl`, `windows-permissions`) have had no release since 2021.
- **Crates.** `serde-saphyr` 3.1.0 for YAML (MIT or Apache-2.0, `rust-version` 1.89, maintained; `serde_yaml` is deprecated and `serde_yml` is unmaintained), with `serde` derive. The home directory comes from `std::env::home_dir`.

## Pipeline

For each input file:

1. **Read and hash.** Stream the file once, computing its digest with the run's hash (SHA-2-256 by default) and its size. Record its relative path and modification time.
2. **Deduplicate whole files.** If an identical file (same digest) is already in the archive, add only a file entry that points at the existing content and stop here.
3. **Classify.** Look at magic bytes and extension: video/audio, JPEG, PNG, ZIP family (docx/xlsx/pptx/odt/zip/epub), PDF, gzip, text-like, other binary.
4. **Short-circuit incompressible files.** For video, audio and other already-compressed media, run only a quick zstd level 3 on the first part of the file (the sample, 4 MiB by default). If it saves less than the threshold (1% by default), store the file (codec `stored`) and skip the expensive candidates. The sample size and the threshold are settings (`incompressible-sample`, `incompressible-threshold`, and `--no-incompressible-check` to always run every candidate), in the config file and on the command line (Ronald, 2026-12-20: no hard-coded values).
5. **Prep (undo existing compression).**
   - ZIP family, PNG, gzip: preflate-rs. Deflate streams are inflated into plaintext plus a small corrections record, so the original bytes can be rebuilt bit for bit. Corrections are typically well under 1% of the inflated size.
   - PDF: find `/FlateDecode` streams and run them through preflate-rs the same way (the preflate-rs container crate lists ZIP, PNG and JPEG, so the PDF scanner may be ours to write).
   - Default is reversible (byte-exact), decided (Ronald, 2026-12-24). An `inflate-only` mode, which leaves PDFs inflated, is allowed but marked non-reversible in the archive: the restored file is a valid PDF with different bytes, so it breaks signed PDFs and any hash recorded elsewhere.
   - If preflate can't reproduce a stream exactly, that stream is left as is. Prep never loses data.
6. **Candidates, in parallel.** Each candidate writes to its own temp file, so memory stays bounded for large files. Excluded codecs are skipped.
   - `zstd` level 19, and `--ultra` 22 with long-distance matching and a large window for big files (window capped to keep restore memory sane, e.g. 2^27 to 2^30).
   - `xz` (LZMA2) preset 9 extreme. Often a few percent better than zstd on text, slower.
   - `openzl` (experimental, from the `lysis-openzl` plugin when it is installed), only for inputs with a matching format profile (CSV, Parquet, numeric arrays). On anything else OpenZL falls back to zstd internally, so running it there is wasted time.
   - `stored`, always, as the floor. It can't be excluded.
7. **Pick the winner** (below).
8. **Chunk and write.** If the file is at least the chunk threshold, cut its prepped stream into content-defined chunks; otherwise it is one chunk. Look up each chunk's digest in the index, compress only the chunks not already stored with the winning codec, write them as blobs, and record the content for the manifest.
9. **Round-trip check** (below).

### Picking the winner

- Let **S** be the smallest output among the stable candidates (zstd, xz, stored), and **E** the smallest output among the experimental candidates (OpenZL now, cmix if it ever comes back). Sizes are the compressed payload bytes for that content, summed over its blobs.
- The experimental candidate wins only if **E ≤ S × (1 − m)**, where **m** is the experimental margin. With the default m = 10%, OpenZL has to be at least 10% smaller than the best stable codec. Otherwise the stable candidate wins.
- m = 0 means plain smallest-wins. m = 100% means an experimental codec can never win, but it still costs the time to run it, so `--exclude-codec` is the better way to turn one off.
- The margin is a writer setting. It isn't stored in the archive, because a reader doesn't need it.

## Plugins: codecs and prep from outside Lysis

Decided (Ronald, 2026-12-24): codecs and prep steps are pluggable, through a public interface that others can build against if Lysis is published. Plugins are signed in CI: Vlinder's CA, which Ronald holds, signs a CI signing certificate, and the CI release job signs each plugin build with it, so Ronald doesn't sign each binary by hand (Ronald, 2026-12-24). That makes the CI signing key the one to protect, so each release gets its own short-lived signing certificate (Ronald, 2026-12-24), valid for as long as the CA sets when it issues it. An expired one is expected and is no problem: the signature's RFC 3161 timestamp proves it was made while the certificate was valid, and that is all Lysis checks ("Valid when signed, not forever", below). Every blob names, through the manifest's table, the plugin step, format version and plugin build that made it, so a reader without that plugin says what it needs instead of failing obscurely. Preflate becomes the first plugin (step 4 resumes on this design), which also contains its LGPL-3.0 dependency `cabac`: it lives in a separate program, so Lysis itself stays Apache-2.0 only. A plugin a user rebuilds runs only in a development build that trusts their own roots, since a release build runs only plugins signed under Vlinder's roots; whether that meets LGPL-3.0's terms for a changed library is to be settled before the plugin's first release. Everything below the decisions is a proposal for Ronald to settle, revised after both Opus reviews (2026-12-24). The archive format's half of "Naming plugins in the archive" is in the code (step 4a, below), and so are the protocol and a host that runs a plugin and holds it to its limits (step 4b, "The protocol, interface version 1"); the first half of the trust checks is in the code too (step 4c1, "Signed plugins"), and so are timestamps and CRLs (step 4c2) and the sandbox on Linux (step 4d1) and Windows (step 4d2), but the plugins are not yet, and nothing in `lysis` runs a plugin until they are.

Why it is worth it: preflate prep made 97 sample files 40% smaller than the best of zstd and xz (36.2 MB to 21.7 MB, corrections included; ZIP, JAR and wheel files 43%, PNG 28%, gzip 16%), measured on 2026-12-24 on software packages and images, not documents or photos. It is slow: 2 minutes 47 seconds for 43 MB on one core.

### Naming plugins in the archive

- **Names only, never code.** An archive holds no plugin code: each content's record names the steps that made it, and the reader must have those plugins installed. A content is a pipeline: zero or more prep steps, then exactly one codec. A prep step undoes compression the file already has (preflate turns a ZIP's deflate streams back into plain text, plus the corrections that rebuild them byte for byte), and the codec then compresses the result. Extract runs it backwards: the codec decompresses, then each prep step is undone, last first. Prep steps and codecs are the same thing to a plugin, a reversible transform with a forward and an inverse direction, and they share one interface (Ronald, 2026-12-24: "even the prep steps are codecs"). What differs is how Lysis uses them: a prep step runs when its plugin recognises the file's format, and the codecs then race under the winner rule. That role comes from the id itself (below), never from what a plugin says.
- **An OID per codec or prep step.** Each plugin has its own OID, and the transforms it offers sit under it, so every id says whose it is. Anyone can get an IANA Private Enterprise Number for their own arc. Vlinder's plugins go under a new arc, `id-lysis-plugin` `1.3.6.1.4.1.49974.1.0.1.2`: preflate is `{ id-lysis-plugin 1 }`, its ZIP, PNG and gzip prep `{ id-lysis-plugin 1 2 1 }` and its PDF prep `{ id-lysis-plugin 1 2 2 }`. The built-in `PrepKind` values for preflate (1 and 2) are then never written; they stay reserved.
- **The arc says the role** (Ronald, 2026-12-24, on the call). Under each plugin's OID, `{ pluginId 1 }` holds its final codecs and `{ pluginId 2 }` its prep steps, and a plugin may offer ids nowhere else. So a plugin can't present a codec as a prep step or the other way round: the role is in the signed id, and the certificates' `pluginArcs` can grant both roles, or one without the other. An archive that puts an id from the prep arc in `CodecId`, or from the codec arc in `PrepId`, is refused, and so is a manifest that offers an id outside both.
- **Three things name a plugin step** (Ronald, 2026-12-24, on the call): its OID, the version of the format it wrote, and the version of the plugin that wrote it. The format version is separate because a plugin's format can change without its version changing, and the other way round (preflate-rs makes no stability promise for its corrections).
- **One table in the manifest, an index in each blob.** The manifest gains `transformsUsed [4]`, a list of `TransformUse` entries, each one OID, one format version and one `impl` string. A step that many blobs use appears there once. Each blob's `CodecInfo.codec`, and each content's `PrepStep.kind`, then holds either a built-in value, as today, or the index of its entry in that table:
  - `CodecId ::= CHOICE { builtin Codec, plugin TransformIndex, ... }`, and `PrepId` the same way, with `TransformIndex ::= INTEGER (0..MAX)`. The built-ins keep their `ENUMERATED` encoding (tag 10, where an INTEGER is tag 2), so the archives written so far stay valid byte for byte.
  - For a plugin step, `impl` lives in the table and is absent from `CodecInfo` and `PrepStep` (both make it `OPTIONAL`: required for a built-in, refused for a plugin). Per-blob parameters stay in the blob's own `params`.
  - The table only grows. Each delta lists only the plugin steps it adds, and an index counts across the whole chain, from the first manifest's first entry, so a blob written earlier keeps pointing at the right entry. An entry is never repeated, and an id from the prep arc in `CodecId` (or the codec arc in `PrepId`) is refused.
  - **Every index is bounds-checked** against the table as the chain stands at the delta that wrote the blob, before anything is decoded: an index at or past that table's length is refused as a damaged archive, never wrapped or clamped. On append, the writer checks the same before it reuses a blob.
- **The format version decides what reads it.** A plugin's signed manifest says, for each transform id, which format version it writes and which ones it can read. For each table entry, the reader picks, among the accepted installed plugins that offer that id and read that format version, the one with the highest `versionNumber`, subject to the configured minimum. So an archive can never choose an older plugin build, because nothing in it names one; it names only the format. The writer records the format version from the plugin's signed manifest, never from its hello. Publishers should keep reading every format version they have ever written. If one is dropped, archives that use it need an older release, and Lysis says so: "needs a plugin that reads format 1 of lysis-preflate deflate prep (1.3.6.1.4.1.49974.1.0.1.2.1.2.1)".
- **The plugin version is for people.** `impl` holds the plugin's name and version and that of the library it wraps, for example `lysis-preflate 0.1.0; preflate-rs 0.7.6`, at most 128 octets of printable ASCII. As for OpenZL (Ronald, 2026-12-20), `impl` is never used to choose or find a plugin. It is there to say which build wrote a blob, and it is named when the installed plugin can't reconstitute the original data (the payload digest checks the compressed bytes and the blob key checks the decoded ones).
- **The table is also the list of plugins needed.** Opening an archive reads only the header, the trailer and the manifest, so `ArchiveReader::open` checks `transformsUsed` against the installed plugins. A file that needs a missing one is refused with the message above, never a wrong restore, while files that need no plugin still extract. `list` and `verify` name every plugin and format version an archive needs, and the builds that wrote them. The table says only what an archive needs, never what may run: which installed plugin is accepted for an id is decided by the reader's own trust checks ("Signed plugins"), and an archive can't widen them. Until appends are signed, anyone who can rewrite the whole file can choose which plugin an index names (the security review, 2026-12-24), so a reader runs nothing that its trust checks didn't already accept for that id.
- **Older readers.** A reader before step 4a fails on a manifest with an index in `PrepStep.kind`, a missing `impl` or a `transformsUsed` table with a DER error, and on an unknown `ENUMERATED` value the same way. Decoding the CHOICEs and the table, and reporting an unknown value as "needs a newer lysis", ships before v1, so every released reader gets it right.
- **In the code (2026-12-24, step 4a).** The format half of this section. `CodecId` and `PrepId` (one type, `StepId`, in the code) decode any built-in value and any index. `impl` is optional, required for a built-in and refused for a plugin step. `transformsUsed`, `preppedSize` and `outputSize` decode, and opening an archive checks them: each table entry has a format version of at least 1, an `impl` of 1 to 128 octets of printable ASCII and, under `id-lysis-plugin`, an id in its plugin's codec or prep arc; a content has `preppedSize` exactly when it has prep steps, and it equals the last step's `outputSize`. The table counts across the chain: the reader reads the older manifests back along `previous` the first time it meets an index, checking each against its trailer's digest and the header, and both that walk and `verify` refuse an entry listed twice. Before anything is decoded, every index is bounds-checked and, under `id-lysis-plugin`, role-checked against the chain's table; with no plugin host yet, a good index is then refused as needing that plugin, naming its id, format version and `impl`, while files that need no plugin still extract, and `list` names a plugin codec by its id and format version. The reserved built-in values (codecs 3 and 4, prep steps 1 to 3) are refused as damage, any other unknown value as needing a newer lysis. The writer writes no plugin steps yet. `Codec::OpenZl` and `Codec::Cmix` are gone from the code, and whether a codec is experimental now rides on each candidate, for the plugin codecs to come. No build ever wrote a prep step, so adding `outputSize` changes no archive. Until delta manifests (step 9), each manifest still lists every content, so an index is checked against the whole chain's table rather than the table as it stood at the delta that wrote it; step 9 narrows that. After the Opus reviews (2026-12-24): the table is limited by `max-plugin-steps` (65,536 entries by default) and checked for repeats in O(n log n); a failed read of the chain's table is kept, so it isn't repeated for every step; a step id of an alternative this version doesn't know (the CHOICE is extensible), or a built-in value above the largest `u32`, is kept as read and refused only where a file uses it, so the rest of the archive still extracts and an append writes it back unchanged; `formatVersion` is any non-negative integer; ids under Vlinder's arc but outside `id-lysis-plugin` are refused; a built-in codec's `impl` is checked like the others; the writer refuses what its reader would refuse as damage (a reserved value, a missing or malformed `impl`, a plugin step with one); and an append resolves every plugin step of a content or blob against the chain's table before it reuses it. `list` fails on a damaged index or role instead of naming it. Two gaps stayed until `previousDigest`: older manifests, and so their tables, were bound only by their own trailers' plain digests, and the walk follows `previous` to any earlier manifest that its trailer points back at, where `verify` requires the one just before. The plugin host must not run plugins on a chain that `previousDigest` doesn't bind, because the trust checks rely on the id read from that table. `previousDigest` is now in the code (see "Appending" below), built before the host (Ronald, 2026-12-24, on the call: "let's do that"); opening an archive also checks that `previous` names the manifest just before, by reading the record headers between that manifest's trailer and the newest manifest and finding only blobs, and the walk does the same at each older hop (Ronald, 2026-12-24, on the call). A sequence number in each manifest was considered and left out (Ronald, 2026-12-24: "I don't think we need a sequence number if we already have a linked list").

### How a plugin runs

Decided (Ronald, 2026-12-24): a plugin is a separate program that Lysis talks to over pipes. The shared library below was the alternative, and isn't used.

1. **A separate program (decided).** Lysis starts the plugin as a child process and talks to it over its standard input and output with a small framed protocol in DER: a hello that states the protocol version, then one request per stream, `forward` or `inverse` for one of its transform ids, with the parameters and the data in chunks. Codecs and prep steps use the same two requests; a prep plugin also answers "do you take this file?". Every frame has a fixed ceiling set by the protocol, checked before it is read. Reasons:
   - The Linux release binaries are static musl ("Building for long-term restore"), and a static musl binary can't load shared libraries at all: its `dlopen` is a stub that always fails. (A static glibc binary can call `dlopen`, but the library brings its own libc, which breaks threads and `malloc`. A Windows executable with the static CRT can still load a DLL.)
   - **The pipes are the plugin's own standard input and output, and no other process can open them** (Ronald, 2026-12-24: pipes are less common on Windows and harder to secure there). On Unix they are anonymous pipes, handed to the child when it starts. On Windows, as in Rust's standard library, each is an unnamed pipe on the named-pipe file system (`NtCreateNamedPipeFile` with no name), allowing one client, whose child end is opened from its handle at once and handed to the child; it has no name, so no other process can find or open it. Lysis's end does overlapped I/O, so the host can wait on all three in one loop (Ronald, 2026-12-24: "Fewer threads is always better"). Lysis creates no named pipe, socket or shared-memory section for a plugin. Which other handles the plugin inherits is under "What the plugin gets" below: so far, on Windows, any inheritable handle Lysis holds, until the sandbox (step 4d).
   - A crash, a hang or a memory blow-up in a plugin is the plugin's, not Lysis's, and the host can hold a plugin to limits from outside (below).
   - No `unsafe` in Lysis for loading code, and the LGPL code is plainly a separate program. (Waiting on a plugin's pipes on Windows needs `unsafe`; it lives in `lysis-spawn`, see "Holding a plugin to its limits".)
   - The cost is a process start and a copy of every byte through a pipe, small next to xz or preflate.
2. **A shared library with a C interface (not chosen).** Lysis loads it with `dlopen` or `LoadLibrary` and calls `lysis_plugin_v1()`, which returns a table of functions with caller-owned buffers, error codes and no panics across the boundary. Faster, but it needs dynamically linked release builds and `unsafe` loading code in its own crate (as `lysis-winacl` does). Worse, the host can't limit a plugin in its own process, and the plugin shares memory with the content key and the private key of an encrypted archive. That is why it wasn't chosen.

The interface is versioned and public: `lysis-plugin` (a small crate with the protocol types, and their DER definitions for plugins in other languages) is what a third party builds against, and a plugin states the interface version it speaks. Lysis supports version 1 until it says otherwise.

### The protocol, interface version 1

A proposal (step 4b, 2026-12-24), in the code in `lysis-plugin` but not yet used by `lysis` itself: no command runs a plugin until the trust checks (step 4c) are in. Every message is one DER value on the pipe. The host speaks first; after the hellos, each request gets its answer before the next one is sent.

```asn1
LysisPluginProtocol DEFINITIONS IMPLICIT TAGS ::= BEGIN

-- Every message is at most 1,048,832 octets (a 1 MiB chunk and 256 octets
-- more), tag and length included. A side reads the tag and the length
-- first and refuses a longer message before reading its value. Only
-- low-tag-number tags and definite lengths of at most four octets occur.
-- Every SIZE on a UTF8String counts octets, not characters, and every
-- INTEGER (0..MAX) or (1..MAX) fits in 64 bits.

HostHello ::= SEQUENCE {
    versions  SEQUENCE SIZE (1..8) OF INTEGER (1..MAX)  -- interface versions
}                                                       -- the host speaks

PluginHello ::= SEQUENCE {
    version  INTEGER (1..MAX),          -- one of the host's versions
    impl     UTF8String (SIZE (1..128)), -- printable ASCII, as in TransformUse
    offers   SEQUENCE SIZE (1..256) OF Offer
}

Offer ::= SEQUENCE {
    id            OBJECT IDENTIFIER,     -- in its plugin's codec or prep arc
    writes        INTEGER (1..MAX),      -- the format version forward writes
    reads         SEQUENCE SIZE (1..64) OF INTEGER (1..MAX),
    maxExpansion  INTEGER (1..MAX) OPTIONAL  -- output over input; absent: none
}

Request ::= CHOICE {
    takes    [0] Takes,      -- a prep step: do you take this stream?
    memory   [1] Memory,     -- how much memory does undoing this need?
    forward  [2] Forward,    -- prep a file, or compress with a codec
    inverse  [3] Inverse,    -- undo a prep step, or decompress
    bye      [4] NULL        -- no more requests: exit
}

Takes   ::= SEQUENCE { id OBJECT IDENTIFIER,
                       name UTF8String (SIZE (0..4096)),
                       head OCTET STRING (SIZE (0..65536)) }
Memory  ::= SEQUENCE { id OBJECT IDENTIFIER, formatVersion INTEGER (1..MAX),
                       params OCTET STRING (SIZE (0..1024)) }
Forward ::= SEQUENCE { id OBJECT IDENTIFIER,
                       inputSize INTEGER (0..MAX),
                       outputLimit INTEGER (0..MAX) }
Inverse ::= SEQUENCE { id OBJECT IDENTIFIER, formatVersion INTEGER (1..MAX),
                       params OCTET STRING (SIZE (0..1024)),
                       inputSize INTEGER (0..MAX),
                       outputSize INTEGER (0..MAX) }

-- After Forward or Inverse, the host sends exactly inputSize octets as
-- chunks and an end. The plugin reads all of it, through the end (or the
-- host's failed), before it answers anything, even declined or failed. It
-- then answers with start (forward: the params to record) and its output
-- as chunks and an end, or with declined (forward only) or failed. The
-- plugin may send failed in place of its next chunk.
Data ::= CHOICE {
    chunk   [0] OCTET STRING (SIZE (1..1048576)),
    end     [1] NULL,
    failed  [2] UTF8String (SIZE (0..1024))
}

Answer ::= CHOICE {
    takes     [0] BOOLEAN,
    memory    [1] INTEGER (0..MAX),       -- octets
    start     [2] OCTET STRING (SIZE (0..1024)),  -- forward's params
    declined  [3] NULL,
    failed    [4] UTF8String (SIZE (0..1024))
}

END
```

- **The host checks every answer.** A message that isn't the one expected, a field out of its range, a hello offering an id twice (whether each id sits in a codec or prep arc the signer may sign is the trust checks' job, step 4c), an `impl` that isn't printable ASCII, a forward's output past `outputLimit`, or an inverse's output that is not exactly `outputSize` octets is a protocol error: the host kills the plugin and reports it, with what the plugin wrote on standard error, escaped. The host sends no request for an id the plugin doesn't offer, or an inverse for a format version it doesn't read.
- **What a host may send is checked by the plugin too.** `lysis-plugin`'s `serve` reads the host's messages under the same rules, so a plugin built on it never answers a request it didn't offer.
- **Limits in the code so far.**
  - **Time.** A request may take `plugin-time-per-mib` for each MiB, or part, of its input and of the output received so far, at least one MiB's worth; the hellos and exiting after `bye` get one MiB's worth. The budget grows with the output as it arrives, so a size that an archive claims never sets it. The host never blocks on a pipe, and starts no thread: the plugin object owns the plugin's process and its three pipes, and one loop drives them, waiting by the deadline until a pipe is ready or the plugin exits (Ronald, 2026-12-24: threads own nothing; "Fewer threads is always better"). The loop's waiting is in `lysis-spawn`, one module per platform behind one interface: on Unix, `poll` on non-blocking pipes (and, on Linux, a pidfd for the plugin's exit), in safe code; on Windows, overlapped reads and writes and the process handle, waited on with `WaitForMultipleObjects`, which needs `unsafe` and is the crate's only `unsafe` code. Dropping the plugin object cancels any read or write under way, so nothing is left waiting on a pipe that an escaped process holds. When it runs out, the host kills the plugin's whole process group (on Windows, its job object, step 4d2) and returns, even when a process that the plugin started outside its group still holds the pipes. A plugin that answers before it has read all of a request's input is stopped as breaking the protocol.
  - **Processes.** The plugin runs in its own process group, with its own folder as its working folder. When it exits after `bye`, or is stopped, the host kills what is left in the group before it reaps the plugin, so nothing that stayed in the group outlives it. A process that leaves the group (`setsid`) can outlive it only when the sandbox is off: sandboxed, a plugin can't start a process (step 4d1 on Linux).
  - **Memory.** On Linux, `plugin-max-memory` is set as the plugin's address-space limit between fork and exec, so it holds from the plugin's first instruction (step 4d1). Windows sets it as the job object's per-process and whole-job memory limit, assigned as the plugin is created (step 4d2). Other systems have none yet.
  - **Standard error.** Kept up to `plugin-max-stderr` (default 64 KiB) and the rest dropped. When the plugin is stopped, the host waits up to `plugin-exit-grace` (default 1 s) for the rest of it. It is shown with everything but printable ASCII escaped.
  - **What the plugin gets.** An empty environment and its three pipes. Descriptors and handles that Rust opens are never inherited. On Unix, every descriptor but the three pipes is marked close-on-exec between fork and exec, so one that Lysis itself was started with doesn't reach the plugin either (step 4d1). On Windows the plugin is started with a handle list that names only its three pipes, so no other inheritable handle reaches it (step 4d2).
  - These limits are settings of the host (`PluginLimits`); the config file and the command line set them once a command runs plugins (step 4e).

### Holding a plugin to its limits

- **Every plugin is sandboxed by default, signed or not** (Ronald, 2026-12-24: "Default on, configurable"). A signature says who wrote a plugin, not that it has no bugs, and a plugin parses whatever file or archive it is handed, so a crafted input that hits a bug in a trusted decoder is the classic way in. The config file can turn the sandbox off for some trusted plugins (`plugin-sandbox-off`, below), never for a loader of unsigned plugins and never from the command line or an environment variable. Turning it off drops the isolation from files and network only: the memory, time and output limits below always apply.
- **The host sets up the sandbox, never the plugin.**
  - Linux: between fork and exec, the host sets `no_new_privs`, a Landlock rule set that allows no files, and a seccomp-bpf filter that allows what a Rust program needs to run (memory management, futexes, reading and writing its three pipes, exit) and refuses opening files, sockets and starting processes.
  - Windows: the plugin starts in an AppContainer of its own with no capabilities (no file system, registry or network access beyond what an AppContainer always has), inside a job object that caps its memory, allows no child processes, and kills it when Lysis's handle to the job closes, so a plugin never outlives Lysis. No restricted-token fallback: every Windows that Rust supports has AppContainers (Ronald, 2026-12-25).
  - macOS: Lysis has no sandbox to offer (`sandbox-exec` is deprecated). So on macOS a plugin runs only when `plugin-sandbox-off` names it, which states that the owner accepts it running with their own rights; the docs say so plainly.
- **Nothing leaks in.** The plugin gets an empty environment, only its three pipes (every other descriptor and handle closed, including a password file descriptor; for descriptors Lysis itself was started with, that comes with the sandbox, step 4d), and its standard error goes to a pipe that the host reads and shows with everything but printable ASCII escaped.
- **Limits are settings**, in the reader-limit table with defaults and ceilings like the others: `plugin-max-memory` (default 1 GiB), `plugin-time-per-mib` (default 60 s per MiB of input or output, whichever is larger; preflate takes about 4 s per MiB), both with no built-in ceiling and raisable per plugin in the config file (see "Configurable values") and `max-expansion`, per codec and prep step (below). Memory is enforced by the job object on Windows and the cgroup or `RLIMIT_AS` on Linux; the time limit kills the whole process group (or job). Output is capped at the size the archive claims, which the expansion limit bounds.
- **Prep has a size of its own.** `Content` gains `preppedSize [1] INTEGER (0..MAX) OPTIONAL`, present whenever `prep` isn't empty, and each `PrepStep` records its `outputSize`, the size after that step in the forward direction; the last step's is `preppedSize`. The parts' decoded sizes must add up to `preppedSize` exactly, as they add up to `originalSize` today, undoing each step must give exactly the previous step's `outputSize`, and undoing the first must give exactly `originalSize` bytes.
- **Each step says how far it can expand** (Ronald, 2026-12-24, on the call: "something that tells Lysis what the cap should be. Per codec"). An earlier draft had one cap of 1,032 for every prep step, but that number is deflate's own limit and says nothing about other formats.
  - Every transform declares its own bound on output over input, in the forward direction for a prep step and in decoding for a codec: `maxExpansion` in a plugin's signed `TransformOffer`, and a fixed value for each built-in. Stored is 1. Preflate's deflate prep is 1,032, deflate's limit. zstd, xz and OpenZL declare none, because they can expand without limit (a run of zeros).
  - The config sets the cap Lysis applies, `max-expansion`, per built-in name or plugin id, with a default for prep steps (64). The applied cap is never above the step's own declared bound, so a config can tighten any step, and can set a cap where the step declares none.
  - **Every step stops at its recorded size** (Ronald, 2026-12-24, on the call: "Anything that goes beyond the original size is a bug anyway"). The archive records the size of every step's output: each part's decoded size for its codec, each prep step's `outputSize` for undoing the steps after it, and `originalSize` for undoing the first. While decoding, the host stops any step, built-in or plugin, codec or prep, at the first octet past its recorded size and refuses that content as damaged or as a plugin bug; ending short of the size is refused too. So nothing writes more than the manifest says, which `list` shows before anything is extracted. The declared bounds and the config's `max-expansion` are extra checks on top, made before decoding. Raising a cap above its default follows the plugin-limit rule: only from the default config path, an explicit `--config` or a flag.
  - Before decoding anything, a reader refuses a content whose `preppedSize` is above `originalSize` times the product of its prep steps' caps, and a blob part whose recorded decoded size is above its stored size times its codec's ratio cap, when one is set. While decoding, the host cuts off any step whose output passes its cap. So a small ZIP of zeros can't make it inflate gigabytes, and neither can any other step.

### What a plugin must do

- **Declare its limits before decoding.** Like zstd's window and xz's dictionary, a plugin's `params` are DER it defines (at most 1 KiB, a fixed format limit), and it answers "how much memory does decoding this need" before decoding, so a reader can refuse early. The host still enforces the limits itself and doesn't trust the answer.
- **Keep its corrections in the stream.** A prep plugin returns one prepped stream that holds both the inflated data and whatever it needs to rebuild the original (for preflate, its corrections), in a layout it defines. That stream is what the codecs compress and the chunker cuts, so corrections are compressed and deduplicated like everything else, and the manifest stays small. A prep plugin may decline a stream; it never loses data.
- **Byte-exact only.** In interface version 1 a prep plugin must rebuild the original exactly (`reversible` is always TRUE for plugins). The non-reversible `inflateOnly` mode stays reserved and is decided together with the PDF scanner.
- **Who picks prep.** Lysis offers each enabled prep plugin the stream's first bytes and its name (the name of the file it was read from), over the pipe; the plugin says whether it takes the stream. A plugin never opens a file. The round-trip check then decides whether the prepped version is kept.
- **Answer each request on its own.** A request may not depend on any earlier one. The writer runs each input file through a fresh plugin process, and the round-trip check after `finish` decodes in yet another fresh process, so a plugin that a crafted input file took over can't fake the check by answering from its own memory. A reader may reuse one process for a whole archive, because every decoded part is checked against its blob key, so a misbehaving plugin can make a restore fail but never pass with wrong bytes.
- **Third-party codecs are experimental by default.** They win only by the experimental margin, unless the config lists them as stable.

### Signed plugins

- **What is signed.** Each plugin comes with a DER `SignedPluginManifest`: the plugin's OID and name, its version as text and as an increasing `versionNumber`, the interface version, the transform ids it offers (each in its codec or prep arc), the digest of each platform's binary, and the hash it uses for `signerId`. Signers sign a `PluginSignedContext` that starts with its own purpose OID, `id-lysis-pluginSignature`, so a plugin signature can never pass for an append signature or the other way round, whatever the algorithm (Ed25519 and ECDSA take no context string). The signer is identified by an X.509 certificate (below), not a Lysis key file, and signs with its certificate's key: ML-DSA-87, because the CI signing key lives in AWS KMS, which offers ML-DSA but not SLH-DSA (Ronald, 2026-12-24, on the call: "for short-lived certificates, I don't mind ML-DSA"; CI signs directly with that key).
- **Trust is X.509, chained to Vlinder's CA** (Ronald, 2026-12-24: "Agreed on the X.509"), so Ronald, as the root of trust through his CA, can delegate plugin signing to other publishers, with expiry and revocation.
  - `SignedPluginManifest` carries the signer's certificate and the intermediate certificates up to, but not including, Vlinder's CA.
  - Each signature names its certificate: `signerId` is the digest of the whole DER signer certificate (in `digestAlgorithm`), and it is inside what is signed. So nobody can swap in another certificate for the same key, such as a reissue with wider arcs or an unrevoked twin. A bundle that holds two certificates with the same public key is refused. The distrust list can name a certificate or a public key.
  - Path validation follows RFC 5280, with each certificate's validity checked at the signing time (below) and each one's signature verifying. The anchor's own dates aren't checked, as in RFC 5280.
- **One trust anchor: Vlinder's, built in, always** (Ronald, 2026-12-24: "I want that Vlinder's built in. Always."). Every plugin certificate must chain to Vlinder's plugin CA, which is compiled into Lysis. No config key, flag or environment variable adds another CA, replaces it or turns it off, so no config file, however it was written, can make Lysis trust a plugin that Vlinder's CA didn't vouch for.
  - Someone else's plugins still run, when Vlinder's CA vouches for them (Ronald, 2026-12-24: "My CA can always sign a certificate that would allow Lysis to run someone else's plugins. I just don't want it to be a configurable option."). The publisher gets a plugin-signing certificate, or a sub-CA, from Vlinder's CA, limited by `pluginArcs` to the publisher's own arcs (usually under its own IANA Private Enterprise Number), and signs its plugins with it. Lysis then accepts them like Vlinder's own, under the same checks.
  - **A list of built-in roots: two, a main root and a spare** (Ronald, 2026-12-24, on the call: "there should be a place for more than one trusted" root, and "I still like the idea of redundant roots"). Lysis compiles in a list of Vlinder plugin roots, and a plugin is accepted if its chain reaches any of them; every rule above applies to each root alike. Both are SLH-DSA-SHA2-256s ("I don't like the idea of having a classical key at the root of a CA tree"), each kept as an encrypted file that either of Ronald's two YubiKeys can unlock. With a spare built in from the first release, a stolen root is distrusted in the config (by its certificate or key digest) and the spare takes over without a new release. The list is empty until the CA's root certificates exist, so until then a release accepts no plugin. Before Vlinder rotates it, a release adds the successor, so installs that upgrade ahead of the rotation trust plugins signed under either; the old root is dropped in a later release once it is no longer used. The list is still compiled in: no config key, flag or environment variable adds a root to it. A compromised root is removed the same way, by a release, together with its CRL.
  - The config can still tighten: distrust certificates or keys, set minimum plugin versions, and turn the sandbox off for named plugins (below). Each referenced file (CRL, TSA anchor) gets the config file's ownership and permission check, or the entry gives its SHA-256 inline and Lysis checks it on load. Keys that loosen anything are read only from the default config path or an explicit `--config`, never from a file that `LYSIS_CONFIG` or `LYSIS_HOME` chose.
- **Which certificate may sign what** (Ronald, 2026-12-24, on the call). Three things in the certificates decide it, all under Vlinder's arc (`id-lysis-purpose` is 1.3.6.1.4.1.49974.1.0.1.1):
  - `id-lysis-kp-pluginSigning` (…1.1.3), an extended key usage: this certificate may sign Lysis plugins at all. The signer certificate's extended key usage extension must be critical and hold only Lysis purposes, so a key on a TLS server or a mail key can't sign plugins. `anyExtendedKeyUsage` never counts. The signer must be an end-entity certificate (`cA` false) with key usage `digitalSignature` only.
  - `id-lysis-pe-pluginArcs` (…1.1.4), a critical extension: the ids it may sign. Each entry is either `exact`, one id, or `subtree`, an id and everything under it. A certificate lists as many entries as it needs, so it can grant one role or both: preflate's whole arc (`subtree { id-lysis-plugin 1 }`) covers its codecs and its prep steps, and so does listing both sub-arcs, while `subtree { id-lysis-plugin 1 2 }` alone grants only its prep steps. A publisher's certificate can likewise cover several plugins, or a whole arc of them. Every certificate below Vlinder's CA must have it, sub-CAs included, and each narrows what every certificate below it may claim; a certificate without it is refused, so no sub-CA is ever unlimited.
  - `id-lysis-kp-pluginLoading` (…1.1.5), a second extended key usage, needed on top of plugin signing for a loader of unsigned plugins, so a codec's certificate can never pass as a loader. It counts only when every CA certificate in the path below Vlinder's also lists it, so a sub-CA trusted only for codecs can't mint a loader.
  - Ids are compared component by component (`1.2.3` is not a prefix of `1.2.30`). Every id the manifest names, its `pluginId` and each transform id, must sit under `pluginId`, in its codec or prep arc, and be allowed by every `pluginArcs` in one signature's path. Arcs from different signers never add up. So no publisher can sign a plugin under Vlinder's arc, or under zstd's built-in name, unless Vlinder's CA gave it that arc.
  - Lysis checks these twice: when it accepts a plugin, and when it reads an archive, where the id of each blob's `transformsUsed` entry must be one that the plugin chosen to decode it was accepted for. A blob whose id no accepted plugin covers is reported as needing that plugin, never handed to another one.
  - The host takes the offered ids from the signed manifest, never from the plugin's hello, except for a loader (below).
- **Valid when signed, not forever** (Ronald, 2026-12-24: the signing certificate "should only have to be valid when the signature was made").
  - Each plugin signature carries an RFC 3161 timestamp token. Its message imprint is over the contents of `signerInfo.signature`, and its `genTime` is the signing time. The signer's chain is validated at that time, not today, so an expired signer certificate is fine, and a restore years later still runs the plugin.
  - A timestamp is required by default (`plugin-timestamp-required: true`). Turned off, a signature with no timestamp is valid only while its whole chain is valid now and none of it is revoked.
  - A `genTime` later than the local clock plus `plugin-clock-skew` (default 5 minutes) is refused. Revocation is compared with `genTime` plus the token's `accuracy`.
  - The TSA is a separate trust: `plugin-tsa-anchors` in the config, or the TSA Vlinder uses, built in. Its certificate must carry `id-kp-timeStamping` as its only, critical extended key usage (RFC 3161 §2.3), and no Lysis purpose. A signer certificate that carries `id-kp-timeStamping` is refused. The token must bind the TSA certificate with `ESSCertIDv2`. A TSA anchor entry may list accepted TSA policy OIDs.
  - The TSA's own chain and revocation are checked now, not at the time the token claims, because a stolen TSA key could otherwise stamp any time within its own certificate's life. Once a TSA certificate has expired, its tokens count only if a newer timestamp covers the old token (renewed before the TSA certificate expired, as in RFC 4998 or CAdES-A), or the plugin is pinned (below). Lysis ships a `lysis plugin retimestamp` command for publishers and keeps renewed tokens beside the manifest.
  - A TSA anchor entry can require two tokens from independent TSAs, or a post-quantum TSA signature, because today's TSAs sign with RSA or ECDSA, which a future quantum attacker could forge even though the plugin's own signature is SLH-DSA.
- **Revocation against the signing time, without the network.** Lysis never fetches anything while it reads or writes an archive.
  - CRLs come from files: those bundled in the manifest's `crls`, those shipped beside the plugin, and those listed in the config (`plugin-crls`). For each issuer, Lysis uses the CRL with the highest `cRLNumber` from any source whose signature and scope check out, so a bundled CRL can never stand in for a newer one the user has. Only complete, direct CRLs are accepted; delta and indirect CRLs are refused.
  - Whether revocation is checked is set by `plugin-crl-required` (default true), never by whether a certificate names a CRL distribution point.
  - For a timestamped signature, the CRL used for the signer's path must have a `thisUpdate` at least `plugin-crl-grace` (default 7 days) after the signing time, so a CRL from just before the revocation doesn't count. The CRL for the timestamp authority's path need only have been issued at or after the signing time (Ronald, 2026-12-25, on the call: "what you're looking for is that the timestamp of the CRL post dates the time of signing"), so a restore long after the bundled CRLs' `nextUpdate` still works offline. A CRL past its `nextUpdate`, or with none, still counts, with a warning, and there is no limit on its age (Ronald: "I would warn for staleness. I wouldn't put a limit on it, and I wouldn't refuse a CRL because it's stale"). A CRL dated in the future (beyond `plugin-clock-skew`) doesn't count. Only a signature without a timestamp needs a CRL that is current today.
  - A certificate revoked before the signing time makes the signature invalid; one revoked after leaves it valid. If the entry gives an `invalidityDate`, that date counts instead. Reason `keyCompromise` or `cACompromise` with no `invalidityDate` counts as compromised from the certificate's `notBefore`, so every signature it made fails.
  - CAs that issue plugin certificates must keep revoked certificates on their CRLs after they expire, and say so with the `expiredCertsOnCRL` extension. A CRL without it is used only up to the certificate's `notAfter`. Vlinder's CA policy says so.
- **One list of algorithms, everywhere.** Every signature in the path (certificates, CRLs, TSA tokens, the plugin signature) and every digest must be on one allowed list, which the config can narrow but never widen:
  - Digests: SHA-256 or stronger, or SHA-3. A token's message imprint must be at least as strong as the plugin signature's security category: SHA-384 or SHA-512 for SLH-DSA-SHA2-256s.
  - Signatures (Ronald, 2026-12-24, on the call): SLH-DSA-SHA2-256s for the roots, and ML-DSA-87 for every certificate below them, CRLs, timestamp tokens and the plugin signature. No RSA, ECDSA or Ed25519: the CA has no classical key, its timestamp authority signs with ML-DSA-87 too, and the P-384 roots of an earlier draft are gone. Certificates and CRLs use the pure mode with an empty context, as RFC 9881 and RFC 9909 say; the pre-hash variants and any parameters are refused.
  - A hybrid key is a composite public key with exactly one `AlgorithmIdentifier`. Where an algorithm takes a context string (ML-DSA, SLH-DSA, Ed448), it is `"Lysis plugin"`.
- **Pinning, as a last resort.** If the TSA's chain can no longer be checked, the config can pin a plugin (`pinned-plugins`, never from beside an archive) by the SHA-256 or stronger digest of its DER `PluginManifest` together with its signer certificate's digest. A pin waives only validity dates and the TSA checks. It never waives the extended key usages, the arcs, the one-id-one-plugin rule, a known revocation, the minimum `versionNumber` or the sandbox. Keep the pin with the plugin release next to an archive meant to last.
- **Accepted when** one signature's whole check passes: its path reaches Vlinder's CA, its timestamp and revocation checks pass, its algorithms are allowed, and its certificates allow every id the manifest names. If any signature whose path reaches Vlinder's CA fails any check, the plugin is refused. Signatures whose path doesn't reach it are reported and otherwise ignored. If two installed plugins claim the same id, or one plugin is installed twice with the same `versionNumber`, Lysis refuses to use either and says which.
- **In the code (2026-12-24, step 4c1).** `lysis-trust` checks a `SignedPluginManifest`: the manifest itself (each id in its plugin's codec or prep arc, unique; formats ascending from 1 and including the one written; interface version 1; no loader yet), the signer's path through the carried certificates to a built-in root (signatures, validity now, basic constraints and path lengths, key usage, a critical extended key usage of Lysis purposes with plugin signing, `pluginArcs` on every certificate below the root, each id allowed by all of them, compared component by component), the plugin signature over the `PluginSignedContext` with the context `"Lysis plugin"`, and a `TrustPolicy` that distrusts certificates or keys by SHA-256, sets a minimum `versionNumber` and narrows the algorithms. Certificates are parsed with `x509-cert` and checked by Lysis's own strict subset of RFC 5280: DER as it stands (a certificate that doesn't re-encode to the same octets, such as a name whose SET OF is out of order, is refused), X.509 v3 only, no unique ids, each extension once, name constraints and policies refused, unknown critical extensions refused, issuer and subject names compared octet for octet. A plugin's name must be usable as a file name on every platform (1 to 64 of `a-z`, `0-9`, `-`, `_` and `.`, starting with a letter or digit, no trailing dot, no Windows device name), its version printable ASCII, and an id under `id-lysis-plugin` exactly one arc below it, so an id's codec or prep role can't depend on how two plugin ids nest. One signer may sign a manifest only once. A path whose root the trust policy distrusts, or whose root's algorithm it no longer allows, counts as reaching no root, so a plugin signed under both roots stays accepted under the spare when the main root is distrusted. A bundle with two certificates for one key, two with one subject or one named like a root is refused. Limits: `max-plugin-manifest` (1 MiB), `max-plugin-program` (256 MiB), `max-plugins` folders (256), at most 16 certificates, a path of at most 8 below the root, 256 transforms, 64 formats per transform, 64 binaries, 256 `pluginArcs` entries; all are settings. In `lysis-plugin`, `PluginSet` scans the plugin folder (one folder per plugin, named for it, holding `<name>` and `<name>.lysplugin`), accepts each manifest, checks this platform's binary against its digest, and chooses the highest `versionNumber` that reads each id and format. It reads only regular files, never through a link, and refuses a named pipe or device without blocking. Two plugins whose ids nest are both refused. A folder that fails refuses every build of an installed plugin whose id its manifest still names, so damaging the newest build doesn't bring back an older one; a manifest destroyed so far that it names nothing, or a deleted folder, can't be told from no build at all, so the trust policy's minimum `versionNumber` is what keeps an older build out then (the security review, 2026-12-24). `Plugin::start` takes only an accepted plugin, and its hello must match the signed manifest exactly. Step 4c2 adds timestamps and CRLs (next bullet).
- **In the code (2026-12-24, step 4c2).** `accept` takes a `TrustStore`: the plugin roots, the roots for timestamp authorities (built in, empty until Vlinder's TSA certificate exists) and CRLs given besides the bundled ones; `lysis-plugin` adds the `*.crl` files in a plugin's folder (the extension in any case, regular files only, at most `max-crl` octets each). Timestamp tokens and CRLs are read with a strict DER reader of their own, so a SET OF out of order or a non-minimal length or INTEGER is refused rather than re-sorted.
  - A token is CMS `SignedData` version 3 with exactly one `SignerInfo` (named by issuer and serial, or by key identifier), whose signed attributes are verified over their own DER, in ML-DSA-87's pure mode with an empty context (RFC 9882), and must hold content-type `id-ct-TSTInfo`, a message-digest of the `TSTInfo` and signing-certificate-v2 naming the authority's certificate (its hash may be the SHA-256 that ESSCertIDv2 defaults to, if the trust policy allows SHA-256: it only names a certificate the token also carries, so it needs no more than collision resistance). Attribute digests and the message imprint must be allowed by the trust policy and at least 384 bits. A digest's `AlgorithmIdentifier` in a token may have its parameters absent or NULL for SHA-2, as RFC 5754 asks of verifiers (`openssl ts -query` writes NULL), and must have them absent for SHA-3 (RFC 8702); the SignedData's `digestAlgorithms` and the SignerInfo match by algorithm, not by encoding, and SHA-256 with NULL in signing-certificate-v2 isn't its DEFAULT, so it may be written out (Ronald, 2026-12-31: "Follow RFC 5754 for verification"). Lysis's own formats, archives and plugin manifests, still take parameters absent only. `TSTInfo` must be version 1 with no critical extension; a `genTime` with a fraction of a second is read, and its accuracy widens the window. Only the first token counts until renewals come.
  - The signer's path must be valid throughout the window the token gives. The authority's path is checked now and must also have been valid throughout that window, so a newly issued or stolen TSA key can't stamp a time before its certificate (the reviews, 2026-12-24). The authority's certificate is an end entity for timestamping alone, without `pluginArcs`; every CA between it and its root must have a critical extended key usage listing timestamping and no `pluginArcs`, so a CA that issues plugin signers, a publisher's sub-CA included, can never mint a timestamp authority (the security review, 2026-12-24). So Vlinder's CA needs a separate CA (or a certificate straight from a root) for its TSA, not the issuing CA of plugin signers.
  - For each certificate on either path, the CRLs from its issuer that verify (with a key allowed to sign CRLs) and that can speak for it are candidates: issued before it expired, or keeping expired certificates at least as old as it (`expiredCertsOnCRL`'s date). The one with the highest `cRLNumber` decides whether the certificate is vouched for; a revocation listed in it or in any newer CRL from the issuer counts, even one issued after the certificate expired without `expiredCertsOnCRL`, as when a key is found compromised after expiry (the re-review, 2026-12-24). Two different CRLs with one number are refused. `keyCompromise`, `cACompromise` and `aACompromise` without an `invalidityDate` count from the certificate's `notBefore`. With `plugin-crl-required` off, a CRL that isn't fresh can't vouch for a certificate, but a revocation it lists still counts.
  - Settings: `plugin-timestamp-required`, `plugin-crl-required`, `plugin-clock-skew` (5 minutes), `plugin-crl-grace` (7 days) and accepted TSA policies, for now one list for every authority rather than one per anchor; limits `max-crls` (64), `max-crl` (1 MiB), `max-timestamps` (8) and `max-token-certificates` (8).
  - From 2026-12-25 (Ronald, on the call), the authority's path is checked against its CRLs at the signing time, as the signer's is: its CRL must have been issued at or after the signing time (with no grace period), a certificate revoked after that time still vouches for the timestamp, and a key compromise refuses every timestamp the key made, whatever date the entry gives, since the authority sets the signing time itself and a stolen key could stamp a time before any date. That protection holds when the user has the CRL that lists the compromise: an archive's bundled CRLs could be the last ones from before it, so Vlinder's CA revokes a timestamp authority's key as `keyCompromise` whenever control of it is in doubt, and a long-lived archive's owner keeps fresh CRLs beside it. On the signer's path, a compromise's `invalidityDate` still counts, and the 7-day `plugin-crl-grace` stays: with an honest timestamp, it is the time the publisher or CA has to list a stolen signer key before a CRL can vouch for what it signed (the security review, 2026-12-25), so it should be at least the CA's time to detect a compromise and publish a CRL. A CRL past its `nextUpdate` or with none, on either path, counts and gives a warning per path, judged by the issuer's newest CRL (so an old CRL for an expired certificate doesn't warn when a newer current one is at hand). `AcceptedPlugin::warnings` returns them and the CLI prints them (`warning: the plugin <name>: …`). A plugin signed just now waits for its authority's next CRL, and for a signer's CRL issued `plugin-crl-grace` later. The authority's own certificate is still checked as valid now as well as at the signing time; renewals and pinning are how an archive outlives it.
- **Developer roots, for development builds only** (Ronald, 2026-12-24: "Dev builds will allow stuff built with their own certificates, though"). A release accepts plugins only under the built-in roots, and until the CA's root certificates exist it accepts none. A development build can also trust roots a developer supplies, so they can sign and load their own plugins.
  - `lysis-trust` has a `dev-roots` Cargo feature, off by default and forwarded by `lysis-plugin`. Without it, nothing outside the crate can make a `Roots` other than the built-in ones (`Roots::from_der` exists only with the feature, and in the crate's own tests). With it, `TrustStore::with_dev_roots` adds DER root certificates to the built-in plugin roots and timestamp roots, under the same rules as built-in roots (SLH-DSA-SHA2-256s, distinct keys). `DEV_ROOTS` tells a caller whether the build can do this.
  - Where the roots come from is configurable, never compiled in: from step 4e, the config keys `dev-plugin-roots` and `dev-tsa-roots` list DER certificate files, read only by a build with the feature. A developer without a timestamp authority or CRLs turns off `plugin-timestamp-required` and `plugin-crl-required` in the same config. From 4e too, such a build says so in `lysis --version` and warns each time it loads a developer root.
  - `lysis-trust` refuses to compile with `dev-roots` in any release-profile build, and in any build with `--cfg lysis_release`, which release builds also set; so a release workflow that forgets the flag still can't ship the feature (the review, 2026-12-24). The test kit (`lysis-testkit`, a workspace member) turns the feature on, and Cargo unifies features across a whole-workspace build, so the release binary is built alone (`cargo build --release -p lysis-cli`), and a release build of the whole workspace fails by design. CI checks all three: both kinds of release build refuse the feature, and the whole workspace can't be built as a release.
- **Rollback.** Lysis uses, for each id and format version, the installed plugin with the highest `versionNumber` that reads it (above). If that version fails its check, Lysis refuses the plugin and says why; it never falls back to an older one, which would let someone downgrade a plugin by damaging the newest file. The config can set a minimum `versionNumber` per plugin and list distrusted certificates and keys, in addition to the CRLs.
- **The sandbox setting is narrow.** `plugin-sandbox-off` lists arcs or signer certificate digests, so turning it off for Vlinder's own plugins doesn't turn it off for every publisher Vlinder delegates to. It never applies to a loader.
- **Checked before it runs, and run as checked.** Plugins must be statically linked (no libraries of their own beside the system's). The host copies the binary once, checks that copy's digest against the signed manifest, and runs exactly that copy:
  - Linux: into a sealed `memfd` (`F_SEAL_WRITE`, `F_SEAL_SHRINK`, `F_SEAL_GROW`), run with `execveat` on the descriptor (`fexecve`'s system call).
  - Windows: into a fresh folder only the user can open, keeping the copy's handle open without share-write or share-delete through `CreateProcess`.
  - macOS: into a fresh `mkdtemp` folder with mode 0700 (never the shared `temp-dir`), with an ad-hoc code signature where Apple Silicon requires one.
- **In the code (2026-12-25, step 4d1: Linux and the checked copy).** `Plugin::start` copies the program each time it starts, takes the digest from the copy and refuses it when it no longer matches the signed manifest, so a program changed or removed after the folder was scanned doesn't run. On Linux the copy is a `memfd` sealed against writes, growing and shrinking before its digest is read, and it must be a statically linked ELF program (no `PT_INTERP`), or it is refused as "isn't statically linked". Elsewhere it is a file in a new folder that only the user can open, held open (on Windows without sharing writes or deletes) and removed afterwards. Between fork and exec, in `lysis-spawn`'s `exec` module, with everything built in the parent first: the address-space limit (`plugin-max-memory`) and no core file, set before the plugin's first instruction, so the old `prlimit` after start is gone; when sandboxed, `no_new_privs`, and a Landlock rule set (ABI up to 6, best effort) that handles every file and network access and both scopes with no rule allowing any; then every descriptor from 3 on marked close-on-exec (`close_range`, or one at a time before Linux 5.11), sandboxed or not; then, when sandboxed, a seccomp filter (built with `seccompiler` for x86-64, AArch64 or RISC-V 64) that allows memory, futexes, its own signal handling, time, randomness, reading and writing its descriptors and exiting, a thread but never a process (`clone` only with `CLONE_THREAD`, `clone3` refused, so glibc falls back to `clone`), reading its own limits and CPUs but never another process's and never setting them, naming a thread, only the `fcntl` commands that get or set descriptor flags (`F_SETFL` without `O_ASYNC`) or duplicate with close-on-exec, so it can't have the kernel signal another process through `F_SETOWN` and `O_ASYNC` (the reviews, 2026-12-25), and `execveat` only with the sealed copy's descriptor, and refuses everything else with `ENOSYS`; then `execveat` runs the copy. There is no new user or network namespace, though the design proposed one: the seccomp filter refuses sockets anyway, and on Ubuntu 24.04 creating an unprivileged user namespace moves the process into an AppArmor profile that refuses to run the memfd (found in CI, 2026-12-25). Where Landlock is missing (Linux before 5.13, or turned off), the plugin still runs under seccomp and `no_new_privs` (Ronald, 2026-12-25), and `lysis_spawn::landlock_available()` lets the CLI say so once (step 4e). Seccomp refuses every call that opens a file or a socket, but it can't read the path that `execveat` is given, and an absolute path ignores the descriptor: so without Landlock a hijacked plugin can start another program on the system by its path, still under the same filter, limits and `no_new_privs` (so that program can't open a file, a socket or a process either), and can learn whether a path exists. Landlock refuses that. The descriptors the child needs (the copy and the rule set) are moved to 3 or above, and the address-space limit is kept under the hard limit Lysis itself runs under. A system that allows no memfd to run (`vm.memfd_noexec` = 2) gets an error saying so, since Lysis runs a plugin only from a sealed copy. Other systems have no sandbox yet: `PluginLimits::sandbox` (on by default) makes `Plugin::start` refuse there, so a plugin runs only with it off. On macOS and the other Unix systems, inherited descriptors are marked close-on-exec the same way. The test plugin probes reading, listing, writing, a socket, a process, inherited descriptors and memory, sandboxed and not; `lysis-spawn`'s own probe makes the refused system calls directly (a process by `clone`, `F_SETOWN` and `O_ASYNC`, another process's limits and CPUs, `execveat` by path), with Landlock and, through the test-only `Sandbox::landlock`, without it. Because the sandbox runs only static programs, the Linux tests and the coverage job build for `x86_64-unknown-linux-musl`. Windows is the next bullet.
- **In the code (2026-12-25, step 4d2: Windows).** `lysis-spawn`'s `winproc` module starts a plugin with `CreateProcessW` and an attribute list, since Rust's standard library doesn't offer one yet, so `lysis_spawn::Child` and `Command` are its own on Windows. The handle list names only the three pipes (inheritable duplicates made just before the call). The job list puts the plugin in a job object as it is created: per-process and whole-job memory at `plugin-max-memory`, killed with everything in it when the job's handle closes or the host stops it, die on an unhandled exception, no desktop, clipboard, global atoms, display or system settings, and, sandboxed, one process only. It has no console (`DETACHED_PROCESS`), and an absolute program is passed as the application name, so nothing is searched for. Sandboxed, it runs in an AppContainer with no capabilities. Ronald chose one shared profile, made on first use (2026-12-25); both reviews found that every plugin would then share one SID, its named objects and a writable folder that lasts between runs, so one hijacked plugin could leave data for, or possibly reach, another. So each start makes a profile of its own (Ronald confirmed this, 2026-12-25: "Keep one per start"), `Vlinder.Lysis.Plugin.` and a random suffix (Windows starts an AppContainer only from a profile; a SID derived without one fails with `ERROR_FILE_NOT_FOUND`), and the child removes it, with its folder, once the plugin is gone. Its name says which run of Lysis made it (`Vlinder.Lysis.Plugin.<process id>.<creation time>.<unique>`), so a profile that a killed Lysis left is garbage collected (Ronald, 2026-12-25: "Make sure they can be garbage collected if lysis is killed"): the first sandboxed start of each run, and `remove_sandbox_profile`, list the user's AppContainer profiles and remove each per-start one whose run is gone, that is, whose process has ended or whose process id is free or now belongs to a process created at another time. A process's handles are closed by the time it has ended, so closing its job's last handle has started killing the plugin; a plugin still being torn down then could outlive its profile, though it runs no more code and its profile's name is never used again. A profile whose run still goes on, or can't be told (the process can't be opened, or its times or state can't be read), is kept, and a name Lysis doesn't make is never touched. Windows compares profile names without regard to case and may store them in lower case, so the name's prefix is matched that way. A long-lived host sweeps at its first sandboxed start only, and can call `remove_sandbox_profile` again; `remove_sandbox_profile` removes the shared one an earlier build made. The AppContainer gets read and execute access to the checked copy and traverse access to its folder, which is its working folder. Its environment holds only what Windows gives an AppContainer (its own `LOCALAPPDATA`, `TEMP` and `TMP`), from the `LOCALAPPDATA` Lysis passes, which `CreateProcessW` needs. There is no restricted-token fallback (Ronald, 2026-12-25) and no CPU-time cap in the job: the host's own time limit stops a plugin. What every AppContainer can still read (Windows' own files, much of `HKLM`) it can read too; the reviews suggest a less-privileged AppContainer, a child-process policy and process mitigations as later hardening. The probes (files, a process, memory) run on Windows too; a sandboxed plugin's own `TEMP` is its AppContainer's, removed with the profile, and the loopback probe means nothing there, since Winsock doesn't start in an empty environment. Open after the re-review: while it runs, a sandboxed plugin can write without limit to its own AppContainer folder and storage (a deny-write ACE on that folder is untested); and a profile that a plugin which wouldn't stop kept alive is left until a later run sweeps it. Tests check that two starts get different profiles named for their run, that each is gone afterwards, that a sweep removes a profile whose run is gone and keeps one whose run goes on and a name Lysis doesn't make, and, on every system, which looks at an owner count as gone, running or unknown.
- **Unsigned plugins run only through a signed loader** (Ronald, 2026-12-24: "I would want an unsigned plugin to be loaded through a signed plugin loader"). Lysis itself never starts an unsigned program: no flag, config entry or environment variable makes it.
  - A loader is a signed plugin whose certificate also has `id-lysis-kp-pluginLoading` (above). It is an interpreter: it runs the unsigned code itself, for example as WebAssembly, inside its own unchanged sandbox and limits. It never starts another process and never opens a file, so the sandbox needs no exception for it, and the unsigned code has no more rights than the loader.
  - The host, not the loader, finds the unsigned code. It comes only from a file the user names in the config (`loaded-plugins:`, each entry the file, its SHA-256 and the loader to run it with), with the config file's permission rules. The host reads it and hands it to the loader over the pipe. It never comes from an archive or from the data stream.
  - A loader's signed manifest has `loadableArcs`, the arcs under which what it loads may offer ids, and they must also be allowed by its certificates. Here alone the host takes ids from the hello, only inside `loadableArcs`, and the codec or prep role still comes from the arc each id sits in. It refuses any id that another accepted plugin offers, so a loaded plugin can never claim zstd's built-in name, Vlinder's arc or a signed plugin's id.
  - A loader is used for reading only when the config or command line names it, never just because it is in `plugin-dir`. `sandbox: false` never applies to a loader, so loaders don't run on macOS until Lysis has a sandbox there.
  - `list` and `verify` say which installed loader would decode each blob. The archive itself records only the id, the format version and `impl`.
  - Vlinder may ship a development loader for plugin authors, with `loadableArcs` set to a development arc only, that warns on stderr each time it runs.
- **Turning plugins on.** For reading, plugins come from `plugin-dir` (default `~/.lysis/plugins`, or `$LYSIS_HOME/plugins`), which must follow the config file's ownership and permission rules. `--no-plugins` turns them off, and `--no-config` does too unless a plugin is named with a flag, so a service that opens untrusted archives runs none by accident. For writing, a plugin is used only when the config file or the command line names it (`plugin: [lysis-preflate]`), so dropping a file into the folder never changes what new archives need. Every archive a plugin helped write is flagged in `create`'s report and in `list`: it is the one exception to "the writer stays within the defaults", because a reader without the plugin can't read those files. When an append would reuse a blob made by a plugin codec this writer can't undo, it reuses it and doesn't read it back, and the report says so (Ronald, 2026-12-25: "we're fine trusting the hash. So just reuse it and warn that you couldn't read back"): a blob's key is the digest of its bytes and an archive holds one blob per key, so it can't be written again, and a reader still checks the bytes against the key.
- **In the code (2026-12-25, step 4e1: settings and reading with plugins).** `ArchiveReader::set_plugins` takes a `PluginSteps`, which undoes a plugin codec or prep step given its table entry, role, params, input and the size its output must have; the library runs no plugin itself. A content that needs no plugin is read as before. One that does is restored in memory: every step resolved, every plugin it needs found (`PluginSteps::check`, so a missing plugin is found before another is handed the archive's data) and every size checked against the new reader limit `max-plugin-stream` (1 GiB by default, 1 KiB to 64 GiB) before any plugin is asked anything, then each part decoded (a plugin codec's by its plugin) and checked against its key, the parts' sizes against the content's, the prep steps undone from the last, each answer checked against the size the archive records, and the file against its digest; a plugin's failure is `Error::Plugin`. Buffers are reserved whole, and a reservation the system can't meet is refused rather than an abort; reading holds at most about four times `max-plugin-stream` at once while a plugin codec part is undone (the stream so far, the part's payload, the copy the host sends and its output, reserved exactly), three for a prep step. The plugin folder's check follows the named path: every folder that holds a link on the way is checked too. On Linux a plugin is killed when the thread that started it ends, so a host starts, uses and stops a plugin on one thread. An arc in `plugin-sandbox-off` shorter than an enterprise's, such as one under `2.25`, is refused for now. In the CLI, `extract` and `verify` read with the plugins installed in `plugin-dir`, looked for only when a content needs one, so a plugin folder that can't be used stops only what needs a plugin (with a warning saying why, exit 1), and `list` names each step and the plugin that would undo it (or `(no plugin)`), prep steps first. Each step starts a fresh plugin process, asks it how much memory the step needs and refuses it above `plugin-max-memory`, then stops it. The plugin folder must pass the config file's ownership and permission checks, where its path names it and where it really is (it is read from there), and may not be open to others even with the sticky bit; nor may each plugin's folder or any file in one. A plugin folder that fails the trust checks is ignored with a warning saying why, escaped. Files the config names (CRLs, developer roots) are checked as the config file is and read up to 1 MiB. On Linux a plugin dies with the lysis that started it, even one killed with SIGKILL (`PR_SET_PDEATHSIG`, set before its first instruction, with a check that the parent is still there; Windows' job object does the same). Settings, as flags and config keys: `--no-plugins` (and `--no-config`, which turns plugins off), `plugin-dir`, `plugin-max-memory`, `plugin-time-per-mib`, `plugin-max-stderr`, `plugin-exit-grace`; in the config file only, the ceilings `plugin-max-memory-ceiling` and `plugin-time-per-mib-ceiling` that no flag may pass (none by default), `plugin-sandbox-off` (arcs or signer certificates' SHA-256), `plugin-crls`, `plugin-timestamp-required`, `plugin-crl-required`, `plugin-clock-skew`, `plugin-crl-grace`, and, in a developer build only, `dev-plugin-roots` and `dev-tsa-roots`. A path in the config file is relative to its folder, and one starting with `~` is refused, since nothing expands it. An arc in `plugin-sandbox-off` must be at least an enterprise's own (`1.3.6.1.4.1.<number>`). `--plugin-dir` with `--no-plugins` or `--no-config` is refused. `plugin-dir` may be set from any config file, since `LYSIS_HOME` already chooses the default folder and every plugin must still be signed. A file that `LYSIS_CONFIG` or `LYSIS_HOME` chose may tighten these but never loosen them (the sandbox, the trust checks, developer roots, a plugin limit above its default); such a key there is an error naming it. A release build refuses developer roots from any file. A developer build says so in `lysis --version`, warns on every run that loads developer roots, and the CI runs the CLI's plugin scenarios in one, with the test plugin signed under the test roots and run in the sandbox. On Linux without Landlock, a sandboxed plugin's first run says once that it runs under seccomp and `no_new_privs` alone. Not yet: per-plugin limits (`plugin-limits:`), `plugin-tsa-anchors` and accepted TSA policies (Vlinder's timestamp authority doesn't exist yet), `max-plugins` and `max-plugin-program` as settings, `max-expansion` and the `plugin` key for writing (step 4e3), a command that runs `remove_sandbox_profile`, and a CPU-time limit as a second stop for a plugin (the host's own time limit stops it now).
- **In the code (2026-12-25, step 4e2: the preflate plugin).** `crates/lysis-preflate` is the plugin program, built on `lysis-plugin`'s `serve` and never a dependency of the CLI, so the Lysis binary holds no LGPL code; CI checks that neither `lysis` nor `lysis-cli` depends on `cabac`, and builds the plugin on its own (`lysis-preflate-<target>`). It offers one prep step, `{ id-lysis-plugin 1 2 1 }` format 1, with an expansion bound of 1,032, and its `impl` names preflate-rs's exact version. It takes a stream by its first octets (gzip, ZIP, PNG) and finds the deflate streams by reading the format's own structure (Ronald, 2026-12-25: "Build it on that plan"): every gzip member; each ZIP local entry that is deflated and not encrypted, from the start of the file, until an entry's length can't be known; and the zlib stream that a run of PNG IDAT chunks carries. preflate reads at most four times the file's length while streams are looked for, so a crafted file can't make that quadratic. A stream preflate can't rebuild exactly, or that doesn't end, stays as it is, and a file with none it can use is declined. The prepped stream (format 1) is a DER header listing the parts (kept octets, deflate streams with their text length, rebuilt length, CRC-32 and corrections, and PNG IDAT runs with each chunk's length and CRC), then every part's octets in file order, so the codec sees the inflated text together and the corrections stay out of its way. The params record the prepped and original sizes, the largest stream and IDAT run, and the part count, so the plugin can estimate the memory undoing needs before it sees the stream: the two buffers, seven octets per octet of the largest text (its copies and preflate's tokens), three copies of the largest stream, the largest run, the decoded header and 64 MiB. Undoing 30 MB of text that is all literals used about two thirds of the estimate, and a scenario undoes such a stream through the host with no more memory than the plugin asked for. The estimate holds for a stream this plugin wrote; for a crafted one, `plugin-max-memory` and the time limit are the bound, sandboxed or not. Undoing counts the header's parts before decoding it, then checks every length against the params, the body and the size asked for before rebuilding anything; checks preflate's parameters at the start of each stream's corrections (a 32 KiB window, matches of at most 258 octets, some tokens in every block), since preflate trusts them and some make it panic or loop; and checks each rebuilt stream against its recorded length and CRC. Prepping writes only parameters that pass the same check, undoes its own output before handing it over, and declines what doesn't round-trip or is past the output limit or the expansion bound. The inflated text of one file is capped at 1 GiB, since preflate counts positions in 32 bits. A panic inside preflate is caught: a stream it can't take, or a refusal. An allocation that fails stops the plugin instead, which the host reports as a failure. Crafted corrections can still make preflate allocate from counts it reads, or emit empty blocks until memory runs out, and the plugin can't check those before preflate reads them: for such a stream, only the host's memory and time limits stop it. The plugin's own panics print no location, so preflate's source paths don't reach the host's error. Errors name preflate's exit code, never its message, which carries paths from the machine that built it. Dependabot leaves preflate-rs, `cabac` and `bitcode` alone, since a bump of any of them is a new format version. Two fuzz targets, `preflate_undo` and `preflate_forward`, cover undoing an arbitrary prepped stream and prepping an arbitrary file. The plugin is signed with developer roots until Vlinder's CA and timestamp authority exist; its scenarios install it signed under the test roots and run it through the host in the sandbox. Not yet: its own release tag and version; signing in CI, only for builds from `dev`; and, before its first release, a notices file with the LGPL, GPL and other licence texts its dependencies need, and the corresponding source with each binary. Prepping holds the file, every stream's text and the prepped stream at once; a writer runs it under `plugin-max-memory` and the time limit, like any step (step 4e3).
- **In the code (2026-12-25, step 4e3: writing with prep plugins).** `ArchiveWriter::set_prep_plugins` takes a `PrepPlugins`, a `PluginSteps` that can also say which step takes a file (by its path in the archive and its first 4 KiB) and prep it into at most a given number of octets; without one, nothing is prepped. A file that is empty, or larger than the writer's `max-plugin-stream` (the reader's default, 1 GiB, or less), is never offered. The usual codecs race on the file first and its winner is round-tripped as before; only that winner's output is kept while the rest go. For a file a step takes, the writer then reads it whole, preps it once and runs the same codecs on the prepped stream; a prepped candidate counts its payload plus its params and wins whenever it is smaller than the file's own winner (Ronald, 2026-12-25: "any gain is enough"), and on a tie the file stays unprepped. Before a prepped candidate is kept, its payload is decoded and checked against the prepped stream's key, and the stream is undone through the plugins (a fresh process) and checked against the file's digest; on any failure the next smaller prepped candidate is tried, then the file's own winner. What a step gives back is checked, never trusted: a step in a codec arc, a format version of 0 or a bad `impl` is refused, and so are output past the limit, an empty stream, params over 1 KiB and a stream that is already a blob in the archive. A step that declines, fails or is refused leaves the file unprepped, and so does memory or temp space the writer can't get for prepping, and a table that can't take the step; the report says why (`Outcome::Written` gains `prep`: the step, and whether a prepped candidate won, lost or wasn't raced). The kept content records one plugin prep step, its `outputSize` and `preppedSize`, and the manifest's table gains the step (id, the format version from the signed manifest, and the build from the plugin's hello) only when the chain doesn't list it yet, so an index counts across the chain; the writer keeps the table within the default `max-plugin-steps`. Before an append first adds a step, it checks that no content the chain carries over names an index past the chain's table, since that index would come to mean the new step; a blob's codec index isn't checked this way yet (until delta manifests, step 9). An append that reuses a blob a plugin codec made, where no plugin of the writer's can undo it, keeps the reuse and leaves it out of the read-back, and `Outcome::BlobFound` says why. `PrepPlugins::release` tells the plugins the writer is done with a file, so a plugin that took it doesn't stay running. `finish()` reads every content written in the run back through the plugins. In the CLI, `create` preps only with the plugins `plugin` (config list) or `--plugin NAME` (repeatable, `none` clears) names, in that order, and stops before writing anything when a named plugin isn't installed, was refused or offers no prep step; naming one keeps plugins on with `--no-config`, `--plugin` with `--no-plugins` is refused, and only `create` and `config` take `--plugin`, so a command that reads can't turn plugins on with it. `none` clears the names before it. The `plugin` key, like a loosened plugin limit, is read only from the default config file or one named with `--config`, since it makes every archive written need that plugin. Each file starts a fresh plugin process, which is asked whether each of its prep steps takes the file and, if one does, preps it and stops; the round trip and the read-back each start another, within the default `plugin-max-memory` and `plugin-time-per-mib` whatever the run's own are, so a default reader can undo what is kept. A process whose hello names another build than that plugin's first one in the run is refused, so the table names one build per plugin. The host grows a forward's output only with memory it can get, and refuses otherwise. `max-expansion` (config map from a step id or `default` to a number, or `--max-expansion STEP=N`, repeatable) caps a step's output at the file's size times the smaller of that cap and the step's own declared bound; a cap above the default (64) is read only from the default config file or one named with `--config`, like the plugin limits. `create`'s summary counts the files prepped by a plugin and names each plugin step the archive now needs; a file left unprepped is a note on standard error with the reason. A smaller prepped candidate that failed its round trip is a note too. `list` notes on standard error each plugin step the listed files use, since a reader without it can't read those files. Plugins run on the thread that started them. Not yet: plugin codecs in the race, an `append` command in the CLI, and a cap on the writer's own memory while prepping: at its peak it holds the file, the host's copy of it (made without a fallible reservation yet), and the forward's output as it grows by doubling, so up to about five times `max-plugin-stream`, and the prepped stream's candidates and their spool can take about four times it in the temp folder, while the plugin itself is bounded by `plugin-max-memory`. The writer's undo check honours `plugin-sandbox-off`, so a plugin the config runs unsandboxed is checked unsandboxed too. A plugin sees the path and first 4 KiB of every file it is offered, and what it writes to standard error is shown, escaped, which fits "Plugins see plaintext".
- **In the code (2026-12-25, step 4e4: the PDF stream scanner).** `lysis-preflate` offers a second prep step, `{ id-lysis-plugin 1 2 2 }` format 1, with the same expansion bound (Ronald, 2026-12-25: "let's finish step 4"). It takes a file with `%PDF-`, a digit and a dot in its first kilobyte, which the deflate step no longer takes, and each step declines the other's files. It finds the streams by scanning, never by reading the cross-reference table, so a damaged or updated PDF still works: a lexer that skips comments, literal and hex strings, follows dictionaries up to 64 deep (starting over past that, and at each `endobj`), and treats a `stream` keyword right after a dictionary, then at most four octets of spaces or tabs and an end of line, as a stream. The stream's data ends at a direct `/Length` when `endstream` follows it within four octets of white space, else at the next `endstream`; the lexer goes on after the data, so a recognised stream's data is never read as tokens. (A `stream` keyword the scan doesn't recognise leaves its data to the lexer, which may then miss later streams; that loses compression, never bytes.) The caps keep a crafted run of white space from being read once per stream. Names are compared with their `#xx` escapes read, so `/Encr#79pt` is `/Encrypt`. When the dictionary's filter is `FlateDecode` (or `Fl`), alone or first in an array, the data is a zlib stream: its two header octets and its Adler-32 are kept as they are, and the deflate stream between them is rebuilt when preflate rebuilds it exactly and the checksum is the text's. Object streams and cross-reference streams are prepped the same way; `/DecodeParms` predictors sit above the deflate layer and don't matter. A file with an `/Encrypt` key outside stream data is declined, found by a first lexer pass that rebuilds nothing, so an encrypted file costs one pass and not preflate's work on every stream. In an encrypted PDF that key is in the trailer or a cross-reference stream's dictionary, never compressed; declining is to save work, not a security boundary, since every prepped stream is undone and checked before it is kept. The prepped stream has the deflate step's layout, the zlib framing as kept octets, so the plan's extra segment kind wasn't needed; undoing is the same code. The limits are the deflate step's: the 1 GiB text cap, the look budget of four times the file, and the undo check before handing anything over. A new fuzz target, `preflate_pdf_forward`, preps arbitrary octets behind a PDF header; `preflate_undo` covers undoing, since the layout is shared. Undoing and the memory estimate now refuse a step or format version the plugin doesn't write. Since a plugin's hello must match its signed manifest exactly, a manifest signed for 4e2 that lists only the deflate step refuses this build: the plugin's manifest must be signed again listing both steps. Not yet: a PDF whose stream dictionary has a `/Length` that is wrong and no `endstream` after it keeps the rest of the file as it is; a `/Filter` given by reference isn't followed; and a file of many tiny FlateDecode streams costs preflate's setup per stream (about 1 s per MiB measured) and preps to about twice its size, which the writer then doesn't keep.
- **Plugins see plaintext.** On both sides they handle the decrypted contents of an encrypted archive, so a plugin is trusted with the data; the sandbox keeps it from passing that data on.

### What changes in the plan

- Step 4 becomes the plugin interface, the host and preflate as the first plugin (a separate crate, `lysis-preflate`, built and released on its own). With the plugin in place, a Lysis build without it has no LGPL code, which is what the Cargo feature was meant to give.
- Built-in codecs stay built in: zstd, xz and stored are what every reader needs, so an archive made with only built-ins never needs a plugin. OpenZL moves to a plugin, `lysis-openzl` (Ronald, 2026-12-24), which takes its C++ build off the main release.
- "Building for long-term restore" gains: keep each plugin's release and signed manifest next to an archive that uses it.

## Deduplication

Deduplication happens in the format itself, at two levels, both on by default:

- **Whole files.** Each distinct original is stored once, keyed by its digest. Every path that has that content gets its own file entry pointing at the same content. This costs nothing in compression ratio and skips all the work for a repeated file.
- **Blocks within files.** The prepped stream of every file at or above the chunk threshold is cut into content-defined chunks with FastCDC (the `fastcdc` crate's `v2020` streaming chunker). Content-defined cut points depend on the bytes around them, so an insertion near the start of a file moves only the nearby boundaries and every later chunk still matches. Files that share long runs (versions of a document, a dataset with appended rows, a trimmed copy of a recording) store the shared chunks once. Each chunk is a blob keyed by the digest of its bytes.

Chunking runs after prep, so two Office files or PDFs that differ only in their deflate settings still share chunks of their inflated content.

**Chunking parameters** (library `Options::chunking`, CLI flags in brackets):

| Setting | Default | Meaning |
| --- | --- | --- |
| enabled (`--no-chunking`) | on | Off means whole-file dedup only. |
| threshold (`--chunk-threshold`) | 4 MiB | Files smaller than this are one chunk. |
| min (`--chunk-min`) | 256 KiB | No chunk is smaller, except the last. |
| avg (`--chunk-avg`) | 1 MiB | Target average chunk size. |
| max (`--chunk-max`) | 4 MiB | No chunk is larger. |

Smaller chunks find more duplicates but compress a little worse (each chunk is compressed on its own, without the context of its neighbours) and make the manifest larger. The defaults favour compression; the `lysis stats` run planned for the prototype is where to tune them.

**Codec choice with chunks.** The candidates compete once per content on its whole prepped stream, which is where their relative sizes are measured. The winning codec then compresses each new chunk on its own. A chunk that is already in the archive is reused as stored, whatever codec it was written with.

**Parameters across appends.** The manifest records the chunking parameters that were used. An append adopts them unless the caller overrides them, because different parameters produce different cut points, and the new chunks would stop matching the old ones. Mismatched parameters never break an archive; they only lose dedup.

`fastcdc`'s `v2020` chunker returns the same cut points for the same input and parameters, but the crate notes that its implementations differ from each other, so the algorithm is recorded in the manifest along with the sizes.

**In the code (2026-12-30, step 5a: chunked writing).** `fastcdc` 5.0.0, pinned exactly with no default features (it has no dependencies of its own and no `unsafe`), cuts with `StreamCDC`, reading the stream once and holding at most one largest chunk. `Options::chunking` is `None` for the default sizes, `Chunking::Off`, or `Chunking::On(ChunkSizes)`, checked against the chunker's own bounds (a smallest chunk of 64 octets to 1 MiB, an average of 256 octets to 4 MiB, a largest of 1 KiB to 16 MiB, all even, `min <= avg <= max`, and a threshold of at least 1 octet), and a largest chunk at most 64 times the smallest (`MAX_CHUNK_RATIO`): the chunker moves up to a largest chunk of its buffer for every chunk it cuts, so a wide ratio makes cutting slow. A stream that would be cut into more chunks than the default `max-records` is refused. That is a coarse bound: it counts one stream, not the whole archive, and the manifest's own limit (`max-manifest`, about 100 octets a chunk) can be reached first, which the writer only finds when it finishes. Step 5b replaces it with a budget shared by every stream of the archive. Three choices the design left open (Ronald, 2026-12-30: "Yes" to the step 5 plan): a chunk the winning codec doesn't make smaller is stored as it is; a file whose every chunk is already in the archive is not raced or prepped, and its content just lists them (`Outcome::ChunksFound`); and the threshold applies to the stream that is written, the prepped stream when prep wins. The file's own chunks are found before the race, so that check costs one read of the file; the prepped stream is cut once it has won. The chunks, joined, must give the digest and size the stream was hashed to, or the stream changed while it was read and is refused before anything is written. Each new chunk is encoded with the winner's plan, as many at a time as the race runs candidates (at most `jobs`), so encoding chunks takes no more memory than the race did, decoded and checked against its key before it is written; a chunk whose octets no longer match the key it was cut with means the file changed while it was read, and is refused. The manifest records `fastcdc 5.0.0`, FastCDC 2020 and the sizes once a content is cut. `Outcome::Written` gains `chunks` (how many, how many new, how many reused); its `payload_size` is then what the new chunks' payloads add up to. A reused chunk a plugin codec made is left out of the read-back when no plugin here can undo it, as a reused blob is. An append whose options leave `chunking` unset cuts with the sizes the archive records, when the same chunker version recorded them, so its new chunks line up with the old ones; reporting which sizes were adopted, and a floor on sizes taken from an archive someone else made, come with step 5b. Not yet: the settings and flags in the CLI, and what an append does when they are set to other sizes (step 5b); keyed chunking (step 6). The CLI writes with the default sizes, or the recorded ones on append, until 5b. The whole file is still raced when only some of its chunks are new; racing only the new chunks is a later improvement.

**In the code (2026-12-30, step 5b: settings, flags and appends).** The CLI takes the `chunking` block of the config file (`enabled`, `threshold`, `min`, `avg`, `max`, sizes with KiB and MiB) and `--no-chunking`, `--chunk-threshold`, `--chunk-min`, `--chunk-avg` and `--chunk-max`, through the same `Setting` machinery as the other settings, and `lysis config` shows each as `chunking.<key>` with where it came from. When chunking is on and no size is set, the writer's `chunking` stays unset, so an append cuts with the sizes its archive records; once a size is set, the four sizes together, with the defaults for the rest, are the writer's, and they are checked as in 5a, with an error that names all four sizes and where each came from. Any `--chunk-` flag turns chunking on over the config file, and refuses to go with `--no-chunking`. `Report::chunk_sizes` says, on an append, whether the recorded sizes were adopted, or that the append cuts with other sizes or none, so its new chunks won't line up with the archive's (the recorded sizes are then replaced once a stream is cut). The chunk budget is now shared by the whole archive. It counts the manifest's blobs and the parts its contents list, the chain's and this run's, against the smaller of the default `max-records` and the default `max-manifest` over an estimate of twice the digest length an entry (measured: about 53 octets with SHA-256, 85 with 512-bit digests), and allows half the room left in chunks, since a new chunk adds a blob and a part. File entries aren't counted, so very many small files can still reach `max-manifest` on their own. A stream that would pass it is stored as one part, and when that is the stream written for a file, the file is named in `Report::stored_whole`, which `create` reports as a note. `create`'s summary says how many chunks were stored and reused when any file was cut. Not done: the CLI has no append command yet, so the append report is the library's alone; `list` is unchanged, since another column would change its output; a floor on sizes adopted from an archive someone else made, and racing only a file's new chunks, are later improvements.

### The dedup index

The manifest is the dictionary. Every key is a `Digest` made with the writer's hash (the header's `digestAlgorithm`, unless an append chose another), and each names its algorithm:

- `Manifest.blobs` maps each blob key (the digest of the blob's decoded bytes) to the byte offset of its record in the file. Each key appears once, so each chunk or whole-file stream is stored once.
- `Manifest.contents` maps each original file's digest to its `Content`: how to rebuild it (prep steps and the ordered list of blob keys).
- `Manifest.files` maps each path to the digest of its original. Many paths can share one `Content`.

While writing, the writer keeps the same two maps in memory as hash tables (blob key to offset, original digest to content). Before compressing anything it looks up the original's digest, and before writing a chunk it looks up the chunk's key; a hit means only a reference is added.

Appending to an existing archive:

1. Read the trailer from the end of the file (its length is in the last two octets), check its CRC-32, and read the newest manifest, checking its digest; then walk `previous` back to the first manifest, checking each `previousDigest`, and apply the deltas in order.
2. Load the chain's blob and content maps into the writer's hash tables.
3. Write new blob records after the old trailer, only for keys not already present.
4. Write a new delta manifest holding only what this append adds, replaces or removes, with `previous` and `previousDigest` naming the old newest manifest, then a new trailer.

**Each manifest is a delta** (Ronald, 2026-12-24, on the call: a full snapshot in every append "doesn't make sense"). A manifest records only what its append changed, over the manifest its `previous` points at; the first manifest, with no `previous`, is a delta over an empty archive, so an archive that was never appended to reads exactly as before. There are no full checkpoints: a reader rebuilds the tree by hopping back along `previous` to the first manifest and applying the deltas in order (Ronald: "it's easy enough to just hop back to the previous manifest and continue from there").

- **What a delta holds:** the blobs and contents it adds, the file and link entries it adds or replaces, the empty-folder entries it adds, the plugin steps it adds to `transformsUsed`, and `removed`, the paths of files and empty-folder entries it takes away. A path added again replaces the old entry; a delete is an entry in `removed`; a rename is a removal of the old path and an entry under the new one that points at the same content, so nothing is compressed again.
- **Rules per delta.** Each list is sorted and unique, as today. A path may not be both added and removed in one delta (adding it already replaces). A removed path must exist in the tree before the delta, and a blob or content the chain already has may be listed again only unchanged, which is ignored; so today's appends, which repeat every entry, still read correctly as deltas. After each delta the tree must pass the same checks a writer's manifest does (paths, no file that is also a folder, empty folders as leaves), and each file must point at a content the chain lists. Names that would collide only on a system that folds case or refuses some names are Windows' and macOS' problem, refused by extract there.
- **The chain is hash-linked.** Every manifest after the first carries `previousDigest`, the digest of the previous manifest record, beside `previous`. The trailer covers the newest manifest, so the whole chain is covered from the trailer back, and an append signature or a sealed manifest's authentication covers every earlier append through it. A reader refuses a chain whose digests don't match, a `previous` that doesn't point back to an earlier manifest, or a loop. In the code (2026-12-24, ahead of the rest of step 9, Ronald on the call: digest first, so the plugin host stands on a bound chain): `previousDigest` is the digest of the whole previous manifest record (tag, length and value), with the header's hash, as its trailer gives it; it is there exactly when `previous` is. The writer sets it on every append. Opening an archive compares it with the previous manifest's trailer, without reading that manifest, and checks that only blob records lie between that trailer and the newest manifest, so `previous` can't skip an append that is really there (the check is relative to that manifest; the table walk below anchors it at the header); reading the chain's table of plugin steps makes both checks at every hop, comparing the digest with the record itself, and so does `verify`. So an older manifest can't be changed and resealed without changing the newest one too, and the newest is covered by the trailer and, later, by the append signatures. Archives with appends written before this change have no `previousDigest` and are refused; none was released.
- **Compressed manifests** (Ronald, 2027-01-01, on a call: "they should be compressed only with built-in stable compression ... just pick a compression algorithm and use that. Systematically."). In the code (2027-01-01): every manifest record holds one zstd frame of the manifest's DER, in an OCTET STRING so the record stays DER, with no codec search and no plugins; an encrypted archive compresses first and seals the frame. That leaks how well a manifest compresses: someone who can add files to a folder that gets backed up, and see the size of each sealed append, could test guesses about other paths in the same append, as CRIME did with HTTPS. This is accepted for now; padding the sealed frame to a size bucket would close it. The frame must say how much it holds and take no more room than zstd needs for that much, so a frame can't be padded out to make the reader read and hash a large record that decodes to little, and it is decoded in one pass into a buffer of exactly that size, wiped when dropped. The writer's level is `manifest-zstd-level` (19 by default, 1 to 22), in the config file and as a flag; the reader needs no setting. The reader decodes each manifest within what is left of `max-manifest` after the manifests read before it: a frame that doesn't say how much it holds, or says it holds more, is refused, it is decoded in one pass into a buffer of its own size, so no window is held beside it, and anything after the frame is refused. A frame may grow its input a little, so the stored record may be up to `max-manifest` plus 1/128 and 64 octets. No release had shipped, so there is no reader for the older plain manifests.
- **Limits.** The walk counts against `max-records`, the manifests' sizes add up against `max-manifest`, and their number is held to `max-manifests` (65,536 by default, 2^24 at most), since opening reads and holds every one: the two size limits alone allowed millions of tiny appends. Since manifests are compressed, each manifest, and the chain's together, count by the DER they decode to, so a chain of small frames can't decode to many times `max-manifest`.
- **Cost.** Opening an archive reads every manifest in the chain and every record header between them (a few octets each, skipping the blobs' contents), so open time grows with the number of appends and blobs rather than staying flat; for tens to hundreds of appends that is small next to the data.
- **What stays in the file.** A replaced, renamed or removed file's content and blobs stay in the file (an append never rewrites earlier bytes), and the chain still lists them, so a later append can deduplicate against them and adding the same file back costs nothing. `list` shows the current tree (with `--history`, each append's changes), and `verify` checks every blob the chain lists. Removed data is still readable by anyone who can read the archive; a later `lysis compact` could copy only the live blobs to a new archive.
- **In the code (2026-12-31, step 9a).** Each manifest is a delta, and `removed [6]` lists the file paths it takes away. Opening an archive walks `previous` back to the first manifest, checking at every hop the digest against the record, that only blobs lie between, that the header digest uses the header's hash, and each manifest's own lists; it then applies the deltas oldest first into one tree, which `list`, `extract` and `verify` use, and joins the table of plugin steps once, so a damaged older manifest or table is refused at open rather than when a file first needs it. A delta is refused when it removes a path the tree doesn't hold, both adds and removes a path, lists a blob again at another offset or a content again changed, or leaves a content part or a file's content that the tree doesn't list. Each delta's blobs must lie between the start of its epoch (the header, for a plain archive) and its own manifest. The manifests' stored sizes add up against `max-manifest` (a sealed manifest's against the sealed allowance, and each one's plaintext against `max-manifest`), and the writer refuses an append that would pass a default reader's limit. The writer records what the tree held when an append opened and writes only what changed: new blobs and contents, files added or changed, and `removed`; `ArchiveWriter::remove` and `ContainerWriter::remove` take a path away, and adding it back in the same append is a replacement, not a removal. `ContainerReader::history` gives each delta's added, replaced and removed paths, and `lysis list --history` prints them, one line per path: the append's number (1 is the first manifest), the change, and the path. After the Opus reviews (2026-12-31): the manifests' sizes count from the newest one, so open stops before it reads past `max-manifest`; a single older manifest over it is named; `max-manifests` bounds their number, and an append to a chain at a reader's default is refused before anything is written; the older manifests are moved into the tree, not copied; a path a delta adds may not be a file under another file or over a path under it, at open and in the writer; an index a content or blob names must be below the table as it stood after its own delta, so a later append can't change what an earlier one meant (an index past the whole table is still refused where it is used, as before); and a second key epoch between two sealed manifests is refused as needing a newer lysis. Empty folders in `removed` came with step 9c, and links with step 9d.
- **Encrypted appends.** Each sealed manifest is a delta in its epoch. With only an encapsulation key, a writer can't read the earlier manifests, but it doesn't need to: it starts a new epoch and writes a delta that only adds, with `previousDigest` taken over the previous sealed record as it is stored. It can't rename or remove, because it can't see what is there.

## Delta against an earlier version (planned, not in the code)

Ronald, 2026-12-24, on the call: "add it to the plan". With delta manifests an archive keeps every version of a file, and the new version of a file is often a small change to the old one. Deduplication saves only the chunks that didn't move; a delta saves the rest.

- **A built-in codec, `zstdDelta`.** zstd can compress a file with another file as its dictionary (`--patch-from`, `ZSTD_CCtx_refPrefix`), and the output is an ordinary zstd frame that decodes only when the same base is given back. So a new version becomes a small blob whose `CodecInfo` names its base: `ZstdDeltaParams` holds the zstd parameters, as `ZstdParams` does, plus `base`, the `originalDigest` of the content it was made against. It is stable, because the frame format is zstd's own, and it competes under the winner rule like zstd, xz and stored: it is kept only when it is the smallest.
- **Choosing the base.** The writer tries, as the base for a file, the content the same path had in the chain before this append, since that is usually the previous version. A rename keeps the content, so a renamed file still finds its base. The base must be a content the chain already lists (never one written later), so bases can't form a loop.
- **Chains.** A base may itself be stored as a delta, so restoring one file can mean decoding a chain of bases. The writer keeps chains short: `delta-max-depth` (writer setting, default 8) stops it from making a delta whose base chain is already that deep; it then compresses the file on its own instead, which starts a new chain. A reader refuses a chain deeper than `max-delta-depth` (reader limit, default 16, ceiling 256) before decoding anything.
- **Memory.** zstd needs the whole base in its window, so the base's size must fit within the frame's window, which `max-zstd-window-log` already bounds (128 MiB by default), and the reader checks the window as for any zstd frame. A file whose base is larger than `delta-max-base` (writer setting, default 128 MiB, the same as the default window) isn't tried as a delta.
- **When it is tried.** `delta` (writer setting, `on` by default, `off` to never try) and `delta-min-size` (default 4 KiB, below which the base's overhead isn't worth it). Only whole-file contents with no prep step are tried, against a base that is also whole-file with no prep; chunked contents keep deduplicating by chunk. Deltas of chunked or prepped contents are a later step, if measurements show they pay.
- **Bases must stay.** A delta blob is useless without its base, so the base's content and blobs can never be dropped while a delta uses them. Removing or replacing a file never drops content anyway (see "Appending"); the planned `lysis compact` must either keep every base a live content needs, or rewrite such contents without their deltas.
- **Encryption.** A delta and its base must be in the same epoch, because the base is named by its keyed digest; a writer that opens a new epoch with only an encapsulation key can't read any base, so it makes no deltas.
- **Verify and the round-trip check** decode a delta by first restoring its base (through its own chain) and then checking the result against the blob key, as for any blob.
- **To measure first:** how much this saves on real version histories (source trees, documents, VM images), against what chunk deduplication already gets. The plan step starts with that measurement, as preflate's did.

## Encryption

Encryption is optional. Without it, archives are exactly as described above. With it, everything except the trailer and the public parts of the key slots is encrypted, and the archive can be opened by any one of several recipients' decapsulation keys or passwords.

### Key hierarchy

- Each **key epoch** (see "Appending" below) has a random 32-octet **content key** (CK), drawn from the operating system's random generator.
- CK is wrapped by one or more **key slots**. Whoever can open any one slot gets CK.
  - **Recipient slot.** The writer encapsulates to the recipient's encapsulation key with the PQ/T hybrid protocol KEM from Ronald's white paper "KEM for AMP and DNP3-SL" (v0.6, 18 December 2026, section 9), using the Lysis parameterisation below. The KEM's 32-octet output is the key-encryption key (KEK).
  - **Password slot.** P = Argon2id(password, salt, parameters), 32 octets. Then KEK = HKDF with the epoch's hash: HKDF-Extract with the slot's own random 32-octet `kekSalt` and P as the input key, then HKDF-Expand to 32 octets with info = `"Lysis password KEK"` followed by the DER encoding of the slot's `KekContext` (below). PBKDF2, where it is kept, takes Argon2id's place in the same steps.
  - **Key wrap** (decided by Ronald, 2026-12-19). Every slot wraps CK with AES-256 Key Wrap (RFC 3394) under its KEK, which gives 40 octets. Key Wrap is made for wrapping keys, needs no nonce and is what CMS uses. The algorithm is named by OID in the epoch record (`keyWrap`, today `id-aes256-wrap`, `2.16.840.1.101.3.4.1.45`, parameters absent as RFC 3565 says), so a later version can choose another wrap. Its 64-bit integrity check is enough here, because forging a wrapped key can only be tried one decryption at a time.
  - **Binding.** Both kinds of KEK are derived from a `KekContext`: the DER `ArchiveHeader`, the epoch number, the epoch's AEAD, key-wrap and hash identifiers, and the slot's own public parameters (for a recipient slot its `PqtKemParams`, recipient digest and salt; for a password slot its `kdf` identifier with all its parameters, salt included, and its `kekSalt`). A slot copied into another archive or another epoch, or one whose OIDs were changed, gives a different KEK, so the unwrap's integrity check fails and nothing is downgraded.
- **CK goes through HKDF-Extract first.** Everything derived from CK starts from PRK = HKDF-Extract(`ckSalt`, CK) with the epoch's hash, because RFC 5869 wants a PRK at least as long as the hash's output, and CK is 32 octets while SHA-384 and SHA-512 give 48 and 64. `ckSalt` is a random 32-octet value stored in the epoch record.
- **No empty HKDF salts** (Ronald, 2026-12-30). Every HKDF-Extract in Lysis takes a pseudo-random salt, not an empty one, so the step stays a PRF when either input is seen as the key (the dual-PRF argument). Ronald's rule is a public digest of the contents where that works, and a random value otherwise. A digest of the contents doesn't work here: the salt is needed before anything is decrypted, so it would have to be stored in the clear, and a stored plaintext digest would let anyone confirm a guessed file. So every salt is random and stored beside what it salts: `ckSalt` in the epoch record, `kekSalt` in each password slot, and the per-record `salt` of every sealed blob and manifest (already random). `ckSalt` is bound through the CK commitment and the manifest's `keyEpochDigest`; `kekSalt` is in the slot's `KekContext`.
- **Key commitment** (security review, Ronald, 2026-12-19). The epoch record carries `ckCommitment`, 32 octets: HKDF-Expand(PRK, info = `"Lysis CK commitment"` followed by the DER of a `CommitmentContext`, which holds the DER `ArchiveHeader` and the epoch number). After a slot unwraps CK (the key-wrap check passed), a reader recomputes the commitment and compares in constant time; a mismatch means the archive is refused, not that the next slot is tried. A slot whose unwrap fails (a wrong password, or a slot for someone else) is simply skipped. The key-wrap checks only show that each slot holds *some* key, so without the commitment a writer could give different recipients different keys and so different contents.
- From the PRK, HKDF-Expand with the epoch's hash derives four subkeys, each with its own info string: the blob master key, the manifest master key, the index key (keyed digests for dedup) and the chunker key (keyed FastCDC; as long as the hash's output, like the index key, so it can key HKDF-Expand for the gear table with any hash). The two master keys never encrypt anything themselves; every sealed record gets its own key from them (see "Encrypting blobs and the manifest").

**In the code (2026-12-30, step 6a: the crypto layer).** `lysis::crypt` holds the building blocks and the DER types of this section, with no archive using them yet (that is step 6b). Recipient slots wait for the `pqt-kem` crate (Ronald, 2026-12-30: on hold, since a commission to write the PQT KEM in Rust may come); a reader keeps a recipient slot as it was read and skips it, and an epoch with no password slot gives "this epoch opens only with a key". Ronald's choices for step 6 (2026-12-30): AES-256-GCM-SIV is the only AEAD for now, and a reader refuses AES-256-GCM and ChaCha20-Poly1305 as not supported yet; PBKDF2 is left out, and a PBKDF2 slot is passed over as a recipient slot is, so an epoch whose only password slots use PBKDF2 is refused as not supported yet. The info strings are `"Lysis CK commitment"` followed by the DER `CommitmentContext`; `"Lysis blob master key"` and `"Lysis manifest master key"` (32 octets each); `"Lysis index key"` and `"Lysis chunker key"` (each as long as the epoch's hash, step 6b2); `"Lysis password KEK"` followed by the DER `KekContext`; and `"Lysis blob"` or `"Lysis manifest"` followed by the record's DER associated data, for its 32-octet key and 7-octet nonce prefix. HMAC and HKDF come from RustCrypto's `hmac` and `hkdf` (`SimpleHmac` and `SimpleHkdf`, for SHA-2 and SHA-3 alike; Ronald, 2026-12-30: no hand-written HKDF), with Argon2id from `argon2`, AES Key Wrap from `aes-kw` and AES-256-GCM-SIV from `aes-gcm-siv`, all pure Rust and pinned exactly where pre-1.0. Keys, intermediate secrets and Argon2id's working memory are held in buffers that are wiped when dropped, and an allocator that refuses that memory gives an error rather than an abort (on a system that overcommits memory, the operating system can still stop the process later; `argon2-max-memory` is the real guard). This is best effort: copies the compiler or a crate makes, such as the HMAC key blocks that `hmac`'s `SimpleHmac` keeps and doesn't wipe, and the HKDF blocks T(i) and the PRK-keyed HMAC that `hkdf`'s `SimpleHkdf` leaves behind, are not reached. The commitment is compared in constant time. Before any Argon2id runs, every password slot of the epoch is checked: its structure, and its parameters against `PasswordLimits` (`argon2-max-memory` 4 GiB, `argon2-max-iterations` 16, `argon2-max-parallelism` 64, and `argon2-budget` 64 GiB-iterations, in a `PasswordBudget` that one open carries over every epoch it reads). So whether a password opens doesn't depend on where its slot stands, and an epoch that names a hash the same as the header's is refused, since DER leaves that hash out. A sealed record's writer and reader refuse to go on once they have failed. `tools/crypt-vectors/make_vectors.py` makes known-answer vectors for every composition with pyca/cryptography and Python's `hmac`, and `crates/lysis/tests/crypt_vectors.rs` checks the Rust code against them. The `KeySlot` and `KekContext` slot choices are encoded by hand, as `[n] EXPLICIT`, since the module uses explicit tags.

**In the code (2026-12-30, step 6b1: encrypted archives).** `Options::encryption` (an `Encryption`: one to sixteen `PasswordSpec`s, the limits their slots must fit, the AEAD and the segment size) makes `ArchiveWriter::create` write an encrypted archive: the header, then the one epoch's `KeyEpoch` record with a fresh content key and a password slot for each password, each with fresh salts; then every blob sealed, and the manifest sealed. Every blob key, content digest, part and restored digest is an HMAC with the header's hash under the epoch's index key, and the manifest names it with the HMAC OID (`id-hmacWithSHA256` and the others for SHA-2, `id-hmacWithSHA3-256` and the others for SHA-3), so a plain digest where a keyed one belongs, or the other way, is refused on both sides. A sealed blob's payload digest is the plain digest of its sealed octets, so `verify` can tell a damaged payload from a wrong key; AES-256-GCM-SIV is deterministic, so the writer seals each payload once to digest it and again to write it, and refuses the payload if the two differ. `ContainerReader::open_decrypting` and `ArchiveReader::open_with` take a `Decryption`: the passwords to try, the limits every slot is checked against first, and whether a plain archive is refused (`required`). An encrypted archive with no password given says "this archive is encrypted: give its password", and one no password opens says "no password given opens this archive". A reader given a password never reads a plain archive in its place ("this archive isn't encrypted, but a password was given for it"), since whoever could swap the file could write a plain one; `required` refuses a plain archive with no password given too. Every slot is charged to `argon2-budget` once for each password given, before any Argon2id runs, so whether an archive opens doesn't depend on the order of the passwords. The sealed manifest's `key_epoch_offset` must lie between the header and the manifest and name the same epoch, its `KeyEpoch` record is held to the new limit `max-key-epoch` (1 MiB, at most 16 MiB), and every sealed blob must lie after it. A reader that read a sealed record's failed segment says why again on every later read, so extracting a damaged sealed blob reports the segment that failed its check, and `verify` checks every sealed payload's digest before it decodes anything, so it reports a digest mismatch. The writer's read-back opens the archive with its first password. A stored blob's key must be the keyed digest of its octets, as a plain one's must be its plain digest. `read_payload`, which hands out a payload's octets as they are, refuses an encrypted archive; `open_payload` reads a sealed payload through its tags. The chain check refuses a blob record that isn't sealed the way the archive is, or that comes before the key epoch record, and an encrypted archive whose key epoch record isn't where its sealed manifest says. A sealed manifest's plaintext is held to `max-manifest`. One epoch for now, and in this step an encrypted archive isn't cut into chunks or appended to (step 6b2 below adds both), and its chain check takes one key epoch; an encrypted append to a plain archive is refused, since it would leave the earlier files in the clear. Two new fuzz targets cover it: `encrypted_archive` opens arbitrary inputs with the seeds' password, under limits that keep each Argon2id try to a few KiB, from two seed archives made with the smallest Argon2id costs; `keyed_manifest` seals arbitrary octets as a seed's manifest under its real keys, so the checks behind the AEAD are reached too. What still leaks, beyond what "What still leaks" lists: each sealed blob's fields before its payload are in the clear, so its codec and decoded size show, and with no chunking each file is one blob, so the number of files and each one's size and compression ratio show (`BlobAad` binds the decoded size, so it could move out of the clear later). The writer's temporary files (a reader's spooled input, each candidate's output, a prepped stream's spool) and a reader's staging files hold plaintext or compressed plaintext in the temp folder while they exist, and a crash can leave them there. Step 6b2 below adds keyed chunking and appends with the password; the CLI's flags are step 6c.

**In the code (2026-12-30, step 6b2: keyed chunking and appends).** An encrypted archive is cut into chunks too. Its gear table is 256 big-endian 64-bit entries from HKDF-Expand with the epoch's hash, the epoch's chunker key as the pseudorandom key and `"Lysis gear table"` as the info (Ronald, 2026-12-30: "Keyed chunking: agreed-run through HKDF"), and the shifted table is each entry shifted left by one, as `fastcdc`'s own is. Lysis now cuts with its own loop over `fastcdc`'s `cut_gear`, one buffer of a largest chunk with level-1 normalisation as `StreamCDC` uses, for plain archives too; a test checks that the public tables cut exactly where `StreamCDC` cuts. The manifest records the keyed chunker as `fastcdc2020Keyed` (2), and a reader refuses a sealed manifest that names the public chunker, or a plain one that names the keyed one. Chunk keys are keyed digests like every other. `ContainerWriter::append_decrypting`, and `ArchiveWriter::append` given `Options::encryption`, append to an encrypted archive with one of its passwords and go on in its epoch: the new blobs and the new sealed manifest are sealed under the same keys, the digests are keyed and the chunks cut the same way, so chunks already there are reused. An append with no password says the archive is encrypted, and one with a password to a plain archive is refused. A sealed manifest's associated data names the manifest before it, so the sealed record carries that manifest's offset in the clear too (`previousOffset`), and a reader takes its digest from that manifest's trailer before decrypting; a forged offset fails the AEAD check, and the decrypted manifest must name the same one. An append opens the archive with its passwords and goes on in its epoch, so the Argon2id parameters, the AEAD and the segment size in its `Encryption` are not used. The chunker key is as long as the hash's output, as HKDF-Expand needs a key at least that long. The table of plugin steps reads an encrypted archive's chain back from the newest manifest, as for a plain one, and `check_chain` reads it forward; each opens every older sealed manifest with the one before it as its associated data, and a previous manifest of the other kind (plain under sealed, or sealed under plain) is refused. Not yet: more than one epoch.

**In the code (2026-12-30, step 6c: passwords on the command line).** `lysis create --password` reads a password from the terminal without echo, twice, and `--password-file FILE` (repeatable, up to 16 passwords in all) reads one from a file that is checked as the config file is and that no one else may read either (on Unix, no group or other read or write bit; on Windows, an access list that grants read or write access only to the user, SYSTEM and Administrators), at most 4 KiB, without its last line break (LF or CR LF). It must be UTF-8 with no byte order mark and no NUL, so a file and a password typed at the terminal agree; an empty password, more than 16 passwords, and a typed password that isn't valid UTF-8 are refused. The terminal is read with `rpassword`, which builds the password in a buffer it wipes only at its final length, so copies of a typed password's start can be left in freed memory as it grows; a password file is read into one buffer, sized up front and wiped when dropped. With no terminal (stdin isn't one, as in a script), `--password` is refused and points to `--password-file`. Passwords never come from the command line or the config file. `list`, `extract` and `verify` take the same two flags and `--slot N`, which tries the passwords on slot N alone (counting from 1); before any Argon2id runs they say how much memory the slots to be tried need, from a read of the key epoch that derives nothing (`container::slot_costs`). `--slot` without a password, or naming a slot the archive doesn't have or one that isn't a password slot, is a usage error. `--argon2-profile`, `--argon2-memory`, `--argon2-iterations` and `--argon2-parallelism` (these override the profile), `--aead` (only `aes-256-gcm-siv` for now) and `--segment-size` set how a new archive is encrypted, and the four password limits are settings too, with floors and ceilings in `lysis::limits`: `argon2-max-memory` (4 GiB; at least 2 GiB, at most 64 GiB), `argon2-max-iterations` (16; 1 to 256), `argon2-max-parallelism` (64; 4 to 255) and `argon2-budget` (64 GiB-iterations; 2 GiB to 1 TiB). The floors are what the default profile needs. The config file takes every one of these under the same names and can only lower a password limit, as for the reader limits, and `lysis config` shows them all; the Argon2id profile and costs come only from the default config file or one `--config` names, never from one `LYSIS_CONFIG` or `LYSIS_HOME` chose, since they decide how hard a new archive's password is to guess. A new archive's slots are held to the limits in force, so costs over them are refused before anything is written, and so are costs (memory times passes) weaker than every built-in profile, a floor the profiles set rather than a number of its own; `--argon2-memory` must be a whole number of KiB. An encryption flag given to `create` with no password is refused rather than ignored. The memory note is left out when a slot goes past the password limits, since the open then says which limit refused them. Not yet: a config option that requires encryption for every archive read (the library has `Decryption::required`).

**In the code (2026-12-31, step 6d: master keys).** A program that embeds Lysis, such as a backup tool that keeps its own keys, can encrypt with a symmetric master key instead of a password, or beside one (Ronald, 2026-12-30). `Encryption::keys` holds up to 16 `KeySpec`s, each a key of 32 to 64 octets and an optional label of 1 to 64 octets; an epoch takes at least one password or key, and may mix them. Each key gets a `key [2] SymmetricSlot` after the password slots, with a fresh random KEK salt. The key is full entropy, so it isn't stretched: its KEK is HKDF-Extract with the slot's salt and the key, then HKDF-Expand with `"Lysis key KEK"` and the DER `KekContext` (whose `key [2]` arm names the label and salt), with the epoch's hash, and it wraps the content key with AES-256 Key Wrap as a password slot's does. No new OID: the slot's tag names it. `Decryption::keys` (at most 16) are tried before any password, since they cost no Argon2id: a key with a label tries only slots with the same label, and one with no label tries every key slot. Password slots are charged to `argon2-budget` only after every key has failed, and only when passwords are given, so a key opens an archive whose password slots go past the reader's limits, with or without a password beside it. The label is in the clear and bound into the KEK, so it can name which key to use (a backup generation, say) without a trial unwrap, and it shows. `Decryption::slot` may name a key slot; a chosen slot of a kind the reader holds nothing for (a key slot with only passwords, or a password slot with only keys) is a usage error, and `slot_costs` lists no cost for a key slot. The messages say "no key or password given opens this archive" when a key was given, "this archive opens only with a master key" to a reader with only passwords, "this archive opens only with a password" to one with only keys, and "this archive isn't encrypted, but a key was given for it" for a plain archive; an encrypted append to a plain archive is refused whichever was given. A new archive reads back with its first key, or its first password when it has no key; an append reads back with every password and key it was given, since any of them may be the one that opened the archive. Keys are wiped when dropped and `Debug` shows only the label. Nothing stretches a key, so it must be full entropy (from a random generator, or a KDF over a secret that already is); a secret a person chose belongs in a password slot. The CLI takes no key for now.

### The protocol KEM, parameterised for Lysis

Lysis uses the paper's construction unchanged (KeyGen, Encapsulate, Decapsulate, ExpandKeys, Extend, Combine, Digest and the implicit-rejection fallbacks), with these differences:

- **Protocol: Lysis.** A new protocol value with its own label and a 32-octet output (HKDF-Expand to 32 octets instead of 64). The label is Ronald's to choose; this design uses `"Lysis"` as a placeholder.
- **256-bit salt.** In the paper, the HKDF-Extract salt in Combine is the two 16-octet station nonces, concatenated. A file has no stations, so each recipient slot instead carries a fresh random 32-octet (256-bit) salt, stored in the slot. It enters at the same place: it is the `salt` input of HKDF-Extract in Combine. The IKM is as in the paper (PQ shared secret, traditional shared secret, traditional ciphertext, traditional public key).
- **Transcript.** The paper's transcript (the HKDF-Expand `info`, followed by the label) becomes the DER encoding of the slot's `KekContext`: the archive's `ArchiveHeader`, the epoch number, the epoch's AEAD, key-wrap and hash identifiers, and the slot's `PqtKemParams`, recipient digest and salt. That binds every algorithm choice and the epoch to the KEK, so changing an OID in the file or moving the slot makes the unwrap fail instead of silently downgrading.
- **Parameters**, in each slot's `PqtKemParams`, shaped like the paper's `KemAlgorithmIdentifier` (section 8.7; Ronald, 2026-12-19): a `KemMode` that is PQ only (ML-KEM-768 or ML-KEM-1024), traditional only (X25519, X448, P-521, and P-256 once the paper's tables include it) or hybrid (one of each), plus the KEM's hash. The seed length follows from the chosen KEMs, as in the paper, so it is no longer stored. Default (hybrid): ML-KEM-768, X25519, SHA-2-256, the first recommended set in section 9.2 of the paper.
- **Small private key.** The decapsulation key is the paper's: the 32-octet random seed followed by the digest of the encapsulation key, 64 octets in all with a 256-bit hash. ExpandKeys extends the seed to N octets (160 for ML-KEM-768 with X25519), and the first 64 of those are ML-KEM's own (d, z) seed from FIPS 203, which the `ml-kem` crate's `DecapsulationKey::from_seed` takes directly. ML-KEM's 64-octet seed is therefore derived, never stored.
- **One hash, in the CLI** (decided by Ronald, 2026-12-19; scoped to the CLI on 2026-12-20). In one run, the CLI's single hash setting (SHA-2-256 by default) covers everything it writes: the archive's digests, the KEM in every recipient slot, the HKDF subkeys and the keyed digests. The restriction is the CLI's, not the format's or the library's: in the format, and so for a reader, the hash may change from one blob to the next, and the KEM's hash stays independent of the archive's. The header names the archive's hash, each slot's `PqtKemParams` names the KEM's, and an epoch may name its own, falling back to the header's; see "Where the hash lives" below. A key pair is made for one hash, because the decapsulation key stores a digest of the encapsulation key, so the key files record their hash (in their `PqtKemParams`) and the writer refuses a recipient key whose hash differs from the slot's.
- **Recipient identity.** Each recipient slot names its recipient by the digest of their encapsulation key, which is the same digest their decapsulation key already stores, so a reader finds its own slot without trying them all.
- **A separate library** (decided by Ronald, 2026-12-19). The KEM is its own crate, named `pqt-kem` (Ronald, 2026-12-19; not published to crates.io). It has no Lysis dependency and knows nothing about archives:
  - Its parameters are the paper's plus what each protocol fixes: PQ KEM, traditional KEM, hash, seed length, the label and the output length. DNP3 (`"0564"`, 64 octets), AMP (`"TurnItUpTo11"`, 64 octets) and Lysis (its label, 32 octets) are presets of the same type, and a caller can supply its own.
  - Encapsulate and Decapsulate take the salt and the transcript as plain byte inputs. The two 16-octet station nonces are just a 32-octet salt to the crate, so DNP3 and AMP callers pass them concatenated and Lysis passes its random salt.
  - Public API: `KemParams`, `KeyGen`, `Encapsulate`, `Decapsulate`, marshaled keys and ciphertexts as byte types, and errors that never reveal why decapsulation fell back to implicit rejection.
  - It has its own README, licence file, changelog, feature flags (one per primitive, so a device can leave out X448 or P-521), BDD and unit tests, and NIST and proof-of-concept vectors.
  - For now it is a workspace member at `crates/pqt-kem` in rs-lysis, depended on by path. Nothing in it refers to the rest of the repo, so it can move to its own repository (for example for the open-source KEM for the DNP Users Group) by copying the folder and switching Lysis to a version dependency. Ronald decided (2026-12-19) to keep it in rs-lysis for now and move it out later.

Section numbers here follow paper v0.6 (18 December 2026): 9.2 parameters, 9.3 the KEM interface, 9.4 the functions, 9.5 requirements for AMP and DNP3-SL, and section 10 on design choices. Compared with v0.5, v0.6 settles three earlier questions: X448 is 56 octets throughout, Digest (9.4.12) uses the chosen hash, so the decapsulation key is the seed plus a digest of the hash's size (64, 80 or 96 octets), and AMP's output is now 64 octets like DNP3's. Lysis still uses its own 32-octet output. Points to settle before coding:

1. **Extend with SHA-2 (9.4.13).** The text now says HMAC with the chosen hash, but its parameter table still gives h = 256 (SHA-2-256). This design assumes h follows the chosen hash.
2. **Combine (9.4.11).** Step 3 still names only SHA-2-256 or SHA-3-256 for HKDF. This design assumes the chosen hash, as 9.2 allows 384 and 512.
3. **P-256.** It is a permitted traditional KEM in 9.2, and section 10.5 explains its 48-octet (384-bit) seed, but the key and ciphertext size tables and the key expansion values in 9.4.10 have no P-256 rows. Until they do, Lysis leaves P-256 out.
4. **Test vectors** from the paper's Python proof of concept, to check the Rust KEM against it.

Section 10.3 notes that the paper's HKDF info doesn't include the parameter set. In Lysis it does, because the transcript is the DER-encoded `KekContext`; DER is self-delimiting, so this adds no length ambiguity (10.1).

### Where the hash lives

- **The archive's hash** is the header's `digestAlgorithm` (Ronald, 2026-12-19), defaulting to SHA-2-256 and left out when it is the default. It is the hash of the first write and the one the CLI reuses for an append unless `--hash` picks another. It doesn't bind later digests: every `Digest` names its own algorithm, and a reader checks each against the algorithm it names (Ronald, 2026-12-20).
- **Per digest in the format** (Ronald, 2026-12-20). A reader accepts any supported hash in any `Digest`, so one blob can use SHA-2-256 and the next SHA-3-512, for example after an append by a build with another default. Digests are compared as whole `Digest` values (algorithm and octets), never by octets alone, and blob locations sort by the DER of their key. The cost: the same content under two hashes has two keys, so it is stored twice. Two digests with the same octets under different algorithms (SHA-2-256, SHA-3-256 and HMAC-SHA-256 are all 32 octets) never match. In the code since the reader catch-up (2026-12-23).
- **Which digests may vary.** Content and blob digests (blob keys, payload digests, original and restored digests, parts, file entries) may use any supported hash, and a blob's `payloadDigest` uses its key's hash (the plain form of the epoch's hash when the key is keyed). Digests of structures always use the header's `digestAlgorithm`: the trailer's `manifestDigest`, `Manifest.headerDigest`, every digest in `BlobAad` and `ManifestAad`, every `RecordRef` in `SignedContext` and the manifest, and `signerId`. That keeps the associated data and the signature inputs the same for every writer.
- **A minimum hash** (proposed). A reader and a writer can be given a minimum (for example SHA-2-384 or stronger) and refuse any digest below it; `lysis verify` reports every hash an archive uses. Every hash supported today has at least 256 bits, so this matters once the set grows.
- **The KEM's hash** is the `sha` in each recipient slot's `PqtKemParams` (Ronald, 2026-12-19). Key files carry it inside their own `PqtKemParams`, and the writer refuses a recipient key whose hash differs from the slot's.
- **The epoch's hash** is `KeyEpoch.hash` (Ronald, 2026-12-19). It is used for the HKDF that derives the subkeys from CK, the HKDF that turns a password slot's Argon2id output into its KEK, and the keyed digests and their HMAC. It is optional: when it is left out, the epoch uses the header's `digestAlgorithm`. An append that starts a new epoch can name another hash.
- **One hash by default.** The CLI's single `hash` setting fills the header and the KEM's `sha`, and writes `KeyEpoch.hash` whenever the run's hash differs from the header's, so everything a CLI run writes uses the same hash. An append that reuses an epoch must use that epoch's hash for its keyed digests, so the CLI refuses a `--hash` that conflicts with it, and says why. The library keeps them separate, so a caller can choose a KEM hash that differs from the archive's.

### Encrypting blobs and the manifest

- **Compress, then encrypt.** Encrypted data doesn't compress, so the codec runs on the plaintext and the AEAD on the codec output.
- **AEAD**, named by OID per epoch: AES-256-GCM-SIV (default, misuse-resistant; Ronald, 2026-12-19), AES-256-GCM or ChaCha20-Poly1305.
- **A fresh key for every sealed record** (security review, Ronald, 2026-12-19). Appends reuse CK, so a counter of nonces under one key would repeat as soon as an archive is copied and both copies are appended to, an old trailer is restored, or a write crashes after sealing blobs but before its manifest records the counter. Instead, each sealed record (every blob and every sealed manifest) stores a random 32-octet `salt`, and its key and nonce prefix come from HKDF with the epoch's hash: HKDF-Extract with that salt and the blob or manifest master key, then HKDF-Expand to 39 octets with info = `"Lysis blob"` or `"Lysis manifest"` followed by the DER of the record's associated data (below); the first 32 octets are the record's key and the last 7 its nonce prefix. Two records share a key only if two random 256-bit salts collide, so no counter is kept, no state has to survive a crash, and copies of an archive can both be appended to safely. AES-256-GCM-SIV as the default adds a second line of defence if a random generator ever fails. The file lock stays, but only to keep two writers from interleaving records, not for key safety.
- **Segments** (security review, Ronald, 2026-12-19). A payload is sealed in segments of `segmentSize` plaintext octets (default 1 MiB, allowed from 4 KiB to 16 MiB, so a reader never holds more than 16 MiB of one segment and every AEAD call stays far below its limit), using the STREAM construction (Hoang, Reyhanitabar, Rogaway and Vizár, 2015) as age and Tink do: segment *i*'s nonce is the record's 7-octet nonce prefix, a 4-octet big-endian segment counter and one octet that is 1 for the last segment and 0 otherwise. Each segment carries its own 16-octet tag, so a reader checks each segment before it releases a byte of it, never buffers a whole blob, and can't be fed a truncated, reordered or spliced payload. The framing is canonical: every segment but the last holds exactly `segmentSize` plaintext octets, and the last holds 1 to `segmentSize` octets, or 0 when the payload is empty (then it is the only segment). A reader works out the segment count from the ciphertext length and refuses a length that doesn't fit this, including one that leaves 1 to 15 stray octets, and refuses more than 2^32 segments (at 1 MiB that is 4 PiB). `segmentSize` is in the associated data. `payloadDigest` still covers the stored ciphertext; `lysis verify` checks it, but an extracting reader may skip it for a sealed blob, because each segment's tag already catches damage and checking it would mean a second pass.
- **Associated data.** Every segment of a sealed record authenticates the DER encoding of a context that is never stored, rebuilt by the reader:
  - for a blob (`BlobAad`): the record type, the digest of the DER `ArchiveHeader`, the epoch number, the blob key, the codec, the decoded size and the segment size, so a blob can't be swapped, relabelled or moved into another archive;
  - for a sealed manifest (`ManifestAad`): the record type, the digest of the DER `ArchiveHeader`, the offset and digest of the epoch's `KeyEpoch` record, the epoch number, the segment size, the sealed record's own offset, and the offset and record digest of the previous manifest when there is one. That ties the manifest to its header, its epoch's slots, its place in the file and the chain of earlier manifests.
  - Digests here use the header's `digestAlgorithm`, and a record's digest covers the whole record, tag and length included, as the trailer's manifest digest does. The sealed manifest names its `KeyEpoch` record's offset, so a reader finds the slots without scanning; there is exactly one `KeyEpoch` per epoch number, and a reader refuses a second.
- **Manifest.** The whole DER `Manifest` is sealed as one `sealedManifest` record, in segments like a blob. Paths, sizes, times, the dedup index and the chunking parameters are all encrypted.
- **Binding the header** (Ronald, 2026-12-19: both ways, because encryption is optional). Nothing in the format authenticates the header on its own, and it carries the archive's hash and version, so it is bound twice:
  - **Encrypted:** the digest of the DER `ArchiveHeader` is in every `BlobAad` and `ManifestAad`, and the header itself is in every `KekContext` and `CommitmentContext`. A changed header makes every slot's unwrap and every segment's tag fail.
  - **Plain and sealed alike:** every `Manifest` starts with `headerDigest`, the digest of the DER `ArchiveHeader` (the value inside the record, as in `BlobAad` and `ManifestAad`) with the header's `digestAlgorithm`. The trailer digests the manifest, so the chain trailer, manifest, header covers the header too. A reader recomputes it and refuses a mismatch. Inside a sealed manifest the field repeats what the associated data already binds; it stays so both kinds of manifest have one schema.
  - Format v1 isn't released yet, so this changes v1 rather than adding a version; archives written by the code so far stop opening once the code follows, which is fine for test files.
  - An archive that is neither encrypted nor signed is only protected against accidental damage (Ronald, 2026-12-19): anyone who edits it can recompute every digest. Integrity against a deliberate edit needs encryption or a signature.
- **No silent downgrade to plaintext.** A reader that was given a key or password refuses a plain `[2] Manifest` as the newest manifest, so an attacker can't strip the encryption by appending an unencrypted manifest. Pointing a new trailer at an older sealed manifest doesn't work either: the newest manifest must be followed only by its signature record, if any, and then the trailer, and its offset is authenticated, so an old manifest can't be moved there. Truncating the whole file back to an older trailer can't be detected from the file alone; a caller that needs that guarantee keeps the newest manifest digest elsewhere.
- **Replacing the whole archive is the reader's to refuse** (Ronald, 2026-12-19). The format can't stop someone from replacing an encrypted archive with a plaintext one they wrote themselves: that file is a valid archive, with nothing in it that says it was ever meant to be encrypted. So it is reader policy, or a signature (see "Signing appends"). A reader that was given a key or password, or told to expect encryption, refuses an archive whose newest manifest is plain, which covers every archive with no sealed records, and says so; it never falls back to reading it as plaintext. In the library this is an expectation passed to `open` (encryption required, or not); the CLI sets it whenever `--key` or `--password` is given, and a config option can set it for every archive. Expecting encryption doesn't say who wrote the archive: anyone with a recipient's encapsulation key can write a valid encrypted replacement, which only a signature under a trust policy catches.
- **Once anything is sealed, everything must say so** (Ronald, 2026-12-19). If any record is sealed, a reader checks that the archive consistently says encrypted, and refuses it, with or without a key, where it doesn't: an archive that is encrypted in one place and plain in another is damaged or has been tampered with. The checks:
  - A plain manifest is never newer than a `KeyEpoch` or a sealed manifest. `previous` is required in every manifest after the first, and may point at a `[2]` or a `[5]` record. A reader without a key checks the record type at `previous` (a sealed `[5]` under a plain newest manifest is refused); under an encryption or signing policy it walks the record headers, without reading payloads, so it checks the whole chain rather than trusting `previous`. `lysis verify` always walks every record. In the library this walk is `ContainerReader::check_chain`: it requires the header followed by groups of blobs, a manifest and its trailer; checks every older trailer and manifest the way the newest is checked; requires each manifest's blobs to be blob records before it; and requires `previous` to be absent in the first manifest and to name the manifest just before in every later one. Opening an archive with delta manifests walks and checks every manifest in the chain (see "Appending"); until that lands, it checks only the newest manifest's `previous`: it must name a plain manifest record followed by a trailer that points back at it, both ending before the newest manifest, with only blob records from the end of that trailer to the newest manifest. That check is relative to the manifest `previous` names; the walk back that reads the chain's table of plugin steps also requires only blob records from the end of the header to the chain's first manifest, so it anchors every hop at the file's real records, as `check_chain` does. `check_chain` also requires every blob record to be well formed and every listed blob to hold the key its manifest gives, and it refuses to run on a file whose header or newest manifest changed since it was opened; callers that need a stable answer open the file read-only or work on a snapshot.
  - A sealed manifest lists only sealed blobs (each with `sealing`), and every blob key, content digest, part and file content in it is keyed: it names the HMAC form of its epoch's hash, never a plain digest.
  - A plain manifest lists no sealed blob and no keyed digest.
  - Every sealed record names an epoch whose `KeyEpoch` record comes before it in the file.
  - An encrypted append to a plain archive can't carry the plain files forward (a sealed manifest lists only sealed blobs), so they stay reachable only through `previous`. Proposed: the writer refuses to start encryption on a plain archive unless told to, and says so.
- **Who wrote an append.** Encryption doesn't say who wrote an epoch: anyone with a recipient's encapsulation key can append an epoch, blobs and a sealed manifest that decrypt correctly for that recipient. Signatures answer that; see "Signing appends" below (Ronald, 2026-12-19: "we definitely want to sign it").
- **Trailer.** Stays in the clear (the manifest's offset and the digest of the sealed bytes), so a reader can still find the manifest before it has the key.

Codec and prep plugins handle the plaintext of an encrypted archive, on the writer and on the reader, so a plugin is trusted with the data (see "Plugins").

### Encryption and deduplication

- **Keyed digests.** In an unencrypted archive, blob keys are plain digests, which would let anyone who has a copy of a file confirm that it is in the archive. In an encrypted epoch, blob keys and content digests are HMAC(index key, data) with the epoch's hash instead, named in each `Digest` by the matching HMAC identifier (`id-hmacWithSHA256`, `-384`, `-512` from RFC 8018, or `id-hmacWithSHA3-256`, `-384`, `-512` under `2.16.840.1.101.3.4.2`), and the manifest is sealed. Without CK they reveal nothing about the content.
- **The trade-off.** The index key belongs to an epoch, so deduplication works within an epoch but not across epochs. The same content written in two epochs is stored twice.
- **Appending.** With a decapsulation key or password, the writer opens the current epoch, reuses CK and deduplicates against everything in it. With only an encapsulation key (for example a backup client that must never hold the private key), the writer starts a new epoch with a fresh CK and new slots; it can neither read nor deduplicate against older epochs, which is the point.
- **What still leaks.** The number of blobs and their sizes (Ronald, 2026-12-30: "Blob sizes aren't an issue leaked"). Content-defined chunk sizes are a known fingerprinting channel against deduplicating backups. The chunker is keyed, its whole gear table derived from CK (step 6b2 above), rather than `fastcdc`'s public table XORed with a 64-bit seed, which 2025 work ("Breaking and Fixing Content-Defined Chunking") showed can leak. A secret table makes a known file's cuts unpredictable to an outsider, but it is not a full fix: whoever can put chosen files into an archive can learn about the table from the chunk sizes, and the cut loop's time depends on the data and the table. Padding is the fix if it is needed. Codec identifiers on blob records also stay visible (authenticated, not hidden), which hints at file types. Padding blob sizes (for example to the Padmé scheme) is a possible later option.

### Password slots

- **Argon2id** (RFC 9106). Per slot: a random 32-octet salt, memory in KiB, iterations and parallelism, all stored in the slot. Decryption reads the parameters from the slot and never depends on a profile name. Each parameter has a DEFAULT equal to the default profile (2 GiB, 1 iteration, 4 lanes; Ronald, 2026-12-19), so a slot made with the default stores only its salt, and a slot made with another profile stores only the values that differ.
- **Profiles** (decided by Ronald, 2026-12-19). The writer either takes a named profile or explicit `memory`, `iterations` and `parallelism`; explicit values override a profile. The default is RFC 9106's high-memory option.

  | Profile (`Argon2Profile`, `--argon2-profile`) | Memory | Iterations | Lanes | Source |
  | --- | --- | --- | --- | --- |
  | `rfc9106-high-memory` (default) | 2 GiB (m = 2^21 KiB) | 1 | 4 | RFC 9106 section 4, first recommended option |
  | `rfc9106-balanced` | 64 MiB (m = 2^16 KiB) | 3 | 4 | RFC 9106 section 4, second recommended option |
  | `owasp-minimum` | 19 MiB (m = 19456 KiB) | 2 | 1 | OWASP Password Storage Cheat Sheet |
  | `owasp-46mib` | 46 MiB (m = 47104 KiB) | 1 | 1 | OWASP Password Storage Cheat Sheet |
  | `owasp-12mib` | 12 MiB (m = 12288 KiB) | 3 | 1 | OWASP Password Storage Cheat Sheet |

  The values match both sources as of 2026-12-19. OWASP presents its configurations as five equal-strength minimums; it also lists 9 MiB with 4 iterations and 7 MiB with 5, which could be added as `owasp-9mib` and `owasp-7mib`. Lysis uses a 32-octet salt where RFC 9106 asks for at least 16.
- **Limits before any work** (security review, Ronald, 2026-12-19). The slot's parameters come from the file, so a reader checks them against limits before deriving anything, and refuses the archive with an error that names the limit: Argon2id memory at most 4 GiB, iterations at most 16 and parallelism at most 64; PBKDF2 iterations at most 10,000,000; at most 256 slots in an epoch and at most 16 password slots; a KEM ciphertext exactly as long as the slot's KEMs require; and a total Argon2id budget per open of 64 GiB-iterations (the sum of memory times iterations over every Argon2id slot of every epoch the open reads, charged before any slot is tried, so that whether a password opens never depends on where its slot stands), so one file can't make a reader run sixteen maximal derivations. The writer holds an epoch to the same limits, so that every password it writes opens the epoch with a reader's defaults. With the default profile (2 GiB, 1 iteration) a slot costs 2 GiB-iterations, so 32 such slots fill the default budget. Each of these limits is a setting with a ceiling (see "Configurable values"): a big machine can raise them with their flags (`--argon2-max-memory`, `--argon2-budget` and the others), never from the config file, and the memory limit and budget never go below what the default profile needs. The slot counts are fixed by the format. A reader tries password slots in order and stops at the first that unwraps; `--slot N` tries only that slot. A service that opens untrusted archives with a fixed password should pass `--slot`, because each extra slot gives an attacker one more guess at which password it holds. The writer refuses settings beyond the built-in defaults of the same limits unless its flag says to.
- **Memory at decryption.** Opening a password slot needs the memory the writer chose. With the default that is 2 GiB of RAM, so a small machine may fail to open an archive written with it. `lysis list` and `lysis extract` show the slot's memory need before they start, and the CLI help says so.
- **PBKDF2**, optional. It is worth carrying only for deployments that need FIPS 140-3: NIST SP 800-132 approves PBKDF2, and Argon2id isn't approved. It isn't memory-hard, so it is much weaker against GPU guessing; if used, it should require HMAC-SHA-256 with at least 600,000 iterations. It already has a standard OID, so supporting it costs little. I suggest leaving it out of the defaults and the CLI help, and keeping only the decoder.
- The CLI reads passwords from the terminal or a file descriptor, never from the command line, where other users could see them.

### Library and CLI

- `Options::encryption: Option<Encryption>`, holding recipients (encapsulation keys), password specs (password plus an `Argon2Profile` or explicit Argon2id parameters) and the AEAD.
- `lysis keygen [--pq ml-kem-768|ml-kem-1024|none] [--trad x25519|x448|p256|p521|none] [--hash sha2-256|...|sha3-512] -o NAME` writes `NAME.lyspub` and `NAME.lyskey`.
- `lysis create --recipient NAME.lyspub ...` (repeatable), `--password`, `--argon2-profile rfc9106-high-memory|rfc9106-balanced|owasp-minimum|owasp-46mib|owasp-12mib`, `--argon2-memory`, `--argon2-iterations`, `--argon2-parallelism` (these override the profile), `--aead aes-256-gcm-siv|aes-256-gcm|chacha20-poly1305` (GCM-SIV by default; with AES-256-GCM or ChaCha20-Poly1305, a machine whose random generator repeats, such as a cloned virtual machine, can reuse a nonce, which GCM-SIV makes harmless).
- `lysis extract|list|verify --key NAME.lyskey` or `--password`.
- `lysis add-slot` and `lysis remove-slot`: still to be decided. The file is append-only, so they can't rewrite an epoch's slots in place, there is one `KeyEpoch` per epoch number, and a removed recipient who kept CK can still read that epoch. The likely shape is that a slot change starts a new epoch with a fresh CK; that is Ronald's call.

## Signing appends

Decided (Ronald, 2026-12-19): archives are signed, and Lysis supports several signature algorithms, named by `AlgorithmIdentifier` like everything else. The default is SLH-DSA-SHA2-256s on its own (Ronald, 2026-12-20): its security rests only on the hash, so it needs no classical partner, and it is NIST category 5, at 29,792 octets per signature (about 30 KB per append) with a 64-octet public key. The rest of the algorithm set and whether signing is required are proposals below, marked as such, for Ronald to settle. Nothing here is in the code yet.

- **What is signed.** Each append (the first write included) ends with an `AppendSignature` record between its manifest and the trailer. Every signer signs the DER of a `SignedContext`, rebuilt and never stored: a purpose identifier and version, the archive's format identifier, the digest of the DER `ArchiveHeader`, the signer's own `signerId` and its full list of algorithms, the offset and digest of this append's manifest record as stored (plain or sealed), the epoch's `KeyEpoch` record when the append is encrypted, and the previous manifest and previous `AppendSignature` records when there are any. The manifest names every blob by key and offset, and a blob key is the digest of its decoded bytes, so the signature covers the header, every file and its contents, the key slots and the chain of earlier appends.
- **The manifest names its signers.** Each manifest lists the `signerId` of every intended signer and a reference to the previous `AppendSignature` record. The manifest is digested by the trailer (and sealed when encrypted), so deleting or replacing a signature record, or swapping in another trusted signer's signature, is detected.
- **Signing what is stored.** In an encrypted archive the signature covers the sealed manifest's bytes and the `KeyEpoch` record, so anyone can check who wrote an append without being able to decrypt it. Because the `KeyEpoch` (with `ckCommitment`) is signed, a signer can't publish one signed ciphertext that decrypts to two contents under two keys. What a reader without the key can check: who signed the manifest ciphertext and the key slots. Only a recipient can check that the blobs decrypt. The cost is metadata: signer identifiers are stable, so they link archives signed by the same key, and anyone holding a candidate public key can confirm it; the number of signers and their algorithms show too. (Proposed; the alternative, signing inside the encryption, hides all that but means only a recipient can check.)
- **Who signed: a key identifier.** Each signature carries `signerId`, the digest (with the header's `digestAlgorithm`) of the signer's public key file, as recipient slots carry `recipientId`. The header has no key identifier: an archive has one header but each append can have different signers. A reader looks `signerId` up among the public keys it trusts (a `trusted_signers` list in `~/.lysis/config.yml`, or `--trust NAME.lyspub`).
- **The trusted key decides the algorithm.** A key file fixes its algorithm or, for a hybrid key, its algorithms. The reader takes them from the trusted key, never from the archive: a `SignerInfo` whose algorithm doesn't match the key exactly is refused, every algorithm of a hybrid key must appear exactly once and verify, and a missing half is a refusal, as it is for the hybrid KEM. Because `SignedContext` names the signer and all of its algorithms, half of a hybrid signature never verifies as a stand-alone signature.
- **Several algorithms, several signatures.** `AppendSignature` holds one to eight `SignerInfo` entries, so one append can carry the signatures of several people. A hybrid signing key (for example ML-DSA-65 with Ed25519) is one key file holding both public keys, with one `signerId`. SLH-DSA keys stand alone: SLH-DSA rests only on the hash, so pairing it with a classical algorithm adds nothing (Ronald, 2026-12-20). Where an algorithm takes a context string (ML-DSA, SLH-DSA, Ed448), it is `"Lysis append"`. SLH-DSA and ML-DSA sign in hedged (randomised) mode, ECDSA deterministically (RFC 6979) with low-S, and Ed25519 is verified strictly.
- **Candidate algorithms** (proposed; OIDs from NIST's registry and RFC 8410 / RFC 5758):
  - SLH-DSA (FIPS 205), stateless and hash-based, so its security rests only on the hash: SHA2-128s (`2.16.840.1.101.3.4.3.20`, 7,856-octet signatures, 32-octet public key, NIST category 1), SHA2-192s (`.22`, 16,224 octets, category 3) and SHA2-256s (`.24`, 29,792 octets, category 5), and the SHAKE sets. The small ("s") sets sign slowly (around a second) and verify quickly, which suits one signature per append.
  - ML-DSA (FIPS 204): ML-DSA-65 (`2.16.840.1.101.3.4.3.18`, 3,309 octets) and ML-DSA-87 (`.19`, 4,627 octets). Much faster to sign, but a newer lattice assumption.
  - Ed25519 (`1.3.101.112`) and Ed448 (`1.3.101.113`), 64 and 114 octets.
  - ECDSA on P-521 with SHA-512 (`1.2.840.10045.4.3.4`), following RFC 5480 as the P-521 KEM does; the curve comes from the trusted key.
  - HMAC with a shared key, for closed setups where every reader and writer holds the same secret. It is not a signature: anyone who can check it can forge it. If kept, it is a separate key type with a random 256-bit key (never a password), a random label as its identifier, and it never counts as a trusted signer.
- **Reader policy.** Signing is optional in the format; the reader decides what it needs, as it does for encryption:
  - A reader that trusts at least one signer (from the config or `--trust`) checks every append whose manifest it uses, back through the chain, not only the newest, and refuses the archive if any of them isn't signed by a key it trusts. It also refuses a replacement archive that isn't signed at all.
  - The writer checks the previous append under its own trust policy before it signs a new one, so its signature never vouches for entries an untrusted append put there.
  - Once signed, always signed: after a signed append, every later append must be signed, checked by walking the record headers.
  - A signature that doesn't verify is a refusal, never a warning. A `signerId` the reader has no key for can't be checked: it is reported as "unverified, claims signer X", never counted as signed and never shown as a signer. An append is accepted when every trusted signer it names has signed and verifies.
  - Proposed: the trust list can give a key a role (owner, backup client) and require a minimum (for example a post-quantum algorithm), so a weaker or lower-privilege trusted key can't stand in for the owner's.
  - Signatures don't stop a rollback: truncating to an older trailer leaves a valid signed archive. A caller that needs that guarantee keeps the newest signature's digest elsewhere.
- **Layout change.** The newest manifest is followed by at most one `AppendSignature` record and then the trailer. The code that exists today refuses anything between the manifest and the trailer; it changes with the signing code, before v1 is released.
- **Keys.** `lysis keygen --sign slh-dsa-sha2-256s` (the default; or `ml-dsa-65+ed25519`, for example) writes a signing key pair. The key files gain a signing variant beside the KEM one (proposed: `LysisPublicKey` and `LysisPrivateKey` hold a CHOICE of KEM and signing keys, keeping their OIDs), so a key file says what it is for; the exact shape comes with the code. `lysis create|append --sign NAME.lyskey` (repeatable) signs.

Choices for Ronald, with my recommendation:

1. **Default signature:** decided, SLH-DSA-SHA2-256s (Ronald, 2026-12-20). ML-DSA-65 with Ed25519 stays available where signing speed or size matters (about 3.4 KB).
2. **The supported set.** I recommend SLH-DSA (SHA2 and SHAKE, 128s, 192s, 256s), ML-DSA-65 and -87, Ed25519, Ed448 and ECDSA P-521. I recommend leaving HMAC out unless a shared-key setup is a real need, since both reviews flagged it.
3. **Required or optional.** I recommend optional in the format and required by reader policy whenever a trusted signer is configured, plus "once signed, always signed".
4. **Sign the stored bytes or the plaintext.** I recommend the stored bytes, so anyone can check who wrote an append; the signer's identifier is then visible.

## Round-trip check

- After `finish()`, the writer reopens the archive it just wrote, using the same code path as a real extract: parse the records, check each blob's payload digest, decompress, reassemble the chunks, undo prep.
- Each restored content is streamed through the hash its original digest names (or its restored digest, when there is one) and compared with that digest. Byte count must match too.
- In `inflate-only` mode, compare against the `restoredDigest` instead, and also check that inflating the original and the restored file gives identical content.
- On any mismatch: rewrite that content with the next-best candidate and check again; if all fail, store it as `stored`. Log every fallback, because a mismatch means a codec or prep bug.
- `lysis verify` runs the same check on any existing archive.

### In the code (2026-12-23)

- **Candidates.** `stored`, zstd at `zstd-level`, zstd at `zstd-ultra-level` with long-distance matching, and xz at `xz-preset`, minus any excluded codec (`stored` can't be excluded). They run `jobs` at a time, each into its own temp file. The zstd window and the xz dictionary are the smallest power of two that holds the content, up to `zstd-window-log-max` and `xz-dict-max`, so small files never ask a reader for a large window. The incompressible short-circuit, prep and chunking come in later steps.
- **Recorded.** Each blob's `CodecInfo` names the C library and its exact version (`zstd 1.6.0`, `xz 5.8.5`; the xz version is read from the bundled header at build time) and holds `ZstdParams` or `XzParams` as DER.
- **Round trip.** Each candidate is decoded and checked against the original's digest before it is written, in the order of the winner rule; one that fails is recorded in the report and the next one is tried, down to `stored`. After `finish()`, the writer opens the finished archive with the default reader limits and reads back every content written in that run, the way extract does.
- **Bounded by the content's size.** Before decoding anything, the reader adds up the recorded decoded sizes of a content's parts and requires them to equal the content's size, so a small archive can't make a reader decode more than the file it claims to hold (a content naming one highly compressed blob a thousand times is refused at once). Every limit also has a floor, so a setting below it is refused rather than read as no limit (libzstd takes a window limit of 0 as its default).
- **Temp files.** `Options::temp_dir` and `ArchiveReader::set_temp_dir` choose where they go. Writing a file holds the source (when it came from a reader) and one output per candidate; extracting holds one decoded part at a time. Verifying and the writer's read-back decode straight into the check, with no temp files.
- **A failed finish.** When the read-back fails after the records are written, `finish` hands back the file and the offset where this run's records begin, so the caller can cut it back.
- **Reading.** Before decoding, the reader checks the parameters against `max-zstd-window-log` and `max-xz-memory`; libzstd and liblzma are given the same limits, so parameters that understate them don't help. A payload must decode to exactly its recorded size, with nothing after its frame. Each part is decoded to a temp file and checked against its key before any of it is written out; the whole is checked against the content digest at the end.
- **Library API.** `archive::ArchiveWriter` (`create`, `append`, `add_file`, `add_reader`, `finish -> Report`) and `archive::ArchiveReader` (`open` with `ReaderLimits`, `entries`, `extract`, `verify`). `ReaderLimits` holds `max-header`, `max-blob-prefix`, `max-manifest`, `max-records`, `max-zstd-window-log`, `max-xz-memory`, `max-plugin-steps`, `max-plugin-stream`, `max-key-epoch`, `max-manifests` and `max-link-hops`, each with its default and ceiling. `ArchiveReader::set_plugins` takes the plugins that undo plugin steps (step 4e1).

## File format (DER)

**In the code (2026-12-30, step 6a2).** The DER that `der_derive` 0.8 can't express is written once, in the workspace crate `lysis-der` (Ronald, 2026-12-30: the hand-written DER goes in its own crate). The crate holds context-tagged DEFAULT fields that are left out and refused when written out, EXPLICIT choices, ENUMERATED values, lengths in their shortest form up to `u64::MAX`, and element-by-element reading with a cap on length octets. The header, the step 6 types, the container's record framing, plugin trust's timestamp and CRL reader, the plugin protocol's message framing and the preflate plugin's header walk all use it. Two readers got stricter, as DER requires: the plugin protocol refuses a message whose length isn't in its shortest form, and the preflate plugin's header walk refuses that and a high-tag-number tag.

### Layout

**Decided: a sequence of DER records.** The file is a series of self-contained DER values, each one a `LysisRecord`: one `ArchiveHeader` first, then `Blob` records as they are written, then the `Manifest`, then a fixed-size `Trailer`.

- Writing streams: each blob's length is known when it is written (it sits in a temp file), but the total size of the archive isn't, so no outer wrapper is needed.
- Random access: the trailer at the end gives the offset of the manifest, and the manifest gives the offset of every blob.
- Appending: new blobs, a new manifest and a new trailer can be added after the old trailer. The newest manifest wins, and older ones stay readable. This lets a later run add files and deduplicate against what's already there without rewriting the archive.
- Recovery: if the end of the file is lost, a reader can still walk the records from the start and recover every complete blob.
- Appends are not atomic yet: a crash between the first appended byte and the new trailer leaves a file that doesn't end in a trailer, and `open` refuses it. The older state is still in the file; a recovery step that walks back to the last valid trailer is a later step.
- Each record parses with `openssl asn1parse` (with `-offset` for the later ones) and `dumpasn1`.

**Rejected alternative: one single DER value.** Wrapping everything in one outer `SEQUENCE` makes the whole file one DER value, but DER needs that outer length before the first byte. The writer would have to write everything to a temp file first and then copy it behind the header, which means twice the disk I/O and twice the temporary space, and appending would mean rewriting the whole archive. A BER indefinite-length outer wrapper avoids the copy, but then the file is BER, not DER.

### ASN.1 module

The format identifier sits under Vlinder Software's IANA Private Enterprise Number, 49974: `.1` for general, `.0` for file formats, `.1` for Lysis, so `id-lysis` is `1.3.6.1.4.1.49974.1.0.1`. Under it, `id-lysis-fileFormat` (`.0`) holds the file types (Ronald, 2026-12-19): `.1` the archive (`id-lysis-archive`, `1.3.6.1.4.1.49974.1.0.1.0.1`), `.2` the public key file and `.3` the private key file. The archive's identifier is permanent: the format version is carried in `ArchiveHeader.version` (default v1, encoded as 0), so a new format version never needs a new OID. Algorithms sit under a separate security arc: `.0` for security, `.0.1` for algorithms, so the PQT KEM (`pqt-kem`) is `1.3.6.1.4.1.49974.0.1.1`, Argon2id is `1.3.6.1.4.1.49974.0.1.2` and AES-256-GCM-SIV is `1.3.6.1.4.1.49974.0.1.3` (decided, Ronald, 2026-12-19).

```asn1
Lysis-Format-1 DEFINITIONS EXPLICIT TAGS ::= BEGIN

-- Vlinder Software, IANA Private Enterprise Number 49974
id-vlinder OBJECT IDENTIFIER ::=
    { iso(1) identified-organization(3) dod(6) internet(1) private(4)
      enterprise(1) 49974 }
id-vlinder-general     OBJECT IDENTIFIER ::= { id-vlinder 1 }
id-vlinder-fileformat  OBJECT IDENTIFIER ::= { id-vlinder-general 0 }
id-lysis               OBJECT IDENTIFIER ::= { id-vlinder-fileformat 1 }
-- Lysis file types (Ronald, 2026-12-19)
id-lysis-fileFormat    OBJECT IDENTIFIER ::= { id-lysis 0 }
id-lysis-archive       OBJECT IDENTIFIER ::= { id-lysis-fileFormat 1 }  -- .lys
id-lysis-publicKey     OBJECT IDENTIFIER ::= { id-lysis-fileFormat 2 }  -- .lyspub
id-lysis-privateKey    OBJECT IDENTIFIER ::= { id-lysis-fileFormat 3 }  -- .lyskey
-- Proposed, for Ronald to confirm: an arc for what a signature is for.
id-lysis-purpose       OBJECT IDENTIFIER ::= { id-lysis 1 }
id-lysis-appendSignature OBJECT IDENTIFIER ::= { id-lysis-purpose 1 }

-- Proposed (2026-12-24, "Plugins"): what a plugin signature is for, and
-- Vlinder's own codec and prep plugins.
id-lysis-pluginSignature OBJECT IDENTIFIER ::= { id-lysis-purpose 2 }
id-lysis-plugin        OBJECT IDENTIFIER ::= { id-lysis 2 }
id-lysis-plugin-preflate OBJECT IDENTIFIER ::= { id-lysis-plugin 1 }
-- Under every plugin's OID (2026-12-24): { 1 } codecs, { 2 } prep steps.
id-lysis-preflate-prep OBJECT IDENTIFIER ::= { id-lysis-plugin-preflate 2 }
id-lysis-preflate-deflate OBJECT IDENTIFIER ::= { id-lysis-preflate-prep 1 }  -- ZIP, PNG, gzip
id-lysis-preflate-pdf  OBJECT IDENTIFIER ::= { id-lysis-preflate-prep 2 }

-- Security arc (decided): .0 security, .0.1 algorithms

id-vlinder-security    OBJECT IDENTIFIER ::= { id-vlinder 0 }
id-vlinder-algorithm   OBJECT IDENTIFIER ::= { id-vlinder-security 1 }
-- Decided (Ronald, 2026-12-19)
id-vlinder-pqtKem      OBJECT IDENTIFIER ::= { id-vlinder-algorithm 1 }  -- pqt-kem
id-vlinder-argon2id    OBJECT IDENTIFIER ::= { id-vlinder-algorithm 2 }
id-vlinder-aes256GcmSiv OBJECT IDENTIFIER ::= { id-vlinder-algorithm 3 }

id-sha256 OBJECT IDENTIFIER ::=
    { joint-iso-itu-t(2) country(16) us(840) organization(1) gov(101)
      csor(3) nistAlgorithm(4) hashAlgs(2) 1 }

-- A Lysis file is a sequence of these records, each a complete DER value:
--   archiveHeader, blob*, manifest, trailer, [blob*, manifest, trailer]*
LysisRecord ::= CHOICE {
    archiveHeader  [0] ArchiveHeader,
    blob           [1] Blob,
    manifest       [2] PackedManifest,
    trailer        [3] Trailer,
    keyEpoch       [4] KeyEpoch,         -- encryption only; written before the epoch's blobs
    sealedManifest [5] Sealed,           -- encryption only; replaces manifest
    appendSignature [6] AppendSignature  -- signing only; between a manifest and the
                                         -- trailer (not yet in the code)
}

-- In the code (2027-01-01): every manifest is stored as one zstd frame of
-- its DER, and a sealed manifest's plaintext is that frame.
PackedManifest ::= OCTET STRING          -- one zstd frame of a Manifest's DER

ArchiveHeader ::= SEQUENCE {
    formatId         OBJECT IDENTIFIER,   -- id-lysis-archive; acts as the magic number
    version          [0] Version DEFAULT v1,  -- v1 archives omit it (DER)
    digestAlgorithm  AlgorithmIdentifier DEFAULT sha256Identifier,
                                         -- the first write's hash; omitted when SHA-2-256. Plain
                                         -- digests use it, and so does any epoch whose own
                                         -- hash is absent
    created          GeneralizedTime,
    tool             UTF8String OPTIONAL  -- e.g. "lysis 0.1.0"; readers may show it
                                         -- but never change behaviour on it
}

sha256Identifier AlgorithmIdentifier ::= { algorithm id-sha256 }  -- parameters absent

Version ::= INTEGER { v1(0) }           -- as in X.509: v1 is encoded as 0

-- A digest that names its own algorithm, in the style of PKCS #1 DigestInfo.
-- Plain digests name any supported hash (the CLI uses one per run); keyed digests in an encrypted
-- epoch name the HMAC form of the epoch's hash. SHA-2, SHA-3 and HMAC: parameters MUST be
-- absent. RFC 5754 and RFC 8702 tell writers to leave them out; refusing NULL on reading is
-- Lysis's own rule for its own formats (RFC 5754 asks verifiers to accept it, which Lysis
-- does in RFC 3161 timestamps).
Digest ::= SEQUENCE {
    algorithm  AlgorithmIdentifier,
    digest     OCTET STRING (SIZE (32 | 48 | 64))
}

-- Compressed bytes. The key is the digest of the decoded (decompressed) bytes,
-- so identical chunks from different files share one blob.
Blob ::= SEQUENCE {
    key            Digest,               -- HMAC(index key, decoded bytes) when sealed
    sealing        [0] Sealing OPTIONAL, -- present when the payload is encrypted
    codec          CodecInfo,
    decodedSize    INTEGER (0..MAX),
    payloadDigest  Digest,               -- of payload; detects storage corruption before decoding;
                                         -- uses the key's hash (its plain form when keyed)
    payload        OCTET STRING          -- codec output, or its AEAD ciphertext; always last
}

Sealing ::= SEQUENCE {
    epoch        INTEGER (0..MAX),
    salt         OCTET STRING (SIZE (32)),   -- random per record; with the blob master key
                                             -- it gives the record's key and nonce prefix
    segmentSize  [0] INTEGER (4096..16777216) DEFAULT 1048576  -- plaintext octets
                                             -- per segment
}

-- How to rebuild one distinct original file.
Content ::= SEQUENCE {
    originalDigest  Digest,              -- dedup key for whole files
    originalSize    INTEGER (0..MAX),
    prep            SEQUENCE OF PrepStep, -- in the order applied; empty if none
    parts           SEQUENCE OF Digest,  -- blob keys; their decoded bytes, concatenated,
                                         -- are the prepped stream (one part if not chunked)
    restoredDigest  [0] Digest OPTIONAL, -- present only when a prep step is not byte-exact
    preppedSize     [1] INTEGER (0..MAX) OPTIONAL  -- in the code (step 4a): the prepped
                                         -- stream's size; present when prep isn't empty
}

FileEntry ::= SEQUENCE {
    path      UTF8String,                -- relative, '/'-separated, normalised (NFC, no '..')
    content   Digest,                    -- originalDigest of a Content in this manifest
    modified  GeneralizedTime OPTIONAL,  -- with a fraction to the nanosecond (step 9e)
    mode      INTEGER (0..4095) OPTIONAL,  -- mode & 0o7777, if recorded
    meta      [0] EntryMetadata OPTIONAL,  -- in the code (step 9e)
    linkGroup [1] INTEGER (1..MAX) OPTIONAL  -- hard links share a number (9g)
}

-- What a faithful restore needs; every field optional, at least one there.
-- Tags 0 to 5 are in the code from step 9e, 6 and 7 from step 9f. Every
-- GeneralizedTime here and in the entries ends in Z, with a fraction of 1 to
-- 9 digits and no trailing zero, or none for a whole second.
EntryMetadata ::= SEQUENCE {
    accessed    [0] GeneralizedTime OPTIONAL,
    created     [1] GeneralizedTime OPTIONAL,  -- birth time
    changed     [2] GeneralizedTime OPTIONAL,  -- ctime: recorded, never restored
    owner       [3] Principal OPTIONAL,
    group       [4] Principal OPTIONAL,
    winAttributes [5] INTEGER OPTIONAL,        -- FILE_ATTRIBUTE_* bits that can be set (0x27)
    xattrs      [6] SEQUENCE OF ExtendedAttribute OPTIONAL,  -- sorted by name, unique, not empty
    winSecurity [7] OCTET STRING OPTIONAL,     -- self-relative SECURITY_DESCRIPTOR, no SACL
    ...
}

Principal ::= SEQUENCE {                       -- at least one of the two
    id    INTEGER (0..4294967294) OPTIONAL,    -- uid or gid
    name  UTF8String OPTIONAL                  -- 1 to 256 octets, no control characters
}

ExtendedAttribute ::= SEQUENCE {
    name   UTF8String,                         -- 1 to 255 octets, no NUL, with its namespace,
                                               -- e.g. "user.mime_type"
    value  OCTET STRING                        -- up to max-xattr-size octets
}

LinkEntry ::= SEQUENCE {
    path      UTF8String,                -- the same rules as FileEntry.path; nothing lies under it
    target    UTF8String (SIZE (1..4096)),  -- relative, '/'-separated, NFC; must resolve
                                         -- inside the archive root (see "Symbolic links")
    modified  GeneralizedTime OPTIONAL,
    meta      [0] EntryMetadata OPTIONAL   -- times, owner and, on Windows, attributes
}

FolderEntry ::= SEQUENCE {
    path      UTF8String,                -- the same rules as FileEntry.path; no file or
                                         -- other FolderEntry lies under it
    modified  GeneralizedTime OPTIONAL,
    mode      INTEGER OPTIONAL,          -- POSIX permission bits, if recorded
    meta      [0] EntryMetadata OPTIONAL
}

BlobLocation ::= SEQUENCE {
    key     Digest,
    offset  INTEGER (0..MAX)             -- byte offset of the blob record in this file
}

Manifest ::= SEQUENCE {
    headerDigest Digest,                  -- of the DER ArchiveHeader, as in the AADs;
                                          -- binds the header
    previous   [0] INTEGER (0..MAX) OPTIONAL, -- offset of the manifest this delta applies to;
                                          -- required after the first append
    chunking   [1] ChunkingParams OPTIONAL,   -- absent if no content was chunked
    blobs      SEQUENCE OF BlobLocation, -- added; sorted by the DER of key, no duplicates
    contents   SEQUENCE OF Content,      -- added; sorted by the DER of originalDigest, no duplicates
    files      SEQUENCE OF FileEntry,    -- added or replaced; sorted by path, no duplicates
    signers    [2] SEQUENCE SIZE (1..8) OF Digest OPTIONAL,  -- signerIds of this append's
                                          -- signatures (not yet in the code)
    previousSignature [3] RecordRef OPTIONAL,  -- the previous AppendSignature record
    transformsUsed [4] SEQUENCE SIZE (1..MAX) OF TransformUse OPTIONAL,
                                          -- in the code (step 4a): the plugin steps this
                                          -- delta adds; an index counts across the chain
    folders    [5] SEQUENCE SIZE (1..MAX) OF FolderEntry OPTIONAL,
                                          -- in the code (step 9c, every folder from
                                          -- step 9f2): folders added or replaced,
                                          -- sorted by path, no duplicates
    removed    [6] SEQUENCE SIZE (1..MAX) OF UTF8String OPTIONAL,
                                          -- in the code (step 9a): paths of files,
                                          -- (step 9c) folders and (step 9d) links
                                          -- removed; sorted, unique
    previousDigest [7] Digest OPTIONAL,   -- in the code (2026-12-24): digest of the record
                                          -- at previous, with the header's hash; there
                                          -- exactly when previous is
    links      [8] SEQUENCE SIZE (1..MAX) OF LinkEntry OPTIONAL
                                          -- in the code (step 9d): symbolic links added
                                          -- or replaced, sorted by path, no duplicates; a
                                          -- removed link's path goes in removed
}

TransformUse ::= SEQUENCE {
    id             OBJECT IDENTIFIER,     -- under { pluginId 1 } (codec) or { pluginId 2 } (prep)
    formatVersion  INTEGER (1..MAX),      -- what decides which plugin reads it
    impl           UTF8String (SIZE (1..128))  -- the plugin's name and version, then the
                                          -- library's; printable ASCII; for people only
}

TransformIndex ::= INTEGER (0..MAX)       -- an index into transformsUsed

-- Always the last record. Its last field's content is the file's last two
-- octets, so a reader reads those, jumps back that far and reads the trailer,
-- without reading the header or anything in between.
Trailer ::= SEQUENCE {
    formatId        OBJECT IDENTIFIER,   -- id-lysis-archive: the trailer's magic number
    manifestOffset  OCTET STRING (SIZE (8)),  -- big-endian u64; fixed size on purpose
    manifestDigest  Digest,
    check           OCTET STRING (SIZE (4)),  -- big-endian CRC-32 (IEEE) of the DER of
                                              -- formatId, manifestOffset and manifestDigest
    trailerLength   OCTET STRING (SIZE (2))   -- big-endian u16: the whole trailer record's
                                              -- length, tag and length octets included
}

-- Encryption ---------------------------------------------------------

KeyEpoch ::= SEQUENCE {
    epoch        INTEGER (0..MAX),
    aead         OBJECT IDENTIFIER,      -- for blobs and the manifest: id-aes256-GCM,
                                         -- id-alg-AEADChaCha20Poly1305, id-vlinder-aes256GcmSiv
    keyWrap      AlgorithmIdentifier,    -- how every slot wraps CK: id-aes256-wrap
                                         -- (2.16.840.1.101.3.4.1.45, RFC 3394), parameters absent
    hash         [0] AlgorithmIdentifier OPTIONAL,
                                         -- for the CK subkeys, password KEKs and keyed
                                         -- digests; absent = the header's digestAlgorithm
    ckSalt       OCTET STRING (SIZE (32)),  -- random per epoch; PRK = HKDF-Extract(ckSalt, CK)
    ckCommitment OCTET STRING (SIZE (32)),  -- HKDF-Expand(PRK, "Lysis CK commitment" ||
                                         -- DER(CommitmentContext)); checked after unwrapping
    slots        SEQUENCE SIZE (1..256) OF KeySlot  -- at most 16 password and 16 key slots
}

KeySlot ::= CHOICE {
    recipient  [0] RecipientSlot,
    password   [1] PasswordSlot,
    key        [2] SymmetricSlot
}

RecipientSlot ::= SEQUENCE {
    kem            PqtKemParams,
    recipientId    Digest,               -- of the recipient's encapsulation key, made with
                                         -- the slot's PqtKemParams.sha
    salt           OCTET STRING (SIZE (32)),  -- HKDF-Extract salt in Combine
    kemCiphertext  OCTET STRING,         -- PQ ciphertext || traditional ciphertext
    wrappedKey     OCTET STRING (SIZE (40))  -- AES-256 Key Wrap of CK under the KEK
}

-- Parameters of the PQT KEM (pqt-kem) for one recipient slot, shaped like the
-- KemAlgorithmIdentifier in section 8.7 of the KEM paper (v0.6).
PqtKemParams ::= SEQUENCE {
    kemMode  KemMode,
    sha      AlgorithmIdentifier         -- the KEM's hash (Extend, Combine, Digest)
}

KemMode ::= CHOICE {
    pqOnly           [0] AlgorithmIdentifier,  -- id-alg-ml-kem-768 / -1024
    traditionalOnly  [1] AlgorithmIdentifier,  -- id-X25519 or id-X448 (RFC 8410), or
                                               -- id-ecPublicKey with namedCurve
                                               -- secp521r1 (RFC 5480)
    hybrid           [2] HybridKemParams
}

HybridKemParams ::= SEQUENCE {
    postQuantumKem  AlgorithmIdentifier,
    traditionalKem  AlgorithmIdentifier
}

PasswordSlot ::= SEQUENCE {
    kdf         AlgorithmIdentifier,     -- id-vlinder-argon2id with Argon2idParams,
                                         -- or id-PBKDF2 with PBKDF2-params (RFC 8018)
    kekSalt     OCTET STRING (SIZE (32)),  -- random per slot; the HKDF-Extract salt
                                         -- that turns the KDF's output into the KEK
    wrappedKey  OCTET STRING (SIZE (40))  -- AES-256 Key Wrap of CK under the KEK
}

-- A master key the caller holds (32 to 64 octets of full entropy, so nothing
-- stretches it): KEK = HKDF-Expand(HKDF-Extract(kekSalt, masterKey),
-- "Lysis key KEK" || DER(KekContext), 32), with the epoch's hash.
SymmetricSlot ::= SEQUENCE {
    label       [0] OCTET STRING (SIZE (1..64)) OPTIONAL,  -- in the clear; a reader
                                         -- whose key has a label tries only slots with it
    kekSalt     OCTET STRING (SIZE (32)),  -- random per slot
    wrappedKey  OCTET STRING (SIZE (40))  -- AES-256 Key Wrap of CK under the KEK
}

-- Never stored: its DER encoding is the KEM transcript (recipient slots) or
-- follows "Lysis password KEK" (password slots) or "Lysis key KEK" (key slots)
-- in the HKDF info.
KekContext ::= SEQUENCE {
    header   ArchiveHeader,              -- exactly as encoded in the archive
    epoch    INTEGER (0..MAX),
    aead     OBJECT IDENTIFIER,          -- the epoch's AEAD
    keyWrap  AlgorithmIdentifier,        -- the epoch's key wrap
    hash     AlgorithmIdentifier,        -- the epoch's effective hash, always written out
    slot     CHOICE {
        recipient [0] SEQUENCE {
            kem          PqtKemParams,
            recipientId  Digest,
            salt         OCTET STRING (SIZE (32)) },
        password  [1] SEQUENCE {
            kdf      AlgorithmIdentifier,  -- the slot's kdf, its salt included
            kekSalt  OCTET STRING (SIZE (32)) },
        key       [2] SEQUENCE {
            label    [0] OCTET STRING (SIZE (1..64)) OPTIONAL,
            kekSalt  OCTET STRING (SIZE (32)) }
    }
}

-- Defaults are RFC 9106's high-memory option, Lysis's default profile; DER leaves
-- out each field that equals its default. Tags keep the optional INTEGERs apart.
Argon2idParams ::= SEQUENCE {
    salt         OCTET STRING (SIZE (32)),
    memoryKiB    [0] INTEGER (8..MAX) DEFAULT 2097152,     -- 2 GiB
    iterations   [1] INTEGER (1..MAX) DEFAULT 1,
    parallelism  [2] INTEGER (1..16777215) DEFAULT 4,
    version      [3] INTEGER DEFAULT 19   -- 0x13, Argon2 version 1.3
}

-- As in RFC 5280, section 4.1.1.2
AlgorithmIdentifier ::= SEQUENCE {
    algorithm   OBJECT IDENTIFIER,
    parameters  ANY DEFINED BY algorithm OPTIONAL
}

-- A sealed DER value: the plaintext is the DER encoding of a Manifest.
Sealed ::= SEQUENCE {
    epoch           INTEGER (0..MAX),
    keyEpochOffset  INTEGER (0..MAX),        -- of the epoch's [4] KeyEpoch record
    salt            OCTET STRING (SIZE (32)),  -- random per record, as in Sealing
    segmentSize     [0] INTEGER (4096..16777216) DEFAULT 1048576,
    previousOffset  [1] INTEGER (0..MAX) OPTIONAL,  -- the manifest before; bound by the AAD
    ciphertext      OCTET STRING             -- STREAM segments, each with its tag
}

-- Never stored: follows "Lysis CK commitment" in the HKDF info.
CommitmentContext ::= SEQUENCE {
    header  ArchiveHeader,                   -- exactly as encoded in the archive
    epoch   INTEGER (0..MAX)
}

-- Never stored: the associated data of every segment of a sealed blob, and
-- what follows "Lysis blob" in the HKDF info for its key. Digests here use the
-- header's digestAlgorithm and cover whole records, tag and length included.
BlobAad ::= SEQUENCE {
    recordType   INTEGER,                    -- 1, the blob's LysisRecord tag
    headerDigest Digest,                     -- of the DER ArchiveHeader
    epoch        INTEGER (0..MAX),
    key          Digest,
    codec        CodecInfo,
    decodedSize  INTEGER (0..MAX),
    segmentSize  INTEGER (4096..16777216)    -- always written out here
}

-- Never stored: the associated data of every segment of a sealed manifest,
-- and what follows "Lysis manifest" in the HKDF info for its key.
ManifestAad ::= SEQUENCE {
    recordType      INTEGER,                 -- 5, the sealed manifest's LysisRecord tag
    headerDigest    Digest,                  -- of the DER ArchiveHeader
    keyEpochOffset  INTEGER (0..MAX),
    keyEpochDigest  Digest,                  -- of the epoch's [4] KeyEpoch record
    epoch           INTEGER (0..MAX),
    segmentSize     INTEGER (4096..16777216),  -- always written out here
    offset          INTEGER (0..MAX),        -- of this sealed manifest record
    previous        [0] SEQUENCE {
        offset  INTEGER (0..MAX),            -- of the previous manifest record
        digest  Digest                       -- of that whole record
    } OPTIONAL
}

-- Signing (not yet in the code) ---------------------------------------

AppendSignature ::= SEQUENCE {
    signers  SEQUENCE SIZE (1..8) OF SignerInfo
}

SignerInfo ::= SEQUENCE {
    signerId   Digest,               -- of the signer's public key file, with the
                                     -- header's digestAlgorithm
    algorithm  AlgorithmIdentifier,  -- SLH-DSA, ML-DSA, Ed25519, Ed448, ECDSA P-521, ...
    signature  OCTET STRING
}

-- Never stored: what each signer signs, as DER.
SignedContext ::= SEQUENCE {
    purpose         OBJECT IDENTIFIER,   -- id-lysis-appendSignature (an OID for this use)
    version         INTEGER { v1(0) },
    formatId        OBJECT IDENTIFIER,   -- id-lysis-archive
    headerDigest    Digest,              -- of the DER ArchiveHeader
    signerId        Digest,              -- this signer
    algorithms      SEQUENCE SIZE (1..2) OF AlgorithmIdentifier,  -- all of the key's
    manifest        RecordRef,           -- this append's manifest record, plain or sealed
    keyEpoch        [0] RecordRef OPTIONAL,  -- the epoch's KeyEpoch record, when encrypted
    previousManifest  [1] RecordRef OPTIONAL,
    previousSignature [2] RecordRef OPTIONAL
}

RecordRef ::= SEQUENCE {
    offset  INTEGER (0..MAX),
    digest  Digest                       -- of the whole record, tag and length included
}

-- Key files (lysis keygen). The private key file holds the paper's
-- decapsulation key: seed || Digest(encapsulation key).
LysisPublicKey ::= SEQUENCE {
    formatId          OBJECT IDENTIFIER,   -- id-lysis-publicKey
    kem               PqtKemParams,        -- includes the key pair's hash (sha)
    encapsulationKey  OCTET STRING
}

LysisPrivateKey ::= SEQUENCE {
    formatId          OBJECT IDENTIFIER,   -- id-lysis-privateKey
    kem               PqtKemParams,
    decapsulationKey  OCTET STRING
}

-- How chunk boundaries were found. Readers don't need it; writers that
-- append use it so new chunks line up with old ones.
ChunkingParams ::= SEQUENCE {
    algorithm  ChunkingAlgorithm,
    impl       UTF8String,               -- crate and exact version, e.g. "fastcdc 5.0.0"
    threshold  INTEGER (0..MAX),         -- bytes; smaller files are one chunk
    minSize    INTEGER (1..MAX),
    avgSize    INTEGER (1..MAX),
    maxSize    INTEGER (1..MAX)
}

ChunkingAlgorithm ::= ENUMERATED {
    fastcdc2020 (1),
    fastcdc2020Keyed (2),
    ...
}

PrepStep ::= SEQUENCE {
    kind        PrepId,
    impl        UTF8String (SIZE (1..128)) OPTIONAL,  -- crate and exact version, printable
                                         -- ASCII; required for a built-in, absent for a
                                         -- plugin step (its impl is in transformsUsed)
    reversible  BOOLEAN,
    outputSize  INTEGER (0..MAX),        -- in the code (step 4a): size after this step,
                                         -- forward; the last step's equals preppedSize
    params      OCTET STRING OPTIONAL
}

PrepKind ::= ENUMERATED {
    preflateContainer (1),   -- ZIP, PNG, gzip via preflate-rs
    preflatePdf       (2),   -- PDF FlateDecode streams via preflate-rs
    inflateOnly       (3),   -- not byte-exact
    ...
}

-- In the code (step 4a, "Plugins"): a built-in keeps its ENUMERATED
-- encoding, so existing archives stay valid; a plugin step is an index
-- into the manifest's transformsUsed.
PrepId ::= CHOICE {
    builtin  PrepKind,
    plugin   TransformIndex,               -- its entry's id must be in a prep arc
    ...
}

CodecId ::= CHOICE {
    builtin  Codec,
    plugin   TransformIndex,               -- its entry's id must be in a codec arc
    ...
}

-- Proposed (2026-12-24): a plugin's signed description, shipped beside it.
SignedPluginManifest ::= SEQUENCE {
    pluginManifest  PluginManifest,
    signatures      SEQUENCE SIZE (1..8) OF PluginSignature,
    certificates    SEQUENCE SIZE (1..MAX) OF Certificate,  -- RFC 5280: each signer's
                                         -- certificate and the intermediates, not the anchor
    crls        [0] SEQUENCE SIZE (1..MAX) OF CertificateList OPTIONAL  -- RFC 5280
}

PluginSignature ::= SEQUENCE {
    signerInfo  SignerInfo,              -- signerId: digest of the whole DER
                                         -- signer certificate, in digestAlgorithm
    timestamps  SEQUENCE SIZE (1..MAX) OF TimeStampToken OPTIONAL
                                         -- RFC 3161; the first over the contents of
                                         -- signerInfo.signature, each later one a renewal
                                         -- over the one before; required unless the config
                                         -- says plugin-timestamp-required: false
}

-- Proposed (2026-12-24): what a plugin-signing certificate must carry.
-- Extended key usage, so no other certificate can sign plugins:
id-lysis-kp-pluginSigning OBJECT IDENTIFIER ::= { id-lysis-purpose 3 }
-- Certificate extension: the OID arcs plugins may be signed under; a CA
-- certificate with it narrows what every certificate below it may claim.
-- The signer's extended key usage extension is critical and lists only Lysis
-- purposes; anyExtendedKeyUsage never counts.
id-lysis-pe-pluginArcs OBJECT IDENTIFIER ::= { id-lysis-purpose 4 }
-- Extended key usage for a loader of unsigned plugins (with pluginSigning);
-- counts only if every CA below Vlinder's in the path lists it:
id-lysis-kp-pluginLoading OBJECT IDENTIFIER ::= { id-lysis-purpose 5 }
PluginArcs ::= SEQUENCE SIZE (1..MAX) OF PluginArc  -- the extension is critical
PluginArc ::= CHOICE {
    exact    [0] OBJECT IDENTIFIER,  -- this id only
    subtree  [1] OBJECT IDENTIFIER   -- this id and every id under it
}

PluginManifest ::= SEQUENCE {
    pluginId          OBJECT IDENTIFIER,
    name              UTF8String (SIZE (1..64)),
    version           UTF8String (SIZE (1..64)),  -- shown to people
    versionNumber     INTEGER (1..MAX),           -- higher is newer; used to choose
    interfaceVersion  INTEGER (1..MAX),
    digestAlgorithm   AlgorithmIdentifier,        -- for signerId and the binaries
    transforms        SEQUENCE SIZE (1..MAX) OF TransformOffer,
    binaries          SEQUENCE SIZE (1..MAX) OF PluginBinary,
    loadableArcs  [0] SEQUENCE SIZE (1..MAX) OF PluginArc OPTIONAL
                                     -- loaders only (id-lysis-kp-pluginLoading):
                                     -- where what it loads may offer ids
}

TransformOffer ::= SEQUENCE {
    id       OBJECT IDENTIFIER,              -- under { pluginId 1 } (a codec) or
                                             -- { pluginId 2 } (a prep step); the arc is the role
    writes   INTEGER (1..MAX),               -- the format version it writes
    maxExpansion INTEGER (1..MAX) OPTIONAL,  -- most output per input octet (forward for
                                             -- a prep step, decoding for a codec); absent:
                                             -- no inherent bound
    reads    SEQUENCE SIZE (1..MAX) OF INTEGER (1..MAX)  -- every format version it reads,
                                             -- ascending; includes writes
}

-- Never stored: what each plugin signer signs, as DER.
PluginSignedContext ::= SEQUENCE {
    purpose         OBJECT IDENTIFIER,   -- id-lysis-pluginSignature
    signerId        Digest,
    algorithms      SEQUENCE SIZE (1..MAX) OF AlgorithmIdentifier,  -- all of the signer's
    pluginManifest  PluginManifest
}

PluginBinary ::= SEQUENCE {
    platform  UTF8String (SIZE (1..64)),  -- a Rust target triple, e.g.
                                          -- "x86_64-unknown-linux-musl"
    digest    Digest                      -- of the program or library file
}

CodecInfo ::= SEQUENCE {
    codec   CodecId,
    impl    UTF8String (SIZE (1..128)) OPTIONAL,  -- library and exact version, printable
                                         -- ASCII;
                                         -- required for a built-in, absent for a plugin
                                         -- (its impl is in transformsUsed)
    params  OCTET STRING OPTIONAL        -- the DER of the codec's parameters below;
                                         -- absent for stored
}

-- What a reader checks against its limits before decoding (2026-12-23).
ZstdParams ::= SEQUENCE {
    level        INTEGER (1..22),
    windowLog    INTEGER (10..31),       -- the frame's window is at most 2^windowLog
    longDistance BOOLEAN
}

-- Planned (2026-12-24): a zstd frame made with a base as its prefix.
ZstdDeltaParams ::= SEQUENCE {
    level        INTEGER (1..22),
    windowLog    INTEGER (10..31),       -- the base and the new content must both fit
    longDistance BOOLEAN,
    base         Digest                  -- originalDigest of a content listed earlier in
                                         -- the chain, whole-file and with no prep
}

XzParams ::= SEQUENCE {
    preset   INTEGER (0..9),
    extreme  BOOLEAN,
    dictSize INTEGER (4096..1610612736)  -- LZMA2 dictionary: about the decode memory
}

Codec ::= ENUMERATED {
    stored (0),
    zstd   (1),
    xz     (2),
    openzl (3),                          -- reserved, never written or accepted, never
                                         -- reused: OpenZL is the lysis-openzl plugin
                                         -- (2026-12-24); no archive ever used this value
    cmix   (4),                          -- reserved; never written (a plugin, if ever)
    zstdDelta (5),                       -- planned (2026-12-24): zstd with an earlier
                                         -- content as its base; params ZstdDeltaParams
    ...
}

END
```

Standard object identifiers used by the encryption records: ML-KEM-768 `2.16.840.1.101.3.4.4.2` and ML-KEM-1024 `2.16.840.1.101.3.4.4.3` (RFC 9935); X25519 `1.3.101.110` and X448 `1.3.101.111` (RFC 8410); P-256 and P-521 follow RFC 5480 (Ronald, 2026-12-19): the `AlgorithmIdentifier` is `id-ecPublicKey` `1.2.840.10045.2.1` with `ECParameters` `namedCurve` as its parameters, `secp256r1` `1.2.840.10045.3.1.7` or `secp521r1` `1.3.132.0.35`; SHA-256/384/512 and SHA3-256/384/512 under `2.16.840.1.101.3.4.2` (`.1`, `.2`, `.3`, `.8`, `.9`, `.10`); AES-256-GCM `2.16.840.1.101.3.4.1.46`; ChaCha20-Poly1305 `1.2.840.113549.1.9.16.3.18` (RFC 8103); PBKDF2 `1.2.840.113549.1.5.12` (RFC 8018). AES-256 Key Wrap is `2.16.840.1.101.3.4.1.45` (RFC 3565). Argon2id and AES-256-GCM-SIV have no standard OID that I could find, hence the Vlinder arcs above (`49974.0.1.2` and `49974.0.1.3`). The hybrid construction gets its own OID (`id-vlinder-pqtKem`) so key files and other formats can name it. Key files have their own OIDs in the same file-type arc as the archive (Ronald, 2026-12-19): `id-lysis-publicKey` `1.3.6.1.4.1.49974.1.0.1.0.2` and `id-lysis-privateKey` `1.3.6.1.4.1.49974.1.0.1.0.3`, so a key file can't be mistaken for an archive.

Notes on the format:

- **Why the payload goes last in a blob.** The rest of the blob record is small; the payload can be many GB and is streamed. Lysis writes the payload's tag and length by hand (the length is known because the candidate already sits in a temp file) and copies the bytes. Each record stays plain definite-length DER.
- **Finding the manifest from the end** (Ronald, 2026-12-19). Like zip's end-of-central-directory record, the trailer lets a reader skip every blob: it reads the file's last two octets (the trailer's length, which is the content of `trailerLength`, the last field), jumps back that far, reads the trailer and jumps to the manifest. The length is fixed-width and at the very end, so it reads correctly backward; the record itself stays plain DER. A truncated or foreign file fails at once: the two octets give a length that doesn't frame a `[3]` record ending at the end of the file, or the record doesn't decode, or `formatId` isn't `id-lysis-archive`. The CRC-32 catches damage to the offset or the digest before the reader jumps anywhere, and the manifest digest then covers the manifest itself. Opening an archive reads the header (for its hash), the trailer and the manifest, whatever the archive's size. The offset is an 8-byte `OCTET STRING` rather than an `INTEGER`, so the trailer's length depends only on the hash.
- **Digests name their algorithm** (Ronald, 2026-12-19). `Digest` is a `SEQUENCE` of an `AlgorithmIdentifier` and the digest bytes, everywhere a digest appears: blob keys and payload digests, content and restored digests, file entries, the trailer and recipient ids. A reader accepts a plain digest with any supported hash, checks its length against that hash, and compares digests as whole values (Ronald, 2026-12-20: the hash may change from one blob to the next; one hash per run is the CLI's rule). A keyed digest must still name the HMAC form of its epoch's hash. Digests of structures (the header digest in the manifest and the associated data, signer identifiers) use the header's `digestAlgorithm`. A recipient id is the exception: it is made with the slot's KEM hash (`PqtKemParams.sha`), because it is the same digest the recipient's decapsulation key stores.
- **Sorted lists.** The manifest's lists are sorted and unique (`blobs` and `contents` by the DER of the whole `Digest`, algorithm included, since digests in one list may use different hashes; `files` by path), so the same archive content always encodes to the same bytes and lookups can use binary search. `SEQUENCE OF` with a stated order is used instead of `SET OF`, which would force DER's byte-wise sort.
- **Reading.** Records are decoded with the `der` crate from bounded buffers; blob payloads are streamed. The `der` crate is strict DER with no BER mode, which suits this layout. No need for rasn.
- **Reading untrusted archives** (from the adversarial and security reviews, 2026-12-19). An archive is untrusted input, so a reader:
  - checks every length against the file and a size limit before it allocates, and uses checked arithmetic for offsets;
  - requires the trailer's manifest offset to lie between the end of the header and the trailer, the manifest to be followed by at most one `AppendSignature` record and then the trailer, every blob offset to lie between the header and the manifest, a blob record to end before the manifest, and `previous` to be present after the first append and to point at a `[2]` or `[5]` record before the current manifest; an `AppendSignature` record is at most 512 KiB and each signature exactly the length its algorithm defines (ECDSA: a DER `Ecdsa-Sig-Value` of at most 139 octets, low-S only);
  - requires paths to be relative and `/`-separated, with no empty, `.` or `..` component, no backslash, colon or control character, and in Unicode NFC; the writer enforces the same rule, and errors quote paths escaped;
  - requires a `stored` blob's payload digest to equal its key and its decoded size to equal the payload length, so a checked payload is tied to the manifest; for other codecs the decoded bytes are checked against the key;
  - treats payload bytes as unverified until the payload digest has been checked;
  - refuses a codec `impl` string longer than 128 octets or with anything but printable ASCII, and escapes it when it shows it;
  - reports a newer format version or an unknown hash as "needs a newer lysis" before decoding fields it may not know.
  The CRC-32 in the trailer only frames it; nothing security-relevant rests on it. Without encryption every digest is unkeyed, so the manifest digest guards against damage, not against someone who rewrites the whole file.
- **Format version.** `ArchiveHeader.version` follows the X.509 pattern (Ronald, 2026-12-19): `Version ::= INTEGER { v1(0) }`, so v1 is encoded as 0, and the field is `[0] Version DEFAULT v1`. DER leaves a field out when it holds its default, so a v1 archive has no version field and readers treat a missing one as v1. A later format version adds a named value (v2(1)) and writes the field. A reader that sees a version it doesn't know stops with "needs a newer lysis".
- **Tool string.** `ArchiveHeader.tool` is optional (Ronald, 2026-12-19). Lysis writes it, because it helps when looking into an odd archive years later. Readers may show it, for example in `lysis list` or an info command, but none changes behaviour because of it, and everything a reader needs is in the version, the algorithm identifiers and the records.
- **Algorithm identifiers.** The header's `digestAlgorithm`, every `Digest`, the epoch's `keyWrap` and `hash`, the KEM's `sha` and KEMs, and the password slot's `kdf` use the standard `AlgorithmIdentifier` from RFC 5280 (Ronald, 2026-12-19): an OID plus whatever parameters that algorithm defines. For SHA-2 and SHA-3 the parameters are absent, as RFC 5754 and RFC 8702 say; parameters MUST be absent: writers never emit a NULL and readers reject one (Ronald, 2026-12-19), so each hash has exactly one encoding and comparisons can compare bytes. The header's `digestAlgorithm` defaults to SHA-2-256 with parameters absent (Ronald, 2026-12-19), so a SHA-2-256 archive leaves it out; as DER requires, a writer never encodes the default, and a reader rejects a header that spells it out. The KEM components are `AlgorithmIdentifier`s inside `KemMode`, as in the paper: ML-KEM, X25519 and X448 with parameters absent, and the NIST curves as `id-ecPublicKey` with the `namedCurve` parameter present, as RFC 5480 requires. The AEAD stays a bare OID, because Lysis derives its nonces itself and it takes no parameters here.
- **Unknown values.** A newer codec or prep kind in an older Lysis gives a clear error ("needs a newer lysis"), never a wrong restore.
- **Exact versions** of preflate-rs and each codec go in the archive, because preflate-rs makes no promise that its corrections format stays stable across versions.
- **Single files** are just archives with one file entry.

## Crates and libraries (checked 2026-12-19)

| Piece | Crate | Status | Licence | Apache-2.0 OK? |
| --- | --- | --- | --- | --- |
| Deflate re-creation | `preflate-rs` 0.7.6 (github.com/microsoft/preflate-rs) | Exists, pure Rust, `forbid(unsafe_code)`, Rust 1.89+. Container crate scans ZIP, PNG, JPEG. Says it runs in production cloud storage. No format-stability promise. Its `preflate_whole_deflate_stream` hands back the plain text and the corrections, so Lysis can run its own codecs on them (checked 2026-12-24). | Apache-2.0, but it depends on `cabac` 0.15.0, which is LGPL-3.0-or-later and not optional (found 2026-12-24) | Only as a plugin (see "Plugins") |
| zstd | `zstd` 0.14.5 (with `zstd-safe`, `zstd-sys`) | Mature. Bundled C source builds statically by default; `zstdmt` feature for threads; long-distance matching and window log exposed through `zstd-safe` parameters. | Bindings BSD-3-Clause; C library BSD or GPLv2 (use under BSD) | Yes |
| xz / LZMA2 | `liblzma` 0.4.x (maintained successor to `xz2`) | Exists, can build xz statically. | MIT or Apache-2.0; xz itself 0BSD | Yes |
| OpenZL | upstream facebook/openzl v0.2.0; Rust: `openzl-sys` (third-party raw FFI, binds 0.3.0), `rust-openzl` 0.1.0 | Pre-1.0. C11/C++17 library with a C header. Upstream says API, format and codec set may change; only release-tagged versions are for real use. Bindings tested on x86_64 glibc only. | Upstream BSD; `openzl-sys` MIT or Apache-2.0 | Yes |
| Chunking | `fastcdc` 5.0.0 (released 2026-08-22, about 1.6 million recent downloads) | Pure Rust FastCDC with `ronomon`, `v2016` and `v2020` chunkers; `v2020` has `StreamCDC` over any `Read`, plus an async variant. Same input gives the same cut points. | MIT | Yes |
| ML-KEM | `ml-kem` 0.3.8 (RustCrypto, released 2026-12-12) | ML-KEM-512/768/1024 per FIPS 203. `DecapsulationKey::from_seed` takes the 64-octet (d, z) seed. Its README says it has never been independently audited. | Apache-2.0 or MIT | Yes |
| X25519 | `x25519-dalek` 3.0.0 | Mature, widely used. | BSD-3-Clause | Yes |
| X448 | `x448` 0.6.0 (crate-crypto, old) or RustCrypto's `x448` 0.14.0-pre.12 (pre-release) | The weakest link: the stable crate is old and the maintained one is still a pre-release. | Apache-2.0 or MIT | Yes |
| P-256, P-521 | `p256` 0.14.0, `p521` 0.14.1 (RustCrypto) | Mature; compressed SEC1 points through `elliptic-curve`. | Apache-2.0 or MIT | Yes |
| AEADs | `aes-gcm` 0.11.1, `chacha20poly1305` 0.11.0, `aes-gcm-siv` 0.12.1 (RustCrypto) | Mature. | Apache-2.0 or MIT | Yes |
| HKDF, HMAC, SHA-3 | `hkdf` 0.13.0, `hmac` 0.13.0, `sha3` 0.12.0 (includes SHAKE256) | Mature. | MIT or Apache-2.0 | Yes |
| KBKDF (SP 800-108) | `kbkdf` 0.0.1 / 0.1.0-rc.1 | Too young to rely on. Counter-mode KBKDF is about 30 lines over `hmac`, so Lysis implements it and tests it against NIST's CAVP vectors. | MIT or Apache-2.0 | Yes |
| Password KDF | `argon2` 0.6.0; `pbkdf2` 0.13.0 (optional) | Mature. | MIT or Apache-2.0 | Yes |
| Secret hygiene | `zeroize` 1.9.2, `subtle` 2.6.1 (constant-time compare) | Mature. | Apache-2.0 or MIT; BSD-3-Clause | Yes |
| DER | `der` 0.8.x with `derive` (RustCrypto) | Mature, widely used. Strict DER only, no BER. | MIT or Apache-2.0 | Yes |
| Hash | `sha2` (RustCrypto) | Mature. | MIT or Apache-2.0 | Yes |
| Trailer check | `crc32fast` 1.5.6 | Mature; the CRC-32 that zip and gzip use. | MIT or Apache-2.0 | Yes |
| Parallelism | `std::thread` or `rayon` | Mature. | MIT or Apache-2.0 | Yes |
| cmix (shelved) | none in Rust; C++ program | Very slow, research-grade. | GPL-3.0 | **No if linked.** Only as a separate executable that Lysis runs, if ever. |

Reference engines, not dependencies: `rustic-rs` 0.12.0 (Apache-2.0 or MIT, released 2026-11-17), a restic-compatible backup tool with chunk-level dedup, is a good model for the chunk index; `rdedup` 3.2.1 (MPL-2.0) has had no release since 2021 and its licence would need care if any code were borrowed, so it is only worth reading.

The name `lysis` is free on crates.io today.

## Building for long-term restore

- Static musl binaries for x86_64 and aarch64, built in CI from a tagged commit with `Cargo.lock` committed and dependencies vendored (`cargo vendor`).
- Each binary release, its source tarball (with vendored crates, including the OpenZL and zstd C sources) and this format spec should be stored next to any archive meant to last, so a restore in 10 years doesn't depend on crates.io or GitHub.
- zstd, liblzma and preflate-rs build for musl without trouble. OpenZL's C++17 part on musl is unproven, but as a plugin it no longer holds up the main release: the `lysis-openzl` build tries it (zig or a musl C++ toolchain), and ships for musl only once it works.

## Risks

1. **OpenZL format churn.** Pre-1.0, third-party bindings, "several years" promise. Mitigation: 10% experimental margin, the option to exclude it, OpenZL as a separately installed plugin, the exact OpenZL version recorded for every OpenZL blob (required), release binaries kept next to archives as advice, and a one-off re-pack to zstd or xz later if needed.
2. **preflate-rs corrections format** may change between versions. Mitigation: exact version in the archive and the matching binary kept.
3. **Plugins as a way in.** A plugin runs code on every file it sees, and an archive chooses which installed plugin runs on what. Mitigation: signed manifests whose X.509 chains, always to Vlinder's built-in CA, bind each signer to its arcs, checked and run as checked; plugin folders with the config file's permission rules; plugins off unless enabled, and named for writing; a host-installed sandbox for every plugin by default (turned off only for named plugins, in the config file; none on macOS yet) and limits that always apply; and third-party codecs experimental by default.
4. **Little gain on already-compressed media.** Mitigation: short-circuit to `stored` so it costs little time.
5. **Memory and time.** zstd ultra with a big window and xz 9e are slow and memory-hungry on multi-GB files. Mitigation: window cap, size-based candidate list, bounded parallelism.
6. **Custom cryptography.** The protocol KEM is a new construction, implemented on an unaudited ML-KEM crate and, for X448, a pre-release or old crate. Mitigation: test vectors from the paper's Python proof of concept, NIST vectors for every primitive, and an outside review before any archive relies on it.
7. **Nonce reuse.** Removed as a design risk: every sealed record has its own key from a random 256-bit salt, and AES-256-GCM-SIV is the default. What remains is a broken random generator, which GCM-SIV limits to revealing whether two segments are identical.
8. **Lost keys.** An archive whose every slot's secret is lost can't be recovered. Mitigation: encourage at least two slots (for example a recipient key and a password kept offline).
9. **Manifest size.** The manifest is held in memory while writing and reading. Millions of files or chunks make it large. Mitigation: chunk-size floor, and splitting the manifest is possible in a later format version.

## Rough gains by file type

These are typical figures from general experience with these formats, not measurements. A real number needs the prototype and a `lysis stats` run on sample data.

| File type | Expected size reduction | Main driver |
| --- | --- | --- |
| Video and audio (MP4, MOV, MKV, MP3, AAC) | 0 to 2% | Already compressed; stored |
| JPEG photos | 0 to 3% (about 20% would need a JPEG recompressor such as Lepton, a possible later codec) | Already compressed |
| PNG | 10 to 30% | preflate + xz or zstd |
| Office files (docx, xlsx, pptx) | 20 to 50% versus the original file; less when embedded photos dominate | preflate on the ZIP, then xz |
| PDF, text-heavy | 15 to 40% | preflate on FlateDecode streams |
| PDF, scanned or image-heavy | 0 to 5% | Images already compressed |
| Plain text, CSV, logs, code, LaTeX | 70 to 90% (3 to 10 times smaller) | xz or zstd |
| Numeric data (binary arrays, CSV of numbers) | 25 to 60%; OpenZL's own published example went from 7.2 MB to 3.5 MB where zstd -3 reached 5.5 MB | OpenZL where it has a profile |
| Duplicate files | 100% of every copy after the first | Whole-file dedup |

## Project setup and engineering practice

This follows the vln-devsecops `guidance` repository (compliance scaffold, release-please runbook, SCA runbook, bootstrap standard).

- **Layout.** Cargo workspace: `crates/lysis` (library), `crates/lysis-cli` (binary named `lysis`) and, with encryption, `crates/pqt-kem` (the hybrid KEM, a separate library). Shared version, edition, licence and lints in the workspace `Cargo.toml`; `unsafe_code` is forbidden workspace-wide, except in two small crates for system calls: `lysis-winacl` (the config file's access list on Windows) and `lysis-spawn` (the plugin host's loop on Windows). Any OpenZL FFI will need its own small crate with that lint relaxed.
- **Toolchain.** CI builds and tests on the latest stable Rust. `rust-version` in `Cargo.toml` stays at 1.89, the oldest release Lysis promises to build with (preflate-rs needs 1.89).
- **Tests first, both kinds.** Every behaviour gets a Gherkin scenario (cucumber-rs, `tests/features/*.feature` in each crate) and unit tests written before the code. Library features cover the round trip, codec selection, the experimental margin and codec exclusion, deduplication, prep reversibility and DER parsing (including corrupt, truncated and appended archives); CLI features cover argument handling and exit codes. Every archive is untrusted input, so the reader also has property tests (proptest: round trip, append, truncation, trailing bytes, single-byte damage, arbitrary bytes) and coverage-guided fuzz targets (cargo-fuzz: the trailer, the record framing, DER decode and re-encode, opening an archive, manifests and trailers resealed with valid digests and CRCs so the checks behind them are reached, and path checks), run for a short time in CI and longer before reader changes. The single-byte property covers accidental damage only; the digests are not keyed, so integrity against a deliberate edit comes with the encryption design.
- **CI** (`ci_rust`): fmt and clippy (`-D warnings`), then on Linux (`x86_64-unknown-linux-musl`, static) and Windows (`x86_64-pc-windows-msvc`, static CRT): unit tests, BDD tests and a release build, with the binaries uploaded as artifacts. The guidance repo's YAML and Markdown lint workflows are included, with the actions updated to their latest releases.
- **Coverage** (Ronald, 2026-12-19). At least 95% of lines and 95% of branches, over the whole workspace, since all of it is new code. The CI job "coverage" measures it with `cargo llvm-cov --branch` (nightly, as branch coverage is still unstable in rustc; everything else builds on stable), and fails under 95% of lines. Branches are counted per instantiation (Ronald, 2026-12-19: generic code can behave differently with different types) by `coverage-gate`, a small tool in the workspace that reads `cargo llvm-cov`'s JSON export: every instantiation of a generic function must reach 95% of its branch outcomes on its own, the total counts each instantiation separately, and copies of one function in separate test binaries are merged, as they are the same code. Logic lives in non-generic code over trait objects, with generic functions as thin wrappers, so every type runs the same tested code. Test modules are excluded with `coverage(off)`.
- **Reviews** (Ronald, 2026-12-19). Every pull request gets an adversarial review and a security review before it is ready, both run with Opus models (`.claude/agents/adversarial-reviewer.md` and `security-reviewer.md`, used by Claude Code; `CLAUDE.md` holds the rules for a session). Confirmed findings are fixed in the same pull request with a test that failed first. Security weighs heavily because of the encryption and because every archive is untrusted input; the cryptography still gets an outside review before any archive relies on it (see Risks).
- **Dependency scanning.** SBOM and Grype vulnerability scanning through `vln-devsecops/actions-sca-syft-grype@v1` (baseline on push to `dev`, PR scans, weekly mainline scan), as the SCA runbook describes. SonarQube is left out by choice, though the guidance notes that SonarQube Community Build does analyse Rust.
- **Dependabot.** `cargo` and `github-actions` ecosystems, weekly, with coupled crates grouped (zstd family, RustCrypto DER crates, hashes, preflate, OpenZL, cucumber, tokio) so one is never bumped alone. The guidance repo's Dependabot auto-merge gate is included verbatim; it stays inert until the org's auto-merge GitHub App is installed on this repo.
- **Releases.** release-please, tag-only variant from the runbook (floating `vX` and `vX.Y` tags), triggered on `dev`, one repo-wide version (`simple` release type, bumping `workspace.package.version`). Commits follow Conventional Commits; format changes are breaking unless they only add a codec or prep kind.
- **Bootstrap.** `bootstrap` (Bash, sourced), `Bootstrap.ps1` (PowerShell 7) and a `dot-env` template, per the bootstrap standard.

## Prototype plan (go-ahead from Ronald, 2026-12-19)

1. Scaffolding (done, in review): workspace, licence, CI, Dependabot, release-please, SCA, bootstrap.
2. DER records with `der` derive: writer, reader, trailer lookup, append, plus round-trip unit tests and an `asn1parse` check.
3. Whole-file dedup, then zstd, xz and stored candidates with the winner rule, the margin, codec exclusion and the round-trip check; the `create`, `list`, `extract` and `verify` commands with the config file and its precedence.
4. The plugin interface and host (see "Plugins"), then preflate-rs prep for ZIP, PNG and gzip as the first plugin; then the PDF stream scanner. (Reordered 2026-12-24: Ronald asked for the plugin design before preflate is built in.) Split into stacked pull requests: 4a the archive format (done), 4b the protocol and the host with its limits (`lysis-plugin`), 4c the trust checks (4c1 manifests, chains and choosing a plugin, done; 4c2 timestamps and CRLs, and developer roots for dev builds, in review), 4d the sandbox (4d1 Linux and the checked copy, and 4d2 Windows with the job object, in review), 4e the preflate plugin and the commands that run plugins, with the config file's plugin settings.
5. Block-level dedup with FastCDC, its options and CLI flags, and append that reuses the recorded parameters.
6. The `pqt-kem` crate (KeyGen, Encapsulate, Decapsulate) with vectors from the Python proof of concept, then encryption: key epochs, recipient and password slots, sealed blobs and manifest, keyed digests and keyed chunking.
7. Signing appends: `AppendSignature`, signing key files and the reader policy, once Ronald settles the choices in "Signing appends". The header digest in the manifest, the `previous` rule and per-digest hashes are already in the code (reader catch-up, 2026-12-23).
8. OpenZL as the `lysis-openzl` plugin, and its musl C++ build test. No archive has used OpenZL, so there is nothing to stay compatible with: step 4 drops `Codec::OpenZl` from the code (done in step 4a: the value stays reserved, and a reader refuses it as damage).
9. Delta manifests (`removed`, reading the whole chain; `previousDigest` is done, moved ahead of the plugin host on 2026-12-24), empty folders (`emptyFolders`) in collect, the writer, extract and append, symbolic links inside the tree (`links`), the metadata a faithful restore needs (`EntryMetadata`, hard links), and `lysis rename`, `lysis remove` and `extract --as`, with their scenarios first. Delta manifests change the reader's open path, so they come before step 7's signatures.
10. A `lysis stats` report on a sample folder, to replace the rough table above with measured numbers.
11. The `zstdDelta` codec (see "Delta against an earlier version"), starting with a measurement on real version histories.
12. Documentation (added 2026-12-24 at Ronald's request): a user manual, and a paper on how Lysis works. The manual covers installing, each command, the config file and its precedence, enabling and trusting plugins, keys and passwords, and restoring. The paper explains the format, how a codec is picked, prep and plugins, dedup, encryption and signing. Both build on this design, the doc comments and the scenarios; the paper copies no text from the KEM paper. Where they live and in what form is still to settle.

Windows file data beyond the security descriptor (Ronald, 2027-01-01): alternate data streams (the `Zone.Identifier` mark on downloads, and data some programs keep beside a file) are the next step after hard links, planned first, each stream stored as a content of its own. NTFS extended attributes (mostly WSL's Linux metadata and old OS/2 programs, read with `NtQueryEaFile`) are on the backlog: "Let's leave extended attributes as a backlog item though."

After the prototype (Ronald, 2026-12-31): S3Push, a Windows service that pushes a local folder to versioned S3, is to be built on Lysis once Lysis is done. It is written in Rust on the Lysis library, so it needs no foreign-function layer. It encrypts with a master key slot (step 6d): ideally the key is held by AWS KMS or a similar service, and an S3Push user signs in, ideally with Vlinder Auth, to get it as the key encryption key. A password slot beside it is the fallback. The user can also keep the master key as a recovery phrase in the style of BIP-39 (24 words with a checksum, written down once), to rebuild it without KMS or Vlinder Auth, for instance after moving away; the phrase is as secret as the key. Its spec predates the Vlinder CA's design, so it is updated for the CA's SLH-DSA roots before it is built. Once both exist, they back up the family's files out of Google Drive.

## Sources

- preflate-rs: <https://github.com/microsoft/preflate-rs> and <https://docs.rs/crate/preflate-rs/latest>
- OpenZL: <https://github.com/facebook/openzl>, <https://github.com/facebook/openzl/releases>, <https://lwn.net/Articles/1053018/>
- openzl-sys: <https://docs.rs/crate/openzl-sys/latest>
- zstd crate: <https://docs.rs/crate/zstd/latest>
- liblzma crate: <https://github.com/Portable-Network-Archive/liblzma-rs>
- der crate: <https://docs.rs/der/=0.8.3/>
- fastcdc crate: <https://github.com/nlfiedler/fastcdc-rs>
- ML-KEM OIDs: RFC 9935, <https://www.rfc-editor.org/rfc/rfc9936>
- Argon2: RFC 9106, <https://www.rfc-editor.org/rfc/rfc9106>
- OWASP Password Storage Cheat Sheet: <https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html>
- RustCrypto crates: <https://github.com/RustCrypto>
