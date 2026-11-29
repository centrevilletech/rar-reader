//! `rar-reader`: list, test and extract RAR archives.
//!
//! ```text
//! rar-reader list [--json] ARCHIVE
//! rar-reader test [--json] ARCHIVE
//! rar-reader extract [--json] [--overwrite] ARCHIVE DIR
//! ```

#![forbid(unsafe_code)]

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime};

use rar_reader::{Archive, Checksum, Entry, EntryKind, Error, Format, Limits, Method};

const USAGE: &str = "\
usage: rar-reader list [--json] ARCHIVE
       rar-reader test [--json] ARCHIVE
       rar-reader extract [--json] [--overwrite] ARCHIVE DIR

For a multi-volume set, name its first volume (name.part1.rar or name.rar);
the other volumes are found next to it. Encrypted archives are reported, not
decrypted. Links are listed but never created.";

struct Options {
    json: bool,
    overwrite: bool,
    args: Vec<String>,
}

fn main() -> ExitCode {
    let mut argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.iter().any(|a| a == "--version" || a == "-V") {
        println!("rar-reader {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if argv.is_empty() || argv.iter().any(|a| a == "--help" || a == "-h") {
        println!("{USAGE}");
        return if argv.is_empty() {
            ExitCode::from(2)
        } else {
            ExitCode::SUCCESS
        };
    }
    let command = argv.remove(0);
    let mut opts = Options {
        json: false,
        overwrite: false,
        args: Vec::new(),
    };
    for a in argv {
        match a.as_str() {
            "--json" => opts.json = true,
            "--overwrite" => opts.overwrite = true,
            s if s.starts_with("--") => {
                eprintln!("rar-reader: unknown option {s}\n{USAGE}");
                return ExitCode::from(2);
            }
            _ => opts.args.push(a),
        }
    }
    let result = match (command.as_str(), opts.args.len()) {
        ("list", 1) => list(&opts),
        ("test", 1) => test(&opts),
        ("extract", 2) => extract(&opts),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            if opts.json {
                println!("{{\"error\":{}}}", json_str(&e.to_string()));
            } else {
                eprintln!("rar-reader: {}: {e}", opts.args[0]);
            }
            ExitCode::from(2)
        }
    }
}

fn open(path: &str) -> Result<Archive<io::BufReader<File>>, Error> {
    Archive::open_path(path, Limits::default())
}

// ---- JSON without dependencies ----

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn kind_name(e: &Entry) -> &'static str {
    match e.kind {
        EntryKind::File => "file",
        EntryKind::Directory => "directory",
        EntryKind::Symlink { .. } => "symlink",
        EntryKind::Hardlink { .. } => "hardlink",
        EntryKind::Junction { .. } => "junction",
        EntryKind::FileCopy { .. } => "filecopy",
        _ => "other",
    }
}

fn link_target(e: &Entry) -> Option<&[u8]> {
    match &e.kind {
        EntryKind::Symlink { target, .. }
        | EntryKind::Hardlink { target }
        | EntryKind::Junction { target }
        | EntryKind::FileCopy { target } => Some(target),
        _ => None,
    }
}

fn method_name(m: Method) -> String {
    match m {
        Method::Store => "store".into(),
        Method::Fastest => "fastest".into(),
        Method::Fast => "fast".into(),
        Method::Normal => "normal".into(),
        Method::Good => "good".into(),
        Method::Best => "best".into(),
        Method::Unknown(n) => format!("unknown-{n}"),
        _ => "other".into(),
    }
}

fn entry_json(e: &Entry) -> String {
    let mut s = format!(
        "{{\"name\":{},\"raw_name\":\"{}\",\"kind\":\"{}\",\"size\":{},\"packed_size\":{},\"method\":\"{}\",\"host_os\":\"{:?}\",\"attributes\":{},\"solid\":{},\"encrypted\":{},\"first_volume\":{},\"last_volume\":{},\"unpack_version\":{},\"dictionary_size\":{}",
        json_str(&e.name),
        hex(&e.raw_name),
        kind_name(e),
        e.size,
        e.packed_size,
        method_name(e.method),
        e.host_os,
        e.attributes,
        e.solid,
        e.encrypted,
        e.first_volume,
        e.last_volume,
        e.unpack_version,
        e.dictionary_size,
    );
    if let Some(t) = e.modified {
        s.push_str(&format!(",\"modified\":\"{t}\""));
    }
    match e.checksum {
        Some(Checksum::Crc32(c)) => s.push_str(&format!(",\"crc32\":\"{c:08x}\"")),
        Some(Checksum::Blake2sp(h)) => s.push_str(&format!(",\"blake2sp\":\"{}\"", hex(&h))),
        _ => {}
    }
    if let Some(t) = link_target(e) {
        s.push_str(&format!(
            ",\"link_target\":{}",
            json_str(&String::from_utf8_lossy(t))
        ));
    }
    match e.sanitized_path() {
        Ok(p) => s.push_str(&format!(",\"safe_path\":{}", json_str(&p))),
        Err(why) => s.push_str(&format!(",\"unsafe_path\":{}", json_str(&why.to_string()))),
    }
    s.push('}');
    s
}

fn format_name(f: Format) -> &'static str {
    match f {
        Format::Rar4 => "rar4",
        Format::Rar5 => "rar5",
        _ => "other",
    }
}

// ---- commands ----

fn list(opts: &Options) -> Result<bool, Error> {
    let archive = open(&opts.args[0])?;
    let out = io::stdout();
    let mut out = out.lock();
    if opts.json {
        let entries: Vec<String> = archive.entries().iter().map(entry_json).collect();
        let _ = writeln!(
            out,
            "{{\"format\":\"{}\",\"solid\":{},\"multi_volume\":{},\"volumes\":{},\"sfx_offset\":{},\"entries\":[{}]}}",
            format_name(archive.format()),
            archive.is_solid(),
            archive.is_multi_volume(),
            archive.volume_count(),
            archive.sfx_offset(),
            entries.join(",")
        );
        return Ok(true);
    }
    for e in archive.entries() {
        let flag = match (&e.kind, e.encrypted) {
            (_, true) => '*',
            (EntryKind::Directory, _) => 'd',
            (EntryKind::File, _) => '-',
            _ => 'l',
        };
        let when = e.modified.map(|t| t.to_string()).unwrap_or_default();
        let _ = write!(
            out,
            "{flag} {:>12} {:>12} {:<7} {:<20} {}",
            e.size,
            e.packed_size,
            method_name(e.method),
            when,
            e.name
        );
        if let Some(t) = link_target(e) {
            let _ = write!(out, " -> {}", String::from_utf8_lossy(t));
        }
        let _ = writeln!(out);
    }
    Ok(true)
}

fn test(opts: &Options) -> Result<bool, Error> {
    let mut archive = open(&opts.args[0])?;
    let mut results = Vec::new();
    let (mut ok, mut failed) = (0u32, 0u32);
    for i in 0..archive.entries().len() {
        if !archive.entries()[i].is_file() {
            continue;
        }
        let name = archive.entries()[i].name.clone();
        match archive.test(i) {
            Ok(()) => {
                ok += 1;
                if opts.json {
                    results.push(format!("{{\"name\":{},\"ok\":true}}", json_str(&name)));
                } else {
                    println!("OK     {name}");
                }
            }
            Err(e) => {
                failed += 1;
                if opts.json {
                    results.push(format!(
                        "{{\"name\":{},\"ok\":false,\"error\":{}}}",
                        json_str(&name),
                        json_str(&e.to_string())
                    ));
                } else {
                    println!("FAILED {name}: {e}");
                }
            }
        }
    }
    if opts.json {
        println!(
            "{{\"ok\":{ok},\"failed\":{failed},\"entries\":[{}]}}",
            results.join(",")
        );
    } else {
        println!("{ok} files OK, {failed} failed");
    }
    Ok(failed == 0)
}

/// Creates each directory of `parts` under `root`, refusing to pass through anything on disk
/// that is not a plain directory (a link could lead outside the target).
fn safe_dirs(root: &Path, parts: &[&str]) -> io::Result<PathBuf> {
    let mut cur = root.to_path_buf();
    for p in parts {
        cur.push(p);
        match fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_dir() => {}
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("{} exists and is not a directory", cur.display()),
                ))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => fs::create_dir(&cur)?,
            Err(e) => return Err(e),
        }
    }
    Ok(cur)
}

enum Outcome {
    Written(String),
    Skipped(String),
}

fn extract_one(
    archive: &mut Archive<io::BufReader<File>>,
    index: usize,
    root: &Path,
    overwrite: bool,
) -> Result<Outcome, String> {
    let e = archive.entries()[index].clone();
    let safe = e
        .sanitized_path()
        .map_err(|why| format!("refused: {why}"))?;
    let parts: Vec<&str> = safe.split('/').collect();
    match e.kind {
        EntryKind::Directory => {
            safe_dirs(root, &parts).map_err(|err| err.to_string())?;
            return Ok(Outcome::Written(safe));
        }
        EntryKind::File => {}
        _ => {
            let target = link_target(&e)
                .map(String::from_utf8_lossy)
                .unwrap_or_default();
            return Ok(Outcome::Skipped(format!(
                "{} not created (links are never extracted): {} -> {target}",
                kind_name(&e),
                safe
            )));
        }
    }
    if e.encrypted {
        return Err("encrypted (not supported)".into());
    }
    let (file_name, dirs) = parts.split_last().ok_or("empty path")?;
    let dir = safe_dirs(root, dirs).map_err(|err| err.to_string())?;
    let target = dir.join(file_name);
    match fs::symlink_metadata(&target) {
        Ok(m) if !m.file_type().is_file() => {
            return Err(format!("{} exists and is not a file", target.display()))
        }
        Ok(_) if !overwrite => {
            return Err(format!(
                "{} exists (use --overwrite to replace it)",
                target.display()
            ))
        }
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.to_string()),
    }
    // Write to a staging file in the same directory and rename it into place only once the
    // checksum has been verified.
    let staging = dir.join(format!(".rar-reader-{}-{index}.part", std::process::id()));
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&staging)
        .map_err(|err| format!("{}: {err}", staging.display()))?;
    let mut w = BufWriter::new(file);
    let result = archive
        .extract(index, &mut w)
        .map_err(|err| err.to_string())
        .and_then(|_| w.flush().map_err(|err| err.to_string()));
    let file = w.into_inner().map_err(|err| err.to_string());
    match (result, file) {
        (Ok(()), Ok(file)) => {
            if let Some(t) = e.modified.filter(|t| t.utc) {
                let secs = t.unix_seconds();
                if secs >= 0 {
                    let when = SystemTime::UNIX_EPOCH
                        + Duration::new(secs as u64, t.nanosecond.min(999_999_999));
                    let _ = file.set_modified(when);
                }
            }
            drop(file);
            fs::rename(&staging, &target).map_err(|err| {
                let _ = fs::remove_file(&staging);
                err.to_string()
            })?;
            Ok(Outcome::Written(safe))
        }
        (Err(err), _) | (_, Err(err)) => {
            let _ = fs::remove_file(&staging);
            Err(err)
        }
    }
}

fn extract(opts: &Options) -> Result<bool, Error> {
    let mut archive = open(&opts.args[0])?;
    let root = PathBuf::from(&opts.args[1]);
    fs::create_dir_all(&root).map_err(Error::Output)?;
    let root = root.canonicalize().map_err(Error::Output)?;
    let mut results = Vec::new();
    let (mut written, mut skipped, mut failed) = (0u32, 0u32, 0u32);
    for i in 0..archive.entries().len() {
        let name = archive.entries()[i].name.clone();
        match extract_one(&mut archive, i, &root, opts.overwrite) {
            Ok(Outcome::Written(path)) => {
                written += 1;
                if opts.json {
                    results.push(format!(
                        "{{\"name\":{},\"path\":{},\"ok\":true}}",
                        json_str(&name),
                        json_str(&path)
                    ));
                }
            }
            Ok(Outcome::Skipped(why)) => {
                skipped += 1;
                if opts.json {
                    results.push(format!(
                        "{{\"name\":{},\"skipped\":{}}}",
                        json_str(&name),
                        json_str(&why)
                    ));
                } else {
                    eprintln!("skipped {name}: {why}");
                }
            }
            Err(why) => {
                failed += 1;
                if opts.json {
                    results.push(format!(
                        "{{\"name\":{},\"ok\":false,\"error\":{}}}",
                        json_str(&name),
                        json_str(&why)
                    ));
                } else {
                    eprintln!("FAILED {name}: {why}");
                }
            }
        }
    }
    if opts.json {
        println!(
            "{{\"written\":{written},\"skipped\":{skipped},\"failed\":{failed},\"entries\":[{}]}}",
            results.join(",")
        );
    } else {
        println!("{written} written, {skipped} skipped, {failed} failed");
    }
    Ok(failed == 0)
}
