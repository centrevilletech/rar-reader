//! Compares extraction with an external tool, byte for byte. Local only: skipped unless
//! `RAR_COMPARE` names a text file listing archives (first volumes), one per line.
//! `RAR_COMPARE_TOOL` is `bsdtar` (the default) or the path of a 7-Zip `7zz` binary. The tool
//! extracts into a temporary folder; every regular file rar-reader extracts must be equal to the
//! tool's file of the same name.
//!
//! ```sh
//! ls ~/archives/*.rar > /tmp/list
//! RAR_COMPARE=/tmp/list cargo test --release --test tool_compare -- --nocapture
//! RAR_COMPARE=/tmp/list RAR_COMPARE_TOOL=/opt/7zz cargo test --release --test tool_compare -- --nocapture
//! ```
//!
//! bsdtar reads one file: for a multi-volume set it needs the volumes joined (RAR 5) or cannot
//! read the set (RAR 4); 7-Zip finds the other volumes itself.

use std::path::{Path, PathBuf};
use std::process::Command;

use rar_reader::{Archive, Limits};

fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("rar-reader-compare-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn run_tool(tool: &str, archive: &Path, out: &Path) -> bool {
    let status = if tool == "bsdtar" {
        Command::new("bsdtar")
            .arg("-xf")
            .arg(archive)
            .current_dir(out)
            .status()
    } else {
        Command::new(tool)
            .arg("x")
            .arg("-y")
            .arg(format!("-o{}", out.display()))
            .arg(archive)
            .status()
    };
    status.map(|s| s.success()).unwrap_or(false)
}

#[test]
fn compare_with_tool() {
    let Ok(list) = std::env::var("RAR_COMPARE") else {
        eprintln!("RAR_COMPARE not set: skipped");
        return;
    };
    let tool = std::env::var("RAR_COMPARE_TOOL").unwrap_or_else(|_| "bsdtar".into());
    let list = std::fs::read_to_string(list).unwrap();
    let (mut equal, mut missing) = (0usize, 0usize);
    for (n, line) in list.lines().filter(|l| !l.trim().is_empty()).enumerate() {
        let path = PathBuf::from(line.trim());
        let mut archive = match Archive::open_path(&path, Limits::default()) {
            Ok(a) => a,
            Err(e) => {
                eprintln!("{}: not read: {e}", path.display());
                continue;
            }
        };
        let out = temp_dir(&n.to_string());
        let tool_ok = run_tool(&tool, &path, &out);
        for i in 0..archive.entries().len() {
            let e = archive.entries()[i].clone();
            if !e.is_file() {
                continue;
            }
            let Ok(ours) = archive.extract_to_vec(i) else {
                continue;
            };
            let theirs = e
                .sanitized_path()
                .ok()
                .and_then(|p| std::fs::read(out.join(p)).ok());
            match theirs {
                Some(t) => {
                    assert!(t == ours, "{}: {} differs", path.display(), e.name);
                    equal += 1;
                }
                None => missing += 1,
            }
        }
        if !tool_ok {
            eprintln!("{}: {tool} reported an error", path.display());
        }
        let _ = std::fs::remove_dir_all(&out);
    }
    eprintln!("{equal} files equal to {tool}'s, {missing} not extracted by {tool}");
}
