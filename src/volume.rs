//! File names of the volumes of a multi-volume set.

use std::path::{Path, PathBuf};

/// The file name of volume `index` (0 for the first) of the set whose first volume is `first`, for
/// both naming schemes RAR uses:
///
/// - `name.part1.rar`, `name.part2.rar`, ... (also `part01`, `part001`: the width is kept), the
///   scheme of RAR 3 and later;
/// - `name.rar`, `name.r00`, `name.r01`, ..., `name.r99`, `name.s00`, ..., the older scheme.
///
/// A self-extracting first volume (`name.exe`, `name.part1.exe`) continues with `.rar` names.
/// Returns `None` when `first` has no file name or the numbering runs out.
///
/// ```
/// use std::path::Path;
/// use rar_reader::volume_path;
///
/// assert_eq!(volume_path(Path::new("mod.part01.rar"), 1).unwrap(), Path::new("mod.part02.rar"));
/// assert_eq!(volume_path(Path::new("mod.rar"), 1).unwrap(), Path::new("mod.r00"));
/// assert_eq!(volume_path(Path::new("mod.rar"), 101).unwrap(), Path::new("mod.s00"));
/// ```
pub fn volume_path(first: &Path, index: u32) -> Option<PathBuf> {
    if index == 0 {
        return Some(first.to_path_buf());
    }
    let name = first.file_name()?.to_str()?;
    let (stem, ext) = match name.rfind('.') {
        Some(dot) => (&name[..dot], &name[dot + 1..]),
        None => (name, ""),
    };
    let upper = ext.chars().next().is_some_and(|c| c.is_ascii_uppercase());
    let rar_ext = if upper { "RAR" } else { "rar" };
    let new_name = if let Some((base, digits)) = part_number(stem) {
        let width = digits.len();
        let n: u64 = digits.parse().ok()?;
        let n = n.checked_add(u64::from(index))?;
        let marker = &stem[base.len()..base.len() + 5]; // ".part", keeping its case
        format!("{base}{marker}{n:0width$}.{rar_ext}")
    } else {
        // name.rar, name.r00 .. name.r99, name.s00 .. name.s99, ... up to z99.
        let k = index - 1;
        let letter = b'r' + u8::try_from(k / 100).ok()?;
        if letter > b'z' {
            return None;
        }
        let letter = if upper {
            letter.to_ascii_uppercase()
        } else {
            letter
        } as char;
        format!("{stem}.{letter}{:02}", k % 100)
    };
    Some(first.with_file_name(new_name))
}

/// Splits `name.part12` into (`name`, `12`).
fn part_number(stem: &str) -> Option<(&str, &str)> {
    let dot = stem.rfind('.')?;
    let tail = &stem[dot + 1..];
    if tail.len() <= 4 || !tail[..4].eq_ignore_ascii_case("part") {
        return None;
    }
    let digits = &tail[4..];
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((&stem[..dot], digits))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(first: &str, i: u32) -> Option<String> {
        volume_path(Path::new(first), i).map(|p| p.to_string_lossy().into_owned())
    }

    #[test]
    fn new_scheme_keeps_width_and_case() {
        assert_eq!(v("a/x.part1.rar", 0).unwrap(), "a/x.part1.rar");
        // The folder is kept; the separator is the platform's own.
        assert_eq!(
            volume_path(Path::new("a/x.part1.rar"), 1).unwrap(),
            Path::new("a").join("x.part2.rar")
        );
        assert_eq!(v("x.part9.rar", 1).unwrap(), "x.part10.rar");
        assert_eq!(v("x.part01.rar", 9).unwrap(), "x.part10.rar");
        assert_eq!(v("x.part0001.rar", 3).unwrap(), "x.part0004.rar");
        assert_eq!(v("X.PART1.RAR", 1).unwrap(), "X.PART2.RAR");
        assert_eq!(v("x.part1.exe", 1).unwrap(), "x.part2.rar");
        assert_eq!(v("my.mod.part3.rar", 2).unwrap(), "my.mod.part5.rar");
    }

    #[test]
    fn old_scheme() {
        assert_eq!(v("x.rar", 1).unwrap(), "x.r00");
        assert_eq!(v("x.rar", 100).unwrap(), "x.r99");
        assert_eq!(v("x.rar", 101).unwrap(), "x.s00");
        assert_eq!(v("X.RAR", 2).unwrap(), "X.R01");
        assert_eq!(v("x.exe", 1).unwrap(), "x.r00");
        assert_eq!(v("x.partly.rar", 1).unwrap(), "x.partly.r00");
        assert_eq!(v("x.rar", 900).unwrap(), "x.z99");
        assert_eq!(v("x.rar", 901), None);
    }
}
