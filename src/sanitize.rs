//! Checks an archived path before anyone writes a file under it.

use std::fmt;

/// Why [`sanitize_path`] refused a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnsafePath {
    /// The name is empty or names only the current directory.
    Empty,
    /// The name starts at the root of a file system (`/x`, `\x`, `\\server\share`).
    Absolute,
    /// The name starts with a drive letter (`C:`).
    DriveLetter,
    /// A part of the name is `..`.
    ParentDirectory,
    /// A part of the name is a Windows device name (`CON`, `NUL`, `COM1`, `LPT1.txt`, ...).
    DeviceName,
    /// The name has a `:` (a Windows alternate data stream or a drive-relative path).
    Colon,
    /// The name has a control character (including NUL) or a character Windows forbids in names
    /// (`< > " | ? *`).
    BadCharacter,
    /// A part of the name ends with a dot or a space, which Windows silently drops.
    TrailingDotOrSpace,
    /// A part of the name is longer than 255 bytes.
    TooLong,
}

impl fmt::Display for UnsafePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "empty path",
            Self::Absolute => "absolute path",
            Self::DriveLetter => "path with a drive letter",
            Self::ParentDirectory => "path with a parent directory part",
            Self::DeviceName => "path with a Windows device name",
            Self::Colon => "path with a colon",
            Self::BadCharacter => "path with a forbidden character",
            Self::TrailingDotOrSpace => "path part ending with a dot or space",
            Self::TooLong => "path part longer than 255 bytes",
        })
    }
}

impl std::error::Error for UnsafePath {}

const DEVICES: [&str; 6] = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"];

fn is_device(part: &str) -> bool {
    // Windows treats "NUL.txt" and "nul .tar" as the device too: compare the part before the
    // first dot, without trailing spaces, ignoring case.
    let stem = part.split('.').next().unwrap_or(part).trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    if DEVICES.contains(&upper.as_str()) {
        return true;
    }
    for prefix in ["COM", "LPT"] {
        if let Some(rest) = upper.strip_prefix(prefix) {
            let mut chars = rest.chars();
            if let (Some(c), None) = (chars.next(), chars.next()) {
                // COM0 to COM9 and the superscript digits Windows also maps to devices.
                if c.is_ascii_digit() || matches!(c, '\u{b9}' | '\u{b2}' | '\u{b3}') {
                    return true;
                }
            }
        }
    }
    false
}

/// Checks an archived name and returns it as a relative path with `/` between its parts, or says
/// why it is unsafe to use. Both `/` and `\` count as separators; `.` parts and repeated
/// separators are dropped. Refused: empty names, absolute paths, drive letters, `..`, Windows
/// device names, colons (alternate data streams), control and Windows-forbidden characters,
/// parts ending in a dot or space, and parts over 255 bytes.
///
/// The result is safe to join under a target directory part by part; a caller writing files
/// should still refuse to follow links already on disk.
///
/// ```
/// use rar_reader::{sanitize_path, UnsafePath};
///
/// assert_eq!(sanitize_path("data\\_LVL_PC/./mod.lvl").unwrap(), "data/_LVL_PC/mod.lvl");
/// assert_eq!(sanitize_path("../evil"), Err(UnsafePath::ParentDirectory));
/// assert_eq!(sanitize_path("C:\\Windows"), Err(UnsafePath::DriveLetter));
/// assert_eq!(sanitize_path("readme.txt:hidden"), Err(UnsafePath::Colon));
/// assert_eq!(sanitize_path("aux.dat"), Err(UnsafePath::DeviceName));
/// ```
pub fn sanitize_path(name: &str) -> Result<String, UnsafePath> {
    if name.starts_with('/') || name.starts_with('\\') {
        return Err(UnsafePath::Absolute);
    }
    let bytes = name.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        return Err(UnsafePath::DriveLetter);
    }
    let mut out = String::with_capacity(name.len());
    for part in name.split(['/', '\\']) {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err(UnsafePath::ParentDirectory);
        }
        if part.contains(':') {
            return Err(UnsafePath::Colon);
        }
        if part
            .chars()
            .any(|c| c.is_control() || matches!(c, '<' | '>' | '"' | '|' | '?' | '*'))
        {
            return Err(UnsafePath::BadCharacter);
        }
        if part.ends_with('.') || part.ends_with(' ') {
            return Err(UnsafePath::TrailingDotOrSpace);
        }
        if part.len() > 255 {
            return Err(UnsafePath::TooLong);
        }
        if is_device(part) {
            return Err(UnsafePath::DeviceName);
        }
        if !out.is_empty() {
            out.push('/');
        }
        out.push_str(part);
    }
    if out.is_empty() {
        return Err(UnsafePath::Empty);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_ordinary_names() {
        for (raw, want) in [
            ("a.txt", "a.txt"),
            ("dir/sub/file.lvl", "dir/sub/file.lvl"),
            ("dir\\sub\\file.lvl", "dir/sub/file.lvl"),
            ("./a//b/./c", "a/b/c"),
            ("dir/", "dir"),
            ("über/naïve file.txt", "über/naïve file.txt"),
            ("..a/b..c", "..a/b..c"),
            ("console.txt", "console.txt"),
            ("COM10", "COM10"),
            ("LPT", "LPT"),
            ("bin/2to3;1", "bin/2to3;1"),
        ] {
            assert_eq!(sanitize_path(raw).as_deref(), Ok(want), "{raw:?}");
        }
    }

    #[test]
    fn refuses_unsafe_names() {
        use UnsafePath::*;
        for (raw, why) in [
            ("", Empty),
            (".", Empty),
            ("./", Empty),
            ("/etc/passwd", Absolute),
            ("\\Windows\\win.ini", Absolute),
            ("\\\\server\\share\\x", Absolute),
            ("C:\\x", DriveLetter),
            ("c:x", DriveLetter),
            ("a/../../x", ParentDirectory),
            ("..\\x", ParentDirectory),
            ("..", ParentDirectory),
            ("a/b:stream", Colon),
            ("a/b::$DATA", Colon),
            ("a\u{0}b", BadCharacter),
            ("a\nb", BadCharacter),
            ("what?", BadCharacter),
            ("a/b*", BadCharacter),
            ("dir./x", TrailingDotOrSpace),
            ("x ", TrailingDotOrSpace),
            ("NUL", DeviceName),
            ("dir/con.txt", DeviceName),
            ("Com1", DeviceName),
            ("lpt9.log", DeviceName),
            ("COM\u{b9}", DeviceName),
            ("conin$", DeviceName),
            ("nul .tar", DeviceName),
        ] {
            assert_eq!(sanitize_path(raw), Err(why), "{raw:?}");
        }
        let long = "x".repeat(256);
        assert_eq!(sanitize_path(&long), Err(TooLong));
        assert!(sanitize_path(&"x".repeat(255)).is_ok());
    }
}
