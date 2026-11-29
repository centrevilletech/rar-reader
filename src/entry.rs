//! What the archive says about each file, directory and link.

use crate::sanitize::{sanitize_path, UnsafePath};
use crate::time::DateTime;
use crate::Format;

/// One file, directory or link in an archive.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Entry {
    /// The name decoded to UTF-8, with `/` between path parts, exactly as the archive gives it
    /// (not checked: see [`Entry::sanitized_path`]). RAR 4 names have their `\` separators turned
    /// into `/`, as libarchive does. A RAR 5 file version record adds `;N` to the name.
    pub name: String,
    /// The name's bytes as stored (for RAR 4 names stored in both forms, the Unicode form encoded
    /// as UTF-16 big-endian).
    pub raw_name: Vec<u8>,
    /// How `raw_name` was decoded into `name`.
    pub name_encoding: NameEncoding,
    /// File, directory or link.
    pub kind: EntryKind,
    /// Unpacked size in bytes.
    pub size: u64,
    /// Packed size in bytes, over all volumes.
    pub packed_size: u64,
    /// Last modification time, if stored.
    pub modified: Option<DateTime>,
    /// Creation time, if stored.
    pub created: Option<DateTime>,
    /// Last access time, if stored.
    pub accessed: Option<DateTime>,
    /// File attributes as stored: MS-DOS or Windows attribute bits, or a Unix mode, depending on
    /// `host_os`.
    pub attributes: u32,
    /// The operating system the archive was made on.
    pub host_os: HostOs,
    /// Compression method.
    pub method: Method,
    /// Dictionary size the entry was compressed with, in bytes (0 for directories).
    pub dictionary_size: u64,
    /// The checksum extraction verifies.
    pub checksum: Option<Checksum>,
    /// The entry continues the compression stream of the entries before it.
    pub solid: bool,
    /// The entry's data is encrypted (extraction is refused).
    pub encrypted: bool,
    /// Volume (0 for the first) holding the start of the entry's data.
    pub first_volume: u32,
    /// Volume holding the end of the entry's data; differs from `first_volume` for split entries.
    pub last_volume: u32,
    /// RAR 4: the unpack version (for example 29 for RAR 2.9 to 4.x). RAR 5: 50 plus the
    /// compression algorithm version.
    pub unpack_version: u8,
    /// RAR 5 file version record, when present.
    pub file_version: Option<u64>,
    pub(crate) data: DataInfo,
}

/// What an entry is.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EntryKind {
    /// A regular file.
    File,
    /// A directory.
    Directory,
    /// A symbolic link to `target` (raw bytes as stored; never followed or created by this crate).
    Symlink {
        /// The link target as stored.
        target: Vec<u8>,
        /// RAR 5: the link was made to a directory (Windows directory symlink).
        directory: bool,
    },
    /// A hard link to the archived file named `target`.
    Hardlink {
        /// The name of the archived file the link points to.
        target: Vec<u8>,
    },
    /// A Windows junction to `target`.
    Junction {
        /// The junction target as stored.
        target: Vec<u8>,
    },
    /// RAR 5 file copy: the same data as the archived file named `target`.
    FileCopy {
        /// The name of the archived file to copy.
        target: Vec<u8>,
    },
}

/// The operating system an archive was made on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HostOs {
    /// MS-DOS (RAR 4).
    MsDos,
    /// OS/2 (RAR 4).
    Os2,
    /// Windows.
    Windows,
    /// Unix (Linux, macOS and others).
    Unix,
    /// Mac OS (RAR 4).
    MacOs,
    /// BeOS (RAR 4).
    BeOs,
}

/// Compression method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Method {
    /// Stored without compression.
    Store,
    /// Compression level 1 (fastest).
    Fastest,
    /// Compression level 2.
    Fast,
    /// Compression level 3 (normal).
    Normal,
    /// Compression level 4.
    Good,
    /// Compression level 5 (best).
    Best,
    /// A method number this crate does not know.
    Unknown(u8),
}

/// The checksum of an entry's unpacked data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Checksum {
    /// CRC-32 (RAR 4 always, RAR 5 by default).
    Crc32(u32),
    /// BLAKE2sp-256 (RAR 5 archives made with the `-htb` switch).
    Blake2sp([u8; 32]),
}

/// How an entry's name was decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NameEncoding {
    /// Stored as UTF-8 (RAR 5, or RAR 4 names flagged Unicode with no second form).
    Utf8,
    /// RAR 4's packed Unicode form, decoded through UTF-16.
    Utf16,
    /// A RAR 4 name in the archiving computer's code page, which the archive does not record.
    /// ASCII and valid UTF-8 names are taken as they are; other names from MS-DOS, OS/2 and
    /// Windows are read as code page 437, the others with invalid bytes replaced.
    CodePage,
    /// The stored UTF-8 was not valid; invalid bytes were replaced with U+FFFD.
    Lossy,
}

impl Entry {
    /// `true` for regular files, the entries [`Archive::extract`](crate::Archive::extract)
    /// writes out.
    pub fn is_file(&self) -> bool {
        self.kind == EntryKind::File
    }

    /// `true` for directories.
    pub fn is_dir(&self) -> bool {
        self.kind == EntryKind::Directory
    }

    /// `true` for symbolic links, hard links, junctions and file copies.
    pub fn is_link(&self) -> bool {
        !matches!(self.kind, EntryKind::File | EntryKind::Directory)
    }

    /// The name checked by [`sanitize_path`]: a relative path with `/` between parts, or why
    /// writing a file under it would be unsafe.
    pub fn sanitized_path(&self) -> Result<String, UnsafePath> {
        sanitize_path(&self.name)
    }
}

/// One stretch of an entry's packed data inside one volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Segment {
    pub volume: u32,
    pub offset: u64,
    pub length: u64,
}

/// What the decoders need besides the public fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DataInfo {
    pub format: Format,
    pub segments: Vec<Segment>,
    /// RAR 4 method byte (0x30 to 0x35) or RAR 5 method (0 to 5).
    pub method: u8,
    /// RAR 5 window size in bytes (0 for directories).
    pub window: u64,
    /// RAR 5 compression version (0 or 1).
    pub version: u8,
}
