// Ported from libarchive's archive_read_support_format_rar.c (libarchive 3.8.11):
// archive_read_format_rar_read_header, read_header, read_exttime and read_symlink_stored.
//
// Copyright (c) 2003-2007 Tim Kientzle
// Copyright (c) 2011 Andres Mejia
// Copyright (c) 2026 Josh Lambert
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions
// are met:
// 1. Redistributions of source code must retain the above copyright
//    notice, this list of conditions and the following disclaimer.
// 2. Redistributions in binary form must reproduce the above copyright
//    notice, this list of conditions and the following disclaimer in the
//    documentation and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE AUTHOR(S) ``AS IS'' AND ANY EXPRESS OR
// IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
// OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
// IN NO EVENT SHALL THE AUTHOR(S) BE LIABLE FOR ANY DIRECT, INDIRECT,
// INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
// NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
// DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
// THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
// (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
// THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

//! RAR 1.5 to 4.x block headers.

use std::io::{Read, Seek, SeekFrom};

use crate::archive::{Part, VolumeScan};
use crate::crc32;
use crate::entry::{Checksum, DataInfo, Entry, EntryKind, HostOs, Method, NameEncoding, Segment};
use crate::time::DateTime;
use crate::{Error, Format, LimitKind, Limits, Result, Unsupported};

/// The RAR 1.5 to 4.x signature, also known as the mark header.
pub(crate) const SIGNATURE: &[u8; 7] = b"Rar!\x1a\x07\x00";

// Header types.
const MARK_HEAD: u8 = 0x72;
const MAIN_HEAD: u8 = 0x73;
const FILE_HEAD: u8 = 0x74;
const COMM_HEAD: u8 = 0x75;
const AV_HEAD: u8 = 0x76;
const SUB_HEAD: u8 = 0x77;
const PROTECT_HEAD: u8 = 0x78;
const SIGN_HEAD: u8 = 0x79;
const NEWSUB_HEAD: u8 = 0x7a;
const ENDARC_HEAD: u8 = 0x7b;

// Main header flags.
const MHD_VOLUME: u16 = 0x0001;
const MHD_SOLID: u16 = 0x0008;
const MHD_PASSWORD: u16 = 0x0080;
const MHD_ENCRYPTVER: u16 = 0x0200;

// Flags common to all headers.
const HD_ADD_SIZE_PRESENT: u16 = 0x8000;

// File header flags.
const FHD_SPLIT_BEFORE: u16 = 0x0001;
const FHD_SPLIT_AFTER: u16 = 0x0002;
const FHD_PASSWORD: u16 = 0x0004;
const FHD_SOLID: u16 = 0x0010;
const FHD_LARGE: u16 = 0x0100;
const FHD_UNICODE: u16 = 0x0200;
const FHD_SALT: u16 = 0x0400;
const FHD_EXTTIME: u16 = 0x1000;

const FILE_IS_DIRECTORY: u16 = 0xE0;
const DICTIONARY_MASK: u16 = 0xE0;

const RAR_MAX_SYMLINK_SIZE: u64 = 1024 * 1024;

/// Size of the fields common to all file headers.
const FILE_HEADER_SIZE: usize = 25;

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_IFLNK: u32 = 0o120000;

fn le16(p: &[u8]) -> u16 {
    u16::from_le_bytes([p[0], p[1]])
}

fn le32(p: &[u8]) -> u32 {
    u32::from_le_bytes([p[0], p[1], p[2], p[3]])
}

/// Reads up to `buf.len()` bytes; fewer only at the end of the source.
fn read_full<R: Read>(r: &mut R, buf: &mut [u8]) -> Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(Error::Io(e)),
        }
    }
    Ok(n)
}

/// Walks every block of one RAR 4 volume that starts (signature included) at `start`.
pub(crate) fn scan_volume<R: Read + Seek>(
    src: &mut R,
    start: u64,
    volume: u32,
    limits: &Limits,
    entries_so_far: u32,
) -> Result<VolumeScan> {
    let len = src.seek(SeekFrom::End(0))?;
    let mut scan = VolumeScan::default();
    let mut pos = start;
    let mut count = entries_so_far;
    loop {
        // RAR files can be made without an end of archive header: a volume may simply end at a
        // header boundary (or with fewer than 7 bytes left, which libarchive ignores too).
        if len.saturating_sub(pos) < 7 {
            break;
        }
        src.seek(SeekFrom::Start(pos))?;
        let mut h = [0u8; 7];
        if read_full(src, &mut h)? < 7 {
            break;
        }
        let head_type = h[2];
        let flags = le16(&h[3..]);
        let size = u64::from(le16(&h[5..]));
        match head_type {
            MARK_HEAD => {
                if &h != SIGNATURE {
                    return Err(Error::Corrupt("invalid marker header"));
                }
                pos += 7;
            }
            MAIN_HEAD => {
                // CRC (2), type, flags (2), size (2), reserved1 (2), reserved2 (4).
                if size < 13 {
                    return Err(Error::Corrupt("invalid header size"));
                }
                if flags & MHD_ENCRYPTVER != 0 && size < 14 {
                    return Err(Error::Corrupt("invalid header size"));
                }
                let mut body = vec![0u8; size as usize];
                src.seek(SeekFrom::Start(pos))?;
                if read_full(src, &mut body)? < body.len() {
                    return Err(Error::Truncated);
                }
                // Main header is password encrypted, so we cannot read any file names or any
                // other info about files from the header.
                if flags & MHD_PASSWORD != 0 {
                    return Err(Error::Unsupported(Unsupported::EncryptedHeaders));
                }
                if crc32::crc32(&body[2..]) & 0xffff != u32::from(le16(&body)) {
                    return Err(Error::Corrupt("header CRC error"));
                }
                scan.is_volume = flags & MHD_VOLUME != 0;
                scan.solid = flags & MHD_SOLID != 0;
                pos += size;
            }
            FILE_HEAD | NEWSUB_HEAD => {
                let (header_size, part) = read_file_header(src, pos, len, &h, volume)?;
                let packed = part.entry.data.segments.first().map_or(0, |s| s.length);
                pos = pos
                    .checked_add(header_size)
                    .and_then(|p| p.checked_add(packed))
                    .ok_or(Error::Corrupt("invalid RAR file: overlarge header"))?;
                if pos > len {
                    return Err(Error::Truncated);
                }
                if head_type == FILE_HEAD {
                    count += 1;
                    if count > limits.max_entries {
                        return Err(Error::Limit(LimitKind::Entries));
                    }
                    scan.parts.push(part);
                }
            }
            COMM_HEAD | AV_HEAD | SUB_HEAD | PROTECT_HEAD | SIGN_HEAD | ENDARC_HEAD => {
                if size < 7 {
                    return Err(Error::Corrupt("invalid header size too small"));
                }
                let mut skip = size;
                if flags & HD_ADD_SIZE_PRESENT != 0 {
                    if size < 7 + 4 {
                        return Err(Error::Corrupt("invalid header size too small"));
                    }
                    let mut add = [0u8; 4];
                    if read_full(src, &mut add)? < 4 {
                        return Err(Error::Truncated);
                    }
                    skip += u64::from(le32(&add));
                }
                if pos + skip > len {
                    return Err(Error::Truncated);
                }
                // libarchive computes this CRC over the whole block, the added data included.
                src.seek(SeekFrom::Start(pos + 2))?;
                let mut left = skip - 2;
                let mut crc = 0;
                let mut chunk = vec![0u8; left.min(32 * 1024) as usize];
                while left > 0 {
                    let n = left.min(chunk.len() as u64) as usize;
                    if read_full(src, &mut chunk[..n])? < n {
                        return Err(Error::Truncated);
                    }
                    crc = crc32::update(crc, &chunk[..n]);
                    left -= n as u64;
                }
                if crc & 0xffff != u32::from(le16(&h)) {
                    return Err(Error::Corrupt("header CRC error"));
                }
                pos += skip;
                if head_type == ENDARC_HEAD {
                    scan.end_found = true;
                    break;
                }
            }
            _ => return Err(Error::Corrupt("bad RAR file: unknown header type")),
        }
    }
    Ok(scan)
}

/// Reads a file header (or a NEWSUB header, which has the same layout) at `pos`. Returns the
/// header's size and the part it describes; for a symbolic link the target is read from the data.
fn read_file_header<R: Read + Seek>(
    src: &mut R,
    pos: u64,
    len: u64,
    h: &[u8; 7],
    volume: u32,
) -> Result<(u64, Part)> {
    let file_flags = le16(&h[3..]);
    let header_size = usize::from(le16(&h[5..]));
    if header_size < FILE_HEADER_SIZE + 7 {
        return Err(Error::Corrupt("invalid header size"));
    }
    let mut hdr = vec![0u8; header_size];
    src.seek(SeekFrom::Start(pos))?;
    if read_full(src, &mut hdr)? < header_size {
        return Err(Error::Corrupt("failed to read full header content"));
    }
    // File header CRC check.
    if crc32::crc32(&hdr[2..]) & 0xffff != u32::from(le16(&hdr)) {
        return Err(Error::Corrupt("header CRC error"));
    }
    let p = &hdr[7..];
    let fh = &p[..FILE_HEADER_SIZE];
    let mut rest = &p[FILE_HEADER_SIZE..];

    let host_os = fh[8];
    let file_crc = le32(&fh[9..]);
    let file_time = le32(&fh[13..]);
    let unp_ver = fh[17];
    let method = fh[18];
    let filename_size = usize::from(le16(&fh[19..]));
    let file_attr = le32(&fh[21..]);

    let (packed_size, unp_size) = if file_flags & FHD_LARGE != 0 {
        if rest.len() < 8 {
            return Err(Error::Corrupt("invalid header size"));
        }
        let hp = u64::from(le32(rest));
        let hu = u64::from(le32(&rest[4..]));
        rest = &rest[8..];
        (
            hp << 32 | u64::from(le32(fh)),
            hu << 32 | u64::from(le32(&fh[4..])),
        )
    } else {
        (u64::from(le32(fh)), u64::from(le32(&fh[4..])))
    };
    // libarchive keeps sizes in signed 64-bit integers and refuses negative ones.
    if packed_size > i64::MAX as u64 || unp_size > i64::MAX as u64 {
        return Err(Error::Corrupt("invalid sizes specified"));
    }

    let data_start = pos + header_size as u64;
    let segment = Segment {
        volume,
        offset: data_start,
        length: packed_size,
    };

    if h[2] == NEWSUB_HEAD {
        // NEWSUB records (comments, NTFS streams, recovery records) are metadata only here.
        let mut entry = blank_entry(Format::Rar4);
        entry.data.segments.push(segment);
        return Ok((
            header_size as u64,
            Part {
                entry,
                split_before: false,
                split_after: false,
            },
        ));
    }

    if filename_size > rest.len() {
        return Err(Error::Corrupt("invalid filename size"));
    }
    let raw_name = rest[..filename_size].to_vec();
    rest = &rest[filename_size..];
    let (name, name_encoding) = decode_name(&raw_name, file_flags & FHD_UNICODE != 0, host_os)?;

    if file_flags & FHD_SALT != 0 {
        if rest.len() < 8 {
            return Err(Error::Corrupt("invalid header size"));
        }
        rest = &rest[8..];
    }

    let mut modified = DateTime::from_dos(file_time);
    let mut created = None;
    let mut accessed = None;
    if file_flags & FHD_EXTTIME != 0 {
        read_exttime(rest, file_time, &mut modified, &mut created, &mut accessed)
            .ok_or(Error::Corrupt("invalid header size"))?;
    }

    let mut kind = match host_os {
        0..=2 => {
            if file_attr & FILE_ATTRIBUTE_DIRECTORY != 0 {
                EntryKind::Directory
            } else {
                EntryKind::File
            }
        }
        3..=5 => match file_attr & S_IFMT {
            S_IFDIR => EntryKind::Directory,
            S_IFLNK => EntryKind::Symlink {
                target: Vec::new(),
                directory: false,
            },
            _ => EntryKind::File,
        },
        // libarchive: "Unknown file attributes from RAR file's host OS".
        other => return Err(Error::Unsupported(Unsupported::HostOs(other))),
    };
    if kind == EntryKind::File && file_flags & DICTIONARY_MASK == FILE_IS_DIRECTORY {
        kind = EntryKind::Directory;
    }

    let encrypted = file_flags & FHD_PASSWORD != 0;
    let mut size = unp_size;
    if let EntryKind::Symlink { target, .. } = &mut kind {
        // Make sure a symbolic-link file does not have its body, and read the link name.
        size = 0;
        if packed_size > RAR_MAX_SYMLINK_SIZE {
            return Err(Error::Corrupt("unable to read link"));
        }
        if data_start + packed_size > len {
            return Err(Error::Corrupt("failed to read link"));
        }
        if !encrypted && file_flags & FHD_SPLIT_AFTER == 0 {
            let mut t = vec![0u8; packed_size as usize];
            src.seek(SeekFrom::Start(data_start))?;
            if read_full(src, &mut t)? < t.len() {
                return Err(Error::Corrupt("failed to read link"));
            }
            *target = t;
        }
    }

    let dictionary_size = if kind == EntryKind::Directory {
        0
    } else {
        (64 * 1024) << ((file_flags & DICTIONARY_MASK) >> 5)
    };

    let entry = Entry {
        name,
        raw_name,
        name_encoding,
        kind,
        size,
        packed_size,
        modified,
        created,
        accessed,
        attributes: file_attr,
        host_os: match host_os {
            0 => HostOs::MsDos,
            1 => HostOs::Os2,
            2 => HostOs::Windows,
            3 => HostOs::Unix,
            4 => HostOs::MacOs,
            _ => HostOs::BeOs,
        },
        method: match method {
            0x30 => Method::Store,
            0x31 => Method::Fastest,
            0x32 => Method::Fast,
            0x33 => Method::Normal,
            0x34 => Method::Good,
            0x35 => Method::Best,
            m => Method::Unknown(m),
        },
        dictionary_size,
        checksum: Some(Checksum::Crc32(file_crc)),
        solid: file_flags & FHD_SOLID != 0,
        encrypted,
        first_volume: volume,
        last_volume: volume,
        unpack_version: unp_ver,
        file_version: None,
        data: DataInfo {
            format: Format::Rar4,
            segments: vec![segment],
            method,
            window: 0,
            version: 0,
        },
    };
    Ok((
        header_size as u64,
        Part {
            entry,
            split_before: file_flags & FHD_SPLIT_BEFORE != 0,
            split_after: file_flags & FHD_SPLIT_AFTER != 0,
        },
    ))
}

pub(crate) fn blank_entry(format: Format) -> Entry {
    Entry {
        name: String::new(),
        raw_name: Vec::new(),
        name_encoding: NameEncoding::Utf8,
        kind: EntryKind::File,
        size: 0,
        packed_size: 0,
        modified: None,
        created: None,
        accessed: None,
        attributes: 0,
        host_os: HostOs::Windows,
        method: Method::Store,
        dictionary_size: 0,
        checksum: None,
        solid: false,
        encrypted: false,
        first_volume: 0,
        last_volume: 0,
        unpack_version: 0,
        file_version: None,
        data: DataInfo {
            format,
            segments: Vec::new(),
            method: 0,
            window: 0,
            version: 0,
        },
    }
}

/// Decodes a RAR 4 file name. A name flagged Unicode holds either UTF-8, or a code page form, a
/// NUL and RAR's packed Unicode form (decoded here to UTF-16 as libarchive does).
pub(crate) fn decode_name(
    raw: &[u8],
    unicode: bool,
    host_os: u8,
) -> Result<(String, NameEncoding)> {
    let nul = raw.iter().position(|&b| b == 0);
    if unicode {
        if let Some(first_len) = nul {
            let units = decode_packed_unicode(raw, first_len)?;
            let mut name = String::from_utf16_lossy(&units);
            if name.contains('\\') {
                name = name.replace('\\', "/");
            }
            return Ok((name, NameEncoding::Utf16));
        }
        // FHD_UNICODE set but no Unicode data: this file name form is UTF-8.
        return Ok(match std::str::from_utf8(raw) {
            Ok(s) => (s.replace('\\', "/"), NameEncoding::Utf8),
            Err(_) => (
                String::from_utf8_lossy(raw).replace('\\', "/"),
                NameEncoding::Lossy,
            ),
        });
    }
    let bytes = &raw[..nul.unwrap_or(raw.len())];
    let name = match std::str::from_utf8(bytes) {
        Ok(s) => (s.replace('\\', "/"), NameEncoding::CodePage),
        Err(_) if host_os <= 2 => {
            let s: String = bytes.iter().map(|&b| cp437(b)).collect();
            (s.replace('\\', "/"), NameEncoding::CodePage)
        }
        Err(_) => (
            String::from_utf8_lossy(bytes).replace('\\', "/"),
            NameEncoding::CodePage,
        ),
    };
    Ok(name)
}

/// RAR's packed Unicode file name form, following libarchive's read_header. Returns UTF-16 code
/// units up to the first zero unit.
fn decode_packed_unicode(p: &[u8], first_len: usize) -> Result<Vec<u16>> {
    let end = p.len();
    let fn_end = end * 2;
    let mut out: Vec<u8> = Vec::with_capacity(fn_end + 2);
    let mut offset = first_len + 1;
    let highbyte = if offset >= end {
        0
    } else {
        offset += 1;
        p[offset - 1]
    };
    let mut flagbits = 0u32;
    let mut flagbyte = 0u8;
    while offset < end && out.len() < fn_end {
        if flagbits == 0 {
            flagbyte = p[offset];
            offset += 1;
            flagbits = 8;
        }
        flagbits -= 2;
        match (flagbyte >> flagbits) & 3 {
            0 => {
                if offset >= end {
                    continue;
                }
                out.push(0);
                out.push(p[offset]);
                offset += 1;
            }
            1 => {
                if offset >= end {
                    continue;
                }
                out.push(highbyte);
                out.push(p[offset]);
                offset += 1;
            }
            2 => {
                if offset >= end - 1 {
                    offset = end;
                    continue;
                }
                out.push(p[offset + 1]);
                out.push(p[offset]);
                offset += 2;
            }
            _ => {
                if offset >= end {
                    continue;
                }
                let mut length = p[offset];
                offset += 1;
                let (extra, high) = if length & 0x80 != 0 {
                    if offset >= end {
                        continue;
                    }
                    offset += 1;
                    (p[offset - 1], highbyte)
                } else {
                    (0, 0)
                };
                length = (length & 0x7f) + 2;
                while length > 0 && out.len() < fn_end {
                    let cp = out.len() >> 1;
                    out.push(high);
                    out.push(p[cp].wrapping_add(extra));
                    length -= 1;
                }
            }
        }
    }
    if out.len() > fn_end {
        return Err(Error::Corrupt("invalid filename"));
    }
    Ok(out
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0)
        .collect())
}

/// The extended time field: modification, creation, access and archiving times with up to 24
/// more bits of 100-nanosecond precision each. `None` when the field runs past the header.
fn read_exttime(
    mut p: &[u8],
    dos_mtime: u32,
    modified: &mut Option<DateTime>,
    created: &mut Option<DateTime>,
    accessed: &mut Option<DateTime>,
) -> Option<()> {
    if p.len() < 2 {
        return None;
    }
    let flags = le16(p);
    p = &p[2..];
    for i in (0..4).rev() {
        let rmode = flags >> (i * 4);
        if rmode & 8 == 0 {
            continue;
        }
        let dos = if i == 3 {
            dos_mtime
        } else {
            if p.len() < 4 {
                return None;
            }
            let t = le32(p);
            p = &p[4..];
            t
        };
        let count = usize::from(rmode & 3);
        if p.len() < count {
            return None;
        }
        let mut rem = 0u32;
        for &b in &p[..count] {
            rem = (u32::from(b) << 16) | (rem >> 8);
        }
        p = &p[count..];
        let base = DateTime::from_dos(dos)?;
        let mut secs = base.to_unix();
        if rmode & 4 != 0 {
            secs += 1;
        }
        let t = DateTime::from_unix(secs, (rem % 10_000_000) * 100, false);
        match i {
            3 => *modified = t,
            2 => *created = t,
            1 => *accessed = t,
            _ => {} // the archiving time is not reported
        }
    }
    Some(())
}

/// Code page 437, the MS-DOS code page, for names in no recorded encoding.
fn cp437(b: u8) -> char {
    const HIGH: [char; 128] = [
        'Ç', 'ü', 'é', 'â', 'ä', 'à', 'å', 'ç', 'ê', 'ë', 'è', 'ï', 'î', 'ì', 'Ä', 'Å', 'É', 'æ',
        'Æ', 'ô', 'ö', 'ò', 'û', 'ù', 'ÿ', 'Ö', 'Ü', '¢', '£', '¥', '₧', 'ƒ', 'á', 'í', 'ó', 'ú',
        'ñ', 'Ñ', 'ª', 'º', '¿', '⌐', '¬', '½', '¼', '¡', '«', '»', '░', '▒', '▓', '│', '┤', '╡',
        '╢', '╖', '╕', '╣', '║', '╗', '╝', '╜', '╛', '┐', '└', '┴', '┬', '├', '─', '┼', '╞', '╟',
        '╚', '╔', '╩', '╦', '╠', '═', '╬', '╧', '╨', '╤', '╥', '╙', '╘', '╒', '╓', '╫', '╪', '┘',
        '┌', '█', '▄', '▌', '▐', '▀', 'α', 'ß', 'Γ', 'π', 'Σ', 'σ', 'µ', 'τ', 'Φ', 'Θ', 'Ω', 'δ',
        '∞', 'φ', 'ε', '∩', '≡', '±', '≥', '≤', '⌠', '⌡', '÷', '≈', '°', '∙', '·', '√', 'ⁿ', '²',
        '■', '\u{a0}',
    ];
    if b < 0x80 {
        b as char
    } else {
        HIGH[usize::from(b - 0x80)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packed_unicode_forms() {
        // "ab" in the code page form, NUL, then: highbyte 0x04, flag byte with four 2-bit
        // codes: 1 (highbyte + low), 0 (zero + low), 2 (two bytes, little-endian), 3 (copy run).
        let mut raw = b"ab".to_vec();
        raw.push(0);
        raw.push(0x04); // highbyte
        raw.push(0b01_00_10_11);
        raw.push(0x10); // code 1: U+0410
        raw.push(b'x'); // code 0: 'x'
        raw.extend_from_slice(&[0x3B, 0x26]); // code 2: U+263B
        raw.push(0x00); // code 3: run of 2, no extra
        let units = decode_packed_unicode(&raw, 2).unwrap();
        // The run copies the name field's bytes at the output position (3 and 4 here: the
        // highbyte 0x04 and the flag byte 0x4B), as libarchive does.
        assert_eq!(units, [0x410, 0x78, 0x263B, 0x0004, 0x004B]);
        let (name, enc) = decode_name(&raw, true, 2).unwrap();
        assert_eq!(enc, NameEncoding::Utf16);
        assert_eq!(name, "\u{410}x\u{263b}\u{4}K");
    }

    #[test]
    fn packed_unicode_run_with_extra() {
        // Code page form "dir\\a", then a run of 5 with extra 1 and the highbyte 0x00: each unit
        // is the code page byte plus one.
        let mut raw = b"dir\\a".to_vec();
        raw.push(0);
        raw.push(0x00); // highbyte
        raw.push(0b11_00_00_00);
        raw.push(0x80 | 3); // run of 3 + 2 = 5, extra follows
        raw.push(1);
        let units = decode_packed_unicode(&raw, 5).unwrap();
        assert_eq!(String::from_utf16(&units).unwrap(), "ejs]b");
    }

    #[test]
    fn truncated_packed_unicode_is_safe() {
        for len in 0..12 {
            let raw: Vec<u8> = [
                b'a', 0, 7, 0xff, 0xff, 0xff, 0xff, 0x81, 0x82, 0x83, 0x84, 0x85,
            ][..len]
                .to_vec();
            if let Some(nul) = raw.iter().position(|&b| b == 0) {
                let _ = decode_packed_unicode(&raw, nul);
            }
            let _ = decode_name(&raw, true, 2);
            let _ = decode_name(&raw, false, 2);
        }
    }

    #[test]
    fn code_page_names() {
        assert_eq!(
            decode_name(b"DATA\\_LVL_PC\\X.LVL", false, 2).unwrap().0,
            "DATA/_LVL_PC/X.LVL"
        );
        assert_eq!(decode_name(b"caf\x82", false, 0).unwrap().0, "café");
        assert_eq!(decode_name(b"caf\xc3\xa9", false, 3).unwrap().0, "café");
        assert_eq!(decode_name(b"x\xff", false, 3).unwrap().0, "x\u{fffd}");
    }

    #[test]
    fn exttime_adds_fraction_and_second() {
        let dos = (24 << 25) | (9 << 21) | (21 << 16) | (13 << 11) | (45 << 5) | 29;
        let mut m = DateTime::from_dos(dos);
        let (mut c, mut a) = (None, None);
        // mtime: flag 8 | 4 (add a second) | 3 bytes of fraction 0x123456 (100 ns units).
        let field = [0x00, 0xF0, 0x56, 0x34, 0x12];
        read_exttime(&field, dos, &mut m, &mut c, &mut a).unwrap();
        let m = m.unwrap();
        assert_eq!(m.second, 59);
        assert_eq!(m.nanosecond, 0x123456 * 100);
        assert!(read_exttime(&[0x00, 0xF0, 0x56], dos, &mut None, &mut None, &mut None).is_none());
    }
}
