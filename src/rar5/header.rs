// Ported from libarchive's archive_read_support_format_rar5.c (libarchive 3.8.11):
// process_base_block, process_head_main, process_head_file and the file extra record parsers.
//
// Copyright (c) 2018 Grzegorz Antoniak (http://antoniak.org)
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

//! RAR 5 block headers. The field layout was also checked against RARLAB's public RAR 5.0
//! archive format note; where libarchive reads a record's fields straight from the stream, this
//! port reads each header and each extra record inside its own declared bounds.

use std::io::{Read, Seek, SeekFrom};

use crate::archive::{Part, VolumeScan};
use crate::crc32;
use crate::entry::{Checksum, DataInfo, EntryKind, HostOs, Method, NameEncoding, Segment};
use crate::rar4::header::blank_entry;
use crate::time::DateTime;
use crate::{Error, Format, LimitKind, Limits, Result, Unsupported};

/// The RAR 5 signature.
pub(crate) const SIGNATURE: &[u8; 8] = b"Rar!\x1a\x07\x01\x00";

/// Maximum header size for RAR 5 is 2 MB.
const MAX_HEADER_SIZE: u64 = 2 * 1024 * 1024;
const MAX_NAME_IN_CHARS: u64 = 2048;
const SMALLEST_RAR5_BLOCK_SIZE: u64 = 3;
/// The window size of dictionary value 0.
pub(crate) const UNPACK_WINDOW_SIZE: u64 = 0x20000;

// Header types.
const HEAD_MARK: u64 = 0x00;
const HEAD_MAIN: u64 = 0x01;
const HEAD_FILE: u64 = 0x02;
const HEAD_SERVICE: u64 = 0x03;
const HEAD_CRYPT: u64 = 0x04;
const HEAD_ENDARC: u64 = 0x05;

// Header flags.
const HFL_EXTRA_DATA: u64 = 0x0001;
const HFL_DATA: u64 = 0x0002;
const HFL_SKIP_IF_UNKNOWN: u64 = 0x0004;
const HFL_SPLIT_BEFORE: u64 = 0x0008;
const HFL_SPLIT_AFTER: u64 = 0x0010;

// Main header flags.
const MAIN_VOLUME: u64 = 0x0001;
const MAIN_VOLUME_NUMBER: u64 = 0x0002;
const MAIN_SOLID: u64 = 0x0004;

// End of archive flags.
const ENDARC_NOT_LAST_VOLUME: u64 = 0x0001;

// File flags.
const FILE_DIRECTORY: u64 = 0x0001;
const FILE_UTIME: u64 = 0x0002;
const FILE_CRC32: u64 = 0x0004;
const FILE_UNKNOWN_UNPACKED_SIZE: u64 = 0x0008;

// File extra records.
const EX_CRYPT: u64 = 0x01;
const EX_HASH: u64 = 0x02;
const EX_HTIME: u64 = 0x03;
const EX_VERSION: u64 = 0x04;
const EX_REDIR: u64 = 0x05;

// Redirection types.
const REDIR_TYPE_UNIXSYMLINK: u64 = 1;
const REDIR_TYPE_WINSYMLINK: u64 = 2;
const REDIR_TYPE_JUNCTION: u64 = 3;
const REDIR_TYPE_HARDLINK: u64 = 4;
const REDIR_TYPE_FILECOPY: u64 = 5;
const REDIR_SYMLINK_IS_DIR: u64 = 1;

// Time record flags.
const HTIME_IS_UNIX: u64 = 0x01;
const HTIME_HAS_MTIME: u64 = 0x02;
const HTIME_HAS_CTIME: u64 = 0x04;
const HTIME_HAS_ATIME: u64 = 0x08;
const HTIME_HAS_UNIX_NS: u64 = 0x10;

/// A bounded reader over one header or one extra record.
pub(crate) struct Cur<'a> {
    p: &'a [u8],
    i: usize,
}

impl<'a> Cur<'a> {
    pub(crate) fn new(p: &'a [u8]) -> Self {
        Self { p, i: 0 }
    }

    pub(crate) fn left(&self) -> usize {
        self.p.len() - self.i
    }

    /// A RAR 5 variable-length number: 7 bits per byte, low bits first, at most 10 bytes.
    pub(crate) fn vint(&mut self) -> Result<u64> {
        let mut result: u64 = 0;
        for k in 0..10 {
            let b = *self
                .p
                .get(self.i + k)
                .ok_or(Error::Corrupt("truncated header"))?;
            let val = u64::from(b & 0x7f)
                .checked_mul(1u64 << (7 * k).min(63))
                .filter(|_| 7 * k < 64)
                .ok_or(Error::Corrupt("number too large"))?;
            result = result
                .checked_add(val)
                .ok_or(Error::Corrupt("number too large"))?;
            if b & 0x80 == 0 {
                self.i += k + 1;
                return Ok(result);
            }
        }
        Err(Error::Corrupt("number too large"))
    }

    pub(crate) fn bytes(&mut self, n: u64) -> Result<&'a [u8]> {
        let n = usize::try_from(n).map_err(|_| Error::Corrupt("truncated header"))?;
        if n > self.left() {
            return Err(Error::Corrupt("truncated header"));
        }
        let s = &self.p[self.i..self.i + n];
        self.i += n;
        Ok(s)
    }

    pub(crate) fn u32(&mut self) -> Result<u32> {
        let b = self.bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub(crate) fn u64(&mut self) -> Result<u64> {
        let b = self.bytes(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_le_bytes(a))
    }
}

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

/// One parsed base block.
struct Block<'a> {
    id: u64,
    flags: u64,
    /// The header body after the common fields and before the extra area.
    fields: Cur<'a>,
    /// The extra area (empty without `HFL_EXTRA_DATA`).
    extra: &'a [u8],
    data_size: u64,
}

fn parse_block(body: &[u8]) -> Result<Block<'_>> {
    let mut c = Cur::new(body);
    let id = c.vint()?;
    let flags = c.vint()?;
    let extra_size = if flags & HFL_EXTRA_DATA != 0 {
        c.vint()?
    } else {
        0
    };
    let data_size = if flags & HFL_DATA != 0 { c.vint()? } else { 0 };
    let rest = &body[c.i..];
    let extra_len = usize::try_from(extra_size)
        .ok()
        .filter(|&e| e <= rest.len())
        .ok_or(Error::Corrupt("extra area size is too large"))?;
    let (fields, extra) = rest.split_at(rest.len() - extra_len);
    Ok(Block {
        id,
        flags,
        fields: Cur::new(fields),
        extra,
        data_size,
    })
}

/// Walks every block of one RAR 5 volume whose signature starts at `start`.
pub(crate) fn scan_volume<R: Read + Seek>(
    src: &mut R,
    start: u64,
    volume: u32,
    limits: &Limits,
    entries_so_far: u32,
) -> Result<VolumeScan> {
    let len = src.seek(SeekFrom::End(0))?;
    let mut scan = VolumeScan::default();
    let mut pos = start + SIGNATURE.len() as u64;
    let mut count = entries_so_far;
    let mut main_seen = false;
    loop {
        if pos >= len {
            break; // no end of archive header: the volume ends at a block boundary
        }
        src.seek(SeekFrom::Start(pos))?;
        let mut lead = [0u8; 14];
        let got = read_full(src, &mut lead)?;
        if got < 4 {
            return Err(Error::Truncated);
        }
        let hdr_crc = u32::from_le_bytes([lead[0], lead[1], lead[2], lead[3]]);
        let mut size_cur = Cur::new(&lead[4..got]);
        let raw_hdr_size = size_cur.vint().map_err(|_| Error::Truncated)?;
        let hdr_size_len = size_cur.i as u64;
        // Bounding raw_hdr_size (instead of the sum) also ensures the sum cannot wrap.
        if raw_hdr_size > MAX_HEADER_SIZE - hdr_size_len {
            return Err(Error::Corrupt("base block header is too large"));
        }
        let hdr_size = raw_hdr_size + hdr_size_len;
        if raw_hdr_size == 0 || hdr_size < SMALLEST_RAR5_BLOCK_SIZE {
            return Err(Error::Corrupt("too small block encountered"));
        }
        if pos + 4 + hdr_size > len {
            return Err(Error::Truncated);
        }
        let mut hdr = vec![0u8; hdr_size as usize];
        src.seek(SeekFrom::Start(pos + 4))?;
        if read_full(src, &mut hdr)? < hdr.len() {
            return Err(Error::Truncated);
        }
        if crc32::crc32(&hdr) != hdr_crc {
            return Err(Error::Corrupt("header CRC error"));
        }
        let header_end = pos + 4 + hdr_size;
        let block = parse_block(&hdr[hdr_size_len as usize..])?;
        let data_end = header_end
            .checked_add(block.data_size)
            .ok_or(Error::Corrupt("file data size is too large"))?;
        match block.id {
            HEAD_MAIN => {
                let mut f = block.fields;
                let archive_flags = f.vint()?;
                scan.is_volume = archive_flags & MAIN_VOLUME != 0;
                scan.solid = archive_flags & MAIN_SOLID != 0;
                scan.volume_number = if archive_flags & MAIN_VOLUME_NUMBER != 0 {
                    Some(
                        u32::try_from(f.vint()?)
                            .map_err(|_| Error::Corrupt("invalid volume number"))?,
                    )
                } else {
                    Some(0)
                };
                // The locator and metadata records are not needed to read the archive, so the
                // extra area is not parsed: like libarchive, bytes there that do not form
                // records are no error.
                let _ = block.extra;
                main_seen = true;
                pos = data_end;
            }
            HEAD_FILE | HEAD_SERVICE => {
                if !main_seen {
                    return Err(Error::Corrupt("file header before the main header"));
                }
                if data_end > len {
                    return Err(Error::Truncated);
                }
                count += 1;
                if count > limits.max_entries {
                    return Err(Error::Limit(LimitKind::Entries));
                }
                let service = block.id == HEAD_SERVICE;
                let part = file_header(block, header_end, volume, service)?;
                if !service {
                    scan.parts.push(part);
                }
                pos = data_end;
            }
            HEAD_CRYPT => return Err(Error::Unsupported(Unsupported::EncryptedHeaders)),
            HEAD_ENDARC => {
                let mut f = block.fields;
                let end_flags = if f.left() > 0 { f.vint()? } else { 0 };
                scan.more_volumes = Some(end_flags & ENDARC_NOT_LAST_VOLUME != 0);
                scan.end_found = true;
                break;
            }
            HEAD_MARK => break,
            _ => {
                if block.flags & HFL_SKIP_IF_UNKNOWN == 0 {
                    return Err(Error::Corrupt("header type error"));
                }
                // If the block is marked as 'skip if unknown', skip it instead of failing.
                pos = data_end;
            }
        }
    }
    Ok(scan)
}

/// Calls `f(type, data)` for each record of an extra area.
fn for_each_record(extra: &[u8], mut f: impl FnMut(u64, &[u8]) -> Result<()>) -> Result<()> {
    let mut c = Cur::new(extra);
    while c.left() > 0 {
        let size = c.vint()?;
        let rec = c.bytes(size)?;
        let mut r = Cur::new(rec);
        let id = r.vint()?;
        f(id, &rec[r.i..])?;
    }
    Ok(())
}

fn file_header(block: Block<'_>, data_start: u64, volume: u32, service: bool) -> Result<Part> {
    let mut f = block.fields;
    let block_flags = block.flags;
    let file_flags = f.vint()?;
    let unpacked_size = f.vint()?;
    let is_dir = file_flags & FILE_DIRECTORY != 0;
    if file_flags & FILE_UNKNOWN_UNPACKED_SIZE != 0 && !service {
        return Err(Error::Unsupported(Unsupported::UnknownSize));
    }
    // file_entry_sanity_checks
    if is_dir {
        if unpacked_size != 0 || block.data_size != 0 {
            return Err(Error::Corrupt("directory entries cannot have any data"));
        }
    } else if block_flags & HFL_DATA == 0 {
        return Err(Error::Corrupt("no data found in file/service block"));
    }
    let attributes = f.vint()?;
    let mtime = if file_flags & FILE_UTIME != 0 {
        Some(f.u32()?)
    } else {
        None
    };
    let crc = if file_flags & FILE_CRC32 != 0 {
        Some(f.u32()?)
    } else {
        None
    };
    let compression_info = f.vint()?;
    let c_method = ((compression_info >> 7) & 7) as u8;
    let c_version = (compression_info & 0x3f) as u8;
    let solid = compression_info & 0x40 != 0;
    let dict_bits = (compression_info >> 10) & 0x1f;
    // Version 0 dictionaries go up to 4 GiB (value 15); larger values exist only in version 1.
    let window = if is_dir {
        0
    } else if c_version == 0 && dict_bits > 15 {
        return Err(Error::Corrupt("declared dictionary size is not valid"));
    } else {
        UNPACK_WINDOW_SIZE << dict_bits.min(23)
    };
    let host_os = match f.vint()? {
        0 => HostOs::Windows,
        1 => HostOs::Unix,
        _ if service => HostOs::Windows,
        _ => return Err(Error::Unsupported(Unsupported::Rar5HostOs)),
    };
    let name_size = f.vint()?;
    if name_size > MAX_NAME_IN_CHARS - 1 {
        return Err(Error::Corrupt("filename is too long"));
    }
    if name_size == 0 {
        return Err(Error::Corrupt("no filename specified"));
    }
    let raw_name = f.bytes(name_size)?.to_vec();
    let (mut name, name_encoding) = match std::str::from_utf8(&raw_name) {
        Ok(s) => (s.to_owned(), NameEncoding::Utf8),
        Err(_) => (
            String::from_utf8_lossy(&raw_name).into_owned(),
            NameEncoding::Lossy,
        ),
    };

    let mut entry = blank_entry(Format::Rar5);
    let mut kind = if is_dir {
        EntryKind::Directory
    } else {
        EntryKind::File
    };
    let mut checksum = crc.map(Checksum::Crc32);
    let mut encrypted = false;
    let mut file_version = None;
    let (mut modified, mut created, mut accessed) = (None, None, None);
    let mut htime_mtime = false;
    for_each_record(block.extra, |id, rec| {
        let mut r = Cur::new(rec);
        match id {
            EX_HASH => {
                let hash_type = r.vint()?;
                if hash_type != 0 {
                    return Err(Error::Unsupported(Unsupported::HashType));
                }
                let mut h = [0u8; 32];
                h.copy_from_slice(r.bytes(32)?);
                checksum = Some(Checksum::Blake2sp(h));
            }
            EX_HTIME => {
                let flags = r.vint()?;
                let unix = flags & HTIME_IS_UNIX != 0;
                let read_time = |r: &mut Cur<'_>| -> Result<(i64, u32)> {
                    if unix {
                        Ok((i64::from(r.u32()?), 0))
                    } else {
                        let ft = r.u64()?;
                        Ok(DateTime::from_filetime(ft)
                            .map_or((0, 0), |d| (d.to_unix(), d.nanosecond)))
                    }
                };
                let m = if flags & HTIME_HAS_MTIME != 0 {
                    Some(read_time(&mut r)?)
                } else {
                    None
                };
                let c = if flags & HTIME_HAS_CTIME != 0 {
                    Some(read_time(&mut r)?)
                } else {
                    None
                };
                let a = if flags & HTIME_HAS_ATIME != 0 {
                    Some(read_time(&mut r)?)
                } else {
                    None
                };
                let ns = unix && flags & HTIME_HAS_UNIX_NS != 0;
                let fin = |t: Option<(i64, u32)>, r: &mut Cur<'_>| -> Result<Option<DateTime>> {
                    Ok(match t {
                        Some((s, mut n)) => {
                            if ns {
                                n = r.u32()?;
                            }
                            DateTime::from_unix(s, n, true)
                        }
                        None => None,
                    })
                };
                modified = fin(m, &mut r)?;
                created = fin(c, &mut r)?;
                accessed = fin(a, &mut r)?;
                htime_mtime = m.is_some();
            }
            EX_VERSION => {
                let _flags = r.vint()?;
                let version = r.vint()?;
                file_version = Some(version);
                // Prepare a ;123 suffix for the filename, as libarchive does.
                name.push_str(&format!(";{version}"));
            }
            EX_REDIR => {
                let redir_type = r.vint()?;
                let redir_flags = r.vint()?;
                let target_size = r.vint()?;
                if target_size > MAX_NAME_IN_CHARS - 1 {
                    return Err(Error::Corrupt("link target is too long"));
                }
                if target_size == 0 {
                    return Err(Error::Corrupt("no link target specified"));
                }
                let target = r.bytes(target_size)?.to_vec();
                kind = match redir_type {
                    REDIR_TYPE_UNIXSYMLINK | REDIR_TYPE_WINSYMLINK => EntryKind::Symlink {
                        target,
                        directory: redir_flags & REDIR_SYMLINK_IS_DIR != 0,
                    },
                    REDIR_TYPE_JUNCTION => EntryKind::Junction { target },
                    REDIR_TYPE_HARDLINK => EntryKind::Hardlink { target },
                    REDIR_TYPE_FILECOPY => EntryKind::FileCopy { target },
                    // Unknown redirection type: skip it.
                    _ => kind.clone(),
                };
            }
            EX_CRYPT => encrypted = true,
            // Owner, service data and unknown records are skipped.
            _ => {}
        }
        Ok(())
    })?;
    if !htime_mtime {
        modified = mtime.and_then(|t| DateTime::from_unix(i64::from(t), 0, true));
    }

    entry.name = name;
    entry.raw_name = raw_name;
    entry.name_encoding = name_encoding;
    entry.kind = kind;
    entry.size = unpacked_size;
    entry.packed_size = block.data_size;
    entry.modified = modified;
    entry.created = created;
    entry.accessed = accessed;
    entry.attributes = attributes as u32;
    entry.host_os = host_os;
    entry.method = match c_method {
        0 => Method::Store,
        1 => Method::Fastest,
        2 => Method::Fast,
        3 => Method::Normal,
        4 => Method::Good,
        5 => Method::Best,
        m => Method::Unknown(m),
    };
    entry.dictionary_size = window;
    entry.checksum = checksum;
    entry.solid = solid;
    entry.encrypted = encrypted;
    entry.first_volume = volume;
    entry.last_volume = volume;
    entry.unpack_version = 50 + c_version;
    entry.file_version = file_version;
    entry.data = DataInfo {
        format: Format::Rar5,
        segments: vec![Segment {
            volume,
            offset: data_start,
            length: block.data_size,
        }],
        method: c_method,
        window,
        version: c_version,
    };
    Ok(Part {
        entry,
        split_before: block_flags & HFL_SPLIT_BEFORE != 0,
        split_after: block_flags & HFL_SPLIT_AFTER != 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vint_values_and_errors() {
        let mut c = Cur::new(&[0x00, 0x7f, 0x80, 0x01, 0xff, 0xff, 0x03]);
        assert_eq!(c.vint().unwrap(), 0);
        assert_eq!(c.vint().unwrap(), 0x7f);
        assert_eq!(c.vint().unwrap(), 0x80);
        assert_eq!(c.vint().unwrap(), 0xffff);
        assert!(c.vint().is_err()); // nothing left
                                    // Leading 0x80 bytes are a valid way to write 0 with reserved space.
        assert_eq!(Cur::new(&[0x80, 0x80, 0x00]).vint().unwrap(), 0);
        // u64::MAX takes 10 bytes; one more bit overflows.
        let mut max = vec![0xff; 9];
        max.push(0x01);
        assert_eq!(Cur::new(&max).vint().unwrap(), u64::MAX);
        let mut over = vec![0xff; 9];
        over.push(0x02);
        assert!(Cur::new(&over).vint().is_err());
        assert!(Cur::new(&[0x80; 10]).vint().is_err());
        assert!(Cur::new(&[0x80; 11]).vint().is_err());
    }

    #[test]
    fn extra_records_stay_in_bounds() {
        // A record whose size runs past the area is an error, not a read past the header.
        assert!(for_each_record(&[0x05, 0x02, 0x00], |_, _| Ok(())).is_err());
        let mut seen = Vec::new();
        for_each_record(&[0x02, 0x07, 0xaa, 0x01, 0x09], |id, d| {
            seen.push((id, d.to_vec()));
            Ok(())
        })
        .unwrap();
        assert_eq!(seen, [(7, vec![0xaa]), (9, vec![])]);
    }
}
