//! Finding the archive: at the start of the source, or after a self-extractor's executable stub.
//! The stub is never run; it is only skipped. As in libarchive, the search looks at 16-byte
//! steps after an `MZ` (Windows) or ELF header.

use std::io::{Read, Seek, SeekFrom};

use crate::{crc32, rar4, rar5, Error, Format, LimitKind, Result};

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

/// Which format starts at `p`, if any.
pub(crate) fn signature_at(p: &[u8]) -> Option<Format> {
    if p.starts_with(rar5::header::SIGNATURE) {
        Some(Format::Rar5)
    } else if p.starts_with(rar4::header::SIGNATURE) {
        Some(Format::Rar4)
    } else {
        None
    }
}

/// Finds the archive in a source whose first byte is at `base`. Returns the format and the
/// signature's position.
pub(crate) fn locate<R: Read + Seek>(src: &mut R, base: u64, search: u32) -> Result<(Format, u64)> {
    src.seek(SeekFrom::Start(base))?;
    let mut head = [0u8; 8];
    let n = read_full(src, &mut head)?;
    if let Some(f) = signature_at(&head[..n]) {
        return Ok((f, base));
    }
    if !(head.starts_with(b"MZ") || head.starts_with(b"\x7fELF")) {
        return Err(Error::NotRar);
    }
    // An executable: maybe a self-extracting archive. Read the search window and try each
    // signature found at a 16-byte step, keeping the first whose next header checks out.
    let len = src.seek(SeekFrom::End(0))?;
    let window = (len - base).min(u64::from(search)) as usize;
    let mut buf = vec![0u8; window];
    src.seek(SeekFrom::Start(base))?;
    let got = read_full(src, &mut buf)?;
    buf.truncate(got);
    let mut off = 0;
    while off + 7 <= buf.len() {
        if let Some(f) = signature_at(&buf[off..]) {
            let at = base + off as u64;
            if first_header_ok(src, f, at)? {
                return Ok((f, at));
            }
        }
        off += 0x10;
    }
    if len - base > u64::from(search) {
        Err(Error::Limit(LimitKind::SfxSearch))
    } else {
        Err(Error::NotRar)
    }
}

/// Checks the CRC of the header after a signature found inside an executable.
fn first_header_ok<R: Read + Seek>(src: &mut R, f: Format, at: u64) -> Result<bool> {
    match f {
        Format::Rar4 => {
            src.seek(SeekFrom::Start(at + 7))?;
            let mut h = [0u8; 7];
            if read_full(src, &mut h)? < 7 || h[2] != 0x73 {
                return Ok(false);
            }
            let size = usize::from(u16::from_le_bytes([h[5], h[6]]));
            if size < 13 {
                return Ok(false);
            }
            let mut body = vec![0u8; size];
            src.seek(SeekFrom::Start(at + 7))?;
            if read_full(src, &mut body)? < size {
                return Ok(false);
            }
            Ok(crc32::crc32(&body[2..]) & 0xffff == u32::from(u16::from_le_bytes([h[0], h[1]])))
        }
        Format::Rar5 => {
            src.seek(SeekFrom::Start(at + 8))?;
            let mut lead = [0u8; 7];
            let n = read_full(src, &mut lead)?;
            if n < 5 {
                return Ok(false);
            }
            let crc = u32::from_le_bytes([lead[0], lead[1], lead[2], lead[3]]);
            let mut size: u64 = 0;
            let mut len = 0;
            for (k, &b) in lead[4..n].iter().enumerate().take(3) {
                size |= u64::from(b & 0x7f) << (7 * k);
                len = k + 1;
                if b & 0x80 == 0 {
                    break;
                }
            }
            if len == 0 || lead[4 + len - 1] & 0x80 != 0 || size == 0 {
                return Ok(false);
            }
            let mut hdr = vec![0u8; len + size as usize];
            src.seek(SeekFrom::Start(at + 12))?;
            if read_full(src, &mut hdr)? < hdr.len() {
                return Ok(false);
            }
            Ok(crc32::crc32(&hdr) == crc)
        }
    }
}
