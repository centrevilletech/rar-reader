//! Opening an archive, listing its entries across volumes, and extracting them.

use std::fs::File;
use std::io::{self, BufReader, Read, Seek, Write};
use std::path::Path;

use crate::blake2sp::Blake2sp;
use crate::entry::{Checksum, Entry};
use crate::packed::Packed;
use crate::{crc32, rar4, rar5, sfx, volume, Error, LimitKind, Limits, Result, Unsupported};

/// The archive format version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Format {
    /// RAR 1.5 to 4.x (signature `Rar!\x1a\x07\x00`).
    Rar4,
    /// RAR 5 and later (signature `Rar!\x1a\x07\x01\x00`).
    Rar5,
}

/// One file header's share of an entry: the whole entry, or one volume's part of a split one.
#[derive(Debug)]
pub(crate) struct Part {
    pub entry: Entry,
    pub split_before: bool,
    pub split_after: bool,
}

/// What one volume holds.
#[derive(Debug, Default)]
pub(crate) struct VolumeScan {
    pub parts: Vec<Part>,
    /// The main header says the archive is a volume of a multi-volume set.
    pub is_volume: bool,
    pub solid: bool,
    /// RAR 5: the volume number (0 for the first).
    pub volume_number: Option<u32>,
    /// RAR 5: the end of archive header says whether another volume follows.
    pub more_volumes: Option<bool>,
    pub end_found: bool,
}

/// Where extracted bytes go, with the running checksums and a hard stop at the declared size.
pub(crate) struct Sink<'a> {
    out: Option<&'a mut dyn Write>,
    hash: bool,
    crc: u32,
    blake: Option<Blake2sp>,
    written: u64,
    limit: u64,
}

impl<'a> Sink<'a> {
    pub(crate) fn new(
        out: Option<&'a mut dyn Write>,
        limit: u64,
        checksum: Option<Checksum>,
    ) -> Self {
        Self {
            hash: out.is_some(),
            out,
            crc: 0,
            blake: matches!(checksum, Some(Checksum::Blake2sp(_))).then(Blake2sp::new),
            written: 0,
            limit,
        }
    }

    /// A sink that verifies but writes nowhere.
    pub(crate) fn verify_only(limit: u64, checksum: Option<Checksum>) -> Self {
        let mut s = Self::new(None, limit, checksum);
        s.hash = true;
        s
    }

    /// A sink that only counts (data skipped inside a solid stream).
    pub(crate) fn discard(limit: u64) -> Self {
        Self::new(None, limit, None)
    }

    pub(crate) fn put(&mut self, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        if data.len() as u64 > self.limit - self.written {
            return Err(Error::Corrupt("uncompressed data exceeds declared size"));
        }
        if self.hash {
            self.crc = crc32::update(self.crc, data);
            if let Some(b) = &mut self.blake {
                b.update(data);
            }
        }
        if let Some(out) = &mut self.out {
            out.write_all(data).map_err(Error::Output)?;
        }
        self.written += data.len() as u64;
        Ok(())
    }

    pub(crate) fn written(&self) -> u64 {
        self.written
    }

    /// Checks the size and the checksum once all data is out.
    pub(crate) fn finish(self, checksum: Option<Checksum>) -> Result<u64> {
        if self.written != self.limit {
            return Err(Error::Truncated);
        }
        if self.hash {
            let blake = self.blake.map(Blake2sp::finish);
            match checksum {
                Some(Checksum::Crc32(c)) if c != self.crc => return Err(Error::ChecksumMismatch),
                Some(Checksum::Blake2sp(h)) if blake != Some(h) => {
                    return Err(Error::ChecksumMismatch)
                }
                _ => {}
            }
        }
        Ok(self.written)
    }
}

/// The RAR 5 decoder kept between the entries of a solid stream.
struct SolidState {
    decoder: rar5::Decoder,
    /// The entry after the last one decoded.
    next: usize,
}

/// A RAR archive: its entries, listed when it is opened, and the volumes their data is in.
pub struct Archive<R> {
    volumes: Vec<R>,
    entries: Vec<Entry>,
    format: Format,
    solid: bool,
    multi_volume: bool,
    sfx_offset: u64,
    limits: Limits,
    written: u64,
    solid_state: Option<SolidState>,
}

impl<R> std::fmt::Debug for Archive<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Archive")
            .field("format", &self.format)
            .field("entries", &self.entries.len())
            .field("volumes", &self.volumes.len())
            .field("solid", &self.solid)
            .finish_non_exhaustive()
    }
}

impl Archive<BufReader<File>> {
    /// Opens the archive at `path`. For a multi-volume set, `path` is the first volume and the
    /// others are found by name next to it ([`volume_path`](crate::volume_path)).
    ///
    /// # Errors
    ///
    /// As [`Archive::with_volumes`], and [`Error::Io`] when the first file cannot be opened.
    pub fn open_path(path: impl AsRef<Path>, limits: Limits) -> Result<Self> {
        let path = path.as_ref();
        let first = BufReader::new(File::open(path).map_err(Error::Io)?);
        Self::with_volumes(
            first,
            |index| {
                let Some(p) = volume::volume_path(path, index) else {
                    return Ok(None);
                };
                match File::open(&p) {
                    Ok(f) => Ok(Some(BufReader::new(f))),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                    Err(e) => Err(e),
                }
            },
            limits,
        )
    }
}

impl<R> Archive<R> {
    /// The archive's files, directories and links, in archive order.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// RAR 4 or RAR 5.
    pub fn format(&self) -> Format {
        self.format
    }

    /// The main header marks the archive solid.
    pub fn is_solid(&self) -> bool {
        self.solid
    }

    /// The main header marks the archive as a volume of a multi-volume set.
    pub fn is_multi_volume(&self) -> bool {
        self.multi_volume
    }

    /// How many volumes were read.
    pub fn volume_count(&self) -> usize {
        self.volumes.len()
    }

    /// Bytes before the archive in the first volume: the size of a self-extractor's executable
    /// stub, or 0.
    pub fn sfx_offset(&self) -> u64 {
        self.sfx_offset
    }

    /// Bytes written by all extractions so far (counted against `max_total_size`).
    pub fn total_written(&self) -> u64 {
        self.written
    }
}

impl<R: Read + Seek> Archive<R> {
    /// Reads a single-volume archive (or only the first volume of a set) with the default
    /// [`Limits`]. The archive (or the self-extractor holding it) starts at the source's current
    /// position.
    ///
    /// # Errors
    ///
    /// As [`Archive::with_volumes`].
    pub fn new(reader: R) -> Result<Self> {
        Self::with_limits(reader, Limits::default())
    }

    /// Reads a single-volume archive with the given limits.
    ///
    /// # Errors
    ///
    /// As [`Archive::with_volumes`].
    pub fn with_limits(reader: R, limits: Limits) -> Result<Self> {
        Self::with_volumes(reader, |_| Ok(None), limits)
    }

    /// Reads an archive and, for a multi-volume set, the rest of its volumes: `next_volume(n)`
    /// is called with `n` = 1, 2, ... (0 is `first`) and returns the volume's source, or `None`
    /// when there is no such volume. It is only called while the archive says more volumes
    /// follow (RAR 5), or while the set is marked multi-volume (RAR 4, whose last volume is
    /// found when the callback returns `None`).
    ///
    /// All headers of all volumes are read now; nothing is decompressed.
    ///
    /// # Errors
    ///
    /// [`Error::NotRar`] when there is no archive; [`Error::Corrupt`] or [`Error::Truncated`]
    /// for damaged headers; [`Error::Unsupported`] for encrypted headers;
    /// [`Error::NotFirstVolume`], [`Error::MissingVolume`] and [`Error::WrongVolume`] for
    /// volume sets; [`Error::Limit`] when an archive exceeds `limits`.
    pub fn with_volumes<F>(mut first: R, mut next_volume: F, limits: Limits) -> Result<Self>
    where
        F: FnMut(u32) -> io::Result<Option<R>>,
    {
        let base = first.stream_position()?;
        let (format, start) = sfx::locate(&mut first, base, limits.sfx_search)?;
        let scan = |src: &mut R, start: u64, index: u32, count: u32| match format {
            Format::Rar4 => rar4::header::scan_volume(src, start, index, &limits, count),
            Format::Rar5 => rar5::header::scan_volume(src, start, index, &limits, count),
        };
        let mut volumes = vec![first];
        let scan0 = scan(&mut volumes[0], start, 0, 0)?;
        if scan0.parts.first().is_some_and(|p| p.split_before)
            || scan0.volume_number.unwrap_or(0) != 0
        {
            return Err(Error::NotFirstVolume);
        }
        let solid = scan0.solid;
        let multi_volume = scan0.is_volume;
        let mut count = scan0.parts.len() as u32;
        let mut scans = vec![scan0];
        while let Some(last) = scans.last() {
            let pending = last.parts.last().is_some_and(|p| p.split_after);
            let more = last.is_volume && last.more_volumes.unwrap_or(true);
            if !pending && !more {
                break;
            }
            let index = volumes.len() as u32;
            if index >= limits.max_volumes {
                return Err(Error::Limit(LimitKind::Volumes));
            }
            let must = pending || last.more_volumes == Some(true);
            let Some(mut src) = next_volume(index).map_err(Error::Io)? else {
                if must {
                    return Err(Error::MissingVolume(index));
                }
                break;
            };
            let vbase = src.stream_position()?;
            let mut sig = [0u8; 8];
            let n = read_some(&mut src, &mut sig)?;
            if sfx::signature_at(&sig[..n]) != Some(format) {
                return Err(Error::Corrupt(
                    "next volume is not a volume of this archive",
                ));
            }
            let s = scan(&mut src, vbase, index, count)?;
            if let Some(found) = s.volume_number {
                if found != index {
                    return Err(Error::WrongVolume {
                        expected: index,
                        found,
                    });
                }
            }
            if !s.is_volume {
                return Err(Error::Corrupt("next volume is not marked as a volume"));
            }
            count += s.parts.len() as u32;
            volumes.push(src);
            scans.push(s);
        }
        let entries = merge(scans)?;
        Ok(Self {
            volumes,
            entries,
            format,
            solid,
            multi_volume,
            sfx_offset: start - base,
            limits,
            written: 0,
            solid_state: None,
        })
    }

    /// Extracts entry `index` to `out` and verifies its checksum. Returns the number of bytes
    /// written. In a RAR 5 solid archive the entries before it in the same solid stream are
    /// decoded too (and their output discarded); extracting in archive order decodes each
    /// entry once.
    ///
    /// Nothing is written beyond the entry's declared size. On an error the bytes already
    /// written to `out` are not valid: write to a temporary file and keep it only on `Ok`.
    ///
    /// # Errors
    ///
    /// [`Error::NoSuchEntry`]; [`Error::NotAFile`] for directories and links;
    /// [`Error::Unsupported`] for encrypted data and the features this crate does not read;
    /// [`Error::Limit`] for an entry over the size, ratio, total or memory limits;
    /// [`Error::Corrupt`], [`Error::Truncated`] and [`Error::ChecksumMismatch`] for damaged data;
    /// [`Error::Output`] when writing to `out` fails.
    pub fn extract(&mut self, index: usize, out: &mut dyn Write) -> Result<u64> {
        self.run(index, Some(out))
    }

    /// Extracts entry `index` into memory. See [`Archive::extract`].
    ///
    /// # Errors
    ///
    /// As [`Archive::extract`].
    pub fn extract_to_vec(&mut self, index: usize) -> Result<Vec<u8>> {
        let size = self
            .entries
            .get(index)
            .ok_or(Error::NoSuchEntry(index))?
            .size;
        let mut v = Vec::with_capacity(size.min(64 << 20) as usize);
        self.run(index, Some(&mut v))?;
        Ok(v)
    }

    /// Decodes entry `index` and verifies its checksum without writing it anywhere. Counts
    /// against no output limit except `max_entry_size` and `max_ratio`.
    ///
    /// # Errors
    ///
    /// As [`Archive::extract`].
    pub fn test(&mut self, index: usize) -> Result<()> {
        self.run(index, None).map(|_| ())
    }

    fn check_limits(&self, e: &Entry) -> Result<()> {
        if e.size > self.limits.max_entry_size {
            return Err(Error::Limit(LimitKind::EntrySize));
        }
        if e.size > self.limits.ratio_floor
            && (e.packed_size == 0 || e.size / e.packed_size > self.limits.max_ratio)
        {
            return Err(Error::Limit(LimitKind::Ratio));
        }
        Ok(())
    }

    fn run(&mut self, index: usize, out: Option<&mut dyn Write>) -> Result<u64> {
        let e = self.entries.get(index).ok_or(Error::NoSuchEntry(index))?;
        if !e.is_file() {
            return Err(Error::NotAFile);
        }
        if e.encrypted {
            return Err(Error::Unsupported(Unsupported::EncryptedData));
        }
        self.check_limits(e)?;
        let writing = out.is_some();
        if writing
            && e.size > self.limits.max_total_size - self.written.min(self.limits.max_total_size)
        {
            return Err(Error::Limit(LimitKind::TotalSize));
        }
        let checksum = e.checksum;
        let size = e.size;
        let mut sink = match out {
            Some(o) => Sink::new(Some(o), size, checksum),
            None => Sink::verify_only(size, checksum),
        };
        let result = self.decode(index, &mut sink);
        let n = result.and_then(|()| sink.finish(checksum));
        if n.is_err() {
            // A failed decode leaves no state worth continuing from.
            self.solid_state = None;
        }
        let n = n?;
        if writing {
            self.written += n;
        }
        Ok(n)
    }

    fn decode(&mut self, index: usize, sink: &mut Sink<'_>) -> Result<()> {
        let e = &self.entries[index];
        match e.data.format {
            Format::Rar4 => {
                let method = e.data.method;
                match method {
                    0x30 => self.unstore(index, sink),
                    0x31..=0x35 => {
                        if e.solid {
                            return Err(Error::Unsupported(Unsupported::Rar4Solid));
                        }
                        if e.unpack_version < 29 {
                            return Err(Error::Unsupported(Unsupported::OldCompression(
                                e.unpack_version,
                            )));
                        }
                        let size = e.size;
                        let mut input =
                            Packed::new(&mut self.volumes, &self.entries[index].data.segments);
                        rar4::decode(&mut input, size, &self.limits, sink)
                    }
                    m => Err(Error::Unsupported(Unsupported::Method(m))),
                }
            }
            Format::Rar5 => match e.data.method {
                0 => self.unstore(index, sink),
                1..=5 => self.rar5_compressed(index, sink),
                m => Err(Error::Unsupported(Unsupported::Method(m))),
            },
        }
    }

    fn unstore(&mut self, index: usize, sink: &mut Sink<'_>) -> Result<()> {
        let e = &self.entries[index];
        if e.packed_size != e.size {
            return Err(Error::Corrupt(
                "stored entry's packed and unpacked sizes differ",
            ));
        }
        let mut input = Packed::new(&mut self.volumes, &e.data.segments);
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = input.read(&mut buf).map_err(Error::from)?;
            if n == 0 {
                return Ok(());
            }
            sink.put(&buf[..n])?;
        }
    }

    /// A RAR 5 entry decodes the window state of a solid stream when it, or a later entry of the
    /// same stream, is extracted.
    fn touches_window(e: &Entry) -> bool {
        e.data.format == Format::Rar5 && !e.is_dir() && e.data.method != 0 && e.packed_size > 0
    }

    fn rar5_compressed(&mut self, index: usize, sink: &mut Sink<'_>) -> Result<()> {
        let e = &self.entries[index];
        let continues = self.solid && e.solid;
        if !continues {
            self.solid_state = None;
            let mut decoder = rar5::Decoder::new(e.data.window, &self.limits)?;
            self.rar5_one(&mut decoder, index, sink, false)?;
            self.solid_state = Some(SolidState {
                decoder,
                next: index + 1,
            });
            return Ok(());
        }
        // Find where this solid stream starts: the closest compressed entry before this one
        // that does not continue an earlier one.
        let mut start = None;
        for j in (0..index).rev() {
            let p = &self.entries[j];
            if Self::touches_window(p) && !p.solid {
                start = Some(j);
                break;
            }
        }
        let start = start.ok_or(Error::Corrupt(
            "declared solid file, but no preceding file starts the stream",
        ))?;
        let resume = match &self.solid_state {
            Some(s) if s.next > start && s.next <= index => s.next,
            _ => {
                let decoder = rar5::Decoder::new(self.entries[start].data.window, &self.limits)?;
                self.solid_state = Some(SolidState {
                    decoder,
                    next: start,
                });
                start
            }
        };
        let mut state = self
            .solid_state
            .take()
            .ok_or(Error::Corrupt("solid state"))?;
        for j in resume..index {
            let p = &self.entries[j];
            if !Self::touches_window(p) {
                continue;
            }
            if p.encrypted {
                return Err(Error::Unsupported(Unsupported::EncryptedData));
            }
            self.check_limits(p)?;
            let size = p.size;
            let mut skip = Sink::discard(size);
            self.rar5_one(&mut state.decoder, j, &mut skip, j != start)?;
            if skip.written() != size {
                return Err(Error::Truncated);
            }
        }
        self.rar5_one(&mut state.decoder, index, sink, index != start)?;
        state.next = index + 1;
        self.solid_state = Some(state);
        Ok(())
    }

    fn rar5_one(
        &mut self,
        decoder: &mut rar5::Decoder,
        index: usize,
        sink: &mut Sink<'_>,
        solid: bool,
    ) -> Result<()> {
        let e = &self.entries[index];
        if e.data.version != 0 {
            return Err(Error::Unsupported(Unsupported::Rar5Version(e.data.version)));
        }
        let window = e.data.window;
        let size = e.size;
        let mut input = Packed::new(&mut self.volumes, &e.data.segments);
        decoder.decode_file(&mut input, size, window, solid, sink)
    }
}

fn read_some<R: Read>(r: &mut R, buf: &mut [u8]) -> Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(Error::Io(e)),
        }
    }
    Ok(n)
}

/// Joins the parts of split entries and drops nothing else.
fn merge(scans: Vec<VolumeScan>) -> Result<Vec<Entry>> {
    let mut entries = Vec::new();
    let mut pending: Option<Entry> = None;
    for scan in scans {
        for part in scan.parts {
            if part.split_before {
                let Some(mut e) = pending.take() else {
                    return Err(Error::Corrupt("file part without its beginning"));
                };
                if e.raw_name != part.entry.raw_name {
                    return Err(Error::Corrupt(
                        "mismatch of file parts split across multi-volume archive",
                    ));
                }
                let p = part.entry;
                e.data.segments.extend(p.data.segments);
                e.packed_size = e.packed_size.saturating_add(p.packed_size);
                e.last_volume = p.last_volume;
                e.checksum = p.checksum;
                e.size = p.size;
                if part.split_after {
                    pending = Some(e);
                } else {
                    entries.push(e);
                }
            } else {
                if let Some(e) = pending.take() {
                    // The file was announced to continue but did not: keep it listed; its data
                    // will fail to decode or to match its checksum.
                    entries.push(e);
                }
                if part.split_after {
                    pending = Some(part.entry);
                } else {
                    entries.push(part.entry);
                }
            }
        }
    }
    if let Some(e) = pending {
        entries.push(e);
    }
    Ok(entries)
}
