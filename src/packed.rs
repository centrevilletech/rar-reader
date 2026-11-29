//! An entry's packed data as one stream, across the volumes it is split over.

use std::io::{self, Read, Seek, SeekFrom};

use crate::entry::Segment;

/// Reads the segments of one entry in order, seeking into each volume as needed. Ends (returns
/// 0) after the last byte of the last segment; a volume that ends early is an error.
pub(crate) struct Packed<'a, R> {
    volumes: &'a mut [R],
    segments: &'a [Segment],
    next: usize,
    current: Option<usize>,
    left: u64,
    total_left: u64,
}

impl<'a, R: Read + Seek> Packed<'a, R> {
    pub(crate) fn new(volumes: &'a mut [R], segments: &'a [Segment]) -> Self {
        let total_left = segments
            .iter()
            .fold(0u64, |a, s| a.saturating_add(s.length));
        Self {
            volumes,
            segments,
            next: 0,
            current: None,
            left: 0,
            total_left,
        }
    }

    /// Packed bytes not read yet.
    pub(crate) fn remaining(&self) -> u64 {
        self.total_left
    }
}

impl<R: Read + Seek> Read for Packed<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.left == 0 {
            let Some(seg) = self.segments.get(self.next) else {
                return Ok(0);
            };
            self.next += 1;
            if seg.length == 0 {
                continue;
            }
            let v = seg.volume as usize;
            let vol = self
                .volumes
                .get_mut(v)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing volume"))?;
            vol.seek(SeekFrom::Start(seg.offset))?;
            self.current = Some(v);
            self.left = seg.length;
        }
        let v = self.current.unwrap_or(0);
        let want = buf
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let n = self.volumes[v].read(&mut buf[..want])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "volume ends inside packed data",
            ));
        }
        self.left -= n as u64;
        self.total_left = self.total_left.saturating_sub(n as u64);
        Ok(n)
    }
}
