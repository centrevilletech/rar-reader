// Ported from libarchive's archive_read_support_format_rar.c (libarchive 3.8.11): the bit stream
// reader (rar_br_*).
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

//! The RAR 4 bit stream reader: most significant bit first, with a 64-bit cache refilled a byte
//! at a time from a buffered source.

use std::io::{self, Read};

const BUF_SIZE: usize = 64 * 1024;

/// Reads bits from a byte source. Running out of input is not an error here: `read_ahead`
/// returns `false` and the decoder reports the truncation, as libarchive's `rar_br_read_ahead`.
pub(crate) struct BitReader<'a> {
    src: &'a mut dyn Read,
    buf: Box<[u8]>,
    pos: usize,
    len: usize,
    eof: bool,
    /// The I/O error that ended the input, if any, kept for the decoder to report.
    pub(crate) error: Option<io::Error>,
    cache: u64,
    avail: u32,
}

impl<'a> BitReader<'a> {
    pub(crate) fn new(src: &'a mut dyn Read) -> Self {
        Self {
            src,
            buf: vec![0u8; BUF_SIZE].into_boxed_slice(),
            pos: 0,
            len: 0,
            eof: false,
            error: None,
            cache: 0,
            avail: 0,
        }
    }

    fn refill(&mut self) -> bool {
        if self.eof {
            return false;
        }
        loop {
            match self.src.read(&mut self.buf) {
                Ok(0) => {
                    self.eof = true;
                    return false;
                }
                Ok(n) => {
                    self.pos = 0;
                    self.len = n;
                    return true;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    self.error = Some(e);
                    self.eof = true;
                    return false;
                }
            }
        }
    }

    /// Shifts away used bits and fills the cache with the following bytes. Returns `true` if
    /// the cache is full.
    fn fillup(&mut self) -> bool {
        while self.avail <= 56 {
            if self.pos >= self.len && !self.refill() {
                return false;
            }
            if self.avail == 0 && self.len - self.pos >= 8 {
                let mut w = [0u8; 8];
                w.copy_from_slice(&self.buf[self.pos..self.pos + 8]);
                self.cache = u64::from_be_bytes(w);
                self.pos += 8;
                self.avail = 64;
                return true;
            }
            self.cache = (self.cache << 8) | u64::from(self.buf[self.pos]);
            self.pos += 1;
            self.avail += 8;
        }
        true
    }

    /// Makes sure the cache has `n` bits. `false` when the input ends first.
    #[inline]
    pub(crate) fn read_ahead(&mut self, n: u32) -> bool {
        self.avail >= n || {
            self.fillup();
            self.avail >= n
        }
    }

    /// The next `n` bits (at most 32), which must be available.
    #[inline]
    pub(crate) fn bits(&self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        ((self.cache >> (self.avail - n)) & ((1u64 << n) - 1)) as u32
    }

    #[inline]
    pub(crate) fn consume(&mut self, n: u32) {
        self.avail -= n.min(self.avail);
    }

    /// Skips to the next byte boundary of the input.
    pub(crate) fn consume_unaligned_bits(&mut self) {
        self.avail &= !7;
    }

    /// Reads `n` bits, or `None` at the end of the input.
    #[inline]
    pub(crate) fn take(&mut self, n: u32) -> Option<u32> {
        if !self.read_ahead(n) {
            return None;
        }
        let v = self.bits(n);
        self.consume(n);
        Some(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_msb_first_across_refills() {
        let data: Vec<u8> = (0..200_000u32).map(|i| (i * 31 + 7) as u8).collect();
        let mut src = &data[..];
        let mut br = BitReader::new(&mut src);
        // Read 3, 5, 13 and 1 bits in turn and rebuild the bytes.
        let mut out_bits: Vec<u8> = Vec::new();
        let widths = [3u32, 5, 13, 1, 7, 32, 2];
        let mut k = 0;
        while let Some(v) = br.take(widths[k % widths.len()]) {
            let n = widths[k % widths.len()];
            for i in (0..n).rev() {
                out_bits.push(((v >> i) & 1) as u8);
            }
            k += 1;
        }
        let total_bits = data.len() * 8;
        assert!(out_bits.len() <= total_bits && total_bits - out_bits.len() < 32);
        for (i, &b) in out_bits.iter().enumerate() {
            assert_eq!(b, (data[i / 8] >> (7 - i % 8)) & 1, "bit {i}");
        }
    }

    #[test]
    fn alignment_and_end() {
        let data = [0b1010_1100u8, 0xFF, 0x01];
        let mut src = &data[..];
        let mut br = BitReader::new(&mut src);
        assert_eq!(br.take(3), Some(0b101));
        br.consume_unaligned_bits();
        assert_eq!(br.take(8), Some(0xFF));
        assert_eq!(br.take(4), Some(0));
        assert!(!br.read_ahead(8));
        assert_eq!(br.take(4), Some(1));
        assert_eq!(br.take(1), None);
    }
}
