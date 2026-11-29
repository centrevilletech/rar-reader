// Ported from libarchive's archive_read_support_format_rar.c (libarchive 3.8.11):
// read_data_compressed, parse_codes, expand, the LZSS window functions, the PPMd glue, and the
// filter functions (read_filter, parse_filter, run_filters, compile_program, the memory bit
// reader and execute_filter_*).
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

//! The RAR 2.9 to 4.x decoder: LZSS with Huffman tables, PPMd blocks, and the standard filters.

pub(crate) mod filters;
pub(crate) mod header;
pub(crate) mod huffman;

use std::io::Read;

use crate::archive::Sink;
use crate::bits::BitReader;
use crate::ppmd7::{ByteIn, Ppmd7, RangeDecoder};
use crate::{Error, LimitKind, Limits, Result, Unsupported};
use filters::Filters;
use huffman::HuffmanCode;

const DICTIONARY_MAX_SIZE: u32 = 0x40_0000;

const MAINCODE_SIZE: usize = 299;
const OFFSETCODE_SIZE: usize = 60;
const LOWOFFSETCODE_SIZE: usize = 17;
const LENGTHCODE_SIZE: usize = 28;
const HUFFMAN_TABLE_SIZE: usize =
    MAINCODE_SIZE + OFFSETCODE_SIZE + LOWOFFSETCODE_SIZE + LENGTHCODE_SIZE;
const MAX_SYMBOL_LENGTH: u8 = 0xF;
const MAX_SYMBOLS: usize = 20;

const LENGTHBASES: [u8; 28] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128,
    160, 192, 224,
];
const LENGTHBITS: [u8; 28] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5,
];
const OFFSETBASES: [u32; 60] = [
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536,
    2048, 3072, 4096, 6144, 8192, 12288, 16384, 24576, 32768, 49152, 65536, 98304, 131072, 196608,
    262144, 327680, 393216, 458752, 524288, 589824, 655360, 720896, 786432, 851968, 917504, 983040,
    1048576, 1310720, 1572864, 1835008, 2097152, 2359296, 2621440, 2883584, 3145728, 3407872,
    3670016, 3932160,
];
const OFFSETBITS: [u8; 60] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13, 14, 14, 15, 15, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 18, 18, 18, 18, 18,
    18, 18, 18, 18, 18, 18, 18,
];
const SHORTBASES: [u8; 8] = [0, 4, 8, 16, 32, 64, 128, 192];
const SHORTBITS: [u8; 8] = [2, 2, 3, 4, 5, 6, 6, 6];

/// Find last bit set.
fn rar_fls(mut word: u32) -> u32 {
    word |= word >> 1;
    word |= word >> 2;
    word |= word >> 4;
    word |= word >> 8;
    word |= word >> 16;
    word - (word >> 1)
}

/// The LZSS window: a power-of-two ring with a 64-bit position.
pub(crate) struct Lzss {
    pub(crate) window: Vec<u8>,
    pub(crate) mask: usize,
    pub(crate) position: u64,
}

impl Lzss {
    fn size(&self) -> usize {
        self.mask + 1
    }

    fn emit_literal(&mut self, literal: u8) {
        if let Some(b) = self.window.get_mut(self.position as usize & self.mask) {
            *b = literal;
        }
        self.position += 1;
    }

    fn emit_match(&mut self, offset: u32, length: u32) {
        let size = self.size();
        if self.window.len() != size || size == 0 {
            self.position += u64::from(length);
            return;
        }
        let mut dst = self.position as usize & self.mask;
        let mut src = dst.wrapping_sub(offset as usize) & self.mask;
        let mut remaining = length as usize;
        while remaining > 0 {
            let l = remaining.min(size - dst.max(src));
            if dst + l <= src || src + l <= dst {
                self.window.copy_within(src..src + l, dst);
            } else {
                for k in 0..l {
                    self.window[dst + k] = self.window[src + k];
                }
            }
            remaining -= l;
            dst = (dst + l) & self.mask;
            src = (src + l) & self.mask;
        }
        self.position += u64::from(length);
    }

    /// Copies `length` bytes from position `startpos` (copy_from_lzss_window).
    pub(crate) fn copy_out(&self, dst: &mut [u8], startpos: u64, length: usize) -> Result<()> {
        let size = self.size();
        if length > size || length > dst.len() || self.window.len() != size {
            return Err(Error::Corrupt("bad RAR file data"));
        }
        let off = startpos as usize & self.mask;
        let first = size - off;
        if first < length {
            dst[..first].copy_from_slice(&self.window[off..]);
            dst[first..length].copy_from_slice(&self.window[..length - first]);
        } else {
            dst[..length].copy_from_slice(&self.window[off..off + length]);
        }
        Ok(())
    }
}

/// Feeds the PPMd range decoder 8 bits at a time from the bit reader (libarchive's ppmd_read).
struct PpmdIn<'r, 'a> {
    br: &'r mut BitReader<'a>,
    truncated: bool,
}

impl ByteIn for PpmdIn<'_, '_> {
    fn read_byte(&mut self) -> u8 {
        match self.br.take(8) {
            Some(b) => b as u8,
            None => {
                self.truncated = true;
                0
            }
        }
    }
}

/// The decoder state of one RAR 4 entry.
pub(crate) struct Decoder<'a> {
    br: BitReader<'a>,
    max_memory: u64,
    unp_size: u64,
    offset: u64,
    bytes_uncopied: u64,
    dictionary_size: u32,
    lzss: Lzss,
    maincode: HuffmanCode,
    offsetcode: HuffmanCode,
    lowoffsetcode: HuffmanCode,
    lengthcode: HuffmanCode,
    lengthtable: [u8; HUFFMAN_TABLE_SIZE],
    lastlength: u32,
    lastoffset: u32,
    oldoffset: [u32; 4],
    lastlowoffset: u32,
    numlowoffsetrepeats: u32,
    start_new_table: bool,
    is_ppmd_block: bool,
    ppmd_valid: bool,
    ppmd_eod: bool,
    ppmd_escape: u32,
    ppmd: Option<Ppmd7>,
    pending_init_esc: Option<u32>,
    rc: RangeDecoder,
    filters: Filters,
}

/// Decodes one non-solid RAR 2.9 to 4.x entry of `unp_size` bytes from its packed data.
pub(crate) fn decode(
    input: &mut dyn Read,
    unp_size: u64,
    limits: &Limits,
    sink: &mut Sink<'_>,
) -> Result<()> {
    if unp_size == 0 {
        return Ok(());
    }
    let mut d = Decoder::new(input, unp_size, limits.max_memory);
    let r = d.run(sink);
    if let Some(e) = d.br.error.take() {
        // A volume that ends inside the packed data is a truncated archive, not an I/O fault.
        return Err(Error::from(e));
    }
    r
}

impl<'a> Decoder<'a> {
    pub(crate) fn new(input: &'a mut dyn Read, unp_size: u64, max_memory: u64) -> Self {
        Self {
            br: BitReader::new(input),
            max_memory,
            unp_size,
            offset: 0,
            bytes_uncopied: 0,
            dictionary_size: 0,
            lzss: Lzss {
                window: Vec::new(),
                mask: 0,
                position: 0,
            },
            maincode: HuffmanCode::default(),
            offsetcode: HuffmanCode::default(),
            lowoffsetcode: HuffmanCode::default(),
            lengthcode: HuffmanCode::default(),
            lengthtable: [0; HUFFMAN_TABLE_SIZE],
            lastlength: 0,
            lastoffset: 0,
            oldoffset: [0; 4],
            lastlowoffset: 0,
            numlowoffsetrepeats: 0,
            start_new_table: true,
            is_ppmd_block: false,
            ppmd_valid: false,
            ppmd_eod: false,
            ppmd_escape: 2,
            ppmd: None,
            pending_init_esc: None,
            rc: RangeDecoder::new(),
            filters: Filters::new(),
        }
    }

    /// Writes window bytes `[offset, offset + n)` out, never past the declared size.
    fn emit_window(&mut self, n: u64, sink: &mut Sink<'_>) -> Result<()> {
        let want = n.min(self.unp_size.saturating_sub(self.offset));
        let size = self.lzss.size() as u64;
        if n > size || self.lzss.window.len() as u64 != size {
            return Err(Error::Corrupt("bad RAR file data"));
        }
        if want > 0 {
            let off = self.offset as usize & self.lzss.mask;
            let want = want as usize;
            let first = self.lzss.size() - off;
            if first < want {
                sink.put(&self.lzss.window[off..])?;
                sink.put(&self.lzss.window[..want - first])?;
            } else {
                sink.put(&self.lzss.window[off..off + want])?;
            }
        }
        self.offset += n;
        Ok(())
    }

    /// The loop of read_data_compressed, writing to `sink` instead of returning buffers.
    pub(crate) fn run(&mut self, sink: &mut Sink<'_>) -> Result<()> {
        loop {
            if self.filters.bytes_ready > 0 {
                let n = self.filters.bytes_ready;
                let want = (n as u64).min(self.unp_size.saturating_sub(self.offset)) as usize;
                let start = self.filters.bytes_start;
                let out = self
                    .filters
                    .vm
                    .get(start..start + want)
                    .ok_or(Error::Corrupt("bad RAR file data"))?;
                sink.put(out)?;
                self.offset += n as u64;
                self.filters.bytes_ready = 0;
                continue;
            }

            if self.ppmd_eod || (self.dictionary_size != 0 && self.offset >= self.unp_size) {
                return Ok(());
            }

            if !self.is_ppmd_block && self.dictionary_size != 0 && self.bytes_uncopied > 0 {
                let n = self.bytes_uncopied;
                self.bytes_uncopied = 0;
                self.emit_window(n, sink)?;
                continue;
            }

            if self.filters.lastend == self.filters.filterstart {
                self.run_filters()?;
                continue;
            }

            if self.start_new_table {
                self.parse_codes()?;
            }

            if self.is_ppmd_block {
                let sym = self.ppmd_symbol()?;
                if sym != self.ppmd_escape {
                    self.lzss.emit_literal(sym as u8);
                    self.bytes_uncopied += 1;
                } else {
                    match self.ppmd_symbol()? {
                        0 => {
                            self.start_new_table = true;
                            continue;
                        }
                        2 => {
                            // End of PPMd data.
                            self.ppmd_eod = true;
                            continue;
                        }
                        3 => return Err(Error::Unsupported(Unsupported::PpmdFilter)),
                        4 => {
                            let mut lzss_offset = 0u32;
                            for i in (0..3).rev() {
                                lzss_offset |= self.ppmd_symbol()? << (i * 8);
                            }
                            let length = self.ppmd_symbol()?;
                            self.lzss.emit_match(lzss_offset + 2, length + 32);
                            self.bytes_uncopied += u64::from(length + 32);
                        }
                        5 => {
                            let length = self.ppmd_symbol()?;
                            self.lzss.emit_match(1, length + 4);
                            self.bytes_uncopied += u64::from(length + 4);
                        }
                        _ => {
                            self.lzss.emit_literal(sym as u8);
                            self.bytes_uncopied += 1;
                        }
                    }
                }
            } else {
                let start = self.offset;
                let mut end = start + u64::from(self.dictionary_size);
                // Do not overwrite unwritten data at 'start': keep room for the longest match
                // (260 bytes) when the window allows it.
                if self.dictionary_size > 260 {
                    end -= 260;
                }
                if self.filters.filterstart < end {
                    end = self.filters.filterstart;
                }
                // Never decode past the declared size (libarchive relies on the stream's end
                // marker; stopping here gives the same bytes for every stream it reads).
                end = end.min(self.unp_size);
                self.expand(&mut end)?;
                self.bytes_uncopied = end - start;
                self.filters.lastend = end;
                if self.filters.lastend != self.filters.filterstart && self.bytes_uncopied == 0 {
                    // Broken RAR files cause this case.
                    return Err(Error::Corrupt("internal error extracting RAR file"));
                }
            }
            let n = self.bytes_uncopied;
            self.bytes_uncopied = 0;
            self.emit_window(n, sink)?;
        }
    }

    fn ppmd_symbol(&mut self) -> Result<u32> {
        let Some(ppmd) = self.ppmd.as_mut() else {
            return Err(Error::Corrupt("invalid PPMd sequence"));
        };
        let mut input = PpmdIn {
            br: &mut self.br,
            truncated: false,
        };
        let sym = ppmd.decode_symbol(&mut self.rc, &mut input);
        if input.truncated {
            return Err(Error::Truncated);
        }
        u32::try_from(sym).map_err(|_| Error::Corrupt("invalid symbol"))
    }

    fn take(&mut self, n: u32) -> Result<u32> {
        self.br.take(n).ok_or(Error::Truncated)
    }

    fn read_code(code: &mut HuffmanCode, br: &mut BitReader<'_>) -> Result<u32> {
        code.read_symbol(br)?.ok_or(Error::Truncated)
    }

    fn parse_codes(&mut self) -> Result<()> {
        self.maincode = HuffmanCode::default();
        self.offsetcode = HuffmanCode::default();
        self.lowoffsetcode = HuffmanCode::default();
        self.lengthcode = HuffmanCode::default();

        // Skip to the next byte.
        self.br.consume_unaligned_bits();

        // PPMd block flag.
        self.is_ppmd_block = self.take(1)? != 0;
        if self.is_ppmd_block {
            let ppmd_flags = self.take(7)?;
            // Memory is allocated in MB.
            if ppmd_flags & 0x20 != 0 {
                self.dictionary_size = (self.take(8)? + 1) << 20;
            }
            if ppmd_flags & 0x40 != 0 {
                let esc = self.take(8)?;
                self.ppmd_escape = esc;
                self.pending_init_esc = Some(esc);
            } else {
                self.ppmd_escape = 2;
            }
            if ppmd_flags & 0x20 != 0 {
                let mut maxorder = (ppmd_flags & 0x1F) + 1;
                if maxorder > 16 {
                    maxorder = 16 + (maxorder - 16) * 3;
                }
                if maxorder == 1 {
                    return Err(Error::Truncated);
                }
                // Free the old model before making the new one. In libarchive the model
                // structure is reused, so InitEsc carries over unless the flags set it.
                let carried_esc = self.ppmd.as_ref().map_or(0, Ppmd7::init_esc);
                self.ppmd = None;
                self.ppmd_valid = false;
                if self.dictionary_size == 0 {
                    return Err(Error::Corrupt("invalid zero dictionary size"));
                }
                let need = u64::from(self.dictionary_size) + self.lzss.window.len() as u64;
                if need > self.max_memory {
                    return Err(Error::Limit(LimitKind::Memory));
                }
                let mut model =
                    Ppmd7::new(self.dictionary_size).ok_or(Error::Limit(LimitKind::Memory))?;
                let mut input = PpmdIn {
                    br: &mut self.br,
                    truncated: false,
                };
                if !self.rc.init(&mut input) || input.truncated {
                    return Err(Error::Corrupt("unable to initialize PPMd range decoder"));
                }
                model.init(maxorder);
                model.set_init_esc(carried_esc);
                self.ppmd = Some(model);
                self.ppmd_valid = true;
            } else {
                if !self.ppmd_valid {
                    return Err(Error::Corrupt("invalid PPMd sequence"));
                }
                let mut input = PpmdIn {
                    br: &mut self.br,
                    truncated: false,
                };
                if !self.rc.init(&mut input) || input.truncated {
                    return Err(Error::Corrupt("unable to initialize PPMd range decoder"));
                }
            }
            if let (Some(esc), Some(model)) = (self.pending_init_esc.take(), self.ppmd.as_mut()) {
                model.set_init_esc(esc);
            }
        } else {
            // Low-distance repeat state belongs to the current LZ table and must not be reused
            // after starting a new table.
            self.lastlowoffset = 0;
            self.numlowoffsetrepeats = 0;

            // Keep existing table flag.
            if self.take(1)? == 0 {
                self.lengthtable = [0; HUFFMAN_TABLE_SIZE];
            }

            let mut bitlengths = [0u8; MAX_SYMBOLS];
            let mut i = 0;
            while i < MAX_SYMBOLS {
                bitlengths[i] = self.take(4)? as u8;
                i += 1;
                if bitlengths[i - 1] == 0xF {
                    let zerocount = self.take(4)? as usize;
                    if zerocount != 0 {
                        i -= 1;
                        let mut j = 0;
                        while j < zerocount + 2 && i < MAX_SYMBOLS {
                            bitlengths[i] = 0;
                            i += 1;
                            j += 1;
                        }
                    }
                }
            }

            let mut precode = HuffmanCode::create(&bitlengths, MAX_SYMBOL_LENGTH)?;
            let mut i = 0;
            while i < HUFFMAN_TABLE_SIZE {
                let val = Self::read_code(&mut precode, &mut self.br)?;
                if val < 16 {
                    self.lengthtable[i] = (self.lengthtable[i] + val as u8) & 0xF;
                    i += 1;
                } else if val < 18 {
                    if i == 0 {
                        return Err(Error::Corrupt("internal error extracting RAR file"));
                    }
                    let n = if val == 16 {
                        self.take(3)? + 3
                    } else {
                        self.take(7)? + 11
                    };
                    let mut j = 0;
                    while j < n && i < HUFFMAN_TABLE_SIZE {
                        self.lengthtable[i] = self.lengthtable[i - 1];
                        i += 1;
                        j += 1;
                    }
                } else {
                    let n = if val == 18 {
                        self.take(3)? + 3
                    } else {
                        self.take(7)? + 11
                    };
                    let mut j = 0;
                    while j < n && i < HUFFMAN_TABLE_SIZE {
                        self.lengthtable[i] = 0;
                        i += 1;
                        j += 1;
                    }
                }
            }

            let t = &self.lengthtable;
            self.maincode = HuffmanCode::create(&t[..MAINCODE_SIZE], MAX_SYMBOL_LENGTH)?;
            let t = &t[MAINCODE_SIZE..];
            self.offsetcode = HuffmanCode::create(&t[..OFFSETCODE_SIZE], MAX_SYMBOL_LENGTH)?;
            let t = &t[OFFSETCODE_SIZE..];
            self.lowoffsetcode = HuffmanCode::create(&t[..LOWOFFSETCODE_SIZE], MAX_SYMBOL_LENGTH)?;
            let t = &t[LOWOFFSETCODE_SIZE..];
            self.lengthcode = HuffmanCode::create(&t[..LENGTHCODE_SIZE], MAX_SYMBOL_LENGTH)?;
        }

        if self.dictionary_size == 0
            || self.lzss.window.is_empty()
            || (self.lzss.mask as u64 + 1) < u64::from(self.dictionary_size)
        {
            // Seems as though dictionary sizes are not used. Even so, minimize memory usage as
            // much as possible.
            let new_size = if self.unp_size >= u64::from(DICTIONARY_MAX_SIZE) {
                DICTIONARY_MAX_SIZE
            } else {
                rar_fls(self.unp_size as u32) << 1
            };
            if new_size == 0 {
                return Err(Error::Corrupt("zero window size is invalid"));
            }
            let ppmd = self.ppmd.as_ref().map_or(0, |m| u64::from(m.size()));
            if u64::from(new_size) + ppmd > self.max_memory {
                return Err(Error::Limit(LimitKind::Memory));
            }
            self.lzss.window = vec![0u8; new_size as usize];
            self.dictionary_size = new_size;
            self.lzss.mask = new_size as usize - 1;
        }

        self.start_new_table = false;
        Ok(())
    }

    pub(crate) fn expand(&mut self, end: &mut u64) -> Result<()> {
        if self.filters.filterstart < *end {
            *end = self.filters.filterstart;
        }
        loop {
            if self.lzss.position >= *end {
                return Ok(());
            }
            if self.is_ppmd_block {
                *end = self.lzss.position;
                return Ok(());
            }

            let symbol = Self::read_code(&mut self.maincode, &mut self.br)?;
            let (offs, len): (u32, u32);
            if symbol < 256 {
                self.lzss.emit_literal(symbol as u8);
                continue;
            } else if symbol == 256 {
                let newfile = self.take(1)? == 0;
                if newfile {
                    self.start_new_table = self.take(1)? != 0;
                    *end = self.lzss.position;
                    return Ok(());
                }
                self.parse_codes()?;
                continue;
            } else if symbol == 257 {
                self.read_filter(end)?;
                continue;
            } else if symbol == 258 {
                if self.lastlength == 0 {
                    continue;
                }
                offs = self.lastoffset;
                len = self.lastlength;
            } else if symbol <= 262 {
                let offsindex = (symbol - 259) as usize;
                offs = self.oldoffset[offsindex];
                let lensymbol = Self::read_code(&mut self.lengthcode, &mut self.br)? as usize;
                if lensymbol >= LENGTHBASES.len() {
                    return Err(Error::Corrupt("bad RAR file data"));
                }
                let mut l = u32::from(LENGTHBASES[lensymbol]) + 2;
                let lb = u32::from(LENGTHBITS[lensymbol]);
                if lb > 0 {
                    l += self.take(lb)?;
                }
                len = l;
                for i in (1..=offsindex).rev() {
                    self.oldoffset[i] = self.oldoffset[i - 1];
                }
                self.oldoffset[0] = offs;
            } else if symbol <= 270 {
                let k = (symbol - 263) as usize;
                let mut o = u32::from(SHORTBASES[k]) + 1;
                let sb = u32::from(SHORTBITS[k]);
                if sb > 0 {
                    o += self.take(sb)?;
                }
                offs = o;
                len = 2;
                for i in (1..=3).rev() {
                    self.oldoffset[i] = self.oldoffset[i - 1];
                }
                self.oldoffset[0] = offs;
            } else {
                let k = (symbol - 271) as usize;
                if k >= LENGTHBASES.len() {
                    return Err(Error::Corrupt("bad RAR file data"));
                }
                let mut l = u32::from(LENGTHBASES[k]) + 3;
                let lb = u32::from(LENGTHBITS[k]);
                if lb > 0 {
                    l += self.take(lb)?;
                }
                let offssymbol = Self::read_code(&mut self.offsetcode, &mut self.br)? as usize;
                if offssymbol >= OFFSETBASES.len() {
                    return Err(Error::Corrupt("bad RAR file data"));
                }
                let mut o = OFFSETBASES[offssymbol] + 1;
                let ob = u32::from(OFFSETBITS[offssymbol]);
                if ob > 0 {
                    if offssymbol > 9 {
                        if ob > 4 {
                            o += self.take(ob - 4)? << 4;
                        }
                        if self.numlowoffsetrepeats > 0 {
                            self.numlowoffsetrepeats -= 1;
                            o += self.lastlowoffset;
                        } else {
                            let low = Self::read_code(&mut self.lowoffsetcode, &mut self.br)?;
                            if low == 16 {
                                self.numlowoffsetrepeats = 15;
                                o += self.lastlowoffset;
                            } else {
                                o += low;
                                self.lastlowoffset = low;
                            }
                        }
                    } else {
                        o += self.take(ob)?;
                    }
                }
                if o >= 0x40000 {
                    l += 1;
                }
                if o >= 0x2000 {
                    l += 1;
                }
                offs = o;
                len = l;
                for i in (1..=3).rev() {
                    self.oldoffset[i] = self.oldoffset[i - 1];
                }
                self.oldoffset[0] = offs;
            }
            self.lastoffset = offs;
            self.lastlength = len;
            self.lzss.emit_match(offs, len);
        }
    }

    fn read_filter(&mut self, end: &mut u64) -> Result<()> {
        let flags = self.take(8)? as u8;
        let mut length = u32::from(flags & 0x07) + 1;
        if length == 7 {
            length = self.take(8)? + 7;
        } else if length == 8 {
            length = self.take(8)? << 8;
            length |= self.take(8)?;
        }
        let mut code = vec![0u8; length as usize];
        for b in &mut code {
            *b = self.take(8)? as u8;
        }
        let position = self.lzss.position;
        let window_size = self.lzss.size() as u32;
        self.filters
            .parse_filter(&code, flags, position, self.dictionary_size, window_size)?;
        if self.filters.filterstart < *end {
            *end = self.filters.filterstart;
        }
        Ok(())
    }

    fn run_filters(&mut self) -> Result<()> {
        let Some((id, blocklength)) = self.filters.front() else {
            return Err(Error::Corrupt("bad RAR file data"));
        };
        let start = self.filters.filterstart;
        let end = start
            .checked_add(u64::from(blocklength))
            .ok_or(Error::Corrupt("bad RAR file data"))?;
        self.filters.filterstart = u64::MAX;
        let mut tend = end;
        self.expand(&mut tend)?;
        // Check if the filter stack was modified in expand().
        if self.filters.front().map(|f| f.0) != Some(id) {
            return Err(Error::Corrupt("bad RAR file data"));
        }
        if tend != end {
            return Err(Error::Corrupt(
                "bad RAR file data: filter block was not fully decompressed",
            ));
        }
        self.filters.run(&self.lzss, start, end, self.offset)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fls_and_window_sizes() {
        assert_eq!(rar_fls(0), 0);
        assert_eq!(rar_fls(1), 1);
        assert_eq!(rar_fls(20), 16);
        assert_eq!(rar_fls(0x8000_0001), 0x8000_0000);
    }

    #[test]
    fn overlapping_and_wrapping_matches() {
        let mut l = Lzss {
            window: vec![0; 16],
            mask: 15,
            position: 0,
        };
        for b in b"abc" {
            l.emit_literal(*b);
        }
        // A run longer than its distance repeats the pattern.
        l.emit_match(3, 9);
        assert_eq!(&l.window[..12], b"abcabcabcabc");
        // Wrap around the end of the ring.
        l.emit_match(12, 8);
        assert_eq!(l.position, 20);
        let mut out = [0u8; 8];
        l.copy_out(&mut out, 12, 8).unwrap();
        assert_eq!(&out, b"abcabcab");
        assert!(l.copy_out(&mut [0u8; 32], 0, 17).is_err());
    }
}
