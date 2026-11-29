// Ported from libarchive's archive_read_support_format_rar5.c (libarchive 3.8.11): the
// decompression functions (init_unpack, create_decode_tables, decode_number, parse_tables,
// parse_block_header, parse_filter_data, parse_filter, decode_code_length, copy_string,
// do_uncompress_block, process_block, apply_filters, run_filter, the delta, E8/E9 and ARM
// filters, push_data and do_uncompress_file).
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

//! The RAR 5 decoder: LZSS over a window of up to 4 GiB, Huffman tables per block, and the
//! delta, x86 and ARM filters.

pub(crate) mod header;

use std::collections::VecDeque;
use std::io::Read;

use crate::archive::Sink;
use crate::{Error, LimitKind, Limits, Result, Unsupported};

const HUFF_BC: usize = 20;
const HUFF_NC: usize = 306;
const HUFF_DC: usize = 64;
const HUFF_LDC: usize = 16;
const HUFF_RC: usize = 44;
const HUFF_TABLE_SIZE: usize = HUFF_NC + HUFF_DC + HUFF_RC + HUFF_LDC;

/// Most filters waiting at once (libarchive's circular deque holds 8192).
const MAX_FILTERS: usize = 8192;
/// The largest filter block.
const MAX_FILTER_BLOCK: u32 = 0x40_0000;
/// The largest window this reader allocates: version 0's largest dictionary.
const MAX_WINDOW: u64 = 4 << 30;
/// Room past the end of a block for the bit reader's look-ahead.
const BLOCK_PADDING: usize = 8;

#[derive(Clone, Copy, PartialEq, Eq)]
enum FilterType {
    Delta = 0,
    E8 = 1,
    E8E9 = 2,
    Arm = 3,
}

struct FilterInfo {
    kind: FilterType,
    channels: u32,
    block_start: u64,
    block_length: u32,
}

/// A Huffman decode table with a quick lookup of the first 10 (literals) or 7 bits.
#[derive(Clone)]
pub(crate) struct DecodeTable {
    size: u32,
    decode_len: [i32; 16],
    decode_pos: [u32; 16],
    quick_bits: u32,
    quick_len: [u8; 1 << 10],
    quick_num: [u16; 1 << 10],
    decode_num: [u16; 306],
}

impl DecodeTable {
    /// The zeroed table libarchive starts from.
    pub(crate) fn zeroed() -> Self {
        Self {
            size: 0,
            decode_len: [0; 16],
            decode_pos: [0; 16],
            quick_bits: 0,
            quick_len: [0; 1 << 10],
            quick_num: [0; 1 << 10],
            decode_num: [0; 306],
        }
    }

    /// create_decode_tables. `false` when the code lengths over-subscribe the code space.
    pub(crate) fn create(&mut self, bit_length: &[u8]) -> bool {
        let size = bit_length.len();
        let mut lc = [0i32; 16];
        self.decode_num = [0; 306];
        self.size = size as u32;
        self.quick_bits = if size == HUFF_NC { 10 } else { 7 };
        for &b in bit_length {
            lc[usize::from(b & 15)] += 1;
        }
        lc[0] = 0;
        self.decode_pos[0] = 0;
        self.decode_len[0] = 0;
        let mut upper_limit: i32 = 0;
        for i in 1..16 {
            upper_limit += lc[i];
            self.decode_len[i] = upper_limit << (16 - i);
            self.decode_pos[i] = self.decode_pos[i - 1] + lc[i - 1] as u32;
            upper_limit <<= 1;
        }
        // An over-subscribed code cannot produce a valid decode table.
        if upper_limit > 65536 {
            return false;
        }
        let mut pos_clone = self.decode_pos;
        for (i, &b) in bit_length.iter().enumerate() {
            let clen = usize::from(b & 15);
            if clen > 0 {
                let last_pos = pos_clone[clen] as usize;
                if let Some(d) = self.decode_num.get_mut(last_pos) {
                    *d = i as u16;
                }
                pos_clone[clen] += 1;
            }
        }
        let quick_data_size = 1usize << self.quick_bits;
        let mut cur_len = 1usize;
        for code in 0..quick_data_size {
            let bit_field = (code << (16 - self.quick_bits)) as i32;
            while cur_len < 16 && bit_field >= self.decode_len[cur_len] {
                cur_len += 1;
            }
            self.quick_len[code] = cur_len as u8;
            let dist = (bit_field - self.decode_len[cur_len - 1]) >> (16 - cur_len);
            let pos = i64::from(self.decode_pos[cur_len & 15]) + i64::from(dist);
            self.quick_num[code] = if cur_len < 16 && pos >= 0 && pos < size as i64 {
                self.decode_num[pos as usize]
            } else {
                0
            };
        }
        true
    }
}

/// The block being decoded and the bit position in it.
struct Block {
    buf: Vec<u8>,
    size: usize,
    in_addr: usize,
    bit_addr: u32,
    flags: u8,
}

impl Block {
    fn read_bits_32(&self) -> Result<u32> {
        if self.in_addr >= self.size {
            return Err(Error::Corrupt(
                "premature end of stream during extraction of data",
            ));
        }
        let p = &self.buf[self.in_addr..self.in_addr + 5];
        let bits = u32::from_be_bytes([p[0], p[1], p[2], p[3]]) << self.bit_addr;
        Ok(bits | (u32::from(p[4]) >> (8 - self.bit_addr)))
    }

    fn read_bits_16(&self) -> Result<u16> {
        if self.in_addr >= self.size {
            return Err(Error::Corrupt(
                "premature end of stream during extraction of data",
            ));
        }
        let p = &self.buf[self.in_addr..self.in_addr + 3];
        let bits =
            (u32::from(p[0]) << 16 | u32::from(p[1]) << 8 | u32::from(p[2])) >> (8 - self.bit_addr);
        Ok((bits & 0xffff) as u16)
    }

    fn skip_bits(&mut self, bits: u32) {
        let new_bits = self.bit_addr + bits;
        self.in_addr += (new_bits >> 3) as usize;
        self.bit_addr = new_bits & 7;
    }

    /// Reads and consumes `n` bits, 1 to 16.
    fn read_consume_bits(&mut self, n: u32) -> Result<u32> {
        let v = u32::from(self.read_bits_16()?);
        self.skip_bits(n);
        Ok(v >> (16 - n))
    }

    fn decode_number(&mut self, table: &DecodeTable) -> Result<u16> {
        let bitfield = self.read_bits_16()? & 0xfffe;
        let qb = table.quick_bits as usize;
        if i32::from(bitfield) < table.decode_len[qb] {
            let code = usize::from(bitfield >> (16 - table.quick_bits));
            self.skip_bits(u32::from(table.quick_len[code]));
            return Ok(table.quick_num[code]);
        }
        let mut bits = 15usize;
        for i in qb + 1..15 {
            if i32::from(bitfield) < table.decode_len[i] {
                bits = i;
                break;
            }
        }
        self.skip_bits(bits as u32);
        let dist = (i32::from(bitfield) - table.decode_len[bits - 1]) >> (16 - bits);
        let mut pos = i64::from(table.decode_pos[bits]) + i64::from(dist);
        if pos < 0 || pos >= i64::from(table.size) {
            pos = 0;
        }
        Ok(table.decode_num.get(pos as usize).copied().unwrap_or(0))
    }

    /// The bits of the block are used up.
    fn finished(&self) -> bool {
        let bit_size = 1 + u32::from(self.flags & 7);
        self.size == 0
            || self.in_addr > self.size - 1
            || (self.in_addr == self.size - 1 && self.bit_addr >= bit_size)
    }
}

/// What one round of the decoder did.
enum Step {
    /// Made progress; call again.
    Again,
    /// The last block produced no more data.
    Eof,
}

/// The RAR 5 decoder: its window, tables and distance cache last across the files of a solid
/// stream.
pub(crate) struct Decoder {
    window: Vec<u8>,
    window_size: u64,
    mask: u64,
    solid_offset: u64,
    write_ptr: u64,
    last_write_ptr: u64,
    unpacked_size: u64,
    filters: VecDeque<FilterInfo>,
    last_block_start: u64,
    last_block_length: u64,
    dist_cache: [u64; 4],
    last_len: u32,
    bd: Box<DecodeTable>,
    ld: Box<DecodeTable>,
    dd: Box<DecodeTable>,
    ldd: Box<DecodeTable>,
    rd: Box<DecodeTable>,
    block: Block,
    block_parsing_finished: bool,
    all_filters_applied: bool,
    filtered: Vec<u8>,
}

impl Decoder {
    /// A decoder with a zeroed window of `window_size` bytes (a power of two from 128 KiB).
    pub(crate) fn new(window_size: u64, limits: &Limits) -> Result<Self> {
        if window_size > MAX_WINDOW {
            return Err(Error::Unsupported(Unsupported::Dictionary));
        }
        if window_size == 0 || !window_size.is_power_of_two() {
            return Err(Error::Corrupt(
                "invalid window size declaration in this file",
            ));
        }
        if window_size + u64::from(MAX_FILTER_BLOCK) > limits.max_memory {
            return Err(Error::Limit(LimitKind::Memory));
        }
        let size = usize::try_from(window_size).map_err(|_| Error::Limit(LimitKind::Memory))?;
        let mut window = Vec::new();
        window
            .try_reserve_exact(size)
            .map_err(|_| Error::Limit(LimitKind::Memory))?;
        window.resize(size, 0);
        Ok(Self {
            window,
            window_size,
            mask: window_size - 1,
            solid_offset: 0,
            write_ptr: 0,
            last_write_ptr: 0,
            unpacked_size: 0,
            filters: VecDeque::new(),
            last_block_start: 0,
            last_block_length: 0,
            dist_cache: [0; 4],
            last_len: 0,
            bd: Box::new(DecodeTable::zeroed()),
            ld: Box::new(DecodeTable::zeroed()),
            dd: Box::new(DecodeTable::zeroed()),
            ldd: Box::new(DecodeTable::zeroed()),
            rd: Box::new(DecodeTable::zeroed()),
            block: Block {
                buf: Vec::new(),
                size: 0,
                in_addr: 0,
                bit_addr: 0,
                flags: 0,
            },
            block_parsing_finished: true,
            all_filters_applied: true,
            filtered: Vec::new(),
        })
    }

    /// Decodes one file of `unpacked_size` bytes. `solid` continues the stream of the file this
    /// decoder decoded before; otherwise the decoder must be new.
    pub(crate) fn decode_file(
        &mut self,
        input: &mut crate::packed::Packed<'_, impl Read + std::io::Seek>,
        unpacked_size: u64,
        window_size: u64,
        solid: bool,
        sink: &mut Sink<'_>,
    ) -> Result<()> {
        if window_size > self.window_size {
            return Err(Error::Corrupt(
                "window size for this solid file doesn't match the previous one",
            ));
        }
        // reset_file_context
        if solid {
            self.solid_offset = self.solid_offset.wrapping_add(self.write_ptr);
        } else {
            self.solid_offset = 0;
        }
        self.write_ptr = 0;
        self.last_write_ptr = 0;
        self.filters.clear();
        self.last_block_start = 0;
        self.last_block_length = 0;
        self.unpacked_size = unpacked_size;
        self.block_parsing_finished = true;
        self.all_filters_applied = true;

        let mut stalls = 0;
        loop {
            if self.last_write_ptr == self.unpacked_size
                && input.remaining() == 0
                && self.block_parsing_finished
            {
                return Ok(());
            }
            let before = (
                self.last_write_ptr,
                self.write_ptr,
                input.remaining(),
                self.block.in_addr,
                self.block.bit_addr,
                self.filters.len(),
            );
            match self.do_uncompress_file(input, sink)? {
                Step::Eof => return Ok(()),
                Step::Again => {}
            }
            let after = (
                self.last_write_ptr,
                self.write_ptr,
                input.remaining(),
                self.block.in_addr,
                self.block.bit_addr,
                self.filters.len(),
            );
            if before == after {
                stalls += 1;
                if stalls > 2 {
                    return Err(Error::Corrupt("decoder made no progress"));
                }
            } else {
                stalls = 0;
            }
        }
    }

    fn do_uncompress_file(
        &mut self,
        input: &mut crate::packed::Packed<'_, impl Read + std::io::Seek>,
        sink: &mut Sink<'_>,
    ) -> Result<Step> {
        if self.all_filters_applied {
            // The loop runs again only when a block made no data (a block of filter
            // definitions only, common in big files).
            loop {
                self.process_block(input)?;
                if self.last_write_ptr == self.write_ptr {
                    if self.block.flags >> 6 & 1 != 0 && self.block_parsing_finished {
                        return Ok(Step::Eof);
                    }
                    if input.remaining() == 0 && self.block_parsing_finished {
                        break;
                    }
                    continue;
                }
                break;
            }
        }

        // Try to run filters. If none can run yet, too little data has been made.
        if self.apply_filters(sink)? {
            return Ok(Step::Again);
        }

        let max_end_pos = match self.filters.front() {
            Some(flt) => flt.block_start.min(self.write_ptr),
            None => self.write_ptr,
        };
        if max_end_pos > self.last_write_ptr {
            // Write out the data before the first filter.
            self.push_window_data(self.last_write_ptr, max_end_pos, sink)?;
        }
        Ok(Step::Again)
    }

    fn process_block(
        &mut self,
        input: &mut crate::packed::Packed<'_, impl Read + std::io::Seek>,
    ) -> Result<()> {
        if self.block_parsing_finished {
            if input.remaining() < 3 {
                return Err(Error::Truncated);
            }
            let mut hdr = [0u8; 2];
            input.read_exact(&mut hdr)?;
            let flags = hdr[0];
            let byte_count = (flags >> 3) & 7;
            if byte_count > 2 {
                return Err(Error::Corrupt("unsupported block header size"));
            }
            let mut sz = [0u8; 3];
            let n = usize::from(byte_count) + 1;
            if input.remaining() < n as u64 {
                return Err(Error::Truncated);
            }
            input.read_exact(&mut sz[..n])?;
            let block_size = u32::from_le_bytes([sz[0], sz[1], sz[2], 0]);
            // Verify the block header checksum. 0x5A is a magic value.
            let cksum = 0x5A ^ flags ^ sz[0] ^ sz[1] ^ sz[2];
            if cksum != hdr[1] {
                return Err(Error::Corrupt("block checksum error"));
            }
            let block_size = block_size as usize;
            if block_size as u64 > input.remaining() {
                // In a volume set the block continues in the next volume, which is part of the
                // same packed stream here; past the stream's end the archive is truncated.
                return Err(Error::Truncated);
            }
            self.block.buf.clear();
            self.block.buf.resize(block_size + BLOCK_PADDING, 0);
            input.read_exact(&mut self.block.buf[..block_size])?;
            self.block.size = block_size;
            self.block.in_addr = 0;
            self.block.bit_addr = 0;
            self.block.flags = flags;
            self.block_parsing_finished = false;
            if flags >> 7 & 1 != 0 {
                self.parse_tables()?;
            }
        }
        self.do_uncompress_block()
    }

    fn parse_tables(&mut self) -> Result<()> {
        const ESCAPE: u8 = 15;
        let b = &mut self.block;
        let mut bit_length = [0u8; HUFF_BC];
        let mut table = [0u8; HUFF_TABLE_SIZE];
        let mut nibble_mask: u8 = 0xF0;
        let mut nibble_shift: u32 = 4;
        let (mut w, mut i) = (0usize, 0usize);
        // The bit lengths of the table of tables are stored as nibbles with a zero-run escape.
        while w < HUFF_BC {
            if i >= b.size {
                return Err(Error::Corrupt("truncated data in huffman tables"));
            }
            let mut value = (b.buf[i] & nibble_mask) >> nibble_shift;
            if nibble_mask == 0x0F {
                i += 1;
            }
            nibble_mask ^= 0xFF;
            nibble_shift ^= 4;
            if value == ESCAPE {
                value = (b.buf[i] & nibble_mask) >> nibble_shift;
                if nibble_mask == 0x0F {
                    i += 1;
                }
                nibble_mask ^= 0xFF;
                nibble_shift ^= 4;
                if value == 0 {
                    bit_length[w] = ESCAPE;
                    w += 1;
                } else {
                    let mut k = 0;
                    while k < usize::from(value) + 2 && w < HUFF_BC {
                        bit_length[w] = 0;
                        w += 1;
                        k += 1;
                    }
                }
            } else {
                bit_length[w] = value;
                w += 1;
            }
        }
        b.in_addr = i;
        b.bit_addr = nibble_shift ^ 4;

        if !self.bd.create(&bit_length) {
            return Err(Error::Corrupt("decoding huffman tables failed"));
        }
        let mut i = 0;
        while i < HUFF_TABLE_SIZE {
            let num = b.decode_number(&self.bd)?;
            if num < 16 {
                table[i] = num as u8;
                i += 1;
            } else if num < 18 {
                let mut n = b.read_bits_16()?;
                if num == 16 {
                    n = (n >> 13) + 3;
                    b.skip_bits(3);
                } else {
                    n = (n >> 9) + 11;
                    b.skip_bits(7);
                }
                if i == 0 {
                    return Err(Error::Corrupt(
                        "unexpected error when decoding huffman tables",
                    ));
                }
                while n > 0 && i < HUFF_TABLE_SIZE {
                    table[i] = table[i - 1];
                    i += 1;
                    n -= 1;
                }
            } else {
                let mut n = b.read_bits_16()?;
                if num == 18 {
                    n = (n >> 13) + 3;
                    b.skip_bits(3);
                } else {
                    n = (n >> 9) + 11;
                    b.skip_bits(7);
                }
                while n > 0 && i < HUFF_TABLE_SIZE {
                    table[i] = 0;
                    i += 1;
                    n -= 1;
                }
            }
        }
        let (ld, rest) = table.split_at(HUFF_NC);
        let (dd, rest) = rest.split_at(HUFF_DC);
        let (ldd, rd) = rest.split_at(HUFF_LDC);
        if !self.ld.create(ld) {
            return Err(Error::Corrupt("failed to create literal table"));
        }
        if !self.dd.create(dd) {
            return Err(Error::Corrupt("failed to create distance table"));
        }
        if !self.ldd.create(ldd) {
            return Err(Error::Corrupt(
                "failed to create lower bits of distances table",
            ));
        }
        if !self.rd.create(rd) {
            return Err(Error::Corrupt("failed to create repeating distances table"));
        }
        Ok(())
    }

    fn parse_filter_data(&mut self) -> Result<u32> {
        let bytes = self.block.read_consume_bits(2)? + 1;
        let mut data = 0u32;
        for i in 0..bytes {
            let byte = u32::from(self.block.read_bits_16()?);
            data = data.wrapping_add((byte >> 8) << (i * 8));
            self.block.skip_bits(8);
        }
        Ok(data)
    }

    fn parse_filter(&mut self) -> Result<()> {
        let block_start = self.parse_filter_data()?;
        let block_length = self.parse_filter_data()?;
        let filter_type = self.block.read_bits_16()? >> 13;
        self.block.skip_bits(3);

        let start = u64::from(block_start) + self.write_ptr;
        let valid_start = self.last_block_start == 0
            || self.last_block_length == 0
            || start >= self.last_block_start + self.last_block_length;
        if !(4..=MAX_FILTER_BLOCK).contains(&block_length)
            || !valid_start
            || u64::from(block_length) > self.window_size >> 1
        {
            return Err(Error::Corrupt("invalid filter encountered"));
        }
        if self.filters.len() >= MAX_FILTERS {
            return Err(Error::Corrupt("too many filters"));
        }
        let kind = match filter_type {
            0 => FilterType::Delta,
            1 => FilterType::E8,
            2 => FilterType::E8E9,
            3 => FilterType::Arm,
            t => return Err(Error::Unsupported(Unsupported::Filter(t as u8))),
        };
        self.last_block_start = start;
        self.last_block_length = u64::from(block_length);
        let channels = if kind == FilterType::Delta {
            self.block.read_consume_bits(5)? + 1
        } else {
            0
        };
        self.filters.push_back(FilterInfo {
            kind,
            channels,
            block_start: start,
            block_length,
        });
        Ok(())
    }

    fn decode_code_length(&mut self, code: u16) -> Result<u32> {
        let code = u32::from(code);
        let (lbits, mut length) = if code < 8 {
            (0, 2 + code)
        } else {
            let lbits = code / 4 - 1;
            (lbits, 2 + ((4 | (code & 3)) << lbits))
        };
        if lbits > 0 {
            length += self.block.read_consume_bits(lbits)?;
        }
        Ok(length)
    }

    fn copy_string(&mut self, len: u32, dist: u64) -> Result<()> {
        let len64 = u64::from(len);
        if self.write_ptr > self.unpacked_size || len64 > self.unpacked_size - self.write_ptr {
            return Err(Error::Corrupt("uncompressed data exceeds declared size"));
        }
        let mask = self.mask;
        let wp = self.write_ptr.wrapping_add(self.solid_offset);
        let w = (wp & mask) as usize;
        let r = (wp.wrapping_sub(dist) & mask) as usize;
        let n = len as usize;
        let size = self.window.len();
        if w + n <= size && r + n <= size {
            if dist >= len64 && (r + n <= w || w + n <= r) {
                self.window.copy_within(r..r + n, w);
            } else {
                for k in 0..n {
                    self.window[w + k] = self.window[r + k];
                }
            }
        } else {
            for k in 0..len64 {
                let wi = (wp.wrapping_add(k) & mask) as usize;
                let ri = (wp.wrapping_add(k).wrapping_sub(dist) & mask) as usize;
                self.window[wi] = self.window[ri];
            }
        }
        self.write_ptr += len64;
        Ok(())
    }

    fn do_uncompress_block(&mut self) -> Result<()> {
        loop {
            // Don't grow the data by more than half of the window at a time.
            if self.write_ptr - self.last_write_ptr > self.window_size >> 1 {
                break;
            }
            if self.block.finished() {
                self.block_parsing_finished = true;
                break;
            }
            let num = self.block.decode_number(&self.ld)?;
            if num < 256 {
                // A literal write emits one byte; copy_string checks longer runs.
                if self.write_ptr >= self.unpacked_size {
                    return Err(Error::Corrupt("uncompressed data exceeds declared size"));
                }
                let idx = (self.solid_offset.wrapping_add(self.write_ptr) & self.mask) as usize;
                self.window[idx] = num as u8;
                self.write_ptr += 1;
            } else if num >= 262 {
                let mut len = self.decode_code_length(num - 262)?;
                let dist_slot = self.block.decode_number(&self.dd)?;
                let mut dist: u64 = 1;
                let dbits: u32;
                if dist_slot < 4 {
                    dbits = 0;
                    dist += u64::from(dist_slot);
                } else {
                    dbits = u32::from(dist_slot) / 2 - 1;
                    dist += u64::from(2 | (dist_slot & 1)) << dbits;
                }
                if dbits > 0 {
                    if dbits >= 4 {
                        if dbits > 4 {
                            let add = self.block.read_bits_32()?;
                            self.block.skip_bits(dbits - 4);
                            dist += u64::from((add >> (36 - dbits)) << 4);
                        }
                        let low_dist = self.block.decode_number(&self.ldd)?;
                        dist += u64::from(low_dist);
                    } else {
                        dist += u64::from(self.block.read_consume_bits(dbits)?);
                    }
                }
                if dist > 0x100 {
                    len += 1;
                    if dist > 0x2000 {
                        len += 1;
                        if dist > 0x40000 {
                            len += 1;
                        }
                    }
                }
                self.dist_cache = [
                    dist,
                    self.dist_cache[0],
                    self.dist_cache[1],
                    self.dist_cache[2],
                ];
                self.last_len = len;
                self.copy_string(len, dist)?;
            } else if num == 256 {
                self.parse_filter()?;
            } else if num == 257 {
                if self.last_len != 0 {
                    self.copy_string(self.last_len, self.dist_cache[0])?;
                }
            } else {
                let idx = usize::from(num - 258);
                let dist = self.dist_cache[idx];
                for i in (1..=idx).rev() {
                    self.dist_cache[i] = self.dist_cache[i - 1];
                }
                self.dist_cache[0] = dist;
                let len_slot = self.block.decode_number(&self.rd)?;
                let len = self.decode_code_length(len_slot)?;
                self.last_len = len;
                self.copy_string(len, dist)?;
            }
        }
        Ok(())
    }

    /// Writes window bytes `[begin, end)` (file positions) to `sink` (push_window_data).
    fn push_window_data(&mut self, begin: u64, end: u64, sink: &mut Sink<'_>) -> Result<()> {
        let len = end - begin;
        if len > self.window_size {
            return Err(Error::Corrupt("unpacked data larger than the window"));
        }
        let start = (self.solid_offset.wrapping_add(begin) & self.mask) as usize;
        let len = len as usize;
        let first = len.min(self.window.len() - start);
        sink.put(&self.window[start..start + first])?;
        sink.put(&self.window[..len - first])?;
        self.last_write_ptr = end;
        Ok(())
    }

    /// apply_filters: `true` when a filter ran or data before it was written out.
    fn apply_filters(&mut self, sink: &mut Sink<'_>) -> Result<bool> {
        self.all_filters_applied = false;
        if let Some(flt) = self.filters.front() {
            let (start, length) = (flt.block_start, u64::from(flt.block_length));
            // The data must be fully unpacked before the filter can run.
            if self.write_ptr > start && self.write_ptr >= start + length {
                if start < self.last_write_ptr {
                    return Err(Error::Corrupt("filter starts before written data"));
                }
                if self.last_write_ptr == start {
                    self.run_filter(sink)?;
                    self.filters.pop_front();
                } else {
                    // Write out the data right before the filter first.
                    self.push_window_data(self.last_write_ptr, start, sink)?;
                }
                return Ok(true);
            }
        }
        self.all_filters_applied = true;
        Ok(false)
    }

    fn window_byte(&self, pos: u64) -> u8 {
        self.window[(pos & self.mask) as usize]
    }

    fn read_filter_data(&self, pos: u64) -> u32 {
        u32::from_le_bytes([
            self.window_byte(pos),
            self.window_byte(pos + 1),
            self.window_byte(pos + 2),
            self.window_byte(pos + 3),
        ])
    }

    fn run_filter(&mut self, sink: &mut Sink<'_>) -> Result<()> {
        let Some(flt) = self.filters.front() else {
            return Err(Error::Corrupt("can't read first filter"));
        };
        let (kind, channels, block_start) = (flt.kind, flt.channels, flt.block_start);
        let len = flt.block_length as usize;
        let base = self.solid_offset.wrapping_add(block_start);
        let mut out = std::mem::take(&mut self.filtered);
        out.clear();
        out.resize(len, 0);
        match kind {
            FilterType::Delta => {
                let mut src_pos = 0u64;
                for i in 0..channels as usize {
                    let mut prev_byte = 0u8;
                    let mut dest_pos = i;
                    while dest_pos < len {
                        let byte = self.window_byte(base.wrapping_add(src_pos));
                        prev_byte = prev_byte.wrapping_sub(byte);
                        out[dest_pos] = prev_byte;
                        src_pos += 1;
                        dest_pos += channels as usize;
                    }
                }
            }
            FilterType::E8 | FilterType::E8E9 => {
                const FILE_SIZE: u32 = 0x100_0000;
                let extended = kind == FilterType::E8E9;
                for (k, o) in out.iter_mut().enumerate() {
                    *o = self.window_byte(base.wrapping_add(k as u64));
                }
                let mut i = 0usize;
                while i + 4 < len {
                    let b = self.window_byte(base.wrapping_add(i as u64));
                    i += 1;
                    // 0xE8 is x86's call, 0xE9 its unconditional jump, each with a relative
                    // 32-bit address.
                    if b == 0xE8 || (extended && b == 0xE9) {
                        let offset = ((i as u64 + block_start) % u64::from(FILE_SIZE)) as u32;
                        let addr = self.read_filter_data(base.wrapping_add(i as u64));
                        if addr & 0x8000_0000 != 0 {
                            if addr.wrapping_add(offset) & 0x8000_0000 == 0 {
                                out[i..i + 4]
                                    .copy_from_slice(&addr.wrapping_add(FILE_SIZE).to_le_bytes());
                            }
                        } else if addr.wrapping_sub(FILE_SIZE) & 0x8000_0000 != 0 {
                            out[i..i + 4].copy_from_slice(&addr.wrapping_sub(offset).to_le_bytes());
                        }
                        i += 4;
                    }
                }
            }
            FilterType::Arm => {
                for (k, o) in out.iter_mut().enumerate() {
                    *o = self.window_byte(base.wrapping_add(k as u64));
                }
                let mut i = 0usize;
                while i + 3 < len {
                    // 0xEB is ARM's BL (branch and link) instruction.
                    if self.window_byte(base.wrapping_add(i as u64 + 3)) == 0xEB {
                        let mut offset =
                            self.read_filter_data(base.wrapping_add(i as u64)) & 0x00ff_ffff;
                        offset = offset.wrapping_sub(((i as u64 + block_start) / 4) as u32);
                        offset = (offset & 0x00ff_ffff) | 0xeb00_0000;
                        out[i..i + 4].copy_from_slice(&offset.to_le_bytes());
                    }
                    i += 4;
                }
            }
        }
        let r = sink.put(&out);
        self.filtered = out;
        r?;
        self.last_write_ptr += len as u64;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_table_from_lengths() {
        // Lengths A=2 B=1 C=3 D=3 give B=0, A=10, C=110, D=111.
        let mut t = DecodeTable::zeroed();
        assert!(t.create(&[2, 1, 3, 3]));
        let bits = [0b0101_1011u8, 0b1000_0000, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut b = Block {
            buf: bits.to_vec(),
            size: 2,
            in_addr: 0,
            bit_addr: 0,
            flags: 0,
        };
        let got: Vec<u16> = (0..4).map(|_| b.decode_number(&t).unwrap()).collect();
        assert_eq!(got, [1, 0, 2, 3]);
        // Over-subscribed lengths are refused.
        assert!(!DecodeTable::zeroed().create(&[1, 1, 1]));
    }

    #[test]
    fn long_codes_use_the_slow_path() {
        // 16 symbols of length 4 except two of length 12 and 13 at the end: codes longer than
        // the 7 quick bits of a non-literal table.
        let mut lengths = vec![4u8; 15];
        lengths.extend_from_slice(&[5, 5]);
        let mut t = DecodeTable::zeroed();
        assert!(t.create(&lengths));
        // Symbol 15 is 11110, symbol 16 is 11111.
        let bits = [0b1111_0111u8, 0b1100_0000, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut b = Block {
            buf: bits.to_vec(),
            size: 2,
            in_addr: 0,
            bit_addr: 0,
            flags: 0,
        };
        assert_eq!(b.decode_number(&t).unwrap(), 15);
        assert_eq!(b.decode_number(&t).unwrap(), 16);
    }

    #[test]
    fn bit_reads_and_block_end() {
        let mut b = Block {
            buf: vec![0xA5, 0x0F, 0xF0, 0x81, 0x7E, 0, 0, 0, 0, 0],
            size: 2,
            in_addr: 0,
            bit_addr: 0,
            flags: 7,
        };
        assert_eq!(b.read_consume_bits(4).unwrap(), 0xA);
        assert_eq!(b.read_consume_bits(8).unwrap(), 0x50);
        assert_eq!(b.read_bits_32().unwrap(), 0xFF08_17E0);
        assert!(!b.finished());
        b.skip_bits(4);
        assert!(b.finished());
        assert!(b.read_bits_16().is_err());
    }

    #[test]
    fn code_lengths() {
        let mut d = Decoder::new(0x20000, &Limits::default()).unwrap();
        d.block = Block {
            buf: vec![0xFF; 16],
            size: 8,
            in_addr: 0,
            bit_addr: 0,
            flags: 0,
        };
        assert_eq!(d.decode_code_length(0).unwrap(), 2);
        assert_eq!(d.decode_code_length(7).unwrap(), 9);
        // code 8: lbits 1, 2 + (4 << 1) + 1 bit (1) = 11.
        assert_eq!(d.decode_code_length(8).unwrap(), 11);
        // code 43: lbits 9, 2 + (7 << 9) + 511.
        assert_eq!(d.decode_code_length(43).unwrap(), 2 + (7 << 9) + 511);
    }

    #[test]
    fn window_limits() {
        let mut limits = Limits::default();
        assert!(Decoder::new(0x20000, &limits).is_ok());
        assert!(matches!(
            Decoder::new(MAX_WINDOW * 2, &limits),
            Err(Error::Unsupported(Unsupported::Dictionary))
        ));
        limits.max_memory = 1 << 20;
        assert!(matches!(
            Decoder::new(1 << 20, &limits),
            Err(Error::Limit(LimitKind::Memory))
        ));
        assert!(Decoder::new(3 << 17, &Limits::default()).is_err());
    }
}
