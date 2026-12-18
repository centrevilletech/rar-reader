// Ported from libarchive's archive_read_support_format_rar.c (libarchive 3.8.11): parse_filter,
// create_filter, run_filters, compile_program, membr_* (the memory bit reader), execute_filter
// and execute_filter_delta, _e8, _rgb and _audio.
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

//! RAR 3 and 4 filters. An archive carries each filter as a small program for RAR's virtual
//! machine; as libarchive does, this reader runs no program but recognises the five standard
//! filters (delta, x86 E8, x86 E8/E9, RGB and audio) by the CRC-32 and length of their code, and
//! refuses any other program.

use std::collections::VecDeque;

use super::Lzss;
use crate::{crc32, Error, Result, Unsupported};

// Virtual machine properties.
const VM_MEMORY_SIZE: usize = 0x40000;
const PROGRAM_WORK_SIZE: u32 = 0x3C000;
const PROGRAM_GLOBAL_SIZE: u32 = 0x2000;
const PROGRAM_SYSTEM_GLOBAL_ADDRESS: u32 = PROGRAM_WORK_SIZE;
const PROGRAM_SYSTEM_GLOBAL_SIZE: u32 = 0x40;
const PROGRAM_USER_GLOBAL_SIZE: u32 = PROGRAM_GLOBAL_SIZE - PROGRAM_SYSTEM_GLOBAL_SIZE;

/// A standard filter, recognised by the CRC-32 and length of its program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Delta,
    E8,
    E8E9,
    Rgb,
    Audio,
}

/// libarchive's fingerprint: CRC-32 of the program in the low 32 bits, its length above.
fn kind_of(crc: u32, len: u32) -> Option<Kind> {
    match (len, crc) {
        (0x1D, 0x0E06_077D) => Some(Kind::Delta),
        (0x35, 0xAD57_6887) => Some(Kind::E8),
        (0x39, 0x3CD7_E57E) => Some(Kind::E8E9),
        (0x95, 0x1C2C_5DC8) => Some(Kind::Rgb),
        (0xD8, 0xBC85_E701) => Some(Kind::Audio),
        _ => None,
    }
}

struct Program {
    crc: u32,
    len: u32,
    usagecount: u32,
    oldfilterlength: u32,
}

struct Filter {
    id: u32,
    prog: usize,
    initialregisters: [u32; 8],
    blockstartpos: u64,
    blocklength: u32,
    filteredblockaddress: u32,
    filteredblocklength: u32,
}

/// Reads bits from a byte array, most significant first; past the end it returns zeros and
/// remembers that it ran out (libarchive's memory_bit_reader).
pub(crate) struct MemBitReader<'a> {
    bytes: &'a [u8],
    offset: usize,
    bits: u64,
    available: u32,
    pub(crate) at_eof: bool,
}

impl<'a> MemBitReader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            offset: 0,
            bits: 0,
            available: 0,
            at_eof: false,
        }
    }

    fn fill(&mut self, bits: u32) -> bool {
        while self.available < bits && self.offset < self.bytes.len() {
            self.bits = (self.bits << 8) | u64::from(self.bytes[self.offset]);
            self.offset += 1;
            self.available += 8;
        }
        if bits > self.available {
            self.at_eof = true;
            return false;
        }
        true
    }

    pub(crate) fn bits(&mut self, bits: u32) -> u32 {
        if bits > self.available && (self.at_eof || !self.fill(bits)) {
            return 0;
        }
        self.available -= bits;
        ((self.bits >> self.available) & ((1u64 << bits) - 1)) as u32
    }

    pub(crate) fn next_rarvm_number(&mut self) -> u32 {
        match self.bits(2) {
            0 => self.bits(4),
            1 => {
                let val = self.bits(8);
                if val >= 16 {
                    return val;
                }
                0xFFFF_FF00 | (val << 4) | self.bits(4)
            }
            2 => self.bits(16),
            _ => self.bits(32),
        }
    }
}

/// The filter programs seen so far, the filters waiting for their data, and the machine memory
/// they run in.
pub(crate) struct Filters {
    progs: Vec<Program>,
    stack: VecDeque<Filter>,
    next_id: u32,
    pub(crate) filterstart: u64,
    lastfilternum: u32,
    pub(crate) lastend: u64,
    pub(crate) vm: Vec<u8>,
    pub(crate) bytes_start: usize,
    pub(crate) bytes_ready: usize,
}

impl Filters {
    pub(crate) fn new() -> Self {
        Self {
            progs: Vec::new(),
            stack: VecDeque::new(),
            next_id: 0,
            filterstart: u64::MAX,
            lastfilternum: 0,
            lastend: 0,
            vm: Vec::new(),
            bytes_start: 0,
            bytes_ready: 0,
        }
    }

    /// The first waiting filter: its id and block length.
    pub(crate) fn front(&self) -> Option<(u32, u32)> {
        self.stack.front().map(|f| (f.id, f.blocklength))
    }

    pub(crate) fn parse_filter(
        &mut self,
        bytes: &[u8],
        flags: u8,
        position: u64,
        dictionary_size: u32,
        window_size: u32,
    ) -> Result<()> {
        let bad = Error::Corrupt("invalid RAR filter");
        let mut br = MemBitReader::new(bytes);
        let numprogs = self.progs.len() as u32;
        let num = if flags & 0x80 != 0 {
            let mut n = br.next_rarvm_number();
            if n == 0 {
                self.stack.clear();
                self.progs.clear();
            } else {
                n -= 1;
            }
            if n > numprogs {
                return Err(bad);
            }
            self.lastfilternum = n;
            n
        } else {
            self.lastfilternum
        };
        let num = num as usize;
        if num > self.progs.len() {
            return Err(bad);
        }
        let prog = if num < self.progs.len() {
            Some(num)
        } else {
            None
        };
        if let Some(p) = prog {
            self.progs[p].usagecount = self.progs[p].usagecount.wrapping_add(1);
        }

        let mut blockstartpos = u64::from(br.next_rarvm_number()) + position;
        if flags & 0x40 != 0 {
            blockstartpos += 258;
        }
        let blocklength = if flags & 0x20 != 0 {
            br.next_rarvm_number()
        } else {
            prog.map_or(0, |p| self.progs[p].oldfilterlength)
        };
        if blocklength > dictionary_size || blocklength > window_size {
            return Err(bad);
        }

        let mut registers = [0u32; 8];
        registers[3] = PROGRAM_SYSTEM_GLOBAL_ADDRESS;
        registers[4] = blocklength;
        registers[5] = prog.map_or(0, |p| self.progs[p].usagecount);
        registers[7] = VM_MEMORY_SIZE as u32;

        if flags & 0x10 != 0 {
            let mask = br.bits(7);
            for (i, r) in registers.iter_mut().enumerate().take(7) {
                if mask & (1 << i) != 0 {
                    *r = br.next_rarvm_number();
                }
            }
        }

        let p = match prog {
            Some(p) => p,
            None => {
                let len = br.next_rarvm_number();
                if len == 0 || len > 0x10000 {
                    return Err(bad);
                }
                let bytecode: Vec<u8> = (0..len).map(|_| br.bits(8) as u8).collect();
                let program =
                    compile_program(&bytecode).ok_or(Error::Corrupt("invalid RAR filter"))?;
                self.progs.push(program);
                self.progs.len() - 1
            }
        };
        self.progs[p].oldfilterlength = blocklength;

        if flags & 0x08 != 0 {
            let globaldatalen = br.next_rarvm_number();
            if globaldatalen > PROGRAM_USER_GLOBAL_SIZE {
                return Err(bad);
            }
            // The global data is given to the program; the standard filters do not read it.
            for _ in 0..globaldatalen {
                br.bits(8);
            }
        }

        if br.at_eof {
            return Err(bad);
        }

        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        self.stack.push_back(Filter {
            id,
            prog: p,
            initialregisters: registers,
            blockstartpos,
            blocklength,
            filteredblockaddress: 0,
            filteredblocklength: 0,
        });
        if self.stack.len() == 1 {
            self.filterstart = blockstartpos;
        }
        Ok(())
    }

    /// Runs the first filter over window bytes `[start, end)` and any filters chained after it
    /// (the second half of libarchive's run_filters, after the block is decoded).
    pub(crate) fn run(&mut self, lzss: &Lzss, start: u64, end: u64, pos: u64) -> Result<()> {
        let bad = Error::Corrupt("bad RAR file data");
        if self.vm.is_empty() {
            self.vm = vec![0u8; VM_MEMORY_SIZE + 4];
        }
        let Some(mut filter) = self.stack.pop_front() else {
            return Err(bad);
        };
        if filter.blocklength as usize > VM_MEMORY_SIZE {
            return Err(bad);
        }
        lzss.copy_out(&mut self.vm, start, filter.blocklength as usize)?;
        self.execute(&mut filter, pos)?;

        let mut lastfilteraddress = filter.filteredblockaddress;
        let mut lastfilterlength = filter.filteredblocklength;
        while let Some(f) = self.stack.front() {
            if f.blockstartpos != self.filterstart || f.blocklength != lastfilterlength {
                break;
            }
            let Some(mut f) = self.stack.pop_front() else {
                break;
            };
            let (a, l) = (lastfilteraddress as usize, lastfilterlength as usize);
            if a + l > self.vm.len() {
                return Err(bad);
            }
            self.vm.copy_within(a..a + l, 0);
            self.execute(&mut f, pos)?;
            lastfilteraddress = f.filteredblockaddress;
            lastfilterlength = f.filteredblocklength;
        }

        if let Some(f) = self.stack.front() {
            if f.blockstartpos < end {
                return Err(bad);
            }
            self.filterstart = f.blockstartpos;
        }
        self.lastend = end;
        if lastfilteraddress as usize + lastfilterlength as usize > self.vm.len() {
            return Err(bad);
        }
        self.bytes_start = lastfilteraddress as usize;
        self.bytes_ready = lastfilterlength as usize;
        Ok(())
    }

    fn execute(&mut self, filter: &mut Filter, pos: u64) -> Result<()> {
        let prog = &self.progs[filter.prog];
        let ok = match kind_of(prog.crc, prog.len) {
            Some(Kind::Delta) => execute_delta(filter, &mut self.vm),
            Some(Kind::E8) => execute_e8(filter, &mut self.vm, pos, false),
            Some(Kind::E8E9) => execute_e8(filter, &mut self.vm, pos, true),
            Some(Kind::Rgb) => execute_rgb(filter, &mut self.vm),
            Some(Kind::Audio) => execute_audio(filter, &mut self.vm),
            None => return Err(Error::Unsupported(Unsupported::VmProgram)),
        };
        if ok {
            Ok(())
        } else {
            Err(Error::Corrupt("bad RAR filter data"))
        }
    }
}

fn compile_program(bytes: &[u8]) -> Option<Program> {
    let xor = bytes.iter().skip(1).fold(0u8, |a, &b| a ^ b);
    if bytes.is_empty() || xor != bytes[0] {
        return None;
    }
    let mut br = MemBitReader::new(bytes);
    br.offset = 1;
    let program = Program {
        crc: crc32::crc32(bytes),
        len: bytes.len() as u32,
        usagecount: 0,
        oldfilterlength: 0,
    };
    if br.bits(1) != 0 {
        let staticdatalen = br.next_rarvm_number();
        if staticdatalen as usize >= VM_MEMORY_SIZE {
            return None;
        }
        // Static data is part of the program; the standard filters do not read it.
        for _ in 0..=staticdatalen {
            br.bits(8);
        }
    }
    Some(program)
}

fn vm_read_32(vm: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([vm[offset], vm[offset + 1], vm[offset + 2], vm[offset + 3]])
}

fn vm_write_32(vm: &mut [u8], offset: usize, v: u32) {
    vm[offset..offset + 4].copy_from_slice(&v.to_le_bytes());
}

pub(crate) fn execute_delta_raw(vm: &mut [u8], length: u32, numchannels: u32) -> bool {
    if length > PROGRAM_WORK_SIZE / 2 || numchannels == 0 || numchannels > 128 {
        return false;
    }
    let length = length as usize;
    let mut src = 0usize;
    let dst = length;
    for i in 0..numchannels as usize {
        let mut lastbyte = 0u8;
        let mut idx = i;
        while idx < length {
            // The source block must not overlap the destination block.
            if src >= dst {
                return false;
            }
            lastbyte = lastbyte.wrapping_sub(vm[src]);
            vm[dst + idx] = lastbyte;
            src += 1;
            idx += numchannels as usize;
        }
    }
    true
}

fn execute_delta(filter: &mut Filter, vm: &mut [u8]) -> bool {
    let length = filter.initialregisters[4];
    if !execute_delta_raw(vm, length, filter.initialregisters[0]) {
        return false;
    }
    filter.filteredblockaddress = length;
    filter.filteredblocklength = length;
    true
}

pub(crate) fn execute_e8_raw(vm: &mut [u8], length: u32, pos: u64, e9also: bool) -> bool {
    let filesize: u32 = 0x100_0000;
    if length > PROGRAM_WORK_SIZE || length <= 4 {
        return false;
    }
    let mut i: u32 = 0;
    while i <= length - 5 {
        let b = vm[i as usize];
        if b == 0xE8 || (e9also && b == 0xE9) {
            let currpos = (pos as u32).wrapping_add(i).wrapping_add(1);
            let address = vm_read_32(vm, i as usize + 1) as i32;
            if address < 0 && currpos >= (!(address as u32)).wrapping_add(1) {
                vm_write_32(vm, i as usize + 1, (address as u32).wrapping_add(filesize));
            } else if address >= 0 && (address as u32) < filesize {
                vm_write_32(vm, i as usize + 1, (address as u32).wrapping_sub(currpos));
            }
            i += 4;
        }
        i += 1;
    }
    true
}

fn execute_e8(filter: &mut Filter, vm: &mut [u8], pos: u64, e9also: bool) -> bool {
    let length = filter.initialregisters[4];
    if !execute_e8_raw(vm, length, pos, e9also) {
        return false;
    }
    filter.filteredblockaddress = 0;
    filter.filteredblocklength = length;
    true
}

pub(crate) fn execute_rgb_raw(
    vm: &mut [u8],
    stride: u32,
    byteoffset: u32,
    blocklength: u32,
) -> bool {
    if blocklength > PROGRAM_WORK_SIZE / 2
        || stride > blocklength
        || blocklength < 3
        || byteoffset > 2
    {
        return false;
    }
    let bl = blocklength as usize;
    let stride = stride as usize;
    let mut src = 0usize;
    let dst = bl;
    for i in 0..3usize {
        let mut byte = 0u8;
        // `prev` is dst + i - stride in libarchive and may point before dst.
        let mut prev = (dst + i) as isize - stride as isize;
        let mut j = i;
        while j < bl {
            if src >= dst {
                return false;
            }
            if prev >= dst as isize {
                let p = prev as usize;
                let p0 = i32::from(vm[p]);
                let p3 = i32::from(vm[p + 3]);
                let b = i32::from(byte);
                let delta1 = (p3 - p0).unsigned_abs();
                let delta2 = (b - p0).unsigned_abs();
                let delta3 = (p3 - p0 + b - p0).unsigned_abs();
                if delta1 > delta2 || delta1 > delta3 {
                    byte = if delta2 <= delta3 { vm[p + 3] } else { vm[p] };
                }
            }
            byte = byte.wrapping_sub(vm[src]);
            src += 1;
            vm[dst + j] = byte;
            prev += 3;
            j += 3;
        }
    }
    let mut i = byteoffset as usize;
    while i < bl - 2 {
        vm[dst + i] = vm[dst + i].wrapping_add(vm[dst + i + 1]);
        vm[dst + i + 2] = vm[dst + i + 2].wrapping_add(vm[dst + i + 1]);
        i += 3;
    }
    true
}

fn execute_rgb(filter: &mut Filter, vm: &mut [u8]) -> bool {
    let r = filter.initialregisters;
    if !execute_rgb_raw(vm, r[0], r[1], r[4]) {
        return false;
    }
    filter.filteredblockaddress = r[4];
    filter.filteredblocklength = r[4];
    true
}

pub(crate) fn execute_audio_raw(vm: &mut [u8], length: u32, numchannels: u32) -> bool {
    if length > PROGRAM_WORK_SIZE / 2 || numchannels == 0 || numchannels > 128 {
        return false;
    }
    let length = length as usize;
    let mut src = 0usize;
    let dst = length;
    for i in 0..numchannels as usize {
        let mut weight = [0i8; 5];
        let mut delta = [0i16; 4];
        let mut lastdelta: i8 = 0;
        let mut error = [0i32; 11];
        let mut count: i32 = 0;
        let mut lastbyte: u8 = 0;
        let mut j = i;
        while j < length {
            if src >= dst {
                return false;
            }
            let d = vm[src] as i8;
            src += 1;
            delta[2] = delta[1];
            delta[1] = (i32::from(lastdelta) - i32::from(delta[0])) as i16;
            delta[0] = i16::from(lastdelta);
            let predbyte = ((8 * i32::from(lastbyte)
                + i32::from(weight[0]) * i32::from(delta[0])
                + i32::from(weight[1]) * i32::from(delta[1])
                + i32::from(weight[2]) * i32::from(delta[2]))
                >> 3)
                & 0xFF;
            let byte = ((predbyte - i32::from(d)) & 0xFF) as u8;
            let prederror = i32::from(d) * 8;
            error[0] += prederror.abs();
            error[1] += (prederror - i32::from(delta[0])).abs();
            error[2] += (prederror + i32::from(delta[0])).abs();
            error[3] += (prederror - i32::from(delta[1])).abs();
            error[4] += (prederror + i32::from(delta[1])).abs();
            error[5] += (prederror - i32::from(delta[2])).abs();
            error[6] += (prederror + i32::from(delta[2])).abs();
            lastdelta = byte.wrapping_sub(lastbyte) as i8;
            lastbyte = byte;
            vm[dst + j] = byte;
            let c = count;
            count += 1;
            if c & 0x1F == 0 {
                let mut idx = 0usize;
                for k in 1..7 {
                    if error[k] < error[idx] {
                        idx = k;
                    }
                }
                error = [0; 11];
                match idx {
                    1 if weight[0] >= -16 => weight[0] -= 1,
                    2 if weight[0] < 16 => weight[0] += 1,
                    3 if weight[1] >= -16 => weight[1] -= 1,
                    4 if weight[1] < 16 => weight[1] += 1,
                    5 if weight[2] >= -16 => weight[2] -= 1,
                    6 if weight[2] < 16 => weight[2] += 1,
                    _ => {}
                }
            }
            j += numchannels as usize;
        }
    }
    true
}

fn execute_audio(filter: &mut Filter, vm: &mut [u8]) -> bool {
    let length = filter.initialregisters[4];
    if !execute_audio_raw(vm, length, filter.initialregisters[0]) {
        return false;
    }
    filter.filteredblockaddress = length;
    filter.filteredblocklength = length;
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rarvm_numbers() {
        // 00 + 4 bits; 01 + 8 bits (>= 16); 01 + 8 bits (< 16) + 4 bits; 10 + 16; 11 + 32.
        // Bits: 00 1010 | 01 00100000 | 01 00000011 0101 | 10 + 0x1234 | 11 + 0xdeadbeef
        let bits = "001010 0100100000 01000000110101 100001001000110100 1111011110101011011011111011101111";
        let mut bytes = Vec::new();
        let mut cur = 0u8;
        let mut n = 0;
        for c in bits.chars().filter(|c| !c.is_whitespace()) {
            cur = cur << 1 | (c == '1') as u8;
            n += 1;
            if n == 8 {
                bytes.push(cur);
                cur = 0;
                n = 0;
            }
        }
        bytes.push(cur << (8 - n));
        let mut br = MemBitReader::new(&bytes);
        assert_eq!(br.next_rarvm_number(), 10);
        assert_eq!(br.next_rarvm_number(), 0x20);
        assert_eq!(br.next_rarvm_number(), 0xFFFF_FF35);
        assert_eq!(br.next_rarvm_number(), 0x1234);
        assert_eq!(br.next_rarvm_number(), 0xDEAD_BEEF);
        assert!(!br.at_eof);
        assert_eq!(br.bits(16), 0);
        assert!(br.at_eof);
    }

    #[test]
    fn ppmd_filter_and_surrounding_literals() {
        // Invented order-2 PPMd streams. Escape 2, command 3, then a descriptor
        // with short, one-byte extended or two-byte extended length. Its first
        // four bytes 04 40 20 80 mean skip one byte, filter four, R0 = 1.
        // The six following symbols are 99 11 12 13 14 98 (hex).
        let streams: &[&[u8]] = &[
            &[
                0xa1, 0x00, 0x02, 0x05, 0x10, 0x8a, 0xaf, 0xd0, 0x5c, 0x45, 0xe3, 0x72, 0xbd, 0x98,
                0xf3, 0xc5, 0xdb, 0x00,
            ],
            &[
                0xa1, 0x00, 0x02, 0x05, 0x13, 0x5e, 0x71, 0x16, 0x75, 0x65, 0x7a, 0xd8, 0xd1, 0x9b,
                0x77, 0xad, 0x45, 0xe8, 0xa6, 0xdd, 0xdd, 0xb2, 0x01, 0x00,
            ],
            &[
                0xa1, 0x00, 0x02, 0x05, 0x14, 0x46, 0x2f, 0x62, 0x26, 0x47, 0x41, 0xfb, 0x2f, 0x73,
                0xa7, 0x40, 0xaf, 0x0f, 0x11, 0x26, 0x00, 0x00,
            ],
        ];
        for mut input in streams.iter().copied() {
            let mut decoder = super::super::Decoder::new(&mut input, 6, 2 << 20);
            // Reuse a previously seen delta program without embedding VM code.
            decoder.filters.progs.push(Program {
                crc: 0x0E06_077D,
                len: 0x1D,
                usagecount: 0,
                oldfilterlength: 0,
            });
            let mut out = Vec::new();
            let mut sink = crate::archive::Sink::new(Some(&mut out), 6, None);
            decoder.run(&mut sink).unwrap();
            assert_eq!(out, [0x99, 0xef, 0xdd, 0xca, 0xb6, 0x98]);
        }
    }

    #[test]
    fn ppmd_filter_rejects_unknown_program() {
        // Escape 2, command 3, flags 23, descriptor 00 10 40 17 and literal 77
        // (hex). The one-byte program 00 has a valid XOR but is not standard.
        let mut input: &[u8] = &[
            0xa1, 0x00, 0x02, 0x05, 0x01, 0x65, 0xcc, 0xd6, 0xe2, 0xfd, 0xcf, 0xc3, 0x00,
        ];
        let mut decoder = super::super::Decoder::new(&mut input, 1, 2 << 20);
        let mut sink = crate::archive::Sink::discard(1);
        assert!(matches!(
            decoder.run(&mut sink),
            Err(Error::Unsupported(Unsupported::VmProgram))
        ));
        assert_eq!(sink.written(), 0);
    }

    #[test]
    fn truncated_ppmd_filter_descriptor() {
        let mut input: &[u8] = &[0xa1, 0x00, 0x02, 0x05, 0x10, 0x8a, 0xaf, 0xd0, 0x5c, 0x45];
        let mut decoder = super::super::Decoder::new(&mut input, 6, 2 << 20);
        let mut sink = crate::archive::Sink::discard(6);
        assert!(matches!(decoder.run(&mut sink), Err(Error::Truncated)));
        assert_eq!(sink.written(), 0);
    }

    #[test]
    fn delta_undoes_a_per_channel_difference() {
        // Two channels: values 10, 20, 30 ... and 1, 2, 3 ... stored as negated differences.
        let plain: Vec<u8> = (0..16u8)
            .map(|k| {
                if k % 2 == 0 {
                    10 * (k / 2 + 1)
                } else {
                    k / 2 + 1
                }
            })
            .collect();
        let mut vm = vec![0u8; 64];
        let mut src = 0;
        for ch in 0..2 {
            let mut last = 0u8;
            for idx in (ch..16).step_by(2) {
                vm[src] = last.wrapping_sub(plain[idx]);
                last = plain[idx];
                src += 1;
            }
        }
        assert!(execute_delta_raw(&mut vm, 16, 2));
        assert_eq!(&vm[16..32], &plain[..]);
        assert!(!execute_delta_raw(&mut vm, 16, 0));
        assert!(!execute_delta_raw(&mut vm, PROGRAM_WORK_SIZE, 1));
    }

    #[test]
    fn e8_turns_absolute_calls_back_into_relative_ones() {
        let mut vm = vec![0u8; 32];
        // At offset 2 a call whose stored (absolute) target is 0x100; block at file offset 0x40.
        vm[2] = 0xE8;
        vm[3..7].copy_from_slice(&0x100u32.to_le_bytes());
        // An E9 that only the E8E9 filter converts.
        vm[10] = 0xE9;
        vm[11..15].copy_from_slice(&0x200u32.to_le_bytes());
        let mut a = vm.clone();
        assert!(execute_e8_raw(&mut a, 32, 0x40, false));
        assert_eq!(vm_read_32(&a, 3), 0x100 - (0x40 + 2 + 1));
        assert_eq!(vm_read_32(&a, 11), 0x200);
        let mut b = vm.clone();
        assert!(execute_e8_raw(&mut b, 32, 0x40, true));
        assert_eq!(vm_read_32(&b, 11), 0x200 - (0x40 + 10 + 1));
        // Negative addresses within reach are moved up by the 16 MiB file size.
        let mut c = vec![0u8; 16];
        c[0] = 0xE8;
        c[1..5].copy_from_slice(&(-5i32).to_le_bytes());
        assert!(execute_e8_raw(&mut c, 16, 100, false));
        assert_eq!(vm_read_32(&c, 1), (-5i32 as u32).wrapping_add(0x100_0000));
        assert!(!execute_e8_raw(&mut c, 4, 0, false));
    }

    #[test]
    fn rgb_and_audio_stay_in_bounds() {
        let mut vm = vec![0u8; VM_MEMORY_SIZE + 4];
        for (i, b) in vm.iter_mut().enumerate().take(4096) {
            *b = (i * 37 % 251) as u8;
        }
        for (stride, off) in [(3u32, 0u32), (12, 1), (300, 2), (0, 0)] {
            assert!(execute_rgb_raw(&mut vm, stride, off, 1200));
        }
        assert!(!execute_rgb_raw(&mut vm, 3, 3, 1200));
        assert!(!execute_rgb_raw(&mut vm, 2000, 0, 1200));
        assert!(!execute_rgb_raw(&mut vm, 3, 0, 2));
        for ch in [1u32, 2, 4, 128] {
            assert!(execute_audio_raw(&mut vm, 4000, ch));
        }
        assert!(!execute_audio_raw(&mut vm, 4000, 129));
        assert!(execute_audio_raw(&mut vm, PROGRAM_WORK_SIZE / 2, 1));
        assert!(execute_rgb_raw(&mut vm, 3, 0, PROGRAM_WORK_SIZE / 2));
    }

    #[test]
    fn audio_predicts_a_constant_signal() {
        // A constant stream decodes from zero deltas after the first sample.
        let mut vm = vec![0u8; 256];
        vm[0] = 0u8.wrapping_sub(100); // first sample: predicted 0, actual 100
        assert!(execute_audio_raw(&mut vm, 64, 1));
        assert!(vm[64..128].iter().all(|&b| b == 100));
    }

    #[test]
    fn program_checks() {
        assert!(compile_program(&[]).is_none());
        // The first byte is the XOR of the rest.
        assert!(compile_program(&[0x01 ^ 0x02, 0x01, 0x02]).is_some());
        assert!(compile_program(&[0x00, 0x01, 0x02]).is_none());
    }
}
