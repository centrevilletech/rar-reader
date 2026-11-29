//! Entry points into the decoders for the fuzz targets in `fuzz/`. Not part of the stable API.

use std::io::Cursor;

use crate::archive::Sink;
use crate::entry::Segment;
use crate::packed::Packed;
use crate::{rar4, rar5, Limits, Result};

/// Runs the RAR 4 decoder over `packed` as one entry of `unp_size` bytes; returns the bytes
/// written.
pub fn rar4_decode(packed: &[u8], unp_size: u64, max_memory: u64) -> Result<u64> {
    let limits = Limits {
        max_memory,
        ..Limits::default()
    };
    let mut sink = Sink::discard(unp_size);
    let mut input = packed;
    rar4::decode(&mut input, unp_size, &limits, &mut sink)?;
    Ok(sink.written())
}

/// Runs the RAR 5 decoder over `packed` as one entry; `files` more entries of the same size
/// follow in the same solid stream, each from the same packed bytes.
pub fn rar5_decode(packed: &[u8], unpacked_size: u64, window: u64, files: u32) -> Result<u64> {
    let limits = Limits {
        max_memory: 64 << 20,
        ..Limits::default()
    };
    let mut decoder = rar5::Decoder::new(window, &limits)?;
    let mut total = 0;
    let mut volumes = [Cursor::new(packed)];
    let segments = [Segment {
        volume: 0,
        offset: 0,
        length: packed.len() as u64,
    }];
    for k in 0..=files {
        let mut sink = Sink::discard(unpacked_size);
        let mut input = Packed::new(&mut volumes, &segments);
        decoder.decode_file(&mut input, unpacked_size, window, k > 0, &mut sink)?;
        total += sink.written();
    }
    Ok(total)
}

/// Decodes up to `count` symbols of a PPMd model of `order` and `memory` bytes from `data`
/// with RAR's range decoder. Returns how many symbols decoded.
pub fn ppmd(data: &[u8], order: u32, memory: u32, count: u32) -> u32 {
    use crate::ppmd7::{ByteIn, Ppmd7, RangeDecoder};
    struct Bytes<'a>(&'a [u8], usize);
    impl ByteIn for Bytes<'_> {
        fn read_byte(&mut self) -> u8 {
            let b = self.0.get(self.1).copied().unwrap_or(0);
            self.1 += 1;
            b
        }
    }
    let Some(mut model) = Ppmd7::new(memory) else {
        return 0;
    };
    model.init(order.clamp(2, crate::ppmd7::PPMD7_MAX_ORDER as u32));
    let mut rc = RangeDecoder::new();
    let mut input = Bytes(data, 0);
    if !rc.init(&mut input) {
        return 0;
    }
    let mut n = 0;
    while n < count {
        let s = model.decode_symbol(&mut rc, &mut input);
        assert!((-2..=255).contains(&s));
        if s < 0 || input.1 > data.len() + 8 {
            break;
        }
        n += 1;
    }
    n
}

/// Runs one RAR 4 standard filter (0 delta, 1 E8, 2 E8/E9, 3 RGB, 4 audio) over `data` placed
/// at the start of the filter memory, with the given registers.
pub fn rar4_filter(kind: u8, data: &[u8], r0: u32, r1: u32, length: u32, pos: u64) -> bool {
    use rar4::filters::*;
    let mut vm = vec![0u8; 0x40004];
    let n = data.len().min(vm.len());
    vm[..n].copy_from_slice(&data[..n]);
    match kind % 5 {
        0 => execute_delta_raw(&mut vm, length, r0),
        1 => execute_e8_raw(&mut vm, length, pos, false),
        2 => execute_e8_raw(&mut vm, length, pos, true),
        3 => execute_rgb_raw(&mut vm, r0, r1, length),
        _ => execute_audio_raw(&mut vm, length, r0),
    }
}

/// Parses `data` as RAR 4 filter code the way the decoder does after symbol 257.
pub fn rar4_parse_filter(data: &[u8], flags: u8, position: u64) -> bool {
    let mut f = rar4::filters::Filters::new();
    f.parse_filter(data, flags, position, 0x40_0000, 0x40_0000)
        .is_ok()
}

/// Builds a RAR 4 prefix code from `lengths` and reads symbols from `bits` until the input ends
/// or a symbol is invalid. Returns how many symbols were read.
pub fn rar4_huffman(lengths: &[u8], bits: &[u8]) -> u32 {
    let Ok(mut code) = rar4::huffman::HuffmanCode::create(lengths, 15) else {
        return 0;
    };
    let mut src = bits;
    let mut br = crate::bits::BitReader::new(&mut src);
    let mut n = 0;
    while let Ok(Some(s)) = code.read_symbol(&mut br) {
        assert!((s as usize) < lengths.len());
        n += 1;
    }
    n
}

/// Builds a RAR 5 decode table from `lengths` (any count up to 306).
pub fn rar5_table(lengths: &[u8]) -> bool {
    let n = lengths.len().min(306);
    rar5::DecodeTable::zeroed().create(&lengths[..n])
}

/// Decodes a RAR 4 file name (`unicode` as the header flag says).
pub fn rar4_name(raw: &[u8], unicode: bool) -> String {
    rar4::header::decode_name(raw, unicode, 2)
        .map(|(n, _)| n)
        .unwrap_or_default()
}

/// The packed data of each compressed entry of an archive held in memory, for fuzz seeds:
/// `(is_rar5, unpacked size, window size, packed bytes)`.
pub fn packed_streams(archive: &[u8]) -> Vec<(bool, u64, u64, Vec<u8>)> {
    use std::io::Read as _;
    let Ok(a) = crate::Archive::new(Cursor::new(archive.to_vec())) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for e in a.entries() {
        if !e.is_file() || e.encrypted || e.packed_size == 0 || e.data.segments.len() != 1 {
            continue;
        }
        let compressed = match e.data.format {
            crate::Format::Rar4 => (0x31..=0x35).contains(&e.data.method),
            crate::Format::Rar5 => (1..=5).contains(&e.data.method),
        };
        if !compressed {
            continue;
        }
        let mut volumes = [Cursor::new(archive)];
        let mut input = Packed::new(&mut volumes, &e.data.segments);
        let mut buf = Vec::new();
        if input.read_to_end(&mut buf).is_ok() {
            out.push((
                e.data.format == crate::Format::Rar5,
                e.size,
                e.data.window,
                buf,
            ));
        }
    }
    out
}
