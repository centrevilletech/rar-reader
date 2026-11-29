#![no_main]

//! The RAR 4 decoder alone (LZSS, PPMd blocks, filters) on a raw packed stream. The first four
//! bytes give the unpacked size (up to 16 MiB).

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }
    let size = u64::from(u32::from_le_bytes([data[0], data[1], data[2], data[3]]) & 0xFF_FFFF);
    if let Ok(n) = rar_reader::fuzz_internals::rar4_decode(&data[4..], size, 64 << 20) {
        assert!(n <= size);
    }
});
