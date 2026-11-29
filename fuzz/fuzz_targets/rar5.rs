#![no_main]

//! The RAR 5 decoder alone on a raw packed stream: bytes 0 to 3 give the unpacked size (up to
//! 16 MiB), byte 4 the window (128 KiB to 4 MiB), byte 5 how many more files follow in the same
//! solid stream.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 6 {
        return;
    }
    let size = u64::from(u32::from_le_bytes([data[0], data[1], data[2], data[3]]) & 0xFF_FFFF);
    let window = 0x20000u64 << (data[4] % 6);
    let files = u32::from(data[5] % 3);
    if let Ok(n) = rar_reader::fuzz_internals::rar5_decode(&data[6..], size, window, files) {
        assert!(n <= size * u64::from(files + 1));
    }
});
