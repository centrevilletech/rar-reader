#![no_main]

//! The PPMd variant H model and RAR's range decoder. Byte 0 picks the order, byte 1 the model
//! memory (1 to 16 MiB).

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 {
        return;
    }
    let order = 2 + u32::from(data[0]) % 63;
    let memory = (1 + u32::from(data[1]) % 16) << 20;
    rar_reader::fuzz_internals::ppmd(&data[2..], order, memory, 200_000);
});
