#![no_main]

//! The small parts: RAR 4 filters run directly, RAR 4 filter code parsing, RAR 4 prefix codes,
//! RAR 5 decode tables, and RAR 4 file name decoding.

use libfuzzer_sys::fuzz_target;
use rar_reader::fuzz_internals as fi;

fuzz_target!(|data: &[u8]| {
    if data.len() < 16 {
        return;
    }
    let word = |i: usize| u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
    let (sel, rest) = (data[0], &data[16..]);
    match sel % 6 {
        0 => {
            fi::rar4_filter(data[1], rest, word(4) % 300, word(8) % 4, word(12) % 0x3D000, u64::from(word(1)));
        }
        1 => {
            fi::rar4_parse_filter(rest, data[1], u64::from(word(4)));
        }
        2 => {
            let n = (usize::from(data[1]) % 64).min(rest.len());
            let lengths: Vec<u8> = rest[..n].iter().map(|b| b & 15).collect();
            fi::rar4_huffman(&lengths, &rest[n..]);
        }
        3 => {
            fi::rar5_table(&rest.iter().map(|b| b & 15).collect::<Vec<u8>>());
        }
        4 => {
            let _ = fi::rar4_name(rest, data[1] & 1 != 0);
        }
        _ => {
            let n = (usize::from(data[1]) % 64).min(rest.len());
            let lengths: Vec<u8> = rest[..n].iter().map(|b| b % 16).collect();
            fi::rar4_huffman(&lengths, &rest[n..]);
            fi::rar5_table(&lengths);
        }
    }
});
