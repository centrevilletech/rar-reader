#![no_main]

//! The header parsers of both formats, with the input also placed after an executable stub
//! (self-extractor search) and inside a larger stream.

use libfuzzer_sys::fuzz_target;
use rar_reader::{Archive, Limits};
use std::io::Cursor;

fuzz_target!(|data: &[u8]| {
    let mut l = Limits::default();
    l.max_entries = 10_000;
    l.sfx_search = 1 << 16;
    if let Ok(a) = Archive::with_limits(Cursor::new(data), l.clone()) {
        for e in a.entries() {
            let _ = e.sanitized_path();
            assert!(e.first_volume <= e.last_volume);
            let _ = e.modified.map(|t| t.to_string());
        }
        let listed = a.entries().len();
        // The same bytes after a 16-byte aligned stub go through the self-extractor search.
        let mut sfx = b"MZ".to_vec();
        sfx.resize(0x30, 0x90);
        sfx.extend_from_slice(data);
        let _ = Archive::with_limits(Cursor::new(sfx), l.clone());
        // Read from the middle of a larger stream, the archive lists the same entries.
        let mut mid = vec![0xA5u8; 21];
        mid.extend_from_slice(data);
        let mut c = Cursor::new(mid);
        c.set_position(21);
        let c = Archive::with_limits(c, l).unwrap();
        assert_eq!(c.entries().len(), listed);
        for (x, y) in c.entries().iter().zip(a.entries()) {
            assert_eq!((&x.name, x.size, x.packed_size, &x.kind), (&y.name, y.size, y.packed_size, &y.kind));
        }
    }
});
