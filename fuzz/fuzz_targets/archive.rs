#![no_main]

//! The whole reader: open an archive from bytes, then decode and verify every entry, in order
//! and again backwards (which restarts solid streams).

use libfuzzer_sys::fuzz_target;
use rar_reader::{Archive, Error, Limits};
use std::io::Cursor;

fn limits() -> Limits {
    let mut l = Limits::default();
    l.max_memory = 64 << 20;
    l.max_entry_size = 32 << 20;
    l.max_total_size = 128 << 20;
    l
}

fuzz_target!(|data: &[u8]| {
    let Ok(mut a) = Archive::with_limits(Cursor::new(data), limits()) else {
        return;
    };
    let n = a.entries().len();
    let mut first = Vec::new();
    for i in 0..n {
        let e = a.entries()[i].clone();
        let _ = e.sanitized_path();
        let r = a.extract_to_vec(i);
        if let Ok(v) = &r {
            assert!(e.is_file());
            assert_eq!(v.len() as u64, e.size);
        }
        if matches!(r, Err(Error::NotAFile)) {
            assert!(!e.is_file());
        }
        first.push(r.ok());
    }
    // Extracting again, in reverse, gives the same bytes for every entry that decoded.
    for i in (0..n).rev() {
        if let Some(expected) = &first[i] {
            assert_eq!(a.extract_to_vec(i).ok().as_ref(), Some(expected));
        }
    }
});
