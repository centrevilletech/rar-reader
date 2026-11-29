//! Archive-level tests on libarchive's RAR test files (tests/fixtures/libarchive, see the README
//! there). Run with `cargo test --release`: two fixtures hold a 241 MB file.

use std::io::{Cursor, Read};
use std::path::PathBuf;

use rar_reader::{
    Archive, Checksum, EntryKind, Error, Format, LimitKind, Limits, Method, Unsupported,
};

fn path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/libarchive")
        .join(name)
}

fn bytes(name: &str) -> Vec<u8> {
    std::fs::read(path(name)).unwrap()
}

fn open(name: &str) -> Archive<std::io::BufReader<std::fs::File>> {
    Archive::open_path(path(name), Limits::default()).unwrap()
}

fn names<R>(a: &Archive<R>) -> Vec<&str> {
    a.entries().iter().map(|e| e.name.as_str()).collect()
}

/// Tests every regular file and returns how many there were.
fn test_all<R: Read + std::io::Seek>(a: &mut Archive<R>) -> usize {
    let mut n = 0;
    for i in 0..a.entries().len() {
        if a.entries()[i].is_file() {
            a.test(i)
                .unwrap_or_else(|e| panic!("{}: {e}", a.entries()[i].name));
            n += 1;
        }
    }
    n
}

/// A small bitwise CRC-32 to patch header checksums.
fn crc32(data: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in data {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
    }
    !c
}

/// Offsets of the RAR 4 file headers (type 0x74) of an archive.
fn rar4_file_headers(d: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    let mut pos = 7;
    while pos + 7 <= d.len() {
        let ty = d[pos + 2];
        let flags = u16::from_le_bytes([d[pos + 3], d[pos + 4]]);
        let size = u16::from_le_bytes([d[pos + 5], d[pos + 6]]) as usize;
        let mut add = 0usize;
        if ty == 0x74 || flags & 0x8000 != 0 {
            add = u32::from_le_bytes([d[pos + 7], d[pos + 8], d[pos + 9], d[pos + 10]]) as usize;
        }
        if ty == 0x74 {
            out.push(pos);
        }
        if ty == 0x7b {
            break;
        }
        pos += size + add;
    }
    out
}

fn fix_rar4_crc(d: &mut [u8], pos: usize) {
    let size = u16::from_le_bytes([d[pos + 5], d[pos + 6]]) as usize;
    let c = (crc32(&d[pos + 2..pos + size]) & 0xffff) as u16;
    d[pos..pos + 2].copy_from_slice(&c.to_le_bytes());
}

#[test]
fn rar4_stored_links_and_directories() {
    let mut a = open("test_read_format_rar.rar");
    assert_eq!(a.format(), Format::Rar4);
    assert!(!a.is_solid() && !a.is_multi_volume());
    assert_eq!(
        names(&a),
        [
            "test.txt",
            "testlink",
            "testdir/test.txt",
            "testdir",
            "testemptydir"
        ]
    );
    let e = &a.entries()[1];
    assert_eq!(
        e.kind,
        EntryKind::Symlink {
            target: b"test.txt".to_vec(),
            directory: false
        }
    );
    assert!(a.entries()[3].is_dir());
    assert_eq!(a.entries()[0].size, 20);
    assert_eq!(a.entries()[0].checksum, Some(Checksum::Crc32(0xbec8_a242)));
    assert_eq!(a.extract_to_vec(0).unwrap().len(), 20);
    assert!(matches!(a.extract_to_vec(1), Err(Error::NotAFile)));
    assert!(matches!(a.extract_to_vec(3), Err(Error::NotAFile)));
    assert!(matches!(a.extract_to_vec(99), Err(Error::NoSuchEntry(99))));
    // The DOS time as stored (local time of the archiving computer).
    let t = a.entries()[0].modified.unwrap();
    assert!(!t.utc);
    assert_eq!(t.to_string(), "2011-06-26T14:53:46");
}

#[test]
fn rar4_lzss_and_ppmd_levels() {
    for (name, method) in [
        ("test_read_format_rar_compress_normal.rar", Method::Normal),
        ("test_read_format_rar_compress_best.rar", Method::Best),
    ] {
        let mut a = open(name);
        assert_eq!(a.entries()[0].name, "LibarchiveAddingTest.html");
        assert_eq!(a.entries()[0].size, 20111);
        assert_eq!(a.entries()[0].method, method);
        assert_eq!(test_all(&mut a), 3);
        // Both copies of the page are the same bytes.
        assert_eq!(a.extract_to_vec(0).unwrap(), a.extract_to_vec(3).unwrap());
    }
    let mut a = open("test_read_format_rar3_lowdist_reset.rar");
    assert_eq!(test_all(&mut a), 1);
}

#[test]
fn rar4_large_streams() {
    // PPMd blocks switching to LZSS and back, 241,647,978 bytes from 176,700.
    let mut a = open("test_read_format_rar_ppmd_lzss_conversion.rar");
    assert_eq!(a.entries()[0].size, 241_647_978);
    assert_eq!(test_all(&mut a), 1);
    // Several LZSS blocks with new tables, 20 MB.
    let mut a = open("test_read_format_rar_multi_lzss_blocks.rar");
    assert_eq!(test_all(&mut a), 1);
}

#[test]
fn rar4_filters() {
    // A Windows program compressed with RAR's x86 and other standard filters.
    let mut a = open("test_read_format_rar_filter.rar");
    assert_eq!(names(&a), ["bsdcat.exe"]);
    let data = a.extract_to_vec(0).unwrap();
    assert_eq!(data.len(), 204_288);
    assert_eq!(&data[..2], b"MZ");
}

#[test]
fn rar4_names_and_windows_attributes() {
    let a = open("test_read_format_rar_unicode.rar");
    assert_eq!(
        a.entries()[1].name,
        "表だよ/漢字長いファイル名long-filename-in-漢字.txt"
    );
    assert_eq!(a.entries()[5].name, "abcdefghijklmnopqrsテスト.txt");
    let mut a = open("test_read_format_rar_windows.rar");
    assert_eq!(a.entries()[0].name, "testdir/test.txt");
    assert!(a.entries()[3].is_dir());
    assert_eq!(test_all(&mut a), 3);
}

#[test]
fn rar4_volumes_both_namings() {
    // part0001 .. part0004: a 241 MB PPMd file split over three volumes, then six entries.
    let mut a = open("test_read_format_rar_multivolume.part0001.rar");
    assert!(a.is_multi_volume());
    assert_eq!(a.volume_count(), 4);
    assert_eq!(a.entries().len(), 7);
    assert_eq!(a.entries()[0].first_volume, 0);
    assert_eq!(a.entries()[0].last_volume, 2);
    assert_eq!(test_all(&mut a), 4);
    for (first, files, volumes) in [
        ("test_rar_multivolume_multiple_files.part1.rar", 2, 6),
        ("test_rar_multivolume_single_file.part1.rar", 1, 3),
        ("test_rar_multivolume_uncompressed_files.part01.rar", 6, 10),
    ] {
        let mut a = open(first);
        assert_eq!(a.volume_count(), volumes, "{first}");
        assert_eq!(test_all(&mut a), files, "{first}");
    }
    // A later volume on its own is refused.
    assert!(matches!(
        Archive::open_path(
            path("test_rar_multivolume_single_file.part2.rar"),
            Limits::default()
        ),
        Err(Error::NotFirstVolume)
    ));
    // The first volume alone: the split file's continuation is missing.
    let first = std::fs::File::open(path("test_rar_multivolume_single_file.part1.rar")).unwrap();
    assert!(matches!(
        Archive::with_volumes(first, |_| Ok(None), Limits::default()),
        Err(Error::MissingVolume(1))
    ));
}

#[test]
fn volume_callback_gets_each_index() {
    let mut asked = Vec::new();
    let first = Cursor::new(bytes("test_read_format_rar5_multiarchive.part01.rar"));
    let mut a = Archive::with_volumes(
        first,
        |n| {
            asked.push(n);
            let p = path(&format!(
                "test_read_format_rar5_multiarchive.part{:02}.rar",
                n + 1
            ));
            Ok(std::fs::read(p).ok().map(Cursor::new))
        },
        Limits::default(),
    )
    .unwrap();
    assert_eq!(asked, (1..8).collect::<Vec<u32>>());
    assert_eq!(a.volume_count(), 8);
    assert!(a.entries()[0].name.ends_with("bin/bsdcat_test"));
    assert_eq!(test_all(&mut a), 2);
    // Volumes handed over out of order are noticed.
    let first = Cursor::new(bytes("test_read_format_rar5_multiarchive.part01.rar"));
    let r = Archive::with_volumes(
        first,
        |_| {
            Ok(Some(Cursor::new(bytes(
                "test_read_format_rar5_multiarchive.part03.rar",
            ))))
        },
        Limits::default(),
    );
    assert!(matches!(
        r,
        Err(Error::WrongVolume {
            expected: 1,
            found: 2
        })
    ));
}

#[test]
fn rar5_compressed_stored_and_hashes() {
    let mut a = open("test_read_format_rar5_compressed.rar");
    assert_eq!(a.format(), Format::Rar5);
    assert_eq!(a.entries()[0].size, 1200);
    assert_eq!(test_all(&mut a), 1);
    let mut a = open("test_read_format_rar5_stored.rar");
    assert_eq!(
        a.extract_to_vec(0).unwrap(),
        b"hello libarchive test suite!\n"
    );
    let mut a = open("test_read_format_rar5_blake2.rar");
    assert!(matches!(
        a.entries()[0].checksum,
        Some(Checksum::Blake2sp(_))
    ));
    assert_eq!(test_all(&mut a), 1);
    let mut a = open("test_read_format_rar5_arm.rar");
    assert_eq!(&a.extract_to_vec(0).unwrap()[..4], b"\x7fELF");
    let mut a = open("test_read_format_rar5_win32.rar");
    assert!(a.entries()[0].is_dir());
    assert_eq!(test_all(&mut a), 7);
    let t = a.entries()[1].modified.unwrap();
    assert!(t.utc);
}

#[test]
fn rar5_solid_in_any_order() {
    let mut a = open("test_read_format_rar5_solid.rar");
    assert!(a.is_solid());
    let n = a.entries().len();
    let forward: Vec<Vec<u8>> = (0..n).map(|i| a.extract_to_vec(i).unwrap()).collect();
    // Backwards: each extraction decodes the stream from its start again.
    for i in (0..n).rev() {
        assert_eq!(a.extract_to_vec(i).unwrap(), forward[i]);
    }
    // Every other one, and a fresh archive starting in the middle.
    let mut b = open("test_read_format_rar5_solid.rar");
    for i in [3, 5, 6, 1] {
        assert_eq!(b.extract_to_vec(i).unwrap(), forward[i]);
    }
    let mut c = open("test_read_format_rar5_multiple_files_solid.rar");
    assert_eq!(test_all(&mut c), 4);
    // Solid stream across four volumes.
    let mut d = open("test_read_format_rar5_multiarchive_solid.part01.rar");
    assert_eq!(d.volume_count(), 4);
    assert_eq!(test_all(&mut d), 9);
}

#[test]
fn rar5_links_versions_and_names() {
    let a = open("test_read_format_rar5_symlink.rar");
    assert_eq!(
        a.entries()[1].kind,
        EntryKind::Symlink {
            target: b"file.txt".to_vec(),
            directory: false
        }
    );
    assert_eq!(
        a.entries()[2].kind,
        EntryKind::Symlink {
            target: b"dir".to_vec(),
            directory: true
        }
    );
    let a = open("test_read_format_rar5_hardlink.rar");
    assert_eq!(
        a.entries()[1].kind,
        EntryKind::Hardlink {
            target: b"file.txt".to_vec()
        }
    );
    let a = open("test_read_format_rar5_extra_field_version.rar");
    assert_eq!(names(&a), ["bin/2to3;1", "bin/2to3"]);
    assert_eq!(a.entries()[0].file_version, Some(1));
    let a = open("test_read_format_rar5_unicode.rar");
    assert_eq!(a.entries()[0].name, "👋🌎.txt");
    let mut a = open("test_read_format_rar5_redir_varint_2byte.rar");
    assert_eq!(
        a.entries()[0].kind,
        EntryKind::Symlink {
            target: vec![b'a'; 128],
            directory: false
        }
    );
    assert_eq!(test_all(&mut a), 0);
}

#[test]
fn encryption_is_reported() {
    for name in [
        "test_read_format_rar4_encrypted_filenames.rar",
        "test_read_format_rar4_solid_encrypted_filenames.rar",
        "test_read_format_rar5_encrypted_filenames.rar",
        "test_read_format_rar5_solid_encrypted_filenames.rar",
        "test_read_format_rar_encryption_header.rar",
    ] {
        assert!(
            matches!(
                Archive::open_path(path(name), Limits::default()),
                Err(Error::Unsupported(Unsupported::EncryptedHeaders))
            ),
            "{name}"
        );
    }
    for name in [
        "test_read_format_rar4_encrypted.rar",
        "test_read_format_rar5_encrypted.rar",
        "test_read_format_rar_encryption_partially.rar",
        "test_read_format_rar_encryption_data.rar",
    ] {
        let mut a = open(name);
        let mut refused = 0;
        for i in 0..a.entries().len() {
            let e = a.entries()[i].clone();
            if !e.is_file() {
                continue;
            }
            match a.test(i) {
                Ok(()) => assert!(!e.encrypted),
                Err(Error::Unsupported(Unsupported::EncryptedData)) => {
                    assert!(e.encrypted);
                    refused += 1;
                }
                Err(err) => panic!("{name}: {err}"),
            }
        }
        assert!(refused > 0, "{name}");
    }
}

#[test]
fn self_extractor_stub_and_offset_start() {
    // An invented executable stub (not a real self-extractor program) before the archive.
    for name in [
        "test_read_format_rar_compress_best.rar",
        "test_read_format_rar5_solid.rar",
    ] {
        let mut data = b"MZ".to_vec();
        data.extend((2..0x2310u32).map(|i| (i * 7 + 3) as u8));
        let stub = data.len();
        data.extend(bytes(name));
        let mut a = Archive::new(Cursor::new(data)).unwrap();
        assert_eq!(a.sfx_offset(), stub as u64);
        assert!(test_all(&mut a) > 0);
    }
    // An archive inside a larger stream, read from where the reader stands.
    let mut data = vec![0xAAu8; 333];
    data.extend(bytes("test_read_format_rar5_win32.rar"));
    data.extend([0x55u8; 99]);
    let mut c = Cursor::new(data);
    c.set_position(333);
    let mut a = Archive::new(c).unwrap();
    assert_eq!(test_all(&mut a), 7);
    // An executable without an archive, and something that is neither.
    let mut exe = b"MZ".to_vec();
    exe.extend(vec![0u8; 5000]);
    assert!(matches!(Archive::new(Cursor::new(exe)), Err(Error::NotRar)));
    assert!(matches!(
        Archive::new(Cursor::new(b"PK\x03\x04".to_vec())),
        Err(Error::NotRar)
    ));
    // A stub larger than the search limit.
    let mut limits = Limits::default();
    limits.sfx_search = 4096;
    let mut data = b"MZ".to_vec();
    data.extend(vec![0u8; 8190]);
    data.extend(bytes("test_read_format_rar5_stored.rar"));
    assert!(matches!(
        Archive::with_limits(Cursor::new(data), limits),
        Err(Error::Limit(LimitKind::SfxSearch))
    ));
}

#[test]
fn rar4_refusals_libarchive_also_refuses() {
    // The second file marked as continuing a solid stream.
    let mut d = bytes("test_read_format_rar_compress_normal.rar");
    let heads = rar4_file_headers(&d);
    let h = heads[2];
    d[h + 3] |= 0x10;
    fix_rar4_crc(&mut d, h);
    let mut a = Archive::new(Cursor::new(d)).unwrap();
    assert!(a.entries()[2].solid);
    assert!(matches!(
        a.test(2),
        Err(Error::Unsupported(Unsupported::Rar4Solid))
    ));
    assert!(a.test(0).is_ok());
    // A compressed file from RAR 2.0 (unpack version 20).
    let mut d = bytes("test_read_format_rar_compress_normal.rar");
    let h = rar4_file_headers(&d)[0];
    d[h + 7 + 17] = 20;
    fix_rar4_crc(&mut d, h);
    let mut a = Archive::new(Cursor::new(d)).unwrap();
    assert!(matches!(
        a.test(0),
        Err(Error::Unsupported(Unsupported::OldCompression(20)))
    ));
    // An unknown method byte.
    let mut d = bytes("test_read_format_rar_compress_normal.rar");
    let h = rar4_file_headers(&d)[0];
    d[h + 7 + 18] = 0x36;
    fix_rar4_crc(&mut d, h);
    let mut a = Archive::new(Cursor::new(d)).unwrap();
    assert!(matches!(
        a.test(0),
        Err(Error::Unsupported(Unsupported::Method(0x36)))
    ));
    // A damaged header CRC.
    let mut d = bytes("test_read_format_rar_compress_normal.rar");
    let h = rar4_file_headers(&d)[0];
    d[h] ^= 1;
    assert!(matches!(
        Archive::new(Cursor::new(d)),
        Err(Error::Corrupt("header CRC error"))
    ));
}

#[test]
fn damaged_data_is_caught_by_the_checksum() {
    let mut d = bytes("test_read_format_rar_compress_normal.rar");
    let h = rar4_file_headers(&d)[0];
    let size = u16::from_le_bytes([d[h + 5], d[h + 6]]) as usize;
    // Flip a bit deep in the first file's packed data.
    d[h + size + 3000] ^= 0x10;
    let mut a = Archive::new(Cursor::new(d)).unwrap();
    assert!(a.test(0).is_err());
    let mut d = bytes("test_read_format_rar5_stored.rar");
    let n = d.len();
    d[n - 30] ^= 1; // inside helloworld.txt
    let mut a = Archive::new(Cursor::new(d)).unwrap();
    assert!(matches!(a.test(0), Err(Error::ChecksumMismatch)));
}

#[test]
fn limits() {
    // PPMd with a model of more memory than allowed.
    let mut limits = Limits::default();
    limits.max_memory = 1 << 20;
    let mut a = Archive::open_path(path("test_read_format_rar_compress_best.rar"), limits).unwrap();
    assert!(matches!(a.test(0), Err(Error::Limit(LimitKind::Memory))));
    let mut limits = Limits::default();
    limits.max_entry_size = 1000;
    let mut a = Archive::open_path(path("test_read_format_rar_compress_best.rar"), limits).unwrap();
    assert!(matches!(a.test(0), Err(Error::Limit(LimitKind::EntrySize))));
    assert!(a.test(2).is_ok());
    let mut limits = Limits::default();
    limits.max_total_size = 30_000;
    let mut a = Archive::open_path(path("test_read_format_rar_compress_best.rar"), limits).unwrap();
    a.extract_to_vec(0).unwrap();
    assert_eq!(a.total_written(), 20111);
    assert!(matches!(
        a.extract_to_vec(3),
        Err(Error::Limit(LimitKind::TotalSize))
    ));
    let mut limits = Limits::default();
    limits.max_ratio = 100;
    limits.ratio_floor = 1 << 20;
    let mut a = Archive::open_path(
        path("test_read_format_rar_ppmd_lzss_conversion.rar"),
        limits,
    )
    .unwrap();
    assert!(matches!(a.test(0), Err(Error::Limit(LimitKind::Ratio))));
    let mut limits = Limits::default();
    limits.max_entries = 3;
    assert!(matches!(
        Archive::open_path(path("test_read_format_rar.rar"), limits),
        Err(Error::Limit(LimitKind::Entries))
    ));
    let mut limits = Limits::default();
    limits.max_volumes = 2;
    assert!(matches!(
        Archive::open_path(
            path("test_read_format_rar5_multiarchive.part01.rar"),
            limits
        ),
        Err(Error::Limit(LimitKind::Volumes))
    ));
}

/// Fixtures libarchive's own tests describe as damaged or hostile: each must be refused or read
/// without a panic, a hang or a huge allocation.
#[test]
fn hostile_fixtures_fail_cleanly() {
    let mut limits = Limits::default();
    limits.max_memory = 64 << 20;
    for entry in std::fs::read_dir(path("")).unwrap() {
        let p = entry.unwrap().path();
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        if !name.ends_with(".rar") {
            continue;
        }
        if let Ok(mut a) = Archive::open_path(&p, limits.clone()) {
            for i in 0..a.entries().len() {
                let _ = a.test(i);
            }
        }
    }
}

/// Every prefix of some small archives, and 3,000 fixed pseudo-random corruptions of each.
#[test]
fn truncations_and_mutations_do_not_panic() {
    let mut limits = Limits::default();
    limits.max_memory = 32 << 20;
    limits.max_entry_size = 1 << 20;
    let mut seed = 0x2545_F491_u32;
    let mut rnd = move || {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed
    };
    for name in [
        "test_read_format_rar.rar",
        "test_read_format_rar_compress_normal.rar",
        "test_read_format_rar_compress_best.rar",
        "test_read_format_rar3_lowdist_reset.rar",
        "test_read_format_rar5_compressed.rar",
        "test_read_format_rar5_solid.rar",
        "test_read_format_rar5_blake2.rar",
        "test_read_format_rar5_symlink.rar",
    ] {
        let data = bytes(name);
        let run = |d: Vec<u8>| {
            if let Ok(mut a) = Archive::with_limits(Cursor::new(d), limits.clone()) {
                for i in 0..a.entries().len() {
                    let _ = a.test(i);
                }
            }
        };
        let step = (data.len() / 400).max(1);
        for len in (0..data.len()).step_by(step) {
            run(data[..len].to_vec());
        }
        for _ in 0..3000 {
            let mut d = data.clone();
            let flips = 1 + rnd() % 4;
            for _ in 0..flips {
                let at = rnd() as usize % d.len();
                d[at] = match rnd() % 3 {
                    0 => d[at] ^ (1 << (rnd() % 8)),
                    1 => rnd() as u8,
                    _ => 0xff,
                };
            }
            run(d);
        }
    }
}

/// Writes the fuzz seeds: each compressed entry's packed data (under 64 KiB) with the header the
/// decoder targets expect. `cargo test --test fixtures -- --ignored write_fuzz_seeds`
#[test]
#[ignore]
fn write_fuzz_seeds() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds");
    for t in ["rar4_lz", "rar5", "ppmd", "filters"] {
        std::fs::create_dir_all(root.join(t)).unwrap();
    }
    let mut n = 0;
    let mut names: Vec<_> = std::fs::read_dir(path(""))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    names.sort();
    for p in names {
        let stem = p
            .file_stem()
            .unwrap()
            .to_string_lossy()
            .replace("test_read_format_", "");
        let data = std::fs::read(&p).unwrap();
        for (k, (rar5, size, window, packed)) in rar_reader::fuzz_internals::packed_streams(&data)
            .into_iter()
            .enumerate()
        {
            if packed.len() > 64 * 1024 || size > 0xFF_FFFF {
                continue;
            }
            let mut seed = (size as u32).to_le_bytes().to_vec();
            if rar5 {
                seed.push(window.trailing_zeros().saturating_sub(17) as u8);
                seed.push(0);
                seed.extend_from_slice(&packed);
                std::fs::write(root.join("rar5").join(format!("{stem}-{k}")), seed).unwrap();
            } else {
                seed.extend_from_slice(&packed);
                std::fs::write(root.join("rar4_lz").join(format!("{stem}-{k}")), seed).unwrap();
                if packed.first().is_some_and(|b| b & 0x80 != 0) && packed.len() > 3 {
                    // A PPMd block: order and memory bytes, then the range coder's bytes.
                    let mut s = vec![6, 1];
                    s.extend_from_slice(&packed[3..]);
                    std::fs::write(root.join("ppmd").join(format!("{stem}-{k}")), s).unwrap();
                }
            }
            n += 1;
        }
    }
    // Filter and table seeds: one per selector, with plain data after the 16-byte header.
    for sel in 0u8..6 {
        let mut s = vec![sel, 1, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0];
        s.extend((0..600u32).map(|i| (i * 13 % 251) as u8));
        std::fs::write(root.join("filters").join(format!("sel{sel}")), s).unwrap();
    }
    assert!(n > 10);
}
