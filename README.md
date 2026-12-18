# rar-reader

Reads RAR archives, written in safe Rust with no dependencies beyond the
standard library. It is a port of libarchive's RAR readers: RAR 1.5 to 4.x
and RAR 5, single files, multi-volume sets and self-extracting archives. It
only reads archives; it cannot create them.

rar-reader is maintained by [Josh Lambert](https://joshlambert.xyz/) at
[Centreville Tech](https://centrevilletech.com).

## License and provenance

rar-reader is licensed under the 2-clause BSD license ([LICENSE](LICENSE)),
the license of the code it was ported from. [NOTICE](NOTICE) says which file
came from where.

- `src/rar4/` is ported from libarchive's
  `archive_read_support_format_rar.c` (Copyright (c) 2003-2007 Tim
  Kientzle, Copyright (c) 2011 Andres Mejia), `src/rar5/` from
  `archive_read_support_format_rar5.c` (Copyright (c) 2018 Grzegorz
  Antoniak), both 2-clause BSD, at libarchive 3.8.11.
- `src/ppmd7.rs` is ported from libarchive's `archive_ppmd7.c`, which is
  Igor Pavlov's public domain PPMd variant H code, based on Dmitry
  Shkarin's public domain PPMd var.H.
- `src/blake2sp.rs` is BLAKE2s written from RFC 7693, with the BLAKE2sp
  tree set up as in libarchive's bundled BLAKE2 reference code (Samuel
  Neves, used under CC0 1.0).
- The test archives in `tests/fixtures/libarchive/` are libarchive's own
  test files, under libarchive's license.

Each ported file keeps libarchive's copyright notice. No code from the unRAR
source, UnRAR.dll, WinRAR or anything else under the unRAR license was used
or read; RARLAB's public RAR 5.0 format note was used only as documentation
of the container layout. Support for standard filters inside PPMd blocks
is an independent extension of the port. It uses the existing PPMd model
to read the descriptor and the same filters as LZSS blocks.

The 2-clause BSD license is compatible with the GNU GPL: a GPL-3.0-only
program can use rar-reader and distribute it as part of the larger work, as
long as the notices in LICENSE and NOTICE stay with it.

## What it reads

| Feature | Read | Not read | Checked on |
| --- | --- | --- | --- |
| RAR 1.5 to 4.x container | Main, file, comment, recovery and other blocks; Unicode and code page file names; extended times; MS-DOS, Windows and Unix attributes | Encrypted headers (reported as such) | Real archives and test archives |
| RAR 4 stored and LZSS (RAR 2.9 to 4.x) | Yes | RAR 1.5 and 2.x compression (unpack versions 15 to 26) | Real archives and test archives |
| RAR 4 PPMd variant H | Yes, including standard filters and transitions to and from LZSS blocks | | Test archives, fuzzing, unit tests and three real archives with filtered blocks |
| RAR 4 filters | Delta, x86 E8, x86 E8/E9, RGB, audio, recognised by their code as libarchive does | Any other filter program | Delta, RGB, audio: real archives; E8/E9: a test archive; E8 alone: unit tests and fuzzing only |
| RAR 4 solid archives | The first file of a solid stream | Files that continue a solid stream (libarchive does not read them either) | Typed error tested |
| RAR 5 container | Main, file, service and end blocks; UTF-8 names; Unix and Windows times; file versions; Windows and Unix attributes | Encrypted headers (reported as such) | Real archives and test archives |
| RAR 5 stored and LZSS | Compression version 0, dictionaries up to 4 GiB within the memory limit | RAR 7's compression version 1; files of unknown size | Real archives and test archives |
| RAR 5 filters | Delta, x86 E8, x86 E8/E9, ARM | | Delta: real archives; all four: test archives |
| RAR 5 solid archives | Yes, entries in any order | | Test archives, also across volumes |
| Checksums | CRC-32 (RAR 4 and 5) and BLAKE2sp (RAR 5), verified on every extraction | | Real archives and test archives |
| Multi-volume sets | RAR 4 (`.rar`, `.r00`, `.r01`, ... and `.partN.rar`) and RAR 5 (`.partN.rar`), files split across volumes | | Test archives (`.partN` naming; the old naming by unit tests of the volume names) |
| Self-extracting archives | The archive after a Windows (`MZ`) or ELF executable stub, which is skipped and never run | | libarchive's RAR 4 and RAR 5 self-extracting test archives (local), invented stubs (CI) |
| Links | Unix and Windows symbolic links, junctions, hard links and RAR 5 file copies, listed with their targets | They are never followed or created | Test archives |
| Encryption | Encrypted entries and encrypted headers are detected and reported | Decryption | Test archives |

Reading encrypted archives would need the ciphers (AES-128 for RAR 3 and 4,
AES-256 for RAR 5, and the older RAR 2 cipher), their key derivations and
password checks. libarchive has no RAR decryption to port, and none was
written for this version.

## Use

```rust
use std::fs::File;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut archive = rar_reader::Archive::open_path("mod.rar", rar_reader::Limits::default())?;
    for index in 0..archive.entries().len() {
        let entry = &archive.entries()[index];
        if !entry.is_file() {
            continue;
        }
        let path = entry.sanitized_path()?; // refuses "../x", "/x", "C:x", "NUL", "x:stream"
        let mut out = File::create(path.replace('/', "_"))?;
        archive.extract(index, &mut out)?; // checksum verified; nothing past the declared size
    }
    Ok(())
}
```

- `Archive::new` and `Archive::with_limits` read from any `Read + Seek`;
  `Archive::with_volumes` takes a callback that opens the next volume of a
  set; `Archive::open_path` opens files and finds the other volumes by name
  (`volume_path` gives the names).
- All headers are read when the archive is opened. `Entry` has the name as
  stored and decoded, sizes, times, attributes, method, checksum, the solid,
  split and encrypted flags, and link targets.
- `Limits` bounds the decoder memory (dictionary, PPMd model, filters), the
  size of one entry, the total written, the compression ratio, the number of
  entries and volumes, and the self-extractor search. The defaults are meant
  for untrusted archives.
- Entries of a RAR 5 solid archive can be extracted in any order; in archive
  order each entry is decoded once.

The command line program (`cargo install rar-reader-cli`, binary
`rar-reader`) lists, tests and extracts:

```sh
rar-reader list [--json] mod.rar
rar-reader test [--json] mod.part1.rar
rar-reader extract [--json] [--overwrite] mod.rar target-dir
```

`extract` writes only under the target directory: names that fail the path
check are refused, existing links on disk are never followed, each file is
written to a temporary name and renamed into place once its checksum
matches, and links in the archive are reported but not created.

## How it was verified

- **Unit tests** (`cargo test`, run in CI): the bit readers of both
  formats, both Huffman code builders (canonical codes, long codes past the
  lookup table, over-subscribed and empty codes), the PPMd model's tables
  and thousands of random inputs through it, each RAR 4 filter on invented
  data, the RAR 4 filter code reader, the RAR 5 variable-length numbers and
  extra records, RAR 4 name decoding (both Unicode forms, code page names),
  extended times, CRC-32 and BLAKE2s (RFC 7693's test vector), the path
  check and the volume names.
- **libarchive's test archives** (`tests/fixtures.rs`, run in CI on
  Linux, Windows and macOS): every feature in the table above that has a
  test archive, the volume callback, refusals with their typed errors,
  limits, an invented self-extractor stub, an archive read from the middle
  of a larger stream, every damaged archive in libarchive's test set, and
  for eight archives every truncation and 3,000 fixed pseudo-random
  corruptions each, all without a panic.
- **Against bsdtar and 7-Zip** (`tests/tool_compare.rs`, local only,
  skipped unless `RAR_COMPARE` names a list of archives): every file
  rar-reader extracts must be equal byte for byte to the tool's. Run on 101
  archives (libarchive's test archives, including its two self-extracting
  ones, and nine RAR archives of game mods published online: five RAR 4 and
  four RAR 5, the largest 182 MB unpacked), 226 files: 202 equal to bsdtar
  3.8.10, 220 equal to 7-Zip 25.01, none different. The others are files
  that bsdtar cannot read from the command line (RAR 4 volume sets) or that
  rar-reader refuses (encrypted or damaged entries).
- What was exercised on real data: RAR 4 stored, LZSS, the delta, RGB and
  audio filters (thousands of times in the game mods), PPMd and the x86
  E8/E9 filter (libarchive's test archives); RAR 5 stored, LZSS, solid,
  volumes and all four filters. The RAR 4 x86 E8 filter without E9 is ported
  and unit-tested but no test archive uses it.
- **Fuzzing** (the `fuzz/` package: `cargo-fuzz` on Rust nightly, built
  with debug assertions and overflow checks): six targets cover the whole
  reader (open, then extract every entry forwards and again backwards, which
  restarts solid streams), the header parsers alone (also behind an
  executable stub and inside a larger stream), the RAR 4 decoder alone (LZSS,
  PPMd blocks and filters on a raw packed stream), the PPMd model with RAR's
  range decoder, the RAR 5 decoder alone (also several files of one solid
  stream), and the small parts (each RAR 4 filter run directly, filter code
  parsing, both kinds of Huffman tables, RAR 4 name decoding). Seeds are
  libarchive's test archives and the packed streams cut from them. Each
  target ran twice, the second time on the present code, for 60 to 90
  minutes in all, without a finding:

  | Target | Minutes | Runs |
  | --- | --- | --- |
  | `archive` | 80 | 1.6 million |
  | `headers` | 60 | 79 million |
  | `rar4_lz` | 90 | 5.5 million |
  | `ppmd` | 90 | 2.4 million |
  | `rar5` | 90 | 5.8 million |
  | `filters` | 60 | 21 million |

  The long runs were built without a sanitizer (the crate has no `unsafe`
  code; libFuzzer's memory limit was on); the CI job runs every target for
  30 seconds with AddressSanitizer.

  ```sh
  cargo +nightly fuzz run archive fuzz/corpus/archive tests/fixtures/libarchive -- \
    -rss_limit_mb=2048 -malloc_limit_mb=1024 -timeout=20 -max_len=262144
  cargo +nightly fuzz run rar5 fuzz/corpus/rar5 fuzz/seeds/rar5
  ```

  `cargo test --release --test fixtures -- --ignored write_fuzz_seeds`
  writes the decoder seeds again.

No test archive in this repository was made for it: they are libarchive's
(see `tests/fixtures/libarchive/README.md`). The comparison with real-world
archives is local only.

## Speed

One thread on an AMD Ryzen AI 9 HX 370, median of seven runs, compared with
bsdtar 3.8.10 (libarchive, the C code this crate was ported from) and
7-Zip 25.01 (`7zz` with `-mmt1`), on archives of game mods published online
and one of libarchive's test archives. "Decode" decodes and checks every
file without writing it (`rar-reader test`, `bsdtar -xOf` to `/dev/null`,
`7zz t`); "extract" writes the files to a RAM disk.

| Archive | Unpacked | rar-reader decode / extract | bsdtar decode / extract | 7-Zip decode / extract |
| --- | --- | --- | --- | --- |
| RAR 4, LZSS with delta and audio filters | 142 MB | 0.49 s / 0.54 s | 0.50 s / 0.50 s | 0.45 s / 0.42 s |
| RAR 4, LZSS with delta and audio filters | 139 MB | 0.71 s / 0.77 s | 0.72 s / 0.81 s | 0.53 s / 0.62 s |
| RAR 4, LZSS with delta, RGB and audio filters | 27 MB | 0.21 s / 0.22 s | 0.19 s / 0.19 s | 0.18 s / 0.19 s |
| RAR 4, PPMd and LZSS blocks (`ppmd_lzss_conversion`) | 242 MB | 0.12 s / 0.16 s | 0.09 s / 0.13 s | 0.13 s / 0.18 s |
| RAR 5, LZSS with delta filters | 182 MB | 0.29 s / 0.38 s | 0.32 s / 0.35 s | 0.15 s / 0.14 s |

Peak memory (resident set) was 7 MB for the RAR 4 archives (bsdtar 12 to
16 MB, 7-Zip 11 to 15 MB) and 35 MB for the RAR 5 one, whose header asks for
a 32 MiB dictionary (bsdtar 40 MB, 7-Zip 39 MB). The machine is a desktop
with boost clocks and other work running: absolute times varied between
sessions (most when writing to disk while the machine was busy), so compare
the columns of one row rather than rows of different tables.

## Not affiliated

rar-reader is an independent project. It is not affiliated with or endorsed
by RARLAB or win.rar GmbH, or by the libarchive project. RAR and WinRAR are
trademarks of win.rar GmbH. rar-reader only reads RAR archives and cannot
create them.
