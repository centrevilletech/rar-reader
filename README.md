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
of the container layout. What libarchive cannot read, rar-reader does not
read either (see [What it reads](#what-it-reads)).

The 2-clause BSD license is compatible with the GNU GPL: a GPL-3.0-only
program can use rar-reader and distribute it as part of the larger work, as
long as the notices in LICENSE and NOTICE stay with it.

## What it reads

| Feature | Read | Not read |
| --- | --- | --- |
| RAR 1.5 to 4.x container | Main, file, comment, recovery and other blocks; Unicode and code page file names; extended times; MS-DOS, Windows and Unix attributes | Encrypted headers (reported as such) |
| RAR 4 compression | Stored; RAR 2.9 to 4.x LZSS with Huffman tables; PPMd variant H blocks; the delta, x86 E8, x86 E8/E9, RGB and audio filters | RAR 1.5 and 2.x compression (unpack versions 15 to 26); filter programs other than the five standard ones; filters inside PPMd blocks; files that continue a solid stream (libarchive does not read them either) |
| RAR 5 container | Main, file, service and end blocks; UTF-8 names; times in Unix or Windows format; file version records; Windows and Unix attributes | Encrypted headers (reported as such) |
| RAR 5 compression | Stored; LZSS (compression version 0, dictionaries up to 4 GiB within the memory limit); the delta, x86 E8, x86 E8/E9 and ARM filters; solid streams | RAR 7's compression version 1; files of unknown size |
| Checksums | CRC-32 (RAR 4 and 5), BLAKE2sp (RAR 5), verified on every extraction | |
| Multi-volume sets | RAR 4 (`.rar`, `.r00`, `.r01`, ... and `.partN.rar`) and RAR 5 (`.partN.rar`), files split across volumes, solid streams across volumes | |
| Self-extracting archives | The archive after a Windows (`MZ`) or ELF executable stub, which is skipped and never run | |
| Links | Unix and Windows symbolic links, junctions, hard links and RAR 5 file copies are listed with their targets | They are never followed or created |
| Encryption | Encrypted entries and encrypted headers are detected and reported | Decryption |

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

To be completed.

## Speed

To be completed.

## Not affiliated

rar-reader is an independent project. It is not affiliated with or endorsed
by RARLAB or win.rar GmbH, or by the libarchive project. RAR and WinRAR are
trademarks of win.rar GmbH. rar-reader only reads RAR archives and cannot
create them.
