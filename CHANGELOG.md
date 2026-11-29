# Changelog

## 0.1.0 (unreleased)

First version.

- Reads RAR 1.5 to 4.x archives: stored files, RAR 2.9 to 4.x LZSS, PPMd
  variant H, and the five standard filters (delta, x86 E8, x86 E8/E9, RGB,
  audio); Unicode and code page names; multi-volume sets in both naming
  schemes; self-extracting archives.
- Reads RAR 5 archives: stored files, LZSS with dictionaries up to 4 GiB,
  the delta, x86 and ARM filters, solid streams, multi-volume sets (also
  solid), BLAKE2sp and CRC-32 checksums, links and file versions.
- Recognises and reports encrypted entries and encrypted headers, RAR 4
  solid streams, RAR 1.5 and 2.x compression and RAR 7 compression, which it
  does not read.
- Limits on memory, entry size, total output, compression ratio, entries,
  volumes and the self-extractor search; a path check for archived names.
- The `rar-reader` command line program: `list`, `test` and `extract`, each
  with `--json`.
