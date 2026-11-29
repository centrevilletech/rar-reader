# libarchive's RAR test files

These archives are from libarchive's test suite (libarchive/test/*.rar.uu in
libarchive 3.8.11, decoded from uuencoding, names unchanged). They are part of
libarchive and are distributed under its 2-clause BSD license (see LICENSE and
NOTICE at the top of this repository); copyright the libarchive contributors
who made them. Two libarchive test files are left out: the self-extracting
archives (`*_sfx.exe`), which contain a self-extractor program that is not
libarchive's, and two large ones (`binary_data`, `newsub_rr_over_1m`).

What they cover, as used by `tests/fixtures.rs`:

| Feature | Files |
| --- | --- |
| RAR 4 stored, Unix symlinks, directories | `test_read_format_rar.rar`, `_noeof`, `_subblock` |
| RAR 4 LZSS | `_compress_normal`, `_multi_lzss_blocks` (20 MB, new tables between blocks), `rar3_lowdist_reset` |
| RAR 4 PPMd | `_compress_best`, `_ppmd_lzss_conversion` (241 MB, PPMd and LZSS blocks in turn) |
| RAR 4 filters | `_filter` (a Windows program with the standard filters) |
| RAR 4 Unicode and Windows names | `_unicode`, `_windows` |
| RAR 4 multi-volume | `_multivolume.part0001-4`, `test_rar_multivolume_*` (multiple files, a single file, stored files) |
| RAR 5 LZSS, stored, BLAKE2sp, ARM filter | `rar5_compressed`, `rar5_stored`, `rar5_stored_manyfiles`, `rar5_blake2`, `rar5_arm`, `rar5_win32` |
| RAR 5 solid | `rar5_solid`, `rar5_multiple_files_solid` |
| RAR 5 multi-volume, also solid | `rar5_multiarchive.part01-08`, `rar5_multiarchive_solid.part01-04` |
| RAR 5 links, versions, Unicode | `rar5_symlink`, `rar5_hardlink`, `rar5_redir_varint_2byte`, `rar5_extra_field_version`, `rar5_unicode`, `rar5_owner`, `rar5_fileattr` |
| Encryption (reported, not decrypted) | `rar4_encrypted*`, `rar4_solid_encrypted*`, `rar5_encrypted*`, `rar5_solid_encrypted*`, `_encryption_*` |
| Damaged and hostile files (refused without a panic) | the rest, named after the libarchive bug each one found |

The self-extractor tests build their stub from invented bytes.
